# -*- coding: utf-8 -*-
"""路由器采集 Agent（labrelay）自愈守护。

背景：路由器重启或固件升级后，`/usr/bin/labrelay`、`/etc/init.d/labprobe`、
`/etc/labprobe` 可能不会自动恢复。Agent 是唯一会到 Hub 领 child-guard 指令的
进程，它一旦消失，App 的所有写操作都等不到回执（45 秒后报「操作仍待确认」），
Hub 队列里的指令超时后还会被标成 stale_command 丢弃。

本补丁的动作：每 CHECK_INTERVAL_SECONDS 查一次 Agent 心跳；超过
HEARTBEAT_STALE_SECONDS 无心跳时，SSH 进路由器确认文件是否还在——
文件还在就重启服务，文件没了就用官方 install.sh 重装（带冷却，避免反复折腾）。

**默认关闭。** 需要在部署环境显式设置 `ROUTER_AGENT_SELFHEAL=on` 才会启动守护，
因为自动 SSH 登录路由器属于敏感操作，不应对所有部署默认开启。

需要配置（缺少时只告警、不执行修复）：
  ROUTER_SSH_HOST        路由器管理地址（内网 IP）
  ROUTER_SSH_PASSWORD    路由器 root 密码（必须由部署方提供，本文件不含任何默认凭据）

可选：
  ROUTER_SSH_PORT        默认 22
  ROUTER_SSH_USER        默认 root
  ROUTER_AGENT_HUB_URL   Agent 要回连的 Hub 地址；缺失则无法重装
  ROUTER_AGENT_ROUTER_NAME  默认由 hub.resolve_agent_router() 自动识别
  AGENT_RELEASE_TAG      默认 labrelay-v0.2.79
  AGENT_WATCH_INTERVAL_SEC / AGENT_HEARTBEAT_STALE_SEC / AGENT_REPAIR_COOLDOWN_SEC
"""
from __future__ import annotations

import json
import os
import pathlib
import shlex
import socket
import threading
import time
from typing import Any, Dict, Optional, Tuple

# 路由器 Agent 的落点。缺任何一个都算「Agent 丢失」。
ROUTER_AGENT_BIN = "/usr/bin/labrelay"
ROUTER_AGENT_INIT = "/etc/init.d/labprobe"

DEFAULT_AGENT_RELEASE_TAG = "labrelay-v0.2.79"
AGENT_RELEASE_BASE = "https://github.com/OnlyChallgener/labprobe-hub/releases/download/"

DATA_DIR = pathlib.Path("/app/data")
LOG_PATH = DATA_DIR / "agent_selfheal.log"
STATE_PATH = DATA_DIR / "agent_selfheal_state.json"

_STOP = threading.Event()
_INSTALLED = False


def _log(message: str) -> None:
    line = "%s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), message)
    try:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with LOG_PATH.open("a", encoding="utf-8") as fp:
            fp.write(line)
    except Exception:
        pass
    try:
        import hub
        hub.LOGGER.warning("agent self-heal: %s", message)
    except Exception:
        pass


def _env_int(name: str, default: int, floor: int) -> int:
    try:
        return max(floor, int(os.environ.get(name, "") or default))
    except Exception:
        return default


def _config() -> Dict[str, Any]:
    """每次读环境变量，便于容器重启或改配置后即时生效。"""
    flag = (os.environ.get("ROUTER_AGENT_SELFHEAL", "") or "").strip().lower()
    enabled = flag in ("1", "on", "true", "yes")
    host = (os.environ.get("ROUTER_SSH_HOST", "") or "").strip()
    password = os.environ.get("ROUTER_SSH_PASSWORD", "") or ""
    hub_url = (os.environ.get("ROUTER_AGENT_HUB_URL", "") or "").strip().rstrip("/")
    tag = (os.environ.get("AGENT_RELEASE_TAG", "") or DEFAULT_AGENT_RELEASE_TAG).strip()

    reasons = []
    if not enabled:
        reasons.append("disabled: 未设置 ROUTER_AGENT_SELFHEAL=on")
    if not host:
        reasons.append("no_router_host: 未设置 ROUTER_SSH_HOST")
    if not password:
        reasons.append("no_router_password: 未设置 ROUTER_SSH_PASSWORD")

    return {
        "enabled": enabled,
        "ssh_host": host,
        "ssh_port": _env_int("ROUTER_SSH_PORT", 22, 1),
        "ssh_user": (os.environ.get("ROUTER_SSH_USER", "") or "root").strip(),
        "ssh_password": password,
        "hub_url": hub_url,
        "router_name": (os.environ.get("ROUTER_AGENT_ROUTER_NAME", "") or "").strip(),
        "agent_base": (os.environ.get("AGENT_BASE", "") or (AGENT_RELEASE_BASE + tag)).rstrip("/"),
        # 能 SSH 才谈得上修复；能拿到 Hub 地址才谈得上重装。
        "can_probe": bool(host and password),
        "can_reinstall": bool(host and password and hub_url),
        "disabled_reason": "; ".join(reasons),
        "check_interval": _env_int("AGENT_WATCH_INTERVAL_SEC", 300, 120),
        "stale_seconds": _env_int("AGENT_HEARTBEAT_STALE_SEC", 600, 120),
        "cooldown": _env_int("AGENT_REPAIR_COOLDOWN_SEC", 3600, 600),
    }


def _read_state() -> Dict[str, Any]:
    try:
        return json.loads(STATE_PATH.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _write_state(state: Dict[str, Any]) -> None:
    try:
        STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
        STATE_PATH.write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding="utf-8")
    except Exception:
        pass


def _resolve_router_name(cfg: Dict[str, Any]) -> str:
    """优先用配置值，其次交给 Hub 自己识别（取心跳最新的那台）。

    解析不出来时返回空字符串——**不要**回退成 "default"，否则重装出来的
    Agent 会以错误的名字注册，App 依旧查不到它（child-guard 按路由器名匹配）。
    """
    preferred = cfg.get("router_name") or ""
    try:
        import hub
        resolver = getattr(hub, "resolve_agent_router", None)
        if callable(resolver):
            resolved = resolver(preferred)
            if resolved:
                return str(resolved)
    except Exception:
        pass
    return preferred


def _heartbeat_age(router_name: str) -> float:
    """Agent 最近一次心跳距今多少秒；没有记录时返回 -1。"""
    try:
        import hub
        status = hub.agent_status_for(router_name) or {}
    except Exception:
        return -1
    if not status:
        return -1
    try:
        seen = float(status.get("lastSeenEpoch") or 0)
    except Exception:
        seen = 0
    if not seen:
        return -1
    return max(0.0, time.time() - seen)


def _ssh_run(cfg: Dict[str, Any], command: str, timeout: int = 120) -> Tuple[int, str]:
    """在路由器上跑一条命令，返回 (exit_status, stdout)。"""
    import paramiko
    transport = None
    try:
        sock = socket.create_connection((cfg["ssh_host"], cfg["ssh_port"]), timeout=15)
        transport = paramiko.Transport(sock)
        transport.start_client(timeout=25)
        # 固件升级后 host key 会变，这里接受当前这一把（本地网络内的设备管理通道）。
        transport.get_remote_server_key()
        transport.auth_password(cfg["ssh_user"], cfg["ssh_password"])
        channel = transport.open_session()
        channel.exec_command(command)
        out = b""
        deadline = time.time() + timeout
        while time.time() < deadline:
            if channel.recv_ready():
                out += channel.recv(65536)
            elif channel.exit_status_ready():
                break
            else:
                time.sleep(0.2)
        status = channel.recv_exit_status() if channel.exit_status_ready() else -1
        return status, out.decode("utf-8", "replace")
    except Exception as error:
        return -1, "ERR %s: %s" % (type(error).__name__, error)
    finally:
        try:
            if transport is not None:
                transport.close()
        except Exception:
            pass


def _agent_missing(cfg: Dict[str, Any]) -> bool:
    """路由器上 Agent 是否真的不在了。连不上时一律视为「查不到」。"""
    probe = (
        "for p in %s %s; do "
        "[ -e \"$p\" ] || { echo MISSING; exit 0; }; done; echo PRESENT"
    ) % (ROUTER_AGENT_BIN, ROUTER_AGENT_INIT)
    status, out = _ssh_run(cfg, probe, timeout=45)
    if status != 0:
        return False
    return "MISSING" in out


def _reinstall(cfg: Dict[str, Any], router_name: str) -> bool:
    hook_token = os.environ.get("HOOK_TOKEN", "") or ""
    if not hook_token:
        _log("HOOK_TOKEN 缺失，无法重装 Agent")
        return False
    script = (
        "export LABPROBE_NONINTERACTIVE=1 "
        "LABPROBE_AGENT_BASE=%s "
        "HUB_URL=%s "
        "HOOK_TOKEN=%s "
        "PRIMARY_ROUTER_NAME=%s; "
        "curl -sSL --connect-timeout 15 --max-time 180 -o /tmp/labprobe-install.sh %s/install.sh "
        "&& chmod 0755 /tmp/labprobe-install.sh "
        "&& sh /tmp/labprobe-install.sh install 2>&1 | tail -20"
    ) % (
        shlex.quote(cfg["agent_base"]),
        shlex.quote(cfg["hub_url"]),
        shlex.quote(hook_token),
        shlex.quote(router_name),
        shlex.quote(cfg["agent_base"]),
    )
    status, out = _ssh_run(cfg, script, timeout=600)
    _log("重装 Agent 退出码=%s\n%s" % (status, out[-1500:]))
    return status == 0 and "安装完成" in out


def _precheck(cfg: Dict[str, Any], age: float, cooldown_ok: bool) -> str:
    """不需要连路由器就能做的判断。

    返回 healthy / cooldown / manual_no_ssh / probe。
    """
    stale = age < 0 or age > cfg["stale_seconds"]
    if not stale:
        return "healthy"
    if not cooldown_ok:
        return "cooldown"
    if not cfg["can_probe"]:
        # 连不上路由器就什么都做不了；这是配置缺失，不是 Agent 的问题。
        return "manual_no_ssh"
    return "probe"


def _postcheck(cfg: Dict[str, Any], missing: bool, router_name: str) -> str:
    """探测到 Agent 文件是否缺失之后的判断。

    返回 restart / manual_no_router_name / manual_required / reinstall。
    """
    if not missing:
        # 文件还在：进程可能卡住，或装好后没连上 Hub，重启服务比重装轻。
        return "restart"
    if not router_name:
        # 重装必须带上正确的路由器名，否则 Agent 会以错误名字注册，
        # App 的 child-guard 按名字取指令依旧匹配不上。
        return "manual_no_router_name"
    if not cfg["can_reinstall"]:
        return "manual_required"
    return "reinstall"


def _watch_loop() -> None:
    while not _STOP.is_set():
        cfg = _config()
        interval = cfg["check_interval"]
        try:
            router_name = _resolve_router_name(cfg)
            age = _heartbeat_age(router_name)
            state = _read_state()
            last_repair = float(state.get("lastRepairEpoch") or 0)
            cooldown_ok = (time.time() - last_repair) >= cfg["cooldown"]

            stage = _precheck(cfg, age, cooldown_ok)
            if stage == "healthy":
                state["lastHealthyAt"] = time.time()
                state["router"] = router_name
                _write_state(state)
                _STOP.wait(interval)
                continue
            if stage == "cooldown":
                _STOP.wait(interval)
                continue
            if stage == "manual_no_ssh":
                _log("心跳异常（age=%s）但未配置 ROUTER_SSH_HOST/ROUTER_SSH_PASSWORD，跳过修复" % int(age))
                _STOP.wait(interval)
                continue

            # stage == "probe"：去路由器确认 Agent 是否真的不在了。
            action = _postcheck(cfg, _agent_missing(cfg), router_name)

            if action == "restart":
                if age < 0:
                    _log("从未收到心跳但 Agent 文件仍在，重启服务尝试恢复上报")
                else:
                    _log("心跳超时 %.0fs 但 Agent 文件仍在，重启服务" % age)
                _ssh_run(cfg, "/etc/init.d/labprobe restart 2>&1 || true", timeout=90)
                state["lastRepairEpoch"] = time.time()
                state["lastRepairReason"] = "restart"
                state["router"] = router_name
                _write_state(state)
                _STOP.wait(interval)
                continue

            if action == "manual_no_router_name":
                _log("Agent 文件缺失，但无法确定路由器名（请设置 ROUTER_AGENT_ROUTER_NAME）")
                state["lastRepairEpoch"] = time.time()
                state["lastRepairReason"] = "manual_no_router_name"
                state["lastRepairOk"] = False
                _write_state(state)
                _STOP.wait(interval)
                continue

            if action == "manual_required":
                _log("Agent 文件缺失，但缺少 HUB_URL，需人工重装")
                state["lastRepairEpoch"] = time.time()
                state["lastRepairReason"] = "manual_required"
                state["lastRepairOk"] = False
                state["router"] = router_name
                _write_state(state)
                _STOP.wait(interval)
                continue

            _log("Agent 文件缺失（心跳年龄 %.0fs），开始重装" % age)
            ok = _reinstall(cfg, router_name)
            state["lastRepairEpoch"] = time.time()
            state["lastRepairReason"] = "reinstall" if ok else "reinstall_failed"
            state["lastRepairOk"] = ok
            state["router"] = router_name
            _write_state(state)
        except Exception as error:
            _log("守护循环异常：%s: %s" % (type(error).__name__, error))
        _STOP.wait(interval)


def _install_routes(hub) -> None:
    """只读状态接口：让 App / 运维能看到自愈是否真的在工作。"""

    @hub.app.route("/api/router/agent/selfheal/status", methods=["GET"])
    def api_router_agent_selfheal_status():
        if not hub.check_read_token():
            return hub.jsonify({"ok": False, "error": "unauthorized"}), 401
        cfg = _config()
        state = _read_state()
        # 未启用时不去解析路由器名，避免多一台设备产生无意义的查询。
        router_name = state.get("router") or cfg.get("router_name") or ""
        age = _heartbeat_age(router_name) if (cfg["enabled"] and router_name) else -1
        return hub.jsonify({
            "ok": True,
            "enabled": cfg["enabled"],
            "disabledReason": cfg["disabled_reason"],
            "canProbe": cfg["can_probe"],
            "canReinstall": cfg["can_reinstall"],
            "router": router_name,
            "heartbeatAgeSeconds": int(age) if age >= 0 else -1,
            "heartbeatStale": age < 0 or age > cfg["stale_seconds"],
            "lastRepairAt": state.get("lastRepairEpoch") or 0,
            "lastRepairReason": state.get("lastRepairReason", ""),
            "lastRepairOk": state.get("lastRepairOk"),
            "agentBase": cfg["agent_base"],
            "checkIntervalSeconds": cfg["check_interval"],
            "staleSeconds": cfg["stale_seconds"],
            "cooldownSeconds": cfg["cooldown"],
        })


def install_router_agent_selfheal(hub) -> Optional[Any]:
    global _INSTALLED
    if getattr(hub, "ROUTER_AGENT_SELFHEAL_PATCHED", False):
        return getattr(hub, "ROUTER_AGENT_SELFHEAL", None)
    try:
        _install_routes(hub)
        cfg = _config()
        thread = None
        if cfg["enabled"]:
            thread = threading.Thread(target=_watch_loop, name="agent-selfheal", daemon=True)
            thread.start()
            _log("自愈守护已启动（每 %ds 检查，心跳宽限 %ds）"
                 % (cfg["check_interval"], cfg["stale_seconds"]))
        else:
            _log("自愈守护未启用（%s）" % cfg["disabled_reason"])
        hub.ROUTER_AGENT_SELFHEAL_PATCHED = True
        hub.ROUTER_AGENT_SELFHEAL = thread
        return thread
    except Exception as error:
        _log("自愈补丁安装失败：%s: %s" % (type(error).__name__, error))
        return None
