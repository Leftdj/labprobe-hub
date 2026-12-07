"""Beta 固件在线升级（官方 eWeb /api/system upgradeConfirm）。

与 eWeb 网页完全相同的通道：
POST /cgi-bin/luci/api/system
{"method":"upgradeConfirm","params":{"path":"<downloadUrlTar>","isPersist":true|false}}

isPersist=true  升级后保留当前配置
isPersist=false 升级后清空配置（恢复出厂）

进度读取固件原生 devSta.get ehr_beta_upgrade {"action":"progress"}。
所有结果都来自路由器真实响应，不做估算。
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from urllib.parse import urlparse

from flask import jsonify, request

from router_rpc import EncryptedRouterConfigStore
from router_core.driver.reyee_session import ReyeeSessionManager
from router_core.driver.reyee_rpc import ReyeeRpcClient

ALLOWED_FIRMWARE_HOSTS = ("ruijie.com.cn", "ruijienetworks.com", "rj.link")
STATE_LOCK = threading.Lock()
UPGRADE_STATE = {
    "status": "idle",      # idle | starting | upgrading | rebooting | done | failed | unknown
    "progress": 0,
    "message": "",
    "startedAt": 0,
    "updatedAt": 0,
    "target": "",
    "keepConfig": True,
    "current": "",
}


def _config_dir() -> str:
    return os.environ.get("CONFIG_DIR") or "/app/config"


def _router_target():
    cfg = EncryptedRouterConfigStore(Path(_config_dir())).load() or {}
    host = str(cfg.get("address") or "").strip()
    if not host:
        raise RuntimeError("路由器管理配置缺失")
    if not host.startswith("http"):
        host = "http://" + host
    return host.rstrip("/"), str(cfg.get("password") or ""), str(cfg.get("username") or "admin")


def _set_state(**fields):
    with STATE_LOCK:
        UPGRADE_STATE.update(fields)
        UPGRADE_STATE["updatedAt"] = int(time.time())


def _snapshot():
    with STATE_LOCK:
        return dict(UPGRADE_STATE)


def _system_call(method: str, params, timeout=(8, 40)):
    """调用官方 eWeb 的 /api/system（与网页升级按钮同一入口）。"""
    host, password, username = _router_target()
    manager = ReyeeSessionManager(host=host, password=password, username=username, timeout=10.0)
    session = manager.get_session()
    url = host + "/cgi-bin/luci/api/system?auth=" + session.sid
    body = json.dumps({"method": method, "params": params}, ensure_ascii=False, separators=(",", ":"))
    headers = {
        "Content-Type": "application/json;charset=UTF-8",
        "Cookie": session.cookie_header or "",
        "User-Agent": "LabProbe-Hub",
    }
    response = manager.http_session.post(
        url, data=body.encode("utf-8"), headers=headers,
        timeout=timeout, verify=False, allow_redirects=False,
    )
    response.raise_for_status()
    root = response.json()
    if int(root.get("code") or 0) != 0:
        raise RuntimeError(str(root.get("error") or "路由器返回错误"))
    return root.get("data")


def _router_progress() -> dict:
    host, password, username = _router_target()
    client = ReyeeRpcClient(
        session_mgr=ReyeeSessionManager(host=host, password=password, username=username, timeout=8.0)
    )
    data = client.rpc("devSta.get", "ehr_beta_upgrade", {"action": "progress"})
    return data if isinstance(data, dict) else {}


def _current_version() -> str:
    try:
        data = _system_call("getVersion", {"deviceType": "self"}, timeout=(6, 20)) or {}
        return str(data.get("cur") or "").strip()
    except Exception:
        return ""


def _monitor():
    """后台跟踪升级：进度 → 重启 → 完成后回读当前版本。"""
    deadline = time.time() + 15 * 60
    seen_active = False
    while time.time() < deadline:
        try:
            progress = _router_progress()
            status = str(progress.get("status") or "").strip().lower()
            percent = int(progress.get("progress") or 0)
            if status and status != "idle":
                seen_active = True
                _set_state(status="upgrading", progress=max(0, min(100, percent)),
                           message=str(progress.get("message") or status))
            elif seen_active:
                current = _current_version()
                _set_state(status="done", progress=100, message="升级完成", current=current)
                return
        except Exception:
            if seen_active:
                # 固件进入重启阶段后 eWeb 会短暂无响应，这是正常过程。
                _set_state(status="rebooting", message="设备正在重启，等待重新连接")
        time.sleep(4)
    _set_state(status="unknown", message="未能确认升级结果，请重新检测固件版本")


def install_beta_upgrade(hub):
    @hub.app.route("/api/router/beta-upgrade/apply", methods=["POST"])
    def api_beta_upgrade_apply():
        if not hub.check_app_token():
            return jsonify({"ok": False, "error": "unauthorized"}), 401
        payload = request.get_json(silent=True) or {}
        path = str(payload.get("path") or "").strip()
        if not path.lower().startswith("https://"):
            return jsonify({"ok": False, "error": "invalid_path", "message": "固件地址必须是 https 链接"}), 400
        hostname = (urlparse(path).hostname or "").lower()
        if not any(hostname == suffix or hostname.endswith("." + suffix) for suffix in ALLOWED_FIRMWARE_HOSTS):
            return jsonify({"ok": False, "error": "firmware_url_not_allowed",
                            "message": "固件地址不在锐捷官方域名内，已拒绝"}), 400
        keep_config = bool(payload.get("keepConfig", True))
        target = str(payload.get("target") or "").strip()
        current = _snapshot()
        if current.get("status") in ("starting", "upgrading", "rebooting"):
            return jsonify({"ok": False, "error": "upgrade_in_progress",
                            "message": "已有升级任务正在进行"}), 409
        _set_state(status="starting", progress=0, message="正在提交升级任务",
                   startedAt=int(time.time()), target=target, keepConfig=keep_config, current="")
        try:
            _system_call("upgradeConfirm", {"path": path, "isPersist": keep_config}, timeout=(8, 45))
        except Exception as exc:
            _set_state(status="failed", message=str(exc))
            return jsonify({"ok": False, "error": "upgrade_rejected", "message": str(exc)}), 502
        threading.Thread(target=_monitor, name="labprobe-beta-upgrade", daemon=True).start()
        return jsonify({"ok": True, "data": _snapshot()}), 202

    @hub.app.route("/api/router/beta-upgrade/progress", methods=["GET"])
    def api_beta_upgrade_progress():
        if not hub.check_read_token():
            return jsonify({"ok": False, "error": "unauthorized"}), 401
        return jsonify({"ok": True, "data": _snapshot()})
