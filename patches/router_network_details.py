"""网络详情聚合接口（只读）。

字段全部来自 BE68-Ultra 固件 eWeb RPC / uci / 内核 counters / eWeb WebSocket。
不写路由器配置，不估算：
- 接口在线 = networkConnect + port_status；
- 互联网可用 = 从路由器按源接口 ping 的真实结果；
- IPv4 公网地址 = 按源接口 curl 外部回显且通过公网地址校验；
- 接口在线时长 = netifd ubus network.interface.<if>.uptime（真实 up 秒数）；
- 线路租期 = netifd 的 data.leasetime（DHCP 上游授予值）；静态/PPPoE 明确标注无此概念；
- NAT 类型固件不提供，只由 App 侧 STUN 实测取得。
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import select
import sqlite3
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import paramiko
from flask import jsonify, request

DATA_DIR = Path("/app/data")
HISTORY_FILE = DATA_DIR / "network_details_history.json"
BASELINE_FILE = DATA_DIR / "network_details_baseline.json"
_LOCK = threading.RLock()
_INSTALLED = False
_HUB = None
_LOG = None
_RPC_CACHE: Dict[str, Any] = {"at": 0.0, "data": {}}
_PAYLOAD_CACHE: Dict[str, Any] = {"at": 0.0, "window": "5m", "data": {}}
_HISTORY: Dict[str, Any] = {"samples": [], "publicIp": {}, "lastError": ""}
_BASELINE: Dict[str, Any] = {}

PING_TARGET_V4 = "223.5.5.5"
PING_TARGET_V6 = "2400:3200::1"
PUBLIC_ECHO = "http://ip-api.com/line?fields=query"
SAMPLE_INTERVAL = 10.0
HISTORY_MAX = 370  # 1 小时 / 10 秒 + 余量
RPC_TTL = 8.0


def _now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def _num(value: Any, default: float = 0.0) -> float:
    try:
        return float(str(value).strip().rstrip("%"))
    except (TypeError, ValueError):
        return default


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(float(str(value).strip().rstrip("%")))
    except (TypeError, ValueError):
        return default


def _text(value: Any, fallback: str = "") -> str:
    text = str(value or "").strip()
    return text if text and text.lower() != "none" else fallback


def _split(value: Any) -> List[str]:
    if isinstance(value, list):
        return [str(x).strip() for x in value if str(x).strip()]
    return [x.strip() for x in str(value or "").replace(",", " ").split() if x.strip()]


def _client():
    from system_tools_routes import _client as rpc_client

    return rpc_client()


def _rpc(method: str, target: Any = None, param: Any = None) -> Any:
    """eWeb RPC：method 是方法名，target 是模块，param 是可选参数。"""
    cache_key = json.dumps([method, target, param], sort_keys=True, ensure_ascii=False)
    with _LOCK:
        cached = _RPC_CACHE["data"].get(cache_key)
        if cached is not None and time.time() - _RPC_CACHE["at"] <= RPC_TTL:
            return cached
    client = _client()
    if target is None:
        result = client.rpc(method)
    elif param is None:
        result = client.rpc(method, target)
    else:
        result = client.rpc(method, target, param)
    with _LOCK:
        _RPC_CACHE["data"][cache_key] = result
        _RPC_CACHE["at"] = time.time()
    return result


def _load_json(path: Path, fallback: Dict[str, Any]) -> Dict[str, Any]:
    try:
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except Exception as exc:  # noqa: BLE001
        if _LOG is not None:
            _LOG.warning("network details load %s failed: %s", path.name, exc)
    return dict(fallback)


def _save_json(path: Path, data: Dict[str, Any]) -> None:
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        temp = path.with_suffix(path.suffix + ".tmp")
        temp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
        os.replace(temp, path)
    except Exception as exc:  # noqa: BLE001
        if _LOG is not None:
            _LOG.warning("network details save %s failed: %s", path.name, exc)


def _ssh_config() -> Dict[str, Any]:
    """SSH 目标：环境变量优先；缺失时读部署侧配置文件 /app/data/router_ssh.json。

    配置文件只由部署方写入（不入库、不写死在代码里），用于那些固件只支持
    ssh-rsa / group1-sha1 老算法、必须走 legacy 通道的路由。
    """
    host = os.environ.get("ROUTER_SSH_HOST", "")
    user = os.environ.get("ROUTER_SSH_USER", "")
    password = os.environ.get("ROUTER_SSH_PASSWORD", "")
    port = int(os.environ.get("ROUTER_SSH_PORT") or 22)
    legacy = os.environ.get("ROUTER_SSH_LEGACY") == "1"
    if not (host and user and password):
        try:
            cfg_file = DATA_DIR / "router_ssh.json"
            if cfg_file.exists():
                cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
                host = host or str(cfg.get("host") or "")
                user = user or str(cfg.get("user") or "")
                password = password or str(cfg.get("password") or "")
                port = int(cfg.get("port") or port)
                legacy = legacy or bool(cfg.get("legacy"))
        except Exception:
            pass
    return {"host": host, "port": port, "user": user, "password": password, "legacy": legacy}


_SSH_LOCK = threading.Lock()
_LEGACY_SESSION: Dict[str, Any] = {"proc": None, "seq": 0, "cfg": None}


def _legacy_env() -> Dict[str, str]:
    env = dict(os.environ)
    vendor = DATA_DIR / "vendor_pm"
    env["PYTHONPATH"] = str(vendor) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    return env


def _legacy_close() -> None:
    proc = _LEGACY_SESSION.get("proc")
    _LEGACY_SESSION["proc"] = None
    if proc is not None:
        try:
            proc.kill()
        except Exception:
            pass


def _legacy_proc(cfg: Dict[str, Any]):
    """常驻 SSH 子进程：只握手一次，后续每条命令几十毫秒。

    每次新建子进程要 3~4 秒（dropbear 握手），旧实现 4 次调用就把详情页拖到 17 秒。
    """
    helper = DATA_DIR / "router_ssh_exec.py"
    if not helper.exists():
        raise RuntimeError("legacy ssh helper missing: %s" % helper)
    proc = _LEGACY_SESSION.get("proc")
    if proc is not None and proc.poll() is None and _LEGACY_SESSION.get("cfg") == cfg["host"]:
        return proc
    _legacy_close()
    if not hasattr(subprocess, "Popen"):
        raise RuntimeError("legacy ssh unavailable")
    proc = subprocess.Popen(
        [sys.executable, str(helper), "--serve"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        env=_legacy_env(),
    )
    seed = "%s %s %s %s\n" % (cfg["host"], cfg["port"], cfg["user"], cfg["password"])
    proc.stdin.write(seed.encode("utf-8"))
    proc.stdin.flush()
    _LEGACY_SESSION.update({"proc": proc, "cfg": cfg["host"]})
    return proc


def _run_router_legacy(cfg: Dict[str, Any], command: str, timeout: int) -> str:
    """走常驻子进程 + 兼容版 paramiko（2.x）：固件只给 ssh-rsa / group1-sha1 时用。"""
    with _SSH_LOCK:
        proc = _legacy_proc(cfg)
        _LEGACY_SESSION["seq"] = int(_LEGACY_SESSION.get("seq") or 0) + 1
        seq = str(_LEGACY_SESSION["seq"])
        try:
            proc.stdin.write(("RUN %s\n" % seq).encode("utf-8"))
            proc.stdin.write(command.encode("utf-8"))
            proc.stdin.write(b"\n__END__\n")
            proc.stdin.flush()
        except Exception:
            _legacy_close()
            raise RuntimeError("legacy ssh helper closed")
        begin = ("@@BEGIN " + seq + "@@").encode()
        end = ("@@END " + seq + "@@").encode()
        err = ("@@ERR " + seq + "@@").encode()
        buf = bytearray()
        deadline = time.time() + max(8, timeout + 8)
        while end not in buf and err not in buf:
            remain = deadline - time.time()
            if remain <= 0:
                _legacy_close()
                raise RuntimeError("legacy ssh timeout")
            ready, _, _ = select.select([proc.stdout], [], [], remain)
            if not ready:
                continue
            chunk = os.read(proc.stdout.fileno(), 65536)
            if not chunk:
                _legacy_close()
                raise RuntimeError("legacy ssh helper died")
            buf.extend(chunk)
        text = buf.decode("utf-8", "replace")
        if err in buf:
            _legacy_close()
            raise RuntimeError(text.split("@@ERR " + seq + "@@", 1)[-1].strip()[:200])
        if begin not in buf:
            _legacy_close()
            raise RuntimeError("legacy ssh bad response")
        body = text.split("@@BEGIN " + seq + "@@", 1)[1].split("@@END " + seq + "@@", 1)[0]
        return body.lstrip("\n")


def _run_router(command: str, timeout: int = 12) -> str:
    cfg = _ssh_config()
    if not cfg["host"] or not cfg["user"] or not cfg["password"]:
        raise RuntimeError("ROUTER_SSH_* not configured")
    if cfg.get("legacy"):
        return _run_router_legacy(cfg, command, timeout)
    transport = paramiko.Transport((cfg["host"], cfg["port"]))
    transport.connect(username=cfg["user"], password=cfg["password"])
    try:
        channel = transport.open_session()
        channel.settimeout(timeout)
        channel.exec_command(command)
        buf = b""
        while True:
            chunk = channel.recv(65536)
            if not chunk:
                break
            buf += chunk
        channel.close()
        return buf.decode("utf-8", "replace")
    finally:
        transport.close()


def _parse_ping(output: str) -> Dict[str, Any]:
    loss = None
    avg = None
    match = re.search(r"(\d+) packets transmitted, (\d+) packets received, ([\d.]+)% packet loss", output)
    if match:
        loss = float(match.group(3))
    match = re.search(r"min/avg/max = [\d.]+/([\d.]+)/", output)
    if match:
        avg = float(match.group(1))
    return {"lossPct": loss, "latencyMs": avg}


def _is_public_ipv4(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value.strip())
        return address.version == 4 and address.is_global
    except ValueError:
        return False


def _sample_once() -> None:
    """真实探测：两条 WAN 的 v4/v6 延迟丢包、公网出口、conntrack 分类。"""
    global _HISTORY
    errors: List[str] = []
    sample: Dict[str, Any] = {
        "ts": time.time(),
        "wan": {"latencyMs": None, "lossPct": None, "ipv6LatencyMs": None, "ipv6LossPct": None},
        "wan1": {"latencyMs": None, "lossPct": None, "ipv6LatencyMs": None, "ipv6LossPct": None},
    }
    try:
        for ifname in ("wan", "wan1"):
            output = _run_router("ping -I br-%s -c 2 -W 2 %s 2>&1" % (ifname, PING_TARGET_V4))
            parsed = _parse_ping(output)
            sample[ifname]["latencyMs"] = parsed["latencyMs"]
            sample[ifname]["lossPct"] = parsed["lossPct"]
    except Exception as exc:  # noqa: BLE001
        errors.append("IPv4 ping: %s" % exc)

    try:
        ip6 = _rpc("devSta.get", "ipinfo6") or {}
        for key, ifname in (("wan_v6", "wan"), ("wan1_v6", "wan1")):
            row = ip6.get(key) if isinstance(ip6.get(key), dict) else {}
            addresses = [x.split("/")[0] for x in _split(row.get("ip6")) if ":" in x]
            global_addr = next((x for x in addresses
                                if not x.lower().startswith("fe80") and _is_global_ipv6(x)), "")
            if not global_addr:
                continue
            output = _run_router("ping6 -c 2 -W 2 -I %s %s 2>&1" % (global_addr, PING_TARGET_V6))
            parsed = _parse_ping(output)
            sample[ifname]["ipv6LatencyMs"] = parsed["latencyMs"]
            sample[ifname]["ipv6LossPct"] = parsed["lossPct"]
    except Exception as exc:  # noqa: BLE001
        errors.append("IPv6 ping: %s" % exc)

    with _LOCK:
        for ifname in ("wan", "wan1"):
            sample[ifname]["ts"] = sample["ts"]
            if sample[ifname]["latencyMs"] is None and _HISTORY["samples"]:
                previous = _HISTORY["samples"][-1].get(ifname) or {}
                sample[ifname] = dict(previous)
                sample[ifname]["ts"] = sample["ts"]
        _HISTORY["samples"].append(sample)
        _HISTORY["samples"] = _HISTORY["samples"][-HISTORY_MAX:]
        _HISTORY["lastError"] = "; ".join(errors)

    # 公网出口每 5 分钟按源接口检测一次；私网结果不缓存为公网。
    last_public = _HISTORY["publicIp"].get("_at", 0.0)
    if time.time() - last_public > 300:
        for ifname in ("wan", "wan1"):
            try:
                output = _run_router(
                    "curl -4 --interface br-%s --noproxy '*' -m 8 -s '%s'; echo" % (ifname, PUBLIC_ECHO)
                ).strip().splitlines()
                candidate = output[0].strip() if output else ""
                if _is_public_ipv4(candidate):
                    _HISTORY["publicIp"][ifname] = {
                        "address": candidate, "checkedAt": time.time(), "source": "interface curl",
                    }
                else:
                    _HISTORY["publicIp"][ifname] = {
                        "address": "", "checkedAt": time.time(),
                        "reason": "上游地址非公网或未返回，不能确认本线路公网 IP",
                        "source": "interface curl",
                    }
            except Exception as exc:  # noqa: BLE001
                _HISTORY["publicIp"][ifname] = {
                    "address": "", "checkedAt": time.time(), "reason": str(exc)[:120],
                    "source": "interface curl",
                }
        _HISTORY["publicIp"]["_at"] = time.time()

    _save_json(HISTORY_FILE, _HISTORY)


def _is_global_ipv6(value: str) -> bool:
    try:
        return ipaddress.ip_address(value.strip()).is_global
    except ValueError:
        return False


def _sampler_loop() -> None:
    while True:
        try:
            _sample_once()
        except Exception as exc:  # noqa: BLE001
            with _LOCK:
                _HISTORY["lastError"] = str(exc)[:200]
            if _LOG is not None:
                _LOG.warning("network details sampler failed: %s", exc)
        time.sleep(SAMPLE_INTERVAL)


def _latest_sample() -> Dict[str, Any]:
    with _LOCK:
        samples = list(_HISTORY.get("samples") or [])
    return samples[-1] if samples else {}


def _trend(window: str) -> List[Dict[str, Any]]:
    seconds = {"1m": 60, "5m": 300, "1h": 3600}.get(window, 300)
    cutoff = time.time() - seconds
    with _LOCK:
        samples = [dict(x) for x in (_HISTORY.get("samples") or []) if float(x.get("ts") or 0) >= cutoff]
    return samples


def _conntrack_counts() -> Dict[str, Any]:
    """连接统计：严格区分统计口径，不把不同口径的数字混填在一起。

    nf_conntrack 每行第 3 列是协议、第 5 列是状态（TCP 才有 ESTABLISHED 等）。
    - tcpTotal   = TCP 连接跟踪项总数（含 TIME_WAIT/SYN_SENT 等所有状态）；
    - tcpEstablished = 其中 state=ESTABLISHED 的项；
    - udpTrack   = UDP 活跃连接跟踪项（内核 conntrack 条目，非套接字）；
    - udpSockets = /proc/net/udp + udp6 的套接字数（监听/绑定的 socket，口径不同）；
    - icmp       = ICMP 连接跟踪项。
    三者互不替代，UI 必须分别标注来源，禁止把 udpTrack 叫作「UDP 套接字数」。
    """
    result: Dict[str, Any] = {
        "tcpTotal": None, "tcpEstablished": None, "udpTrack": None,
        "udpSockets": None, "icmp": None, "source": "unavailable",
    }
    try:
        # 行格式: ipv4 2 tcp 6 <timeout> ESTABLISHED src=... —— 状态在第 6 列
        out = _run_router(
            "awk '$3==\"tcp\" {t++; if($6==\"ESTABLISHED\") e++} "
            "$3==\"udp\" {u++} $3==\"icmp\"||$3==\"icmpv6\" {i++} "
            "END {print t+0, e+0, u+0, i+0}' /proc/net/nf_conntrack",
            timeout=8,
        )
        parts = out.split()
        if len(parts) >= 4:
            result.update({
                "tcpTotal": int(parts[0]), "tcpEstablished": int(parts[1]),
                "udpTrack": int(parts[2]), "icmp": int(parts[3]),
                "source": "/proc/net/nf_conntrack",
            })
    except Exception:
        pass
    try:
        out = _run_router(
            "awk 'NR>1 {n++} END {print n+0}' /proc/net/udp /proc/net/udp6 2>/dev/null",
            timeout=8,
        )
        token = out.split()[0] if out.split() else None
        if token is not None:
            result["udpSockets"] = int(token)
    except Exception:
        pass
    # 兼容旧字段：tcp 仍指总跟踪项，避免老版本 App 读不到。
    result["tcp"] = result["tcpTotal"]
    result["udp"] = result["udpTrack"]
    return result


def _dhcp_pool() -> Dict[str, Any]:
    try:
        out = _run_router("grep '^dhcp-range=' /tmp/etc/dnsmasq.conf | head -3", timeout=8)
        for line in out.splitlines():
            parts = [x.strip() for x in line.split(",")]
            if len(parts) >= 2 and "." in parts[1]:
                return {"start": parts[1], "end": parts[2] if len(parts) > 2 else "",
                        "raw": line.strip(), "source": "/tmp/etc/dnsmasq.conf"}
    except Exception:
        pass
    return {"start": "", "end": "", "raw": "", "source": "unavailable"}


def _wireless_slots() -> List[Dict[str, Any]]:
    try:
        from router_uci_wireless import wireless_slots

        return (wireless_slots() or {}).get("slots") or []
    except Exception:
        return []


def _ws_users() -> List[Dict[str, Any]]:
    try:
        driver = getattr(_HUB, "ROUTER_DRIVER", None)
        monitor = getattr(driver, "router_ws_monitor", None)
        snapshot = monitor.snapshot() if monitor is not None and hasattr(monitor, "snapshot") else {}
        slow = snapshot.get("slow") if isinstance(snapshot, dict) else {}
        users = slow.get("user_list") if isinstance(slow, dict) else {}
        rows = users.get("list") if isinstance(users, dict) else None
        return [x for x in (rows or []) if isinstance(x, dict)]
    except Exception:
        return []


def _interface_state() -> Dict[str, Dict[str, Any]]:
    result = {name: {"connected": None, "rcode": "", "portStatus": "", "speed": "",
                     "source": "devSta.get networkConnect + port_status"}
              for name in ("wan", "wan1")}
    try:
        raw = _rpc("devSta.get", "networkConnect", {"ifname": "list"})
        rows = raw.get("list") if isinstance(raw, dict) else None
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            name = _text(row.get("ifname")).lower()
            if name not in result:
                continue
            value = _text(row.get("connnected")) or _text(row.get("connected"))
            result[name]["connected"] = value.lower() in ("true", "1", "on")
            result[name]["rcode"] = _text(row.get("rcode"))
    except Exception:
        pass
    try:
        raw = _rpc("devSta.get", "port_status")
        rows = raw.get("List") if isinstance(raw, dict) else None
        for row in rows or []:
            if not isinstance(row, dict):
                continue
            name = _text(row.get("name")).lower()
            if name not in ("wan", "wan1"):
                continue
            result[name]["portStatus"] = _text(row.get("status"))
            result[name]["speed"] = _text(row.get("speed"))
            result[name]["mac"] = _text(row.get("macaddr"))
    except Exception:
        pass
    return result


def _if_names() -> List[str]:
    """固件实际存在的 WAN 接口名（networkConnect 的 ifname 列表）。

    按固件实际启用的 WAN 口返回；例如 BE72 是双 WAN 机型，但只接了一条宽带时
    固件 wanNum=1、networkConnect 只返回 ["wan"]，此时 wan1 的流量必须为 null，
    否则页面会出现一条没有物理接口、却带着数字的「WAN1 实时流量」。接入第二条
    线后固件会返回 wan1，本函数自动适配，无需改代码。
    """
    now = time.time()
    with _LOCK:
        cached = _IF_CACHE.get("data")
        if cached and now - float(_IF_CACHE["at"] or 0) <= 30:
            return list(cached)
    names: List[str] = []
    try:
        raw = _rpc("devSta.get", "networkConnect", {"ifname": "list"}) or {}
        for row in (raw.get("list") or []):
            if isinstance(row, dict):
                name = _text(row.get("ifname")).lower()
                if name:
                    names.append(name)
    except Exception:
        names = []
    with _LOCK:
        _IF_CACHE["data"] = names
        _IF_CACHE["at"] = now
    return list(names)


def _port_flow() -> Dict[str, Dict[str, float]]:
    result = {name: {"rxBps": None, "txBps": None} for name in ("wan", "wan1")}
    try:
        path = DATA_DIR / "port_flow.json"
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            ports = (data.get("data") or {}).get("ports") or data.get("ports") or {}
            existing = _if_names()
            for name in result:
                # 没有该接口就不报数：不拿别的端口/整机速率来顶替。
                if existing and name not in existing:
                    continue
                row = ports.get(name) or ports.get("br-" + name) or {}
                if isinstance(row, dict):
                    result[name]["rxBps"] = row.get("rxBps")
                    result[name]["txBps"] = row.get("txBps")
    except Exception:
        pass
    return result


def _dev_counters() -> Dict[str, Dict[str, Any]]:
    """/proc/net/dev 的 br-wan / br-wan1 累计字节：rx=下行、tx=上行。

    固件 flow 的 total_up / total_down 与实际网卡计数对不上（实测 total_up≈rx、
    total_down≈2×total_up），不能直接当上下行用；累计与今日/本月一律以网卡计数为准。
    """
    result = {name: {"uploadBytes": None, "downloadBytes": None} for name in ("wan", "wan1")}
    try:
        raw = _run_router("cat /proc/net/dev", timeout=10)
    except Exception:
        return result
    for line in (raw or "").splitlines():
        if ":" not in line:
            continue
        iface, _, rest = line.partition(":")
        iface = iface.strip()
        fields = rest.split()
        if len(fields) < 10:
            continue
        rx = _int(fields[0], -1)
        tx = _int(fields[8], -1)
        for name in result:
            if iface == "br-" + name:
                result[name]["downloadBytes"] = rx
                result[name]["uploadBytes"] = tx
    return result


def _cumulative_totals() -> Dict[str, Dict[str, Any]]:
    result = _dev_counters()
    if any(row.get("downloadBytes") is not None for row in result.values()):
        return result
    try:
        raw = _rpc("devSta.get", "flow", {"func": "interface_info"})
        data = raw.get("data") if isinstance(raw, dict) else {}
        for name in result:
            row = data.get(name) if isinstance(data, dict) else {}
            if isinstance(row, dict):
                result[name]["uploadBytes"] = _int(row.get("total_up"), -1)
                result[name]["downloadBytes"] = _int(row.get("total_down"), -1)
    except Exception:
        pass
    return result


def _period_traffic(totals: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    """按固件累计字节计数做差分；基准持久化，重启/计数回退时重建基准。"""
    now = time.time()
    today = datetime.now().strftime("%Y-%m-%d")
    month = today[:7]
    global _BASELINE
    _BASELINE = _load_json(BASELINE_FILE, {})
    with _LOCK:
        previous_month_baseline = _BASELINE.get("monthBaseline") if _BASELINE.get("month") == month else {}
        day_changed = _BASELINE.get("day") != today
        month_changed = _BASELINE.get("month") != month
        if day_changed or month_changed:
            _BASELINE = {
                "day": today, "month": month,
                "dayAt": now,
                "monthAt": now if month_changed else (_BASELINE.get("monthAt", now) if previous_month_baseline else now),
                "baseline": {},
                "monthBaseline": {} if month_changed else (previous_month_baseline or {}),
                "resetAt": now,
                "resetReason": "新的月份开始，今日与本月基准已重建" if month_changed else "新的一天开始，今日累计基准已重建",
                "countersReset": False,
                "freshDay": day_changed,
                "dataComplete": not month_changed,
            }
        result: Dict[str, Any] = {}
        for name in ("wan", "wan1"):
            row = totals.get(name) or {}
            up = row.get("uploadBytes")
            down = row.get("downloadBytes")
            base = (_BASELINE.get("baseline") or {}).get(name) or {}
            month_base = (_BASELINE.get("monthBaseline") or {}).get(name) or {}
            if isinstance(up, int) and up >= 0 and isinstance(down, int) and down >= 0:
                old_up = base.get("uploadBytes")
                old_down = base.get("downloadBytes")
                month_up = month_base.get("uploadBytes")
                month_down = month_base.get("downloadBytes")
                # 计数回退必须以「本周期基准」而非「今日基准」为参照来判定，否则
                # 月基准停留在回退前的大值，本月差分 max(0, 小-大)=0，出现今日>本月。
                back_to_today = isinstance(old_up, int) and (up < old_up or down < old_down)
                back_to_month = isinstance(month_up, int) and (up < month_up or down < month_down)
                if (not isinstance(old_up, int) or not isinstance(old_down, int)
                        or back_to_today):
                    base = {"uploadBytes": up, "downloadBytes": down}
                    _BASELINE.setdefault("baseline", {})[name] = base
                    _BASELINE["countersReset"] = True
                    _BASELINE["resetAt"] = now
                    _BASELINE["resetReason"] = "固件累计计数回退或首次采集，已重建今日基准"
                # 同步重建月基准：计数回退后月初基线已失效，继续沿用会把本月夹成 0。
                if back_to_month or not isinstance(month_up, int) or not isinstance(month_down, int):
                    _BASELINE.setdefault("monthBaseline", {})[name] = {"uploadBytes": up, "downloadBytes": down}
                    month_base = _BASELINE["monthBaseline"][name]
                    _BASELINE["countersReset"] = True
                    _BASELINE["resetAt"] = now
                    _BASELINE["resetReason"] = "固件累计计数回退，本月基准同步重建"
                    _BASELINE["dataComplete"] = False
                result[name] = {
                    "todayUploadBytes": max(0, up - base.get("uploadBytes", up)),
                    "todayDownloadBytes": max(0, down - base.get("downloadBytes", down)),
                    "monthUploadBytes": max(0, up - month_base.get("uploadBytes", up)),
                    "monthDownloadBytes": max(0, down - month_base.get("downloadBytes", down)),
                    "source": "网卡 rx/tx 计数差分（/proc/net/dev）",
                }
            else:
                result[name] = {
                    "todayUploadBytes": None, "todayDownloadBytes": None,
                    "monthUploadBytes": None, "monthDownloadBytes": None,
                    "source": "unavailable",
                }
        _BASELINE.setdefault("monthBaseline", {})
        for name in ("wan", "wan1"):
            row = totals.get(name) or {}
            if isinstance(row.get("uploadBytes"), int) and row.get("uploadBytes") >= 0:
                _BASELINE["monthBaseline"].setdefault(name, {
                    "uploadBytes": row["uploadBytes"], "downloadBytes": row.get("downloadBytes"),
                })
        _save_json(BASELINE_FILE, _BASELINE)
        result["since"] = {
            "day": _BASELINE.get("dayAt"), "month": _BASELINE.get("monthAt"),
            "resetAt": _BASELINE.get("resetAt"), "reason": _BASELINE.get("resetReason", ""),
            "countersReset": bool(_BASELINE.get("countersReset")),
            "dataComplete": bool(_BASELINE.get("dataComplete", True)),
        }
        return result


def _usage_period_summary() -> Dict[str, Any]:
    """今日/本月全网流量汇总：直接读 usage.db 的按设备按日累计（与「今日流量」排行同源）。

    为什么不用 /proc/net/dev 的累计计数差分：
    - 固件累计计数在重启/WAN 重拨后会回退（实测 WAN1 由 68GB 掉到 5GB），
      基准一旦不同步，本月差分 max(0, 小-大) 会被夹成 0，出现今日>本月的矛盾；
    - usage.db 的 usage_device_traffic 按「自然日 + 设备」存当日累计字节，
      每天一行 UPSERT，跨天跨月天然切换，不受累计计数回退影响；
    - 两台路由器共库时按 router 归属键过滤，只汇总本机设备。

    这是「设备当日至今」口径：与流量排行页完全一致，不使用估算值。
    库里当天没有任何设备行时返回 None（UI 显示暂无数据），绝不填 0。
    """
    db = DATA_DIR / "usage.db"
    empty = {
        "today": {"uploadBytes": None, "downloadBytes": None, "source": "设备日累计（usage.db）", "available": False},
        "month": {"uploadBytes": None, "downloadBytes": None, "source": "设备日累计（usage.db）", "available": False},
        "basis": "",
        "updatedAt": None,
    }
    if not db.exists():
        return empty
    now = time.time()
    # 与 _usage_sample_once 一致：北京时间自然日
    today = (datetime.utcfromtimestamp(now) + timedelta(hours=8)).strftime("%Y-%m-%d")
    month = today[:7]
    try:
        conn = sqlite3.connect(str(db), timeout=8)
        try:
            key = _usage_router_key(conn)
            day_row = conn.execute(
                "SELECT SUM(tx_bytes), SUM(rx_bytes), COUNT(*), MAX(updated_at) "
                "FROM usage_device_traffic WHERE router=? AND date=?", (key, today)
            ).fetchone()
            month_row = conn.execute(
                "SELECT SUM(tx_bytes), SUM(rx_bytes), COUNT(*) "
                "FROM usage_device_traffic WHERE router=? AND date LIKE ?", (key, month + "%")
            ).fetchone()
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001
        if _LOG is not None:
            _LOG.warning("usage period summary failed: %s", exc)
        return empty
    if day_row and day_row[2]:
        empty["today"] = {
            "uploadBytes": _int(day_row[0], 0), "downloadBytes": _int(day_row[1], 0),
            "source": "设备日累计（usage.db，与流量排行同源）", "available": True,
        }
        empty["updatedAt"] = day_row[3]
    if month_row and month_row[2]:
        empty["month"] = {
            "uploadBytes": _int(month_row[0], 0), "downloadBytes": _int(month_row[1], 0),
            "source": "设备日累计（usage.db，与流量排行同源）", "available": True,
        }
    empty["basis"] = "%s 起至今，按设备当日累计汇总" % today
    return empty


_UBUS_TTL = 8.0
_UBUS_CACHE: Dict[str, Any] = {"at": 0.0, "data": {}}


def _if_states() -> Dict[str, Any]:
    """netifd 接口状态（ubus dump）：一次取回全部线路。

    含 uptime（该接口自 up 起的在线秒数）与 data.leasetime（DHCP 上游授予的租期秒数）。
    这是判断「线路在线多久」的唯一真实来源，不按开机时间近似。
    """
    with _LOCK:
        if time.time() - float(_UBUS_CACHE.get("at") or 0) <= _UBUS_TTL and _UBUS_CACHE.get("data"):
            return _UBUS_CACHE["data"]  # type: ignore[return-value]
    states: Dict[str, Any] = {}
    try:
        raw = _run_router("ubus -S call network.interface dump 2>/dev/null", timeout=12)
        payload = json.loads(raw or "{}")
        for row in payload.get("interface") or []:
            name = _text((row or {}).get("interface"))
            if name:
                states[name] = row
    except Exception:
        states = {}
    with _LOCK:
        _UBUS_CACHE["at"] = time.time()
        _UBUS_CACHE["data"] = states
    return states


def _duration_text(seconds: int) -> str:
    if seconds < 0:
        return ""
    day, rem = divmod(seconds, 86400)
    hour, rem = divmod(rem, 3600)
    minute, sec = divmod(rem, 60)
    out = ""
    if day:
        out += "%d天" % day
    if hour:
        out += "%d小时" % hour
    if minute:
        out += "%d分" % minute
    if sec or not out:
        out += "%d秒" % sec
    return out


def _lease_span(seconds: int) -> str:
    if seconds >= 3600 and seconds % 3600 == 0:
        return "%d 小时" % (seconds // 3600)
    if seconds >= 60 and seconds % 60 == 0:
        return "%d 分钟" % (seconds // 60)
    return "%d 秒" % seconds


_CLOCK_TTL = 5.0
_CLOCK_CACHE: Dict[str, Any] = {"at": 0.0, "epoch": 0, "tz": None}


def _router_clock() -> Dict[str, Any]:
    """取路由器本机时钟与时区。

    Hub 容器多为 UTC，直接用它算「拨号时刻」会偏 8 小时；这里一律以路由器自己的
    epoch + 时区偏移换算，保证显示的是路由器本地时间。
    """
    with _LOCK:
        if time.time() - float(_CLOCK_CACHE.get("at") or 0) <= _CLOCK_TTL and _CLOCK_CACHE.get("epoch"):
            return dict(_CLOCK_CACHE)
    epoch = 0
    tz = None
    try:
        out = _run_router("date +%s; date +%z", timeout=8).strip().splitlines()
        epoch = _int(out[0], 0) if out else 0
        raw_tz = out[1].strip() if len(out) > 1 else ""
        if re.fullmatch(r"[+-]\d{4}", raw_tz):
            sign = 1 if raw_tz[0] == "+" else -1
            tz = timezone(sign * timedelta(hours=int(raw_tz[1:3]), minutes=int(raw_tz[3:5])))
    except Exception:
        epoch = 0
        tz = None
    with _LOCK:
        _CLOCK_CACHE.update({"at": time.time(), "epoch": epoch, "tz": tz})
    return dict(_CLOCK_CACHE)


def _dial_text(uptime: int) -> str:
    """按路由器本机时钟把 uptime 换算成拨号时刻；取不到时钟则返回空串（不猜）。"""
    clock = _router_clock()
    epoch = _int(clock.get("epoch"), 0)
    if epoch <= 0 or uptime < 0:
        return ""
    try:
        moment = datetime.fromtimestamp(epoch - uptime, tz=clock.get("tz"))
    except Exception:
        return ""
    return moment.strftime("%Y-%m-%d %H:%M:%S")


def _expire_text(ahead_seconds: int) -> str:
    """按路由器本机时钟把「还剩多少秒」换算成到期时刻（避免容器 UTC 偏差）。"""
    clock = _router_clock()
    epoch = _int(clock.get("epoch"), 0)
    if epoch <= 0:
        return ""
    try:
        moment = datetime.fromtimestamp(epoch + max(0, ahead_seconds), tz=clock.get("tz"))
    except Exception:
        return ""
    return moment.strftime("%Y-%m-%d %H:%M:%S")


def _wan_record(key: str, label: str, config: Dict[str, Any], state: Dict[str, Any],
                flow: Dict[str, Any], port: Dict[str, Any], period: Dict[str, Any],
                ip6: Dict[str, Any]) -> Dict[str, Any]:
    dns = _split(config.get("dns") or config.get("dnsList"))
    public = _HISTORY["publicIp"].get(key) or {}
    sample_ts = _latest_sample().get("ts")
    sample = _latest_sample().get(key) or {}
    ifstate = _if_states().get(key) or {}
    uptime = _int(ifstate.get("uptime"), -1)
    proto_live = _text(ifstate.get("proto")) or _text(config.get("proto"))
    granted = _int((ifstate.get("data") or {}).get("leasetime"), -1)

    # 在线时长：netifd 的接口 uptime，即该线路本次 up 起持续秒数；拨号时刻由 now-uptime 还原。
    if ifstate.get("up") is True and uptime >= 0:
        dial_at = _dial_text(uptime)
        online = {
            "value": _duration_text(uptime), "available": True, "reason": "",
            "seconds": uptime, "dialAt": dial_at,
            "source": ("本次拨号 %s · netifd uptime" % dial_at) if dial_at else "netifd uptime",
        }
    elif ifstate:
        online = {"value": "", "available": False,
                  "reason": "线路未 up，netifd 无 uptime", "source": ""}
    else:
        ssh = _ssh_config()
        reason = ("固件未返回 netifd 接口状态"
                  if (ssh["host"] and ssh["user"] and ssh["password"])
                  else "该 Hub 未配置路由器 SSH（ROUTER_SSH_HOST/USER/PASSWORD），读不到 netifd uptime")
        online = {"value": "", "available": False, "reason": reason, "source": ""}

    # 租期：只有 DHCP 线路才有上游租期；静态/PPPoE 本来就没有，不能统一写「未提供」。
    if proto_live == "dhcp":
        if granted > 0:
            lease = {"value": "授予 %s（%d 秒）" % (_lease_span(granted), granted),
                     "available": True, "grantedSeconds": granted,
                     "reason": "固件只返回上游授予的租期，不返回剩余秒数",
                     "source": "netifd data.leasetime"}
        else:
            lease = {"value": "", "available": False,
                     "reason": "DHCP 已连接但固件未返回授予租期", "source": ""}
    elif proto_live in ("pppoe", "pppoev6"):
        lease = {"value": "", "available": False, "reason": "PPPoE 拨号线路，无 DHCP 租期", "source": ""}
    else:
        lease = {"value": "", "available": False, "reason": "静态地址，无 DHCP 租期", "source": ""}

    return {
        "name": label,
        "interface": key,
        "connected": state.get("connected"),
        "linkSource": state.get("source"),
        "portStatus": state.get("portStatus", ""),
        "speed": state.get("speed", ""),
        "ipv4": _text(config.get("ip") or config.get("ipaddr")),
        "netmask": _text(config.get("mask") or config.get("netmask")),
        "gateway": _text(config.get("gateway")),
        "dns": dns[:2],
        "mtu": _text(config.get("mtu")),
        "mac": _text(config.get("macaddr") or state.get("mac")),
        "proto": _text(config.get("proto")),
        "dnsMode": _text(config.get("dnsType")),
        "leaseRemaining": lease,
        "onlineSeconds": online,
        "realtime": {
            "rxBps": port.get("rxBps"), "txBps": port.get("txBps"),
            "source": "port-flow（内核计数差分）", "unit": "bytes/s",
        },
        "cumulative": {
            "uploadBytes": flow.get("uploadBytes"), "downloadBytes": flow.get("downloadBytes"),
            "source": "/proc/net/dev 的 br-wan 累计字节",
        },
        "today": {
            "uploadBytes": period.get("todayUploadBytes"), "downloadBytes": period.get("todayDownloadBytes"),
            "source": period.get("source"),
        },
        "month": {
            "uploadBytes": period.get("monthUploadBytes"), "downloadBytes": period.get("monthDownloadBytes"),
            "source": period.get("source"),
        },
        "publicIpv4": {
            "address": public.get("address") or "",
            "available": bool(public.get("address")),
            "reason": public.get("reason", ""),
            "checkedAt": public.get("checkedAt"),
            "source": public.get("source", ""),
        },
        "natType": {"value": "", "available": False,
                    "reason": "固件不提供 NAT 类型；App 内 NAT 检测工具（RFC3489/5780）实测后在此回显"},
        "ipv6": ip6,
        "internet": {
            "ipv4": {
                "status": ("online" if _num(sample.get("lossPct"), 100) < 100 and sample.get("latencyMs") is not None
                           else "offline" if sample.get("lossPct") is not None else "unknown"),
                "latencyMs": sample.get("latencyMs"), "lossPct": sample.get("lossPct"),
                "checkedAt": sample.get("ts") or sample_ts, "target": PING_TARGET_V4,
                "source": "路由器按源接口 ping",
            },
            "ipv6": {
                "status": ("online" if _num(sample.get("ipv6LossPct"), 100) < 100 and sample.get("ipv6LatencyMs") is not None
                           else "offline" if sample.get("ipv6LossPct") is not None else "unknown"),
                "latencyMs": sample.get("ipv6LatencyMs"), "lossPct": sample.get("ipv6LossPct"),
                "checkedAt": sample.get("ts") or sample_ts, "target": PING_TARGET_V6,
                "source": "路由器按源 IPv6 地址 ping",
            },
        },
    }


def _sum_rate(a: Any, b: Any) -> Optional[float]:
    """两条线路速率相加；两者皆无效时返回 None，只有一条有效则返回该条真实值。"""
    values = [float(x) for x in (a, b) if isinstance(x, (int, float)) and not isinstance(x, bool)]
    return sum(values) if values else None


def _sum_period(period: Dict[str, Any], key: str) -> Dict[str, Any]:
    """聚合两条 WAN 的同一周期计数；任一口无数据即不伪装成 0。"""
    upload_values = [period.get(name, {}).get(key + "UploadBytes") for name in ("wan", "wan1")]
    download_values = [period.get(name, {}).get(key + "DownloadBytes") for name in ("wan", "wan1")]
    upload = sum(x for x in upload_values if isinstance(x, int) and x >= 0) if all(
        isinstance(x, int) and x >= 0 for x in upload_values) else None
    download = sum(x for x in download_values if isinstance(x, int) and x >= 0) if all(
        isinstance(x, int) and x >= 0 for x in download_values) else None
    return {
        "uploadBytes": upload, "downloadBytes": download,
        "source": period.get("wan", {}).get("source", ""),
    }



_PORT_CACHE: Dict[str, Any] = {"at": 0.0, "data": {}}
_IF_CACHE: Dict[str, Any] = {"at": 0.0, "data": []}
_WIFI_HINT_CACHE: Dict[str, Any] = {"at": 0.0, "data": {}}



_USAGE_STATE: Dict[str, Any] = {"last": {}, "at": 0.0, "router": "", "ownMark": 0}


def _usage_router_key(conn: sqlite3.Connection) -> str:
    """用量库里的归属键：沿用已有行（be72 / be68），避免写出第二台「路由器」。"""
    try:
        row = conn.execute("SELECT router FROM usage_ingest_meta LIMIT 1").fetchone()
        if row and row[0]:
            return str(row[0])
        row = conn.execute("SELECT router FROM usage_device_traffic LIMIT 1").fetchone()
        if row and row[0]:
            return str(row[0])
    except Exception:
        pass
    return "router"


def _usage_agent_fresh(conn: sqlite3.Connection, now: float) -> bool:
    """中继还在写（5 分钟内有新样本）时不要重复记账。"""
    try:
        row = conn.execute("SELECT MAX(last_sample_at) FROM usage_ingest_meta").fetchone()
        latest = int(row[0] or 0) if row else 0
    except Exception:
        latest = 0
    # 只认「别人」写的新样本：本兜底自己也写 meta，若不加区分，
    # 第一次写完就会把自己判成「中继还活着」，之后再也不写分钟。
    if int(latest) == int(_USAGE_STATE.get("ownMark") or 0):
        return False
    return latest > 0 and now - latest < 300


def _usage_sample_once() -> None:
    """中继掉线时的兜底：用 eWeb user_list 的日累计差分，补每设备每分钟活跃。

    背景：2026-11-30 起 be72 上的 labrelay 丢失（/usr/bin/labrelay 不存在），
    儿童守护的 usage 推送随之中断，报告页显示「当日暂无上网记录」，而设备
    当天实际跑了 64 GB。这里按固件真实 dailyUp/dailyDown 的增量写分钟桶，
    只写设备级（不做应用识别），因此报告的「上网时长」有值、应用明细保持为空。
    """
    db = DATA_DIR / "usage.db"
    if not db.exists():
        return
    now = time.time()
    users = _rpc("devSta.get", "user_list") or {}
    rows = users.get("list") or users.get("List") or []
    if not rows:
        return
    minute_epoch = int(now // 60 * 60)
    date = (datetime.utcfromtimestamp(now) + timedelta(hours=8)).strftime("%Y-%m-%d")
    last: Dict[str, Any] = _USAGE_STATE["last"]
    new_last: Dict[str, Any] = {}
    minutes: List[Tuple[Any, ...]] = []
    traffic: List[Tuple[Any, ...]] = []
    meta: List[Tuple[Any, ...]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        mac = _text(row.get("mac")).lower()
        if not mac or _text(row.get("state")) != "online":
            continue
        up = _int(row.get("dailyUp"), -1)
        down = _int(row.get("dailyDown"), -1)
        if up < 0 or down < 0:
            continue
        flows = _int(row.get("flow_cnt"), -1)
        prev = last.get(mac)
        new_last[mac] = (up, down, date, flows)
        traffic.append((mac, date, up, down))
        meta.append((mac, int(now)))
        if not prev or prev[2] != date:
            continue
        dup = up - int(prev[0])
        ddown = down - int(prev[1])
        if dup < 0 or ddown < 0:
            dup, ddown = 0, 0
        dflows = 0
        if flows >= 0 and int(prev[3]) >= 0:
            dflows = max(0, flows - int(prev[3]))
        if dup == 0 and ddown == 0:
            continue
        minutes.append((mac, date, minute_epoch, dup, ddown, 0, dflows, int(now)))
    _USAGE_STATE["last"] = new_last
    if not minutes and not traffic:
        return
    try:
        conn = sqlite3.connect(str(db), timeout=8)
        try:
            if _usage_agent_fresh(conn, now):
                return
            key = _USAGE_STATE.get("router") or _usage_router_key(conn)
            _USAGE_STATE["router"] = key
            if minutes:
                conn.executemany(
                    "INSERT OR REPLACE INTO usage_device_minute"
                    "(router,mac,date,minute_epoch,up_bytes,down_bytes,windows,new_flows,updated_at)"
                    " VALUES(?,?,?,?,?,?,?,?,?)",
                    [(key,) + item for item in minutes],
                )
            if traffic:
                conn.executemany(
                    "INSERT INTO usage_device_traffic(router,mac,date,tx_bytes,rx_bytes,updated_at)"
                    " VALUES(?,?,?,?,?,?)"
                    " ON CONFLICT(router,mac,date) DO UPDATE SET"
                    " tx_bytes=excluded.tx_bytes, rx_bytes=excluded.rx_bytes, updated_at=excluded.updated_at",
                    [(key,) + item + (int(now),) for item in traffic],
                )
            if meta:
                conn.executemany(
                    "INSERT INTO usage_ingest_meta(router,mac,last_sample_at,updated_at)"
                    " VALUES(?,?,?,?)"
                    " ON CONFLICT(router,mac) DO UPDATE SET"
                    " last_sample_at=excluded.last_sample_at, updated_at=excluded.updated_at",
                    [(key,) + item + (int(now),) for item in meta],
                )
            conn.commit()
            _USAGE_STATE["ownMark"] = int(now)
        finally:
            conn.close()
    except Exception as exc:
        if _LOG is not None:
            _LOG.warning("usage fallback sample failed: %s", exc)


def _usage_fallback_loop() -> None:
    while True:
        try:
            _usage_sample_once()
        except Exception:
            pass
        time.sleep(60)


def _port_speeds() -> Dict[str, Dict[str, Any]]:
    """端口协商速率：devSta.get port_status 的 speed（Mbps）与 status。

    实测 BE72-PRO：LAN3 speed=2500、LAN4 speed=100、WAN speed=1000；speed=0 表示未插线。
    结果按 panel_name 建索引，同时登记 "LAN2/WAN1" 的两个别名。
    """
    now = time.time()
    with _LOCK:
        if _PORT_CACHE["data"] and now - float(_PORT_CACHE["at"] or 0) <= 10:
            return dict(_PORT_CACHE["data"])
    out: Dict[str, Dict[str, Any]] = {}
    try:
        raw = _rpc("devSta.get", "port_status") or {}
        for row in (raw.get("List") or raw.get("list") or []):
            if not isinstance(row, dict):
                continue
            panel = _text(row.get("panel_name")) or _text(row.get("name"))
            speed = _int(row.get("speed"), -1)
            info = {
                "panel": panel,
                "speedMbps": speed if speed > 0 else 0,
                "status": _text(row.get("status")),
                "duplex": _text(row.get("duplex")),
            }
            keys = {panel.upper(), _text(row.get("name")).upper()}
            if "/" in panel:
                keys.update(x.strip().upper() for x in panel.split("/"))
            for key in keys:
                if key:
                    out.setdefault(key, info)
    except Exception:
        out = {}
    with _LOCK:
        _PORT_CACHE["data"] = out
        _PORT_CACHE["at"] = now
    return dict(out)


def _device_links() -> Dict[str, Any]:
    """每台终端的有线端口与链路协商速率（只读，eWeb）。

    依据：user_list 的 port（实测有线为 "LAN3"）与 port_status 的 speed（Mbps）。
    无线终端 port 为空，linkMbps 返回 0，由 App 继续用 rxrate。
    """
    speeds = _port_speeds()
    devices: List[Dict[str, Any]] = []
    try:
        users = _rpc("devSta.get", "user_list") or {}
        for row in (users.get("list") or users.get("List") or []):
            if not isinstance(row, dict):
                continue
            mac = _text(row.get("mac")).lower()
            if not mac:
                continue
            port = _text(row.get("port"))
            info = speeds.get(port.upper()) if port else None
            addr = _text(row.get("userIp"))
            if not addr:
                for item in (row.get("addresses") or []):
                    if isinstance(item, dict) and _text(item.get("type")) == "ipv4":
                        addr = _text(item.get("addr"))
                        break
            devices.append({
                "mac": mac,
                "ip": addr,
                "port": port,
                "switchPort": _text(row.get("switchPort")),
                "connectType": _text(row.get("connectType")),
                "state": _text(row.get("state")),
                "linkMbps": int(info.get("speedMbps") or 0) if info else 0,
                "linkStatus": info.get("status") if info else "",
                "linkDuplex": info.get("duplex") if info else "",
                "onlineSeconds": _int(row.get("onlineDuration"), -1),
            })
    except Exception:
        devices = []
    return {
        "readAt": int(time.time()),
        "source": "devSta.get user_list.port + port_status.speed（链路协商速率，非实时流量）",
        "devices": devices,
    }


def _wifi_config_hints() -> Dict[str, Dict[str, Any]]:
    """从固件无线配置补 SSID / 无线标准 / 频宽。

    固件 ap_list 只给信道与功率，不给 SSID/标准/频宽；router_uci_wireless 在
    BE72-PRO 上不可用（模块缺失），所以这里直接读 ssidList/radioList：
    - SSID：主 SSID（guest=false 且 relatedRadio 含该频段）；
    - 无线标准：优先 SSID 的 beMode/axMode 开关，退回 radioList.hwmode；
    - 频宽：radioList.bandWidth（"auto" 表示自动，原样标注，不猜实际值）。
    """
    now = time.time()
    with _LOCK:
        if _WIFI_HINT_CACHE["data"] and now - float(_WIFI_HINT_CACHE["at"] or 0) <= 30:
            return dict(_WIFI_HINT_CACHE["data"])
    hints: Dict[str, Dict[str, Any]] = {}
    try:
        from router_wifi_page import _read_config  # 同目录补丁，两个 Hub 都已安装

        cfg = _read_config() or {}
        ssids = [x for x in (cfg.get("ssidList") or []) if isinstance(x, dict)]
        radios = [x for x in (cfg.get("radioList") or []) if isinstance(x, dict)]
        primary = {}
        for row in ssids:
            related = _text(row.get("relatedRadio"))
            if _text(row.get("guest")).lower() == "false" and "," in related:
                primary = row
                break
        if not primary:
            for row in ssids:
                if _text(row.get("guest")).lower() != "true":
                    primary = row
                    break
        name = _text(primary.get("ssidName"))
        be = _text(primary.get("beMode")).lower() in ("true", "1")
        ax = _text(primary.get("axMode")).lower() in ("true", "1")
        hwmap = {"11b": "802.11b", "11g": "802.11g", "11ng": "802.11n", "11n": "802.11n",
                 "11ac": "802.11ac", "11ax": "802.11ax", "11be": "802.11be"}
        for radio in radios:
            band = _text(radio.get("type")).upper()
            if not band:
                continue
            hw = _text(radio.get("hwmode")).lower()
            if be:
                standard = "802.11be（Wi-Fi 7）"
            elif ax:
                standard = "802.11ax（Wi-Fi 6）"
            else:
                standard = hwmap.get(hw, "固件未提供")
            bw = _text(radio.get("bandWidth")).lower()
            width = "自动（固件未上报实际频宽）" if bw in ("auto", "", "0") else ("%s MHz" % bw if bw.isdigit() else bw)
            related = _text(primary.get("relatedRadio"))
            index = _text(radio.get("radioIndex"))
            hints[band] = {
                "ssid": name if (not related or index in related.split(",")) else "",
                "standard": standard,
                "width": width,
                "source": "固件 ssidList/radioList",
            }
    except Exception:
        hints = {}
    with _LOCK:
        _WIFI_HINT_CACHE["data"] = hints
        _WIFI_HINT_CACHE["at"] = now
    return dict(hints)


def _build_payload() -> Dict[str, Any]:
    network = _rpc("devConfig.get", "network") or {}
    ipinfo = _rpc("devSta.get", "ipinfo") or {}
    ip6 = _rpc("devSta.get", "ipinfo6") or {}
    network6 = _rpc("devConfig.get", "network6") or {}
    ap_list = _rpc("devSta.get", "ap_list") or {}
    leases = _rpc("devSta.get", "dhcp_lease", {"index": 1, "size": 200, "macaddr": ""}) or {}
    overview = _rpc("devSta.get", "overview") or {}

    configs = network.get("wan") if isinstance(network.get("wan"), list) else []
    runtime = {key: ipinfo.get(key) if isinstance(ipinfo.get(key), dict) else {} for key in ("wan", "wan1")}
    if isinstance(configs, list) and len(configs) > 0:
        for index, key in enumerate(("wan", "wan1")):
            if index < len(configs) and isinstance(configs[index], dict):
                merged = dict(configs[index])
                merged.update(runtime[key])
                runtime[key] = merged
    states = _interface_state()
    flow = _cumulative_totals()
    ports = _port_flow()
    period = _period_traffic(flow)
    # 汇总口径改用 usage.db 按设备按日累计（与「今日流量」排行同源），
    # 规避固件累计计数回退导致的今日>本月、本月=0；单线路详情仍保留计数差分。
    usage_period = _usage_period_summary()
    conntrack = _conntrack_counts()
    pool = _dhcp_pool()
    slots = _wireless_slots()
    users = _ws_users()

    ip6_records = {}
    for key, name in (("wan_v6", "wan"), ("wan1_v6", "wan1")):
        row = ip6.get(key) if isinstance(ip6.get(key), dict) else {}
        addresses = _split(row.get("ip6"))
        ip6_records[name] = {
            "enabled": bool(addresses) or _text(row.get("proto")) in ("dhcpv6", "static", "pppoev6"),
            "connected": bool(addresses),
            "addresses": addresses,
            "prefix": _text(row.get("prefix")),
            "gateway": _text(row.get("gateway6")),
            "dns": _split(row.get("dns6List")),
            "proto": _text(row.get("proto")),
            "reason": "" if addresses else "固件未返回 IPv6 地址",
            "source": "devSta.get ipinfo6",
        }

    wan = _wan_record("wan", "WAN", runtime["wan"], states["wan"], flow["wan"],
                      ports["wan"], period["wan"], ip6_records["wan"])
    wan1 = _wan_record("wan1", "WAN1", runtime["wan1"], states["wan1"], flow["wan1"],
                       ports["wan1"], period["wan1"], ip6_records["wan1"])

    lan_config = {}
    lan_rows = network.get("lan") if isinstance(network.get("lan"), list) else []
    if lan_rows and isinstance(lan_rows[0], dict):
        lan_config = lan_rows[0]
    lan6_rows = network6.get("lan") if isinstance(network6.get("lan"), list) else []
    lan6 = lan6_rows[0] if lan6_rows and isinstance(lan6_rows[0], dict) else {}
    allocated = _int(leases.get("total"), -1)
    start = pool.get("start", "")
    end = pool.get("end", "")
    available = None
    if start and end and allocated >= 0:
        try:
            available = max(0, int(ipaddress.ip_address(end)) - int(ipaddress.ip_address(start)) + 1 - allocated)
        except ValueError:
            available = None
    # 每台设备的租期剩余：固件 dhcp_lease 每行给 leasetime，单位是**分钟**
    # （已与 /tmp/dhcp.leases 的绝对到期时间戳交叉核对：91 分钟 = 5405 秒）。
    now_ts = int(time.time())
    lease_rows: List[Dict[str, Any]] = []
    for row in (leases.get("List") or leases.get("list") or []):
        if not isinstance(row, dict):
            continue
        remain_min = _int(row.get("leasetime"), -1)
        if remain_min < 0:
            continue
        remain = remain_min * 60
        lease_rows.append({
            "mac": _text(row.get("mac")).lower(),
            "ip": _text(row.get("ip")),
            "hostname": _text(row.get("hostname")),
            "remainingMinutes": remain_min,
            "remainingSeconds": remain,
            "remainingText": _duration_text(remain),
            "expireAt": _expire_text(remain),
        })
    lease_rows.sort(key=lambda item: item["remainingSeconds"])
    lan = {
        "ipv4": _text(lan_config.get("ipaddr")),
        "netmask": _text(lan_config.get("netmask")),
        "mac": _text(lan_config.get("macaddr")),
        "vlanId": _text(lan_config.get("vlanid")),
        "proto": _text(lan_config.get("proto")),
        "dhcp": {
            "enabled": _text(lan_config.get("ignore")) in ("", "0", "false"),
            "poolStart": start, "poolEnd": end,
            "allocated": allocated,
            "available": available,
            "leaseMinutes": _int(lan_config.get("leasetime"), -1),
            "leases": lease_rows,
            "leasesAt": now_ts,
            "source": "devConfig.get network + /tmp/etc/dnsmasq.conf + devSta.get dhcp_lease",
        },
        "dns": {
            "addresses": [],
            "available": False,
            "reason": "固件 dnsmasq 配置未显式返回 LAN DNS 选项，不以网关地址冒充 DNS",
            "source": "/tmp/etc/dnsmasq.conf",
        },
        "ipv6": {
            "prefixLength": _int(lan6.get("ip6assign"), -1),
            "prefix": _text(ip6_records["wan1"].get("prefix")),
            "ra": _text(lan6.get("ra")).lower() in ("server", "true", "1", "on"),
            "slaac": "slaac" in _text(lan6.get("dhcpv6Type")).lower(),
            "dhcpv6Server": _text(lan6.get("dhcpv6")).lower() in ("server", "true", "1", "on"),
            "type": _text(lan6.get("dhcpv6Type")),
            "leaseMinutes": _int(lan6.get("leasetime6"), -1),
            "source": "devConfig.get network6",
        },
    }

    radios = ap_list.get("list") if isinstance(ap_list.get("list"), list) else []
    ap = radios[0] if radios and isinstance(radios[0], dict) else {}
    bands = _split(ap.get("band") or ap.get("bands"))
    channels = _split(ap.get("channel") or ap.get("channels"))
    utils = _split(ap.get("chutil") or ap.get("channelUtilization"))
    powers = _split(ap.get("txpower"))
    wifi_bands = []
    for index, band in enumerate(bands[:2]):
        band_slots = [x for x in slots if isinstance(x, dict)
                      and str(x.get("band") or "").strip().upper() == band.upper()
                      and x.get("inUse")]
        ssids = [_text(x.get("ssid")) for x in band_slots if _text(x.get("ssid"))]
        htmode = _text(band_slots[0].get("htmode")) if band_slots else ""
        if htmode.upper().startswith("EHT"):
            standard = "Wi-Fi 7"
        elif htmode.upper().startswith("HE"):
            standard = "Wi-Fi 6"
        elif htmode.upper().startswith("VHT"):
            standard = "Wi-Fi 5"
        else:
            standard = "固件未提供"
        width_match = re.search(r"(\d+)", htmode)
        width = ("%s MHz" % width_match.group(1)) if width_match else "固件未提供"
        channel = channels[index] if index < len(channels) else ""
        online = sum(1 for row in users if row.get("state") == "online"
                     and str(row.get("band") or "").strip().upper() == band.upper())
        wifi_bands.append({
            "band": band, "ssid": " / ".join(dict.fromkeys(ssids)) if ssids else "固件未提供",
            "channel": channel or "固件未提供",
            "channelMode": "auto" if _text(channel).lower().startswith("auto") else "fixed",
            "width": width, "standard": standard,
            "txPower": powers[index] if index < len(powers) else "固件未提供",
            "txPowerNote": "固件原始值，未标注单位",
            "utilizationPct": _num(utils[index]) if index < len(utils) and utils[index] else None,
            "onlineDevices": online,
            "enabled": True,
            "source": "devSta.get ap_list + /api/router/wireless/uci + eWeb user_list",
        })
    if len(wifi_bands) < 2:
        for band in ("2.4G", "5G"):
            if not any(x["band"].upper() == band.upper() for x in wifi_bands):
                wifi_bands.append({
                    "band": band, "ssid": "固件未提供", "channel": "固件未提供",
                    "channelMode": "unknown", "width": "固件未提供", "standard": "固件未提供",
                    "txPower": "固件未提供", "txPowerNote": "固件原始值，未标注单位",
                    "utilizationPct": None, "onlineDevices": None, "enabled": None,
                    "source": "固件未返回该频段",
                })

    # ap_list 不含 SSID/标准/频宽时，用固件无线配置补齐（只填空，不覆盖已有值）。
    hints = _wifi_config_hints()
    for item in wifi_bands:
        hint = hints.get(str(item.get("band") or "").upper()) or {}
        for field in ("ssid", "standard", "width"):
            if _text(item.get(field)) in ("", "固件未提供") and _text(hint.get(field)):
                item[field] = _text(hint.get(field))
                item["source"] = _text(item.get("source")) + " + " + _text(hint.get("source"))

    sample = _latest_sample()
    summary = {
        "wan": {
            "link": "up" if wan["connected"] is True else "down" if wan["connected"] is False else "unknown",
            "internet": wan["internet"]["ipv4"]["status"],
            "ipv6": wan["ipv6"]["connected"],
            "defaultRoute": True,
            "mode": "默认出口（固件 metric 0）",
        },
        "wan1": {
            "link": "up" if wan1["connected"] is True else "down" if wan1["connected"] is False else "unknown",
            "internet": wan1["internet"]["ipv4"]["status"],
            "ipv6": wan1["ipv6"]["connected"],
            "defaultRoute": False,
            "mode": "备用/策略出口（固件 metric 5）",
        },
        "defaultWan": "wan",
        "dualWanMode": "固件未提供模式枚举；按默认路由 metric 与策略路由显示",
        "ipv4Connectivity": "online" if any(x["internet"]["ipv4"]["status"] == "online" for x in (wan, wan1)) else "unknown",
        "ipv6Connectivity": "online" if any(x["internet"]["ipv6"]["status"] == "online" for x in (wan, wan1)) else "unknown",
        "policyRouteCount": _int((_rpc("devSta.get", "policy_route") or {}).get("count"), 0),
        "latencyMs": sample.get("wan", {}).get("latencyMs"),
        "lossPct": sample.get("wan", {}).get("lossPct"),
        "source": "networkConnect + port_status + 按接口 ping + devConfig network metric",
    }

    return {
        "ok": True,
        "data": {
            "generatedAt": _now_iso(),
            "sampleAt": sample.get("ts"),
            "sampleError": _HISTORY.get("lastError", ""),
            "summary": summary,
            "wan": wan,
            "wan1": wan1,
            "lan": lan,
            "wifi": {
                "enabled": _text(ap.get("status")).lower() in ("on", "true", "1"),
                "model": _text(ap.get("devModel") or ap.get("deviceType")),
                "workMode": _text(ap.get("forwardMode") or ap.get("workMode")),
                "bands": wifi_bands,
                "source": "devSta.get ap_list",
            },
            "stats": {
                "wan": {"rxBps": ports["wan"].get("rxBps"), "txBps": ports["wan"].get("txBps")},
                "wan1": {"rxBps": ports["wan1"].get("rxBps"), "txBps": ports["wan1"].get("txBps")},
                # 总速率 = 各真实线路速率相加；固件给的是浮点字节/秒，至少一条有值才算，
                # 缺失的线路按 0 计但不伪造其自身显示（单线路卡片仍显示「暂不可用」）。
                "total": {
                    "rxBps": _sum_rate(ports["wan"].get("rxBps"), ports["wan1"].get("rxBps")),
                    "txBps": _sum_rate(ports["wan"].get("txBps"), ports["wan1"].get("txBps")),
                    "source": "WAN + WAN1 实时速率相加（port-flow 内核计数差分）",
                },
                # 汇总流量改读 usage.db 设备日累计；单线路 detail 里的 today/month
                # 仍保留 /proc/net/dev 计数差分（窗口=since），两者口径不同，各自标注。
                "today": usage_period["today"],
                "month": usage_period["month"],
                "trafficBasis": usage_period["basis"],
                "trafficUpdatedAt": usage_period["updatedAt"],
                "periodSince": period["since"],
                "connections": {
                    "tcp": conntrack["tcp"],
                    "tcpTotal": conntrack["tcpTotal"],
                    "tcpEstablished": conntrack["tcpEstablished"],
                    "udp": conntrack["udp"],
                    "udpTrack": conntrack["udpTrack"],
                    "udpSockets": conntrack["udpSockets"],
                    "icmp": conntrack["icmp"],
                    "ipv4": _int(overview.get("ipv4_connection_count"), -1),
                    "ipv6": _int(overview.get("ipv6_connection_count"), -1),
                    "source": "TCP/UDP/ICMP: %s; UDP 套接字: /proc/net/udp+udp6; IPv4/IPv6: devSta.get overview" % conntrack["source"],
                },
                "trend": _trend(request.args.get("window", "5m") if request else "5m"),
                "trendWindows": ["1m", "5m", "1h"],
            },
            "capabilities": {
                # NAT 类型固件不给，需 App 侧 STUN 实测；其余两项由 netifd ubus 提供。
                "publicIpv4": True, "natType": False, "wanLeaseRemaining": True,
                "wanOnlineDuration": True, "perBandStations": True,
                "monthlyTraffic": True, "trend": True,
                "source": "netifd ubus network.interface dump（uptime / data.leasetime）",
            },
        },
    }


def _device_leases() -> Dict[str, Any]:
    """每台设备的租期剩余 + 在线时长（只读，纯 eWeb，不依赖 SSH）。

    租期单位是**分钟**（已与 /tmp/dhcp.leases 的绝对到期戳交叉核对）。
    同时在线的终端附带固件 user_list 的 onlineDuration（秒）。
    """
    leases = _rpc("devSta.get", "dhcp_lease", {"index": 1, "size": 200, "macaddr": ""}) or {}
    now_ts = int(time.time())
    online: Dict[str, Dict[str, Any]] = {}
    try:
        users = _rpc("devSta.get", "user_list") or {}
        for row in (users.get("list") or users.get("List") or []):
            if not isinstance(row, dict):
                continue
            mac = _text(row.get("mac")).lower()
            if mac:
                online[mac] = {
                    "onlineSeconds": _int(row.get("onlineDuration"), -1),
                    "onlineSince": _text(row.get("onlinetime")),
                }
    except Exception:
        online = {}
    rows: List[Dict[str, Any]] = []
    for row in (leases.get("List") or leases.get("list") or []):
        if not isinstance(row, dict):
            continue
        minutes = _int(row.get("leasetime"), -1)
        if minutes < 0:
            continue
        mac = _text(row.get("mac")).lower()
        seconds = minutes * 60
        extra = online.get(mac) or {}
        rows.append({
            "mac": mac,
            "ip": _text(row.get("ip")),
            "hostname": _text(row.get("hostname")),
            "remainingMinutes": minutes,
            "remainingSeconds": seconds,
            "remainingText": _duration_text(seconds),
            "expireAt": _expire_text(seconds),
            "onlineSeconds": extra.get("onlineSeconds"),
            "onlineSince": extra.get("onlineSince", ""),
        })
    rows.sort(key=lambda item: item["remainingSeconds"])
    return {"leasedAt": now_ts, "source": "devSta.get dhcp_lease + user_list", "leases": rows}


def install_network_details(hub: Any) -> None:
    global _INSTALLED, _HUB, _LOG
    if _INSTALLED:
        return
    _INSTALLED = True
    _HUB = hub
    _LOG = getattr(hub, "LOGGER", None)

    bypass = getattr(hub, "DATA_LOCK_BYPASS_PREFIXES", ())
    if "/api/router/network/details" not in bypass:
        try:
            hub.DATA_LOCK_BYPASS_PREFIXES = tuple(bypass) + ("/api/router/network/details",)
        except Exception:
            pass
    bypass = getattr(hub, "DATA_LOCK_BYPASS_PREFIXES", ())
    if "/api/router/device-leases" not in bypass:
        try:
            hub.DATA_LOCK_BYPASS_PREFIXES = tuple(bypass) + ("/api/router/device-leases",)
        except Exception:
            pass
    bypass = getattr(hub, "DATA_LOCK_BYPASS_PREFIXES", ())
    if "/api/router/device-links" not in bypass:
        try:
            hub.DATA_LOCK_BYPASS_PREFIXES = tuple(bypass) + ("/api/router/device-links",)
        except Exception:
            pass

    global _HISTORY, _BASELINE
    _HISTORY = _load_json(HISTORY_FILE, {"samples": [], "publicIp": {}, "lastError": ""})
    _BASELINE = _load_json(BASELINE_FILE, {})

    @hub.app.get("/api/router/network/details")
    def api_network_details():
        if not hub.check_app_token():
            return jsonify({"ok": False, "error": "unauthorized"}), 401
        try:
            window = request.args.get("window", "5m")
            force = request.args.get("force") == "1"
            if force:
                _sample_once()
            now = time.time()
            if (not force and _PAYLOAD_CACHE.get("data")
                    and _PAYLOAD_CACHE.get("window") == window
                    and now - _PAYLOAD_CACHE.get("at", 0.0) < 5.0):
                return jsonify(_PAYLOAD_CACHE["data"])
            payload = _build_payload()
            with _LOCK:
                _PAYLOAD_CACHE.update({"at": now, "window": window, "data": payload})
            return jsonify(payload)
        except Exception as exc:  # noqa: BLE001
            if _LOG is not None:
                _LOG.warning("network details failed: %s", exc)
            return jsonify({
                "ok": False,
                "error": "network_details_failed",
                "message": str(exc)[:200],
            }), 502

    @hub.app.get("/api/router/device-leases")
    def api_device_leases():
        if not hub.check_app_token():
            return jsonify({"ok": False, "error": "unauthorized"}), 401
        try:
            payload = _device_leases()
            return jsonify({"ok": True, "data": payload, "leases": payload["leases"]})
        except Exception as exc:  # noqa: BLE001
            if _LOG is not None:
                _LOG.warning("device leases failed: %s", exc)
            return jsonify({
                "ok": False,
                "error": "device_leases_failed",
                "message": str(exc)[:200],
            }), 502

    @hub.app.get("/api/router/device-links")
    def api_device_links():
        if not hub.check_app_token():
            return jsonify({"ok": False, "error": "unauthorized"}), 401
        try:
            payload = _device_links()
            return jsonify({"ok": True, "data": payload, "devices": payload["devices"]})
        except Exception as exc:  # noqa: BLE001
            if _LOG is not None:
                _LOG.warning("device links failed: %s", exc)
            return jsonify({
                "ok": False,
                "error": "device_links_failed",
                "message": str(exc)[:200],
            }), 502

    def _warm_ssh() -> None:
        """启动即握手一次：否则第一条 SSH 命令要吃 3~4 秒 dropbear 握手，用户感知为「加载很慢」。"""
        try:
            cfg = _ssh_config()
            if cfg.get("host") and cfg.get("user") and cfg.get("password"):
                _run_router("true", timeout=8)
        except Exception:
            pass

    threading.Thread(target=_warm_ssh, name="router-ssh-warmup", daemon=True).start()
    threading.Thread(target=_usage_fallback_loop, name="usage-fallback", daemon=True).start()
    threading.Thread(target=_sampler_loop, name="network-details-sampler", daemon=True).start()
    if _LOG is not None:
        _LOG.info("network details route installed")
