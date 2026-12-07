# -*- coding: utf-8 -*-
"""按路由器自身 500ms 节奏直采实时数据（Router Core v1 官方 RPC）。

数据源（全部来自路由器，不用 Hub 容器 /proc/net/dev，也不靠旧的 WSS fast 帧）：
  devSta.get -m overview                       总上下行速率 / 连接数 / CPU / 温度
  devSta.get -m flow {"func":"interface_info"}  WAN / WAN1 物理计数器与速率
  devSta.get -m user_list {"devType":"all","dataType":"timely"}
                                               各终端累计字节，按差值算实时速率

产能 2 帧/秒，和官方 eWeb「实时 200ms / 500ms」同一量级。通过现有 WSS
发布器推给 App，同时覆盖 HTTP 实时接口，避免首次加载仍读旧缓存。
"""
from __future__ import annotations

import json
import threading
import time
from typing import Any, Dict, List

from flask import Response, jsonify, request

_INTERVAL = 0.5
_STATE: Dict[str, Any] = {"frame": {}, "devices": [], "ports": {}, "at": 0.0, "sequence": 0}
_PREV: Dict[str, tuple] = {}
_LOCK = threading.RLock()
_INSTALLED = False
_LOG = None
_HUB = None
_ORIGINAL_VIEWS: Dict[str, Any] = {}


def _int(value: Any, default: int = 0) -> int:
    try:
        return max(0, int(float(str(value).strip().rstrip("%"))))
    except (TypeError, ValueError):
        return default


def _num(value: Any, default: float = 0.0) -> float:
    try:
        return float(str(value).strip().rstrip("%"))
    except (TypeError, ValueError):
        return default


def _mac(value: str) -> str:
    return str(value or "").strip().lower().replace("-", ":")


def _base_rate_map() -> Dict[str, tuple]:
    """路由器 user_list 的累计计数器是快照，不会随 500ms 采样变化。

    这类终端不臆造速率：沿用 Hub 已有终端通道的实测值（bits/s），
    并在帧里标注 rateSource，便于审计。
    """
    service = getattr(_HUB, "ROUTER_LITE_REALTIME", None)
    if service is None:
        return {}
    try:
        payload = service.devices_payload() or {}
    except Exception:
        return {}
    result: Dict[str, tuple] = {}
    for item in (payload.get("devices") or []):
        if not isinstance(item, dict):
            continue
        mac = _mac(item.get("mac"))
        if mac:
            result[mac] = (_int(item.get("uploadBps")), _int(item.get("downloadBps")))
    return result


_WARN_AT: Dict[str, float] = {}
_WARN_INTERVAL = 60.0


def _warn(key: str, message: str, *args: Any) -> None:
    """同类告警 60 秒最多打一次。

    采集是 2 帧/秒。路由器不可达或未配置时若不限流，每秒 6 条 WARNING 会把
    日志冲掉，真正的问题反而看不见。
    """
    if _LOG is None:
        return
    now = time.time()
    if now - _WARN_AT.get(key, 0.0) < _WARN_INTERVAL:
        return
    _WARN_AT[key] = now
    _LOG.warning(message, *args)


def _rpc(client: Any, module: str, data: Dict[str, Any] | None = None) -> Dict[str, Any]:
    try:
        result = client.rpc("devSta.get", module, data) if data is not None else client.rpc("devSta.get", module)
        _WARN_AT.pop("rpc:" + module, None)
        return result if isinstance(result, dict) else {}
    except Exception as exc:  # noqa: BLE001 - 单帧失败不能停掉采集线程
        _warn("rpc:" + module, "native realtime rpc %s failed: %s", module, exc)
        return {}


def _poll_once(client: Any) -> bool:
    overview = _rpc(client, "overview")
    flow = _rpc(client, "flow", {"func": "interface_info"})
    users = _rpc(client, "user_list", {"devType": "all", "dataType": "timely"})
    if not overview and not flow:
        # 路由器未配置或不可达：本帧没有可用数据，交给调用方退避。
        return False

    now_ms = int(time.time() * 1000)
    up_bps = _int(overview.get("up_rate"))
    down_bps = _int(overview.get("down_rate"))

    flow_data = flow.get("data") if isinstance(flow.get("data"), dict) else {}
    wan = flow_data.get("wan") if isinstance(flow_data.get("wan"), dict) else {}
    wan1 = flow_data.get("wan1") if isinstance(flow_data.get("wan1"), dict) else {}

    def pair(block: Dict[str, Any]) -> tuple[int, int]:
        return _int(block.get("up")), _int(block.get("down"))

    wan_up, wan_down = pair(wan)
    wan1_up, wan1_down = pair(wan1)

    ports: Dict[str, Any] = {}
    for key, up, down in (("wan", wan_up, wan_down), ("wan1", wan1_up, wan1_down)):
        ports[key] = {"ifname": "br-" + key, "rxBps": down, "txBps": up, "available": True}
        ports["br-" + key] = dict(ports[key])

    with _LOCK:
        _STATE["sequence"] += 1
        sequence = _STATE["sequence"]

    # App 的 RealtimeSmoothing 把 uploadBps/downloadBps 当「比特/秒」；
    # 另给 bytes 字段供需要原始字节口径的调用方使用。
    frame: Dict[str, Any] = {
        "ok": True,
        "connected": True,
        "sampleEpochMs": now_ms,
        "serverEpochMs": now_ms,
        "sampleAgeMs": 0,
        "stale": False,
        "sequence": sequence,
        "source": "router_rpc_500ms",
        "uploadBps": up_bps * 8,
        "downloadBps": down_bps * 8,
        "uploadBytesPerSecond": up_bps,
        "downloadBytesPerSecond": down_bps,
        "cpuPercent": _num(overview.get("cpuutil")),
        "memoryPercent": _num(overview.get("memutil")),
        "temperatureC": _num(overview.get("temp")),
        "storagePercent": _num(overview.get("diskutil")),
        "uptimeSeconds": _int(overview.get("runtime")),
        "onlineDeviceCount": _int(overview.get("online_users")),
        "ipv4Connections": _int(overview.get("ipv4_connection_count")),
        "ipv6Connections": _int(overview.get("ipv6_connection_count")),
        "totalUploadBytes": _int(wan.get("total_up")) + _int(wan1.get("total_up")),
        "totalDownloadBytes": _int(wan.get("total_down")) + _int(wan1.get("total_down")),
        "error": "",
    }

    devices: List[Dict[str, Any]] = []
    base_rates = _base_rate_map()
    for row in (users.get("list") or []):
        if not isinstance(row, dict):
            continue
        mac = _mac(row.get("mac"))
        if not mac:
            continue
        now_up = _int(row.get("up"))
        now_down = _int(row.get("down"))
        old = _PREV.get(mac)
        up_rate = down_rate = 0.0
        measured = False
        if old and now_ms > old[0] and (now_up != old[1] or now_down != old[2]):
            seconds = (now_ms - old[0]) / 1000.0
            up_rate = max(0, now_up - old[1]) / seconds
            down_rate = max(0, now_down - old[2]) / seconds
            measured = True
        _PREV[mac] = (now_ms, now_up, now_down)
        if not measured:
            # 计数器未推进时不估算、不清零，沿用已有终端通道的实测值。
            fallback = base_rates.get(mac, (0, 0))
            up_rate = fallback[0] / 8.0
            down_rate = fallback[1] / 8.0
        name = str(row.get("name") or row.get("hostName") or row.get("deviceAliasName") or "").strip()
        devices.append({
            "mac": mac,
            "ip": str(row.get("userIp") or "").strip(),
            "hostName": name,
            "name": name,
            "state": str(row.get("state") or "online"),
            "connectType": str(row.get("connectType") or ""),
            "connectionCount": _int(row.get("flow_cnt")),
            "upBytes": now_up,
            "downBytes": now_down,
            "dailyUpBytes": _int(row.get("dailyUp")),
            "dailyDownBytes": _int(row.get("dailyDown")),
            # bits/s，与 App 的 deviceUploadBitsPerSecondOrNull 一致
            "uploadBps": int(up_rate * 8),
            "downloadBps": int(down_rate * 8),
            "rateSource": "router_rpc_delta" if measured else "relay_snapshot",
        })

    ports_payload = {
        "ok": True,
        "data": {
            "available": True,
            "ports": ports,
            "logical": {"wan": "br-wan", "wan1": "br-wan1"},
            "updatedAt": int(time.time()),
            "ageSeconds": 0,
        },
    }
    device_payload = {
        "ok": True,
        "sampleEpochMs": now_ms,
        "serverEpochMs": now_ms,
        "sampleAgeMs": 0,
        "sequence": sequence,
        "source": "router_rpc_500ms",
        "stale": False,
        "delta": False,
        "onlineDeviceCount": len(devices),
        "devices": devices,
        "error": "",
    }

    with _LOCK:
        _STATE["frame"] = frame
        _STATE["devices"] = devices
        _STATE["ports"] = ports_payload
        _STATE["at"] = time.time()

    publisher = getattr(_HUB, "HUB_REALTIME_WEBSOCKET", None)
    if publisher is not None:
        try:
            publisher.publish_router_realtime(frame)
            publisher.publish_devices_realtime(device_payload)
        except Exception as exc:  # noqa: BLE001
            _warn("publish", "native realtime publish failed: %s", exc)
    return True


def _loop() -> None:
    client = getattr(_HUB, "ROUTER_RPC_CLIENT", None)
    if client is None:
        return
    failures = 0
    while True:
        started = time.time()
        ok = _poll_once(client)
        if ok:
            failures = 0
            wait = _INTERVAL
        else:
            # 连续失败时退避到最多 5 秒一次，避免空转刷屏；恢复后立刻回到 500ms。
            failures = min(failures + 1, 4)
            wait = min(5.0, _INTERVAL * (2 ** failures))
        time.sleep(max(0.02, wait - (time.time() - started)))


def _auth() -> bool:
    try:
        return bool(_HUB.check_app_token())
    except Exception:
        return False


def _view_router_realtime():
    if not _auth():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    with _LOCK:
        frame = dict(_STATE["frame"])
    if not frame:
        return jsonify({"ok": False, "error": "waiting_router_rpc"})
    age = time.time() - _STATE["at"]
    frame["sampleAgeMs"] = int(age * 1000)
    frame["stale"] = age > 2.0
    return jsonify(frame)


def _view_devices_realtime():
    if not _auth():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    with _LOCK:
        payload = {
            "ok": True,
            "sampleEpochMs": int(_STATE["at"] * 1000),
            "serverEpochMs": int(time.time() * 1000),
            "sampleAgeMs": int((time.time() - _STATE["at"]) * 1000),
            "sequence": _STATE["sequence"],
            "source": "router_rpc_500ms",
            "stale": (time.time() - _STATE["at"]) > 2.0,
            "delta": False,
            "onlineDeviceCount": len(_STATE["devices"]),
            "devices": list(_STATE["devices"]),
            "error": "",
        }
    return jsonify(payload)


def _view_port_flow():
    if not _auth():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    with _LOCK:
        payload = json.loads(json.dumps(_STATE["ports"]))
    if not payload:
        return jsonify({"ok": True, "data": {"ports": {}, "available": False}})
    payload["data"]["ageSeconds"] = int(time.time() - _STATE["at"]) if _STATE["at"] else 999
    payload["data"]["available"] = payload["data"]["ageSeconds"] < 30
    return jsonify(payload)


def _view_dashboard():
    """状态页顶部速率 / 网络详情分口速率也改用路由器 500ms 实测值。"""
    original = _ORIGINAL_VIEWS.get("/api/router/dashboard")
    if original is None:
        return jsonify({"ok": False, "error": "dashboard_view_missing"})
    response = original()
    try:
        if isinstance(response, tuple):
            data = response[0].get_json(silent=True)
        elif hasattr(response, "get_json"):
            data = response.get_json(silent=True)
        else:
            data = None
    except Exception:
        data = None
    if not isinstance(data, dict):
        return response

    with _LOCK:
        frame = dict(_STATE["frame"])
        ports = json.loads(json.dumps(_STATE["ports"]))
    if not frame:
        return response

    telemetry = data.setdefault("telemetry", {})
    if not isinstance(telemetry, dict):
        telemetry = {}
        data["telemetry"] = telemetry
    wan = telemetry.setdefault("wan", {})
    if not isinstance(wan, dict):
        wan = {}
        telemetry["wan"] = wan
    # dashboard 的 telemetry 口径是字节/秒（App 显示时再 ×8）
    wan["uploadBps"] = _int(frame.get("uploadBytesPerSecond"))
    wan["downloadBps"] = _int(frame.get("downloadBytesPerSecond"))
    for key in ("cpuPercent", "memoryPercent", "temperatureC", "uptimeSeconds"):
        if key in frame:
            telemetry[key] = frame[key]
    telemetry["sampleEpochMs"] = frame.get("sampleEpochMs")
    data["telemetryEpoch"] = frame.get("sampleEpochMs", 0) / 1000.0
    data["telemetryStale"] = False
    data["source"] = "router_rpc_500ms"
    port_data = ports.get("data") if isinstance(ports, dict) else None
    if isinstance(port_data, dict):
        data["portFlow"] = port_data
    return jsonify(data)


def _replace_view(app: Any, path: str, view) -> bool:
    for rule in app.url_map.iter_rules():
        if rule.rule == path:
            _ORIGINAL_VIEWS[path] = app.view_functions.get(rule.endpoint)
            app.view_functions[rule.endpoint] = view
            return True
    return False


def _late_init() -> None:
    app = getattr(_HUB, "app", None)
    deadline = time.time() + 45
    while time.time() < deadline:
        routes_ready = all(
            any(rule.rule == path for rule in app.url_map.iter_rules())
            for path in ("/api/router/realtime", "/api/devices/realtime", "/api/router/port-flow", "/api/router/dashboard")
        )
        if routes_ready:
            break
        time.sleep(0.5)
    for path, view in (
        ("/api/router/realtime", _view_router_realtime),
        ("/api/devices/realtime", _view_devices_realtime),
        ("/api/router/port-flow", _view_port_flow),
        ("/api/router/dashboard", _view_dashboard),
    ):
        if not _replace_view(app, path, view) and _LOG is not None:
            _LOG.warning("native realtime override missed route %s", path)
    # 数据锁不应拦截高频只读接口
    bypass = getattr(_HUB, "DATA_LOCK_BYPASS_PREFIXES", None)
    if isinstance(bypass, list):
        for prefix in ("/api/router/realtime", "/api/devices/realtime", "/api/router/port-flow"):
            if prefix not in bypass:
                bypass.append(prefix)
    _loop()


def install_router_native_realtime(hub: Any) -> None:
    global _INSTALLED, _HUB, _LOG
    if _INSTALLED:
        return
    _INSTALLED = True
    _HUB = hub
    _LOG = getattr(hub, "LOGGER", None)
    threading.Thread(target=_late_init, name="router-native-realtime", daemon=True).start()
    if _LOG is not None:
        _LOG.info("router native realtime 500ms poller installed")
