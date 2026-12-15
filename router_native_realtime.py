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

# 固件自身只按 1Hz 刷新（devSta.get up_rate / flow 实测 0.96~1.0s 跳一次），
# 0.5s 轮询有一半请求拿到的是同一帧，却把单线程的配置通道挤到超时
# （实测：devLed 0.0s、overview 冷启动 25s、devConfig.get wireless >20s 不回）。
# 因此按固件节奏降到 1.0s，并让配置操作可以临时让路。
_INTERVAL = 1.0
CONFIG_GATE = threading.Event()
_STATE: Dict[str, Any] = {"frame": {}, "devices": [], "ports": {}, "at": 0.0, "sequence": 0}
_PREV: Dict[str, tuple] = {}
# 终端列表缓存（重接口，15s 一次即可）
_USERS_TTL = 15.0
_USERS_CACHE: Dict[str, Any] = {"at": 0.0, "rows": {}}
# 最后一次真实的射频温度（固件偶尔只在 eWeb fast 流里给）
_TEMP_CACHE: Dict[str, float] = {"2g": 0.0, "5g": 0.0}
# 固件在部分机型上用 temp_2g / temp_5g 上报射频温度；BE68 不报（只有整机 temp）。
_TEMP_2G_KEYS = ("temp_2g", "temperature2gC", "temperature_2g", "temp2g")
_TEMP_5G_KEYS = ("temp_5g", "temperature5gC", "temperature_5g", "temp5g")


def _first_num(src: Dict[str, Any], keys) -> float:
    for key in keys:
        if key in src and str(src.get(key)).strip() != "":
            return _num(src.get(key))
    return 0.0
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


def _rpc(client: Any, module: str, data: Dict[str, Any] | None = None) -> Dict[str, Any]:
    try:
        result = client.rpc("devSta.get", module, data) if data is not None else client.rpc("devSta.get", module)
        return result if isinstance(result, dict) else {}
    except Exception as exc:  # noqa: BLE001 - 单帧失败不能停掉采集线程
        if _LOG is not None:
            _LOG.warning("native realtime rpc %s failed: %s", module, exc)
        return {}


def _engine_router_fields() -> Dict[str, Any]:
    """取 Hub 实时引擎里由路由器 eWeb /ws fast 流合并出的最新字段。

    2.4G/5G 射频温度只出现在这条官方遥测流里（devSta.get 各模块都没有），
    我们的 native 轮询帧如果直接整帧覆盖，App 就再也拿不到这两个值。
    """
    publisher = getattr(_HUB, "HUB_REALTIME_WEBSOCKET", None)
    service = getattr(publisher, "realtime_service", None)
    snapshot = getattr(service, "router_payload", None)
    if not callable(snapshot):
        return {}
    try:
        data = snapshot() or {}
    except Exception:
        return {}
    if isinstance(data.get("data"), dict):
        return data["data"]
    return data if isinstance(data, dict) else {}


def _radio_temp(band: str, overview: Dict[str, Any]) -> float:
    """射频温度：先用本轮 overview，再用引擎里的 eWeb 值，最后沿用最后一次真值。

    没有真值就返回 0 —— App 会显示「未上报」，绝不编数。
    """
    keys = _TEMP_2G_KEYS if band == "2g" else _TEMP_5G_KEYS
    value = _first_num(overview, keys)
    if value <= 0.0:
        value = _first_num(_engine_router_fields(), keys)
    if value > 0.0:
        _TEMP_CACHE[band] = value
        return value
    return float(_TEMP_CACHE.get(band) or 0.0)


# ---------------------------------------------------------------------------
# 2.4G / 5G 射频温度：只存在于路由器 eWeb WebSocket 的 wan_fast 消息里。
# HTTP 侧只有 ws_sysinfo 的 fast/static（无 temp_2g / temp_5g），
# devSta.get 的各模块也都没有 → 必须自己订阅 WS 才能拿到这两个真值。
# ---------------------------------------------------------------------------

def _ws_radio_temps_from(message: Any) -> tuple[float, float]:
    """从一条 eWeb WS 消息里提取 2.4G / 5G 射频温度。"""
    t2 = t5 = 0.0
    if not isinstance(message, dict):
        return t2, t5

    def scan(node: Any) -> None:
        nonlocal t2, t5
        if isinstance(node, dict):
            for key, value in node.items():
                name = str(key).lower()
                if name in ("temp_2g", "temperature2gc", "temp2g") and not t2:
                    t2 = _num(value)
                elif name in ("temp_5g", "temperature5gc", "temp5g") and not t5:
                    t5 = _num(value)
                elif isinstance(value, (dict, list)):
                    scan(value)
        elif isinstance(node, list):
            for item in node[:8]:
                if isinstance(item, (dict, list)):
                    scan(item)

    scan(message)
    return t2, t5


def _ws_session_id() -> tuple[str, str]:
    """取 eWeb 会话：复用路由器 RPC 客户端已登录的 sid，返回 (host, sid)。"""
    try:
        from system_tools_routes import _client  # 同容器内的 Hub 补丁模块
        client = _client()
        sid = str(getattr(getattr(client, "session", None), "sid", "") or "").strip()
        host = str((getattr(client, "config", None) or {}).get("address") or "").strip()
        host = host.split("//")[-1].split("/")[0]
        if sid and host:
            return host, sid
    except Exception as exc:  # noqa: BLE001
        if _LOG is not None:
            _LOG.warning("radio temp ws: session unavailable (%s)", exc)
    return "", ""


def _radio_temp_ws_loop() -> None:
    """订阅 eWeb WebSocket，只为拿 2.4G / 5G 射频温度。"""
    backoff = 5.0
    while True:
        try:
            import websocket  # websocket-client
        except Exception:
            return
        host, sid = _ws_session_id()
        if not host or not sid:
            time.sleep(backoff)
            backoff = min(backoff * 1.5, 60.0)
            continue
        url = "ws://%s/ws?auth=%s" % (host, sid)
        try:
            conn = websocket.create_connection(url, timeout=15,
                                              header=["Origin: http://%s" % host])
        except Exception as exc:  # noqa: BLE001
            if _LOG is not None:
                _LOG.warning("radio temp ws connect failed: %s", exc)
            time.sleep(backoff)
            backoff = min(backoff * 1.5, 60.0)
            continue
        backoff = 5.0
        if _LOG is not None:
            _LOG.info("radio temp ws connected host=%s", host)
        try:
            while True:
                raw = conn.recv()
                if not raw:
                    break
                try:
                    message = json.loads(raw)
                except Exception:
                    continue
                t2, t5 = _ws_radio_temps_from(message)
                if t2 or t5:
                    with _LOCK:
                        if t2:
                            _TEMP_CACHE["2g"] = t2
                        if t5:
                            _TEMP_CACHE["5g"] = t5
        except Exception as exc:  # noqa: BLE001
            if _LOG is not None:
                _LOG.warning("radio temp ws loop ended: %s", exc)
        finally:
            try:
                conn.close()
            except Exception:
                pass
        time.sleep(backoff)
        backoff = min(backoff * 1.5, 60.0)


def _poll_once(client: Any) -> None:
    global _USERS_CACHE
    overview = _rpc(client, "overview")
    flow = _rpc(client, "flow", {"func": "interface_info"})
    # user_list 是重接口（实测单次 15~20s），把它拖进 1s 轮询会让整轮超时，
    # 帧年龄一路涨到 20s，App 判定过期后一直显示「等待首帧」。
    # 终端速率本来也不用它（计数器是快照、不随采样推进），因此降频到 15s 复用缓存。
    if time.time() - _USERS_CACHE.get("at", 0.0) >= _USERS_TTL:
        try:
            fresh = _rpc(client, "user_list", {"devType": "all", "dataType": "timely"})
            _USERS_CACHE = {"at": time.time(), "rows": fresh}
        except Exception:
            pass
    users = _USERS_CACHE.get("rows") or {}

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
        # 固件 overview 的 up_rate/down_rate 是 bit/s（实测：与同一秒
        # /sys/class/net/eth2/statistics/tx_bytes 的字节差比值 ≈ 7.8~8.0）。
        # 之前这里又乘 8，App 直接按 bit/s 显示 → 上行被放大 8 倍（曾显示 502 Mbps）。
        "uploadBps": up_bps,
        "downloadBps": down_bps,
        # dashboard 的 telemetry.wan 口径是字节/秒，这里给出真实字节/秒。
        "uploadBytesPerSecond": up_bps // 8,
        "downloadBytesPerSecond": down_bps // 8,
        "cpuPercent": _num(overview.get("cpuutil")),
        "memoryPercent": _num(overview.get("memutil")),
        "temperatureC": _num(overview.get("temp")),
        "temperature2gC": _radio_temp("2g", overview),
        "temperature5gC": _radio_temp("5g", overview),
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
            if _LOG is not None:
                _LOG.warning("native realtime publish failed: %s", exc)


def _loop() -> None:
    client = getattr(_HUB, "ROUTER_RPC_CLIENT", None)
    if client is None:
        return
    while True:
        if CONFIG_GATE.is_set():
            # 配置读写正在进行：让出路由器仅有的那条 Web 处理通道。
            time.sleep(0.15)
            continue
        started = time.time()
        _poll_once(client)
        time.sleep(max(0.02, _INTERVAL - (time.time() - started)))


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
    # 只等必须覆盖的既有路由；port-flow 在部分机型（BE72）原本没有，
    # 不能在它上面空等 45 秒（会让 realtime/dashboard 覆盖白白延迟）。
    while time.time() < deadline:
        routes_ready = all(
            any(rule.rule == path for rule in app.url_map.iter_rules())
            for path in ("/api/router/realtime", "/api/devices/realtime", "/api/router/dashboard")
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
        if _replace_view(app, path, view):
            continue
        # 缺少 port-flow 路由的固件（BE72）：直接补注册一条，App 的 500ms 实时流量
        # 轮询才不会 404 后退回慢刷新数据源。
        if path == "/api/router/port-flow":
            try:
                app.add_url_rule(path, endpoint="native_port_flow", view_func=view,
                                 methods=["GET"])
                if _LOG is not None:
                    _LOG.info("native realtime registered missing route %s", path)
                continue
            except Exception as exc:  # noqa: BLE001
                if _LOG is not None:
                    _LOG.warning("native realtime add route %s failed: %r", path, exc)
        if _LOG is not None:
            _LOG.warning("native realtime override missed route %s", path)
    # 数据锁不应拦截高频只读接口。
    # hub.py 里 DATA_LOCK_BYPASS_PREFIXES 是 tuple，不能原地 append，
    # 必须整体替换成新元组（早期版本按 list 判断，导致这段一直没生效）。
    bypass = getattr(_HUB, "DATA_LOCK_BYPASS_PREFIXES", None)
    if isinstance(bypass, (list, tuple)):
        _extra = [prefix for prefix in (
            "/api/router/realtime", "/api/devices/realtime", "/api/router/port-flow")
            if prefix not in bypass]
        if _extra:
            try:
                _HUB.DATA_LOCK_BYPASS_PREFIXES = tuple(bypass) + tuple(_extra)
            except Exception:
                pass
    _loop()


def install_router_native_realtime(hub: Any) -> None:
    global _INSTALLED, _HUB, _LOG
    if _INSTALLED:
        return
    _INSTALLED = True
    _HUB = hub
    _LOG = getattr(hub, "LOGGER", None)
    threading.Thread(target=_late_init, name="router-native-realtime", daemon=True).start()
    threading.Thread(target=_radio_temp_ws_loop, name="router-radio-temp-ws", daemon=True).start()
    if _LOG is not None:
        _LOG.info("router native realtime 1s poller installed")
