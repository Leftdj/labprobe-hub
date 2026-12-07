#!/usr/bin/env python3
"""LabProbe Hub (龙勃 / BE68) 启动补丁。

幂等、自愈：容器每次启动时由 compose command 调用，任何失败都只打印告警，
绝不抛异常阻断 Hub 启动。覆盖：

1. 实时速率单位归一化：锐捷 devSta.get/user_list 的 flowUp/flowDown 是
   bit/s，Hub 写进 *Bps 字段、App 按 byte/s 再乘 8，导致界面虚高 8 倍。
   在数据入口统一 //8 成 byte/s。
2. APP_TOKEN 别名兼容：手机端可能把令牌里的字母数字看错（如 lb 看成 17），
   服务端接受 APP_TOKEN_PREVIOUS 环境变量提供的历史候选串（逗号分隔），
   避免用户反复改输入框。凭据只来自部署环境，不写在代码里。
3. 下发显式单位标记 rateUnit="Bps"，让 App 解码层能区分 bit/s 与 byte/s。
"""
from __future__ import annotations

import pathlib
import re
import shutil

# 历史令牌别名由环境变量 APP_TOKEN_PREVIOUS 提供（逗号分隔），代码中不留任何凭据。
ALIAS_BLOCK = (
    '    import os as _os_alias\n'
    '    _alias_raw = _os_alias.environ.get("APP_TOKEN_PREVIOUS", "")\n'
    '    extra = [t.strip() for t in _alias_raw.split(",") if t.strip()]\n'
    '    effective = list(allowed) + extra\n'
)

# (文件, 原始锚点, 替换文本, 已打补丁标记)
EDITS = [
    (
        "/app/router_core/driver/reyee.py",
        '                            "realtimeUpBytes": int(item.get("flowUp") or 0),\n'
        '                            "realtimeDownBytes": int(item.get("flowDown") or 0),\n',
        '                            # flowUp/flowDown 是 bit/s，换算成 byte/s\n'
        '                            "realtimeUpBytes": int(item.get("flowUp") or 0) // 8,\n'
        '                            "realtimeDownBytes": int(item.get("flowDown") or 0) // 8,\n',
        "flowUp/flowDown 是 bit/s",
    ),
    (
        "/app/router_rpc.py",
        '                    "realtimeUpBytes": int(item.get("flowUp") or 0),\n'
        '                    "realtimeDownBytes": int(item.get("flowDown") or 0),\n',
        '                    # flowUp/flowDown 是 bit/s，这里换算成 byte/s 供客户端直接使用\n'
        '                    "realtimeUpBytes": int(item.get("flowUp") or 0) // 8,\n'
        '                    "realtimeDownBytes": int(item.get("flowDown") or 0) // 8,\n',
        "flowUp/flowDown 是 bit/s，这里换算成 byte/s",
    ),
    (
        "/app/router_compat.py",
        '                "realtimeUpload": _integer(item.get("realtimeUpBytes", item.get("flowUp"))),\n'
        '                "realtimeDownload": _integer(item.get("realtimeDownBytes", item.get("flowDown"))),\n'
        '                "connectionCount": _integer(item.get("connectionCount", item.get("flow_cnt"))),\n'
        '            }\n',
        '                "realtimeUpload": _integer(item.get("realtimeUpBytes", item.get("flowUp"))),\n'
        '                "realtimeDownload": _integer(item.get("realtimeDownBytes", item.get("flowDown"))),\n'
        '                "connectionCount": _integer(item.get("connectionCount", item.get("flow_cnt"))),\n'
        '                "rateUnit": "Bps",\n'
        '            }\n',
        '"rateUnit": "Bps"',
    ),
    (
        "/app/router_device_live_sync_patch.py",
        '            "fullSnapshot": True,\n',
        '            "fullSnapshot": True,\n'
        '            "rateUnit": "Bps",\n',
        '"rateUnit": "Bps"',
    ),
    (
        "/app/usage_aggregate.py",
        '    night_device = {m for m in unique_device if _beijing_hour(m) < LATE_NIGHT_END_HOUR}\n',
        '    # 夜间分钟默认排除（防手机待机心跳虚高）；但若该分钟有充分流量证据\n'
        '    # （传输窗口 >= NIGHT_INSTANT_MIN_WINDOWS 且上行 >= NIGHT_MIN_UP_BYTES），\n'
        '    # 说明设备确实在持续传输（如 7x24 P2P/CDN 盒子），应当计入上网时长。\n'
        '    night_device = {\n'
        '        m for m in unique_device\n'
        '        if _beijing_hour(m) < LATE_NIGHT_END_HOUR\n'
        '        and not (\n'
        '            (device_map.get(m) or (0, 0, 0, 0))[2] >= NIGHT_INSTANT_MIN_WINDOWS\n'
        '            and (device_map.get(m) or (0, 0, 0, 0))[0] >= NIGHT_MIN_UP_BYTES\n'
        '        )\n'
        '    }\n',
        'and not (\n            (device_map.get(m) or (0, 0, 0, 0))[2] >= NIGHT_INSTANT_MIN_WINDOWS',
    ),
    (
        "/app/speedtest_service.py",
        '    @bp.get("/servers")\n'
        '    def get_servers():\n'
        '        driver = _resolve_driver(hub)\n'
        '        payload = _call(driver, {"type": "get_servers"}, READ_TIMEOUT)\n'
        '        data = normalize_servers(payload)\n'
        '        return jsonify({"ok": True, "data": data})\n',
        '    @bp.get("/servers")\n'
        '    def get_servers():\n'
        '        # 节点列表基本不变；路由器 get_servers 单次约 3s，公网长耗时请求容易被\n'
        '        # 中断，App 会退化成「暂无可用节点」且无法再启动测速。缓存 10 分钟。\n'
        '        now = time.time()\n'
        '        cached = get_servers.__dict__.get("cache")\n'
        '        if cached and now - cached[0] < 600:\n'
        '            return jsonify({"ok": True, "data": cached[1]})\n'
        '        driver = _resolve_driver(hub)\n'
        '        payload = _call(driver, {"type": "get_servers"}, READ_TIMEOUT)\n'
        '        data = normalize_servers(payload)\n'
        '        if data.get("servers"):\n'
        '            get_servers.__dict__["cache"] = (now, data)\n'
        '        return jsonify({"ok": True, "data": data})\n',
        'get_servers.__dict__["cache"]',
    ),
    (
        "/app/speedtest_service.py",
        '    @bp.get("/history")\n    def get_history():\n        driver = _resolve_driver(hub)\n        payload = _call(driver, {"type": "get_his_rst"}, READ_TIMEOUT)\n        data = normalize_history(payload)\n        return jsonify({"ok": True, "data": data})\n',
        '    @bp.get("/history")\n    def get_history():\n        driver = _resolve_driver(hub)\n        payload = _call(driver, {"type": "get_his_rst"}, READ_TIMEOUT)\n        data = normalize_history(payload)\n        # 路由器固件只保留最近 5 条测速历史，Hub 在此累积到本地文件，\n        # App 才能看到更长的记录；按 epoch 去重，保留最近 60 条。\n        try:\n            import json as _hj, os as _ho\n            _hp = "/app/data/speedtest_history_cache.json"\n            _cached = []\n            if _ho.path.exists(_hp):\n                try:\n                    _cached = _hj.load(open(_hp, encoding="utf-8"))\n                except Exception:\n                    _cached = []\n            if not isinstance(_cached, list):\n                _cached = []\n            _by_key = {}\n            for _r in _cached:\n                if isinstance(_r, dict):\n                    _by_key[str(_r.get("epoch") or _r.get("timestamp") or "")] = _r\n            for _r in (data.get("records") or []):\n                _by_key[str(_r.get("epoch") or _r.get("timestamp") or "")] = _r\n            _merged = sorted(_by_key.values(), key=lambda x: x.get("epoch") or 0, reverse=True)[:60]\n            try:\n                _hj.dump(_merged, open(_hp, "w", encoding="utf-8"))\n            except Exception:\n                pass\n            data["records"] = _merged\n            data["total"] = len(_merged)\n        except Exception:\n            pass\n        return jsonify({"ok": True, "data": data})\n',
        "_by_key",
    ),
    (
        '/app/router/ipv6/models.py',
        '@dataclass(frozen=True)\nclass Ipv6Status:\n    connected: bool = False\n    proto: str = ""\n    address: str = ""\n    prefix: str = ""\n    gateway: str = ""\n    dns: List[str] = field(default_factory=list)\n\n    def to_dict(self) -> Dict[str, Any]:\n        return {\n            "connected": self.connected,\n            "proto": self.proto,\n            "address": self.address,\n            "prefix": self.prefix,\n            "gateway": self.gateway,\n            "dns": list(self.dns),\n        }\n',
        '@dataclass(frozen=True)\nclass Ipv6Interface:\n    """单个 WAN 口的 IPv6 运行状态；名字取自固件键 {ifname}_v6。"""\n\n    name: str = ""\n    connected: bool = False\n    proto: str = ""\n    address: str = ""\n    prefix: str = ""\n    gateway: str = ""\n    dns: List[str] = field(default_factory=list)\n\n    def to_dict(self) -> Dict[str, Any]:\n        return {\n            "name": self.name,\n            "connected": self.connected,\n            "proto": self.proto,\n            "address": self.address,\n            "prefix": self.prefix,\n            "gateway": self.gateway,\n            "dns": list(self.dns),\n        }\n\n\n@dataclass(frozen=True)\nclass Ipv6Status:\n    connected: bool = False\n    proto: str = ""\n    address: str = ""\n    prefix: str = ""\n    gateway: str = ""\n    dns: List[str] = field(default_factory=list)\n    # 多 WAN：每个口一条。单 WAN 固件只有一条；App 需容忍空列表。\n    interfaces: List[Ipv6Interface] = field(default_factory=list)\n\n    def to_dict(self) -> Dict[str, Any]:\n        return {\n            "connected": self.connected,\n            "proto": self.proto,\n            "address": self.address,\n            "prefix": self.prefix,\n            "gateway": self.gateway,\n            "dns": list(self.dns),\n            "interfaces": [item.to_dict() for item in self.interfaces],\n        }\n',
        'class Ipv6Interface',
    ),
    (
        '/app/router/ipv6/mapper.py',
        'from .models import (\n    Dhcpv6Client,\n    Ipv6Config,\n    Ipv6Status,\n    Ipv6ValidationError,\n    LanIpv6Config,\n    WanIpv6Config,\n)\n',
        'from .models import (\n    Dhcpv6Client,\n    Ipv6Config,\n    Ipv6Interface,\n    Ipv6Status,\n    Ipv6ValidationError,\n    LanIpv6Config,\n    WanIpv6Config,\n)\n',
        '    Ipv6Interface,',
    ),
    (
        '/app/router/ipv6/mapper.py',
        'def map_status(raw: Any) -> Ipv6Status:\n    root = dict(raw) if isinstance(raw, Mapping) else {}\n    wan = _first_mapping(root.get("wan_v6") or root.get("wan6") or root)\n    proto = _text(wan.get("proto"))\n    address = _text(wan.get("ip6"))\n    return Ipv6Status(\n        connected=bool(address and proto.lower() not in {"none", "disabled", "off"}),\n        proto=proto,\n        address=address,\n        prefix=_text(wan.get("prefix")),\n        gateway=_text(wan.get("gateway6")),\n        dns=split_dns(wan.get("dns6List")),\n    )\n',
        '_IF_V6_KEY = re.compile(r"^(wan[0-9]{0,2})_v6$", re.I)\n\n\ndef _iface_from(name: str, block: Mapping) -> Ipv6Interface:\n    proto = _text(block.get("proto"))\n    address = _text(block.get("ip6"))\n    return Ipv6Interface(\n        name=name,\n        connected=bool(address and proto.lower() not in {"none", "disabled", "off"}),\n        proto=proto,\n        address=address,\n        prefix=_text(block.get("prefix")),\n        gateway=_text(block.get("gateway6")),\n        dns=split_dns(block.get("dns6List")),\n    )\n\n\ndef map_interfaces(raw: Any) -> List[Ipv6Interface]:\n    """把固件的 {ifname}_v6 键逐个映射成接口状态。\n\n    固件按实际 WAN 口名返回键：实测龙勃只返回 wan1_v6，主路由返回 wan_v6。\n    原实现只认 wan_v6/wan6，其它口一律读不到，界面因此显示「未获取 IPv6」。\n    """\n    root = dict(raw) if isinstance(raw, Mapping) else {}\n    rows = []\n    for key, value in root.items():\n        match = _IF_V6_KEY.match(str(key))\n        if not match or not isinstance(value, Mapping):\n            continue\n        rows.append(_iface_from(match.group(1).lower(), value))\n    rows.sort(key=lambda item: (item.name != "wan", item.name))\n    return rows\n\n\ndef map_status(raw: Any) -> Ipv6Status:\n    interfaces = map_interfaces(raw)\n    if interfaces:\n        primary = next((item for item in interfaces if item.connected), interfaces[0])\n        return Ipv6Status(\n            connected=primary.connected,\n            proto=primary.proto,\n            address=primary.address,\n            prefix=primary.prefix,\n            gateway=primary.gateway,\n            dns=list(primary.dns),\n            interfaces=interfaces,\n        )\n    # 兼容旧固件：没有 *_v6 键时保留原取值方式\n    root = dict(raw) if isinstance(raw, Mapping) else {}\n    wan = _first_mapping(root.get("wan_v6") or root.get("wan6") or root)\n    iface = _iface_from(_text(wan.get("ifname")) or "wan", wan) if wan else Ipv6Interface()\n    return Ipv6Status(\n        connected=iface.connected,\n        proto=iface.proto,\n        address=iface.address,\n        prefix=iface.prefix,\n        gateway=iface.gateway,\n        dns=list(iface.dns),\n        interfaces=[iface] if (iface.address or iface.proto) else [],\n    )\n',
        '_IF_V6_KEY',
    ),
    (
        '/app/router/ipv6/mapper.py',
        '        interfaces=[iface] if (iface.address or iface.proto) else [],\n    )\n',
        '        interfaces=[iface] if (iface.address or iface.proto) else [],\n    )\n\n\n_WAN_PORT_NAME = re.compile(r"^wan([0-9]{0,2})$")\n\n\ndef fill_missing_interfaces(status: Ipv6Status, port_status: Any) -> Ipv6Status:\n    """用 port_status 里的 WAN 口列表补齐 ipinfo6 未返回的接口。\n\n    ipinfo6 只为「已经有 IPv6」的口返回键（实测龙勃只给 wan1_v6），\n    没有 IPv6 的口直接消失。补上后 App 才能对每个口显示「未获取」，\n    而不是整张卡片不见。\n    """\n    root = dict(port_status) if isinstance(port_status, Mapping) else {}\n    rows = root.get("List") or root.get("list") or []\n    if not isinstance(rows, list):\n        return status\n    existing = {item.name for item in status.interfaces}\n    merged = list(status.interfaces)\n    for row in rows:\n        if not isinstance(row, Mapping):\n            continue\n        match = _WAN_PORT_NAME.match(_text(row.get("name")).lower())\n        if not match:\n            continue\n        name = "wan" + (match.group(1) or "")\n        if name in existing:\n            continue\n        existing.add(name)\n        merged.append(Ipv6Interface(name=name, connected=False))\n    if len(merged) == len(status.interfaces):\n        return status\n    merged.sort(key=lambda item: (item.name != "wan", item.name))\n    return Ipv6Status(\n        connected=status.connected,\n        proto=status.proto,\n        address=status.address,\n        prefix=status.prefix,\n        gateway=status.gateway,\n        dns=list(status.dns),\n        interfaces=merged,\n    )\n',
        'fill_missing_interfaces',
    ),
    (
        '/app/router/ipv6/service.py',
        'from .mapper import map_clients, map_config, map_status, merge_config\n',
        'from .mapper import (\n    fill_missing_interfaces,\n    map_clients,\n    map_config,\n    map_status,\n    merge_config,\n)\n',
        'fill_missing_interfaces,',
    ),
    (
        '/app/router/ipv6/service.py',
        '    def status(self) -> Ipv6Status:\n        return map_status(self.client.rpc("devSta.get", "ipinfo6"))\n',
        '    def status(self) -> Ipv6Status:\n        raw = self.client.rpc("devSta.get", "ipinfo6")\n        status = map_status(raw)\n        # 固件对没有 IPv6 的口完全不返回键；用 port_status 的 WAN 口列表补齐，\n        # 让 App 能对每个口显示「未获取」，而不是少一张卡片。\n        try:\n            ports = self.client.rpc("devSta.get", "port_status")\n            status = fill_missing_interfaces(status, ports)\n        except Exception:\n            pass\n        return status\n',
        'port_status',
    ),
    (
        '/app/router_core/driver/reyee.py',
        '            if self._rpc_client:\n                from router.ipv6.mapper import map_status\n                return map_status(self.rpc("devSta.get", "ipinfo6")).to_dict()\n',
        '            if self._rpc_client:\n                from router.ipv6.mapper import fill_missing_interfaces, map_status\n                status = map_status(self.rpc("devSta.get", "ipinfo6"))\n                # 固件对没有 IPv6 的口完全不返回键（实测只给 wan1_v6）；用端口\n                # 列表补上缺失的 WAN 口，App 才能对每个口显示「未获取」。\n                try:\n                    ports = self.rpc("devSta.get", "port_status")\n                    status = fill_missing_interfaces(status, ports)\n                except Exception:\n                    pass\n                return status.to_dict()\n',
        'fill_missing_interfaces(status, ports)',
    ),
    (
        "/app/hub.py",
        '@app.route("/api/router/push", methods=["POST"])\n',
        '@app.route("/api/router/port-flow", methods=["GET"])\ndef api_router_port_flow():\n    """WAN/WAN1 分端口实时速率，来自本地采集守护进程读 /proc/net/dev。"""\n    if not check_app_token():\n        return jsonify({"ok": False, "error": "unauthorized"}), 401\n    try:\n        import json as _j, os as _o, time as _t\n        path = "/app/data/port_flow.json"\n        if not _o.path.exists(path):\n            return jsonify({"ok": True, "data": {"ports": {}, "updatedAt": 0, "available": False}})\n        data = _j.load(open(path, encoding="utf-8"))\n        age = _t.time() - data.get("updatedAt", 0)\n        data["available"] = age < 30\n        data["ageSeconds"] = int(age)\n        return jsonify({"ok": True, "data": data})\n    except Exception as exc:\n        return jsonify({"ok": True, "data": {"ports": {}, "available": False, "error": str(exc)}})\n\n\n@app.route("/api/router/push", methods=["POST"])\n',
        "PORTFLOW_API",
    ),
    (
        "/app/hub.py",
        'def api_router_dashboard():\n    if not check_read_token():\n        return jsonify({"ok": False, "error": "unauthorized"}), 401\n    return jsonify(_router_dashboard_public())\n',
        'def api_router_dashboard():\n    if not check_read_token():\n        return jsonify({"ok": False, "error": "unauthorized"}), 401\n    result = _router_dashboard_public()\n    # 注入分端口实时速率（采集守护进程写 port_flow.json）。\n    try:\n        import json as _j, os as _o, time as _t\n        pf_path = "/app/data/port_flow.json"\n        if _o.path.exists(pf_path):\n            pf = _j.load(open(pf_path, encoding="utf-8"))\n            if _t.time() - pf.get("updatedAt", 0) < 30:\n                result.setdefault("data", {})["portFlow"] = pf\n    except Exception:\n        pass\n    return jsonify(result)\n',
        "PORTFLOW_DASHBOARD",
    ),
    (
        "/app/hub.py",
        '@app.route("/api/router/port-flow", methods=["GET"])\n',
        'def _wifi_rpc_client():\n    try:\n        import os as _o\n        from router_rpc import EncryptedRouterConfigStore\n        from router_core.driver.reyee_session import ReyeeSessionManager\n        from router_core.driver.reyee_rpc import ReyeeRpcClient\n        store = EncryptedRouterConfigStore(Path(CONFIG_DIR))\n        cfg = store.load() or {}\n        host = cfg.get("address") or _o.environ.get("ROUTER_EWEB_URL") or _o.environ.get("ROUTER_HOST") or ""\n        pwd = cfg.get("password") or _o.environ.get("ROUTER_PASSWORD") or ""\n        if not host or not pwd:\n            return None\n        if not str(host).startswith("http"):\n            host = "http://" + str(host)\n        mgr = ReyeeSessionManager(host=host, password=pwd,\n                                  username=cfg.get("username") or "admin", timeout=8.0)\n        return ReyeeRpcClient(session_mgr=mgr)\n    except Exception:\n        return None\n\n\n@app.route("/api/router/wireless", methods=["GET"])\ndef api_router_wireless_get():\n    """Wi-Fi 配置：radioList（2.4G/5G 开关）+ ssidList（名称/密码/隐藏/启用）。"""\n    if not check_read_token():\n        return jsonify({"ok": False, "error": "unauthorized"}), 401\n    try:\n        driver = _wifi_rpc_client()\n        if driver is None:\n            return jsonify({"ok": False, "error": "router_unavailable"}), 503\n        raw = driver.rpc("devConfig.get", "wireless")\n        return jsonify({"ok": True, "data": raw})\n    except Exception as exc:\n        return jsonify({"ok": False, "error": "wireless_read_failed", "message": str(exc)}), 502\n\n\n@app.route("/api/router/wireless", methods=["PUT"])\ndef api_router_wireless_set():\n    """保存 Wi-Fi 配置。只接受受控字段，避免误改整机配置。"""\n    if not check_app_token():\n        return jsonify({"ok": False, "error": "unauthorized"}), 401\n    payload = request.get_json(silent=True) or {}\n    try:\n        driver = _wifi_rpc_client()\n        if driver is None:\n            return jsonify({"ok": False, "error": "router_unavailable"}), 503\n        current = driver.rpc("devConfig.get", "wireless")\n        if not isinstance(current, dict):\n            return jsonify({"ok": False, "error": "wireless_invalid"}), 502\n        # 应用 radio enable\n        for radio in payload.get("radioList") or []:\n            if not isinstance(radio, dict):\n                continue\n            idx = str(radio.get("radioIndex") or "").strip()\n            for cur in current.get("radioList") or []:\n                if str(cur.get("radioIndex")) == idx and "enable" in radio:\n                    cur["enable"] = "true" if radio.get("enable") else "false"\n        # 应用 ssid 字段：enable / ssidName / password / ishidden\n        for ssid in payload.get("ssidList") or []:\n            if not isinstance(ssid, dict):\n                continue\n            wid = str(ssid.get("wlanId") or "").strip()\n            for cur in current.get("ssidList") or []:\n                if str(cur.get("wlanId")) != wid:\n                    continue\n                for key in ("enable", "ssidName", "password", "ishidden"):\n                    if key in ssid:\n                        val = ssid[key]\n                        if key in ("enable", "ishidden"):\n                            val = "true" if val else "false"\n                        cur[key] = str(val)\n        result = driver.rpc("devConfig.set", "wireless", current)\n        return jsonify({"ok": True, "data": {"saved": True, "result": result}})\n    except Exception as exc:\n        return jsonify({"ok": False, "error": "wireless_save_failed", "message": str(exc)}), 502\n\n\n@app.route("/api/router/port-flow", methods=["GET"])\n',
        "WIFI_API_PATCH",
    ),
    (
        "/app/hub.py",
        '        "refreshNonce": refresh_nonce,\n        "serverTime": now_str(),\n    })\n    return result\n',
        '        "refreshNonce": refresh_nonce,\n        "serverTime": now_str(),\n    })\n    # 分端口实时速率注入到 dashboard 公共结构：HTTP 与 MQTT 推送共用这份，\n    # App 不管走哪条通道都能拿到 WAN/WAN1 各自的速率。\n    try:\n        import json as _pfj, os as _pfo, time as _pft\n        _pf_path = "/app/data/port_flow.json"\n        if _pfo.path.exists(_pf_path):\n            _pf = _pfj.load(open(_pf_path, encoding="utf-8"))\n            if _pft.time() - _pf.get("updatedAt", 0) < 30:\n                result["portFlow"] = _pf\n    except Exception:\n        pass\n    return result\n',
        "PORTFLOW_IN_PUBLIC",
    ),
    (
        "/app/hub.py",
        '@app.route("/api/router/wireless", methods=["GET"])\n',
        '@app.route("/api/router/macc/status", methods=["GET"])\ndef api_macc_status():\n    """MACC / 锐捷云账号绑定状态与官方项目列表。"""\n    if not check_read_token():\n        return jsonify({"ok": False, "error": "unauthorized"}), 401\n    try:\n        from router_macc import MaccStore, MaccClient\n        data = MaccClient(MaccStore(CONFIG_DIR)).status()\n        return jsonify({"ok": True, "data": data})\n    except Exception as exc:\n        return jsonify({"ok": False, "error": "macc_status_failed", "message": str(exc)}), 502\n\n\n@app.route("/api/router/macc/login", methods=["POST"])\ndef api_macc_login():\n    """绑定：账号密码走 SSO 登录，成功后加密保存并返回账号掩码。"""\n    if not check_app_token():\n        return jsonify({"ok": False, "error": "unauthorized"}), 401\n    payload = request.get_json(silent=True) or {}\n    try:\n        from router_macc import MaccStore, MaccClient\n        data = MaccClient(MaccStore(CONFIG_DIR)).login(\n            payload.get("account"), payload.get("password"))\n        return jsonify({"ok": True, "data": data})\n    except Exception as exc:\n        code = getattr(exc, "code", 502)\n        return jsonify({"ok": False, "error": "macc_login_failed", "message": str(exc)}), code\n\n\n@app.route("/api/router/macc/logout", methods=["POST"])\ndef api_macc_logout():\n    if not check_app_token():\n        return jsonify({"ok": False, "error": "unauthorized"}), 401\n    try:\n        from router_macc import MaccStore, MaccClient\n        data = MaccClient(MaccStore(CONFIG_DIR)).logout()\n        return jsonify({"ok": True, "data": data})\n    except Exception as exc:\n        return jsonify({"ok": False, "error": "macc_logout_failed", "message": str(exc)}), 502\n\n\n@app.route("/api/router/wireless", methods=["GET"])\n',
        "MACC_ROUTES",
    ),
    (
        "/app/hub.py",
        '@app.route("/api/router/port-flow", methods=["GET"])\n',
        '@app.route("/api/router/wireless/merged", methods=["GET"])\ndef api_router_wireless_get_cloud():\n    """Wi-Fi 配置：固件本地数据 + 云端 IoT/游戏 SSID（只读合并）。"""\n    if not check_read_token():\n        return jsonify({"ok": False, "error": "unauthorized"}), 401\n    try:\n        driver = _wifi_rpc_client()\n        if driver is None:\n            return jsonify({"ok": False, "error": "router_unavailable"}), 503\n        raw = driver.rpc("devConfig.get", "wireless")\n        if not isinstance(raw, dict):\n            return jsonify({"ok": False, "error": "wireless_invalid"}), 502\n        # 云端列表含固件接口不返回的 IoT / 游戏 SSID，合并进去但标记为只读来源。\n        try:\n            from router_macc import MaccStore, MaccClient\n            _st = MaccClient(MaccStore(CONFIG_DIR)).status()\n            _cloud = []\n            for _dev in (_st.get("devices") or []):\n                _cloud.extend(_dev.get("ssidList") or [])\n            _existing = {str(_s.get("ssidName") or "")\n                         for _s in (raw.get("ssidList") or []) if isinstance(_s, dict)}\n            _rows = raw.setdefault("ssidList", [])\n            for _item in _cloud:\n                if not isinstance(_item, dict):\n                    continue\n                _name = str(_item.get("ssid") or "").strip()\n                if not _name or _name in _existing:\n                    continue\n                _rows.append({\n                    "wlanId": "cloud-" + str(len(_rows)),\n                    "ssidName": _name,\n                    "relatedRadio": _item.get("radioIndex") or "",\n                    "ishidden": "true" if _item.get("hidden") else "false",\n                    "enable": "true",\n                    "password": "",\n                    "source": "cloud",\n                })\n                _existing.add(_name)\n        except Exception:\n            pass\n                # 用 uci 真实密码覆盖固件过期值：devConfig.get 的 password 是旧值，\n        # /tmp/etc/config/wireless 的 option key 才是当前生效值。\n        try:\n            from router_uci_wireless import wireless_slots\n            _slots = wireless_slots().get("slots") or []\n            _by_ssid = {}\n            for _s in _slots:\n                if _s.get("inUse") and _s.get("ssid"):\n                    _by_ssid.setdefault(_s["ssid"], _s.get("key") or "")\n            for _row in (raw.get("ssidList") or []):\n                if not isinstance(_row, dict):\n                    continue\n                _n = str(_row.get("ssidName") or "")\n                if _n in _by_ssid and _by_ssid[_n]:\n                    _row["password"] = _by_ssid[_n]\n                    _row["keySource"] = "uci"\n        except Exception:\n            pass\n        return jsonify({"ok": True, "data": raw})\n    except Exception as exc:\n        return jsonify({"ok": False, "error": "wireless_read_failed", "message": str(exc)}), 502\n\n\n@app.route("/api/router/wireless/merged", methods=["PUT"])\ndef api_router_wireless_set_cloud():\n    """保存 Wi-Fi 配置：云端只读项（cloud-*）跳过，避免误写固件。"""\n    if not check_app_token():\n        return jsonify({"ok": False, "error": "unauthorized"}), 401\n    payload = request.get_json(silent=True) or {}\n    try:\n        driver = _wifi_rpc_client()\n        if driver is None:\n            return jsonify({"ok": False, "error": "router_unavailable"}), 503\n        current = driver.rpc("devConfig.get", "wireless")\n        if not isinstance(current, dict):\n            return jsonify({"ok": False, "error": "wireless_invalid"}), 502\n        for radio in payload.get("radioList") or []:\n            if not isinstance(radio, dict):\n                continue\n            idx = str(radio.get("radioIndex") or "").strip()\n            for cur in current.get("radioList") or []:\n                if str(cur.get("radioIndex")) == idx and "enable" in radio:\n                    cur["enable"] = "true" if radio.get("enable") else "false"\n        for ssid in payload.get("ssidList") or []:\n            if not isinstance(ssid, dict):\n                continue\n            wid = str(ssid.get("wlanId") or "").strip()\n            if wid.startswith("cloud-"):\n                continue\n            for cur in current.get("ssidList") or []:\n                if str(cur.get("wlanId")) != wid:\n                    continue\n                for key in ("enable", "ssidName", "password", "ishidden"):\n                    if key in ssid:\n                        val = ssid[key]\n                        if key in ("enable", "ishidden"):\n                            val = "true" if val else "false"\n                        cur[key] = str(val)\n        result = driver.rpc("devConfig.set", "wireless", current)\n        return jsonify({"ok": True, "data": {"saved": True, "result": result}})\n    except Exception as exc:\n        return jsonify({"ok": False, "error": "wireless_save_failed", "message": str(exc)}), 502\n\n\n@app.route("/api/router/port-flow", methods=["GET"])\n',
        "WIFI_CLOUD_MERGE",
    ),
    (
        "/app/hub.py",
        '@app.route("/api/router/wireless/merged", methods=["GET"])\n',
        '@app.route("/api/router/wireless/uci", methods=["GET"])\ndef api_router_wireless_uci():\n    """读取 uci 无线配置：全部 SSID 槽位与真实密码（只读，不改路由器）。"""\n    if not check_read_token():\n        return jsonify({"ok": False, "error": "unauthorized"}), 401\n    try:\n        from router_uci_wireless import wireless_slots\n        data = wireless_slots()\n        return jsonify({"ok": True, "data": data})\n    except Exception as exc:\n        return jsonify({"ok": False, "error": "uci_read_failed", "message": str(exc)}), 502\n\n\n@app.route("/api/router/wireless/merged", methods=["GET"])\n',
        "WIRELESS_UCI_API",
    ),
    (
        "/app/hub.py",
        '@app.route("/api/router/wireless/uci", methods=["GET"])\n',
        '@app.route("/api/router/wireless/uci/ssid", methods=["POST"])\ndef api_router_wireless_uci_ssid():\n    """创建 / 修改 / 停用一个 SSID（写路由器 uci 配置，带备份与自动回滚）。"""\n    if not check_app_token():\n        return jsonify({"ok": False, "error": "unauthorized"}), 401\n    payload = request.get_json(silent=True) or {}\n    try:\n        from router_uci_wifi_write import set_ssid, disable_ssid\n        slot = str(payload.get("slot") or "").strip()\n        action = str(payload.get("action") or "set").strip()\n        if action == "disable":\n            data = disable_ssid(slot)\n        else:\n            data = set_ssid(\n                slot,\n                str(payload.get("ssid") or "").strip(),\n                payload.get("key"),\n                bool(payload.get("hidden")),\n                bool(payload.get("isolate")),\n                bool(payload.get("visitor")),\n            )\n        return jsonify({"ok": True, "data": data})\n    except Exception as exc:\n        code = getattr(exc, "code", 502)\n        return jsonify({"ok": False, "error": "wifi_write_failed", "message": str(exc)}), code\n\n\n@app.route("/api/router/wireless/uci", methods=["GET"])\n',
        "WIFI_UCI_WRITE_API",
    ),
    (
        "/app/hub.py",
        '@app.route("/api/router/wireless/uci/ssid", methods=["POST"])\n',
        '@app.route("/api/router/wireless/be72", methods=["GET"])\ndef api_router_wireless_be72():\n    """BE72-PRO 主路由无线配置（星耀家分类数据源，走本地 eWeb API）。"""\n    if not check_read_token():\n        return jsonify({"ok": False, "error": "unauthorized"}), 401\n    try:\n        from router_be72_wireless import be72_slots\n        return jsonify({"ok": True, "data": be72_slots()})\n    except Exception as exc:\n        return jsonify({"ok": False, "error": "be72_wireless_read_failed", "message": str(exc)}), 502\n\n\n@app.route("/api/router/wireless/be72/ssid", methods=["POST"])\ndef api_router_wireless_be72_ssid():\n    """修改 BE72 的一个 SSID：改名 / 密码 / 隐藏 / 开关，备份+回读校验+回滚。"""\n    if not check_app_token():\n        return jsonify({"ok": False, "error": "unauthorized"}), 401\n    payload = request.get_json(silent=True) or {}\n    try:\n        from router_be72_wireless import set_be72_ssid\n        action = str(payload.get("action") or "set").strip()\n        enable = None\n        if action == "disable":\n            enable = False\n        elif "enable" in payload:\n            enable = bool(payload.get("enable"))\n        data = set_be72_ssid(\n            payload.get("slot"),\n            ssid=(str(payload.get("ssid") or "").strip() if "ssid" in payload else None),\n            key=(payload.get("key") or None),\n            hidden=(bool(payload.get("hidden")) if "hidden" in payload else None),\n            enable=enable,\n        )\n        return jsonify({"ok": True, "data": data})\n    except Exception as exc:\n        return jsonify({"ok": False, "error": "be72_wifi_write_failed", "message": str(exc)}), 502\n\n\n@app.route("/api/router/wireless/uci/ssid", methods=["POST"])\n',
        "BE72_WIRELESS_API",
    ),
    (
        "/app/hub.py",
        '@app.route("/api/router/wireless/uci/ssid", methods=["POST"])\n',
        '@app.route("/api/router/policy_route", methods=["GET"])\ndef api_router_policy_route():\n    """龙勃 BE68 双 WAN 出口线路与终端绑定规则（策略路由只读）。"""\n    if not check_read_token():\n        return jsonify({"ok": False, "error": "unauthorized"}), 401\n    try:\n        from router_policy_route import policy_routes\n        return jsonify({"ok": True, "data": policy_routes()})\n    except Exception as exc:\n        return jsonify({"ok": False, "error": "policy_route_read_failed", "message": str(exc)}), 502\n\n\n@app.route("/api/router/policy_route/set", methods=["POST"])\ndef api_router_policy_route_set():\n    """把一台终端绑定到指定 WAN 出口（auto=删除绑定回负载策略），备份+校验+回滚。"""\n    if not check_app_token():\n        return jsonify({"ok": False, "error": "unauthorized"}), 401\n    payload = request.get_json(silent=True) or {}\n    try:\n        from router_policy_route import set_device_wan\n        data = set_device_wan(str(payload.get("ip") or "").strip(),\n                              str(payload.get("intf") or "").strip().lower())\n        return jsonify({"ok": True, "data": data})\n    except ValueError as exc:\n        return jsonify({"ok": False, "error": "invalid_params", "message": str(exc)}), 400\n    except Exception as exc:\n        return jsonify({"ok": False, "error": "policy_route_write_failed", "message": str(exc)}), 502\n\n\n@app.route("/api/router/wireless/uci/ssid", methods=["POST"])\n',
        "POLICY_ROUTE_API",
    ),
]


def _patch(path: str, old: str, new: str, marker: str) -> None:
    p = pathlib.Path(path)
    if not p.exists():
        print("WARN missing:", path)
        return
    try:
        text = p.read_text(encoding="utf-8")
        if marker in text:
            print("SKIP already patched:", path, "|", marker)
            return
        count = text.count(old)
        if count != 1:
            print("WARN anchor count=%d (expected 1), skip: %s" % (count, path))
            return
        backup = pathlib.Path(path + ".labprobe.bak")
        if not backup.exists():
            shutil.copy2(path, backup)
        patched = new if marker in new else (
            "# PATCH_MARKER:" + marker + "\n" + new)
        p.write_text(text.replace(old, patched, 1), encoding="utf-8")
        print("PATCHED:", path, "|", marker)
    except Exception as exc:  # 绝不阻断启动
        print("WARN patch failed:", path, repr(exc))


def _patch_token_alias() -> None:
    p = pathlib.Path("/app/hub.py")
    if not p.exists():
        print("WARN missing: /app/hub.py")
        return
    try:
        text = p.read_text(encoding="utf-8")
        if "APP_TOKEN_PREVIOUS" in text:
            print("SKIP already patched: /app/hub.py token alias")
            return
        anchor = "    provided = _auth_tokens_from_request()\n"
        if text.count(anchor) != 1:
            print("WARN _authorized anchor count=%d, skip alias" % text.count(anchor))
            return
        start = text.find("def _authorized(")
        if start < 0:
            print("WARN def _authorized not found, skip alias")
            return
        # 只在 _authorized 函数体内替换，避免误伤其它 allowed 用法
        nxt = text.find("\ndef ", start + 10)
        end = len(text) if nxt < 0 else nxt
        body = text[start:end]
        body_new, n = re.subn(r"for token in allowed\b", "for token in effective", body, count=1)
        if n != 1:
            print("WARN token loop not found in _authorized, skip alias")
            return
        body_new = body_new.replace(anchor, anchor + ALIAS_BLOCK, 1)
        merged = text[:start] + body_new + text[end:]
        backup = pathlib.Path("/app/hub.py.labprobe.bak")
        if not backup.exists():
            shutil.copy2(p, backup)
        p.write_text(merged, encoding="utf-8")
        print("PATCHED: /app/hub.py token alias")
    except Exception as exc:
        print("WARN alias patch failed:", repr(exc))


def main() -> None:
    print("[labprobe-startup-patch] begin")
    _reset_flag = pathlib.Path("/patches/.reset_hubpy")
    if _reset_flag.exists():
        _bak = pathlib.Path("/app/hub.py.labprobe.bak")
        if _bak.exists():
            shutil.copy2(_bak, "/app/hub.py")
            _reset_flag.unlink()
            print("HUBPY RESET from pristine backup")
    for path, old, new, marker in EDITS:
        _patch(path, old, new, marker)
    _patch_token_alias()
    # MACC 模块：从 patches 复制到 /app 供 hub.py 导入
    try:
        for _mod in ("router_macc.py", "router_uci_wireless.py", "router_uci_wifi_write.py",
                 "router_be72_wireless.py", "router_policy_route.py"):
            _src = pathlib.Path("/patches/" + _mod)
            if _src.exists():
                shutil.copy2(_src, "/app/" + _mod)
                print("MACC_MODULE_DEPLOY ok:" + _mod)
            else:
                print("WARN module source missing:" + _mod)
    except Exception as _exc:
        print("WARN MACC module deploy:", repr(_exc))
    # 端口流量采集守护进程：读路由器 /proc/net/dev 的 WAN/WAN1 计数
    try:
        import subprocess as _sp
        _sp.run(["pip", "install", "--quiet", "paramiko==3.4.0"],
                capture_output=True, timeout=120)
        # 采集脚本以 patches 为唯一来源，容器重建后重新部署，避免脚本丢失
        _dsrc = pathlib.Path("/patches/collect_port_flow_daemon.py")
        if _dsrc.exists():
            shutil.copy2(_dsrc, "/app/data/collect_port_flow_daemon.py")
            print("PORTFLOW_DAEMON script deployed")
        # 结束旧实例，避免两个采集进程竞争写同一个文件导致速率忽大忽小
        _sp.run(["python3", "-c",
                 "import os,glob\n"
                 "for _p in glob.glob('/proc/[0-9]*/cmdline'):\n"
                 "    try:\n"
                 "        _c=open(_p,'rb').read()\n"
                 "        if b'collect_port_flow_daemon' in _c:\n"
                 "            os.kill(int(_p.split('/')[2]),9)\n"
                 "    except Exception: pass"],
                timeout=20)
        _sp.Popen(["python3", "/app/data/collect_port_flow_daemon.py"],
                  stdout=_sp.DEVNULL, stderr=_sp.DEVNULL)
        print("PORTFLOW_DAEMON started")
    except Exception as _exc:
        print("WARN portflow daemon:", repr(_exc))
    print("[labprobe-startup-patch] done")
    # 永远返回 0：补丁失败不能拖垮 Hub
    raise SystemExit(0)


if __name__ == "__main__":
    main()
