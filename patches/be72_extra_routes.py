"""BE72 补充路由：把仓库通用版 apply.py 注入的 Wi-Fi uci / 策略路由接口，
以独立模块形式注册到 be72（其专用 apply.py 不含这段注入）。

只新增独立路由，不覆盖 realtime / port-flow / dashboard，单 WAN 不受影响。
幂等：install_be72_extra_routes 只执行一次。
"""
from __future__ import annotations

import sys
from typing import Any

from flask import jsonify, request

_INSTALLED = False


def install_be72_extra_routes(hub: Any) -> None:
    global _INSTALLED
    if _INSTALLED:
        return
    _INSTALLED = True

    app = hub.app
    CONFIG_DIR = hub.CONFIG_DIR
    check_read_token = hub.check_read_token
    check_app_token = hub.check_app_token

    # _wifi_rpc_client 由 be72 专用 apply.py 的 WIFI_API_PATCH 注入到 hub 模块
    _hub_module = sys.modules.get("hub")
    _wifi_rpc_client = getattr(_hub_module, "_wifi_rpc_client", None) if _hub_module else None

    @app.get("/api/router/wireless/uci")
    def api_router_wireless_uci():
        """读取 uci 无线配置：全部 SSID 槽位与真实密码（只读）。"""
        if not check_read_token():
            return jsonify({"ok": False, "error": "unauthorized"}), 401
        try:
            from router_uci_wireless import wireless_slots
            return jsonify({"ok": True, "data": wireless_slots()})
        except Exception as exc:
            return jsonify({"ok": False, "error": "uci_read_failed", "message": str(exc)}), 502

    @app.post("/api/router/wireless/uci/ssid")
    def api_router_wireless_uci_ssid():
        """创建 / 修改 / 停用一个 SSID（带备份与自动回滚）。"""
        if not check_app_token():
            return jsonify({"ok": False, "error": "unauthorized"}), 401
        payload = request.get_json(silent=True) or {}
        try:
            from router_uci_wifi_write import set_ssid, disable_ssid
            slot = str(payload.get("slot") or "").strip()
            action = str(payload.get("action") or "set").strip()
            if action == "disable":
                data = disable_ssid(slot)
            else:
                data = set_ssid(
                    slot,
                    str(payload.get("ssid") or "").strip(),
                    payload.get("key"),
                    bool(payload.get("hidden")),
                    bool(payload.get("isolate")),
                    bool(payload.get("visitor")),
                )
            return jsonify({"ok": True, "data": data})
        except Exception as exc:
            code = getattr(exc, "code", 502)
            return jsonify({"ok": False, "error": "wifi_write_failed", "message": str(exc)}), code

    @app.post("/api/router/wireless/be72/ssid-ext")
    def api_router_wireless_be72_ssid_ext():
        """BE72 修改 SSID（含加密方式）：名称 / 密码 / 隐藏 / 开关 / encryptionMode。"""
        if not check_app_token():
            return jsonify({"ok": False, "error": "unauthorized"}), 401
        payload = request.get_json(silent=True) or {}
        try:
            from router_be72_wireless import set_be72_ssid
            action = str(payload.get("action") or "set").strip()
            enable = None
            if action == "disable":
                enable = False
            elif "enable" in payload:
                enable = bool(payload.get("enable"))
            enc = None
            if "encryptionMode" in payload:
                enc = str(payload.get("encryptionMode") or "").strip() or None
            data = set_be72_ssid(
                payload.get("slot"),
                ssid=(str(payload.get("ssid") or "").strip() if "ssid" in payload else None),
                key=(payload.get("key") or None),
                hidden=(bool(payload.get("hidden")) if "hidden" in payload else None),
                enable=enable,
                encryption_mode=enc,
            )
            return jsonify({"ok": True, "data": data})
        except Exception as exc:
            code = getattr(exc, "code", 502)
            return jsonify({"ok": False, "error": "be72_wifi_write_failed", "message": str(exc)}), code

    @app.get("/api/router/wireless/merged")
    def api_router_wireless_merged():
        """Wi-Fi 配置：固件本地数据 + 云端 IoT/游戏 SSID（只读合并）。"""
        if not check_read_token():
            return jsonify({"ok": False, "error": "unauthorized"}), 401
        try:
            if _wifi_rpc_client is None:
                return jsonify({"ok": False, "error": "router_unavailable"}), 503
            driver = _wifi_rpc_client()
            if driver is None:
                return jsonify({"ok": False, "error": "router_unavailable"}), 503
            raw = driver.rpc("devConfig.get", "wireless")
            if not isinstance(raw, dict):
                return jsonify({"ok": False, "error": "wireless_invalid"}), 502
            cloud = []
            try:
                from router_macc import MaccStore, MaccClient
                _st = MaccClient(MaccStore(CONFIG_DIR)).status()
                for _dev in (_st.get("devices") or []):
                    cloud.extend(_dev.get("ssidList") or [])
            except Exception:
                cloud = []
            existing = {str(x.get("ssid") or "") for x in (raw.get("ssidList") or []) if isinstance(x, dict)}
            for item in cloud:
                if isinstance(item, dict) and str(item.get("ssid") or "") not in existing:
                    item = dict(item)
                    item["readOnly"] = True
                    item["source"] = "cloud"
                    raw.setdefault("ssidList", []).append(item)
            return jsonify({"ok": True, "data": raw})
        except Exception as exc:
            return jsonify({"ok": False, "error": "merged_read_failed", "message": str(exc)}), 502

    @app.get("/api/router/policy_route")
    def api_router_policy_route():
        """出口线路与终端绑定规则（策略路由只读）。"""
        if not check_read_token():
            return jsonify({"ok": False, "error": "unauthorized"}), 401
        try:
            from router_policy_route import policy_routes
            return jsonify({"ok": True, "data": policy_routes()})
        except Exception as exc:
            return jsonify({"ok": False, "error": "policy_route_read_failed", "message": str(exc)}), 502

    @app.post("/api/router/policy_route/set")
    def api_router_policy_route_set():
        """把一台终端绑定到指定 WAN 出口（auto=删除绑定）。"""
        if not check_app_token():
            return jsonify({"ok": False, "error": "unauthorized"}), 401
        payload = request.get_json(silent=True) or {}
        try:
            from router_policy_route import set_device_wan
            data = set_device_wan(str(payload.get("ip") or "").strip(),
                                  str(payload.get("intf") or "").strip().lower())
            return jsonify({"ok": True, "data": data})
        except ValueError as exc:
            return jsonify({"ok": False, "error": "invalid_params", "message": str(exc)}), 400
        except Exception as exc:
            return jsonify({"ok": False, "error": "policy_route_write_failed", "message": str(exc)}), 502
