"""系统工具路由（官方 eWeb 同源接口，字段全部来自固件真实返回）。

- POST /api/router/system/reboot           立即重启（POST /api/system method=reboot，与 eWeb 重启按钮同一入口）
- GET  /api/router/system/led              LED 状态（ac_config get -m devLed）
- POST  /api/router/system/led             LED 开关（ac_config set -m devLed，led_all on/off，restore 为固件默认）
- GET  /api/router/system/schedule-reboot  定时重启（ac_config get -m timeReboot，tmngt 时间组 type=reboot）
- POST /api/router/system/schedule-reboot  定时重启设置（星期 + 时间，写入后回读校验）
- GET  /api/router/system/wifi-timer       Wi-Fi 定时开关（dev_config get -m wireless 的 ssidList.tmMode/tmValue）
- POST /api/router/system/wifi-timer       Wi-Fi 定时开关设置（tmngt 时间组 add/update + dev_config set -m wireless）

不伪造、不估算：固件返回什么就显示什么，读不到如实报错。
写入安全性：wireless 整包 set 前先备份到 /tmp/wireless_backup.json，回读不一致自动恢复。
已实测（BE68）：tmngt add/update 用 {"list":[entry]} 包装；wireless 必须用 devConfig.set
（acConfig.set 会被固件静默忽略，返回 code 0 但不生效）。
"""
from __future__ import annotations

import json
import threading
import time

from flask import jsonify, request

from router_core.driver.reyee_rpc import ReyeeRpcClient
from router_core.driver.reyee_session import ReyeeSessionManager

DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
DAY_LABELS = {"mon": "周一", "tue": "周二", "wed": "周三", "thu": "周四",
              "fri": "周五", "sat": "周六", "sun": "周日"}
_LOCK = threading.Lock()
_CLIENT = None


def _client():
    """复用 beta_upgrade_routes 的路由器目标配置（同一套加密凭据）。"""
    global _CLIENT
    with _LOCK:
        if _CLIENT is None:
            from beta_upgrade_routes import _router_target
            host, password, username = _router_target()
            _CLIENT = ReyeeRpcClient(
                session_mgr=ReyeeSessionManager(host=host, password=password,
                                                username=username, timeout=8.0)
            )
        return _CLIENT


def _unauthorized():
    return jsonify({"ok": False, "error": "unauthorized"}), 401


def _router_error(exc):
    return jsonify({"ok": False, "error": "router_error", "message": str(exc)}), 502


def _next_minute(hhmm: str) -> str:
    try:
        hour, minute = hhmm.split(":")
        total = (int(hour) * 60 + int(minute) + 1) % (24 * 60)
        return "%02d:%02d" % (total // 60, total % 60)
    except (ValueError, IndexError):
        return hhmm


def install_system_tools(hub):
    # ---------- LED ----------
    @hub.app.get("/api/router/system/led")
    def api_led_get():
        if not hub.check_app_token():
            return _unauthorized()
        try:
            data = _client().rpc("acConfig.get", "devLed")
        except Exception as exc:
            return _router_error(exc)
        if not isinstance(data, dict) or not data:
            return jsonify({"ok": False, "error": "not_supported",
                            "message": "固件未返回 LED 配置"}), 502
        led = str(data.get("led_all") or "").strip().lower()
        return jsonify({"ok": True, "data": {
            "ledAll": led,            # on / off / restore（固件原始值）
            "enabled": led != "off",  # restore 为固件默认，视为开启
        }})

    @hub.app.post("/api/router/system/led")
    def api_led_set():
        if not hub.check_app_token():
            return _unauthorized()
        payload = request.get_json(silent=True) or {}
        value = "on" if bool(payload.get("enabled", True)) else "off"
        try:
            current = _client().rpc("acConfig.get", "devLed")
            if not isinstance(current, dict) or not current:
                return jsonify({"ok": False, "error": "not_supported",
                                "message": "固件未返回 LED 配置"}), 502
            write = dict(current)
            write["led_all"] = value
            write["list"] = []
            _client().rpc("acConfig.set", "devLed", write)
            after = _client().rpc("acConfig.get", "devLed")
        except Exception as exc:
            return _router_error(exc)
        if str(after.get("led_all") or "").strip().lower() != value:
            return jsonify({"ok": False, "error": "verify_failed",
                            "message": "写入后回读不一致"}), 502
        return jsonify({"ok": True, "data": {"ledAll": value, "enabled": value != "off"}})

    # ---------- 定时重启 ----------
    @hub.app.get("/api/router/system/schedule-reboot")
    def api_sched_get():
        if not hub.check_app_token():
            return _unauthorized()
        try:
            data = _client().rpc("acConfig.get", "timeReboot")
        except Exception as exc:
            return _router_error(exc)
        if not isinstance(data, dict) or not data:
            return jsonify({"ok": False, "error": "not_supported",
                            "message": "固件未返回定时重启配置"}), 502
        time_map = data.get("time") if isinstance(data.get("time"), dict) else {}
        days = [d for d in DAYS if time_map.get(d)]
        first = time_map.get(days[0]) if days else None
        time_str = ""
        if isinstance(first, list) and first and isinstance(first[0], (list, tuple)):
            time_str = str(first[0][0] or "")
        return jsonify({"ok": True, "data": {
            "enabled": str(data.get("enable") or "0") == "1",
            "days": days,
            "time": time_str,
            "type": str(data.get("type") or ""),
            "tmngtName": str(data.get("tmngtName") or ""),
        }})

    @hub.app.post("/api/router/system/schedule-reboot")
    def api_sched_set():
        if not hub.check_app_token():
            return _unauthorized()
        payload = request.get_json(silent=True) or {}
        enabled = bool(payload.get("enabled", False))
        days = [d for d in DAYS if d in (payload.get("days") or [])]
        time_str = str(payload.get("time") or "").strip()
        if enabled:
            if not days:
                return jsonify({"ok": False, "error": "invalid_days",
                                "message": "开启定时重启时至少选择一个星期"}), 400
            if ":" not in time_str:
                return jsonify({"ok": False, "error": "invalid_time",
                                "message": "时间格式应为 HH:MM"}), 400
        try:
            current = _client().rpc("acConfig.get", "timeReboot")
            if not isinstance(current, dict) or not current:
                return jsonify({"ok": False, "error": "not_supported",
                                "message": "固件未返回定时重启配置"}), 502
            write = dict(current)
            write["enable"] = "1" if enabled else "0"
            if enabled:
                end = _next_minute(time_str)
                write["time"] = {d: [[time_str, end]] for d in days}
                write["type"] = "reboot"
            _client().rpc("acConfig.set", "timeReboot", write)
            after = _client().rpc("acConfig.get", "timeReboot")
        except Exception as exc:
            return _router_error(exc)
        if str(after.get("enable") or "0") != ("1" if enabled else "0"):
            return jsonify({"ok": False, "error": "verify_failed",
                            "message": "写入后回读不一致"}), 502
        after_map = after.get("time") if isinstance(after.get("time"), dict) else {}
        after_days = [d for d in DAYS if after_map.get(d)]
        return jsonify({"ok": True, "data": {
            "enabled": str(after.get("enable") or "0") == "1",
            "days": after_days,
            "time": time_str,
        }})

    # ---------- 立即重启 ----------
    @hub.app.post("/api/router/system/reboot")
    def api_reboot():
        if not hub.check_app_token():
            return _unauthorized()
        from beta_upgrade_routes import _system_call
        try:
            _system_call("reboot", None, timeout=(8, 15))
        except Exception as exc:
            return jsonify({"ok": False, "error": "reboot_failed",
                            "message": str(exc)}), 502
        return jsonify({"ok": True, "data": {
            "state": "rebooting",
            "message": "重启指令已下发，设备将在数秒后重启，期间会短暂断网",
        }})

    # ---------- Wi-Fi 定时开关 ----------
    # 固件结构（已逆向 eWeb 确认）：
    #   wireless.ssidList[i].tmMode: "all"=所有时段 / "def"=按时间组
    #   wireless.ssidList[i].tmValue: {tmngtName: 时间组名, slot: ""（旧固件行内编码，新固件恒为空）}
    #   tmngt.list[]: {tmngtName, type: system/auto, time: {mon: [["08:00","23:00"]], ...}, user}
    # 写法（全部实测验证）：时间组 acConfig.add/update -m tmngt {"list":[entry]}；
    #   wireless 整包 devConfig.set -m wireless（只改目标 SSID 两个字段，其余原样）。

    _SYSTEM_GROUP_NAMES = ("所有时段", "工作日", "周末", "empty")

    def _ssid_index(conf, wlan_id):
        for idx, item in enumerate(conf.get("ssidList") or []):
            if str(item.get("wlanId")) == str(wlan_id):
                return idx
        return -1

    def _parse_group_time(time_map):
        days = [d for d in DAYS if isinstance(time_map, dict) and time_map.get(d)]
        start, end = "", ""
        if days:
            first = time_map.get(days[0])
            if isinstance(first, list) and first and isinstance(first[0], (list, tuple)):
                start, end = str(first[0][0] or ""), str(first[0][1] or "")
        return days, start, end

    def _backup_wireless(conf):
        try:
            with open("/tmp/wireless_backup.json", "w", encoding="utf-8") as fh:
                json.dump(conf, fh, ensure_ascii=False)
        except OSError:
            pass

    def _restore_wireless_backup(cli):
        try:
            with open("/tmp/wireless_backup.json", "r", encoding="utf-8") as fh:
                backup = json.load(fh)
            payload = {k: v for k, v in backup.items() if k not in ("configId", "configTime", "currentTime")}
            cli.rpc("devConfig.set", "wireless", payload)
        except Exception:
            pass

    @hub.app.get("/api/router/system/wifi-timer")
    def api_wifi_timer_get():
        if not hub.check_app_token():
            return _unauthorized()
        cli = _client()
        try:
            conf = cli.rpc("devConfig.get", "wireless")
            groups = cli.rpc("acConfig.get", "tmngt") or {}
        except Exception as exc:
            return _router_error(exc)
        ssid_list = conf.get("ssidList") if isinstance(conf, dict) else None
        if not isinstance(ssid_list, list) or not ssid_list:
            return jsonify({"ok": False, "error": "not_supported",
                            "message": "固件未返回无线配置"}), 502
        group_map = {}
        for entry in (groups.get("list") or []):
            if isinstance(entry, dict) and entry.get("tmngtName"):
                group_map[str(entry["tmngtName"])] = entry
        items = []
        for ssid in ssid_list:
            if not isinstance(ssid, dict):
                continue
            tm_value = ssid.get("tmValue") if isinstance(ssid.get("tmValue"), dict) else {}
            group_name = str(tm_value.get("tmngtName") or "")
            tm_mode = str(ssid.get("tmMode") or "all")
            entry = group_map.get(group_name)
            days, start, end = _parse_group_time((entry or {}).get("time") or {})
            items.append({
                "wlanId": str(ssid.get("wlanId") or ""),
                "ssidName": str(ssid.get("ssidName") or ""),
                "guest": str(ssid.get("guest") or "false") == "true",
                "enabled": tm_mode == "def" and bool(group_name) and group_name not in _SYSTEM_GROUP_NAMES,
                "groupName": group_name,
                "days": days,
                "start": start,
                "end": end,
            })
        return jsonify({"ok": True, "data": {"ssids": items}})

    @hub.app.post("/api/router/system/wifi-timer")
    def api_wifi_timer_set():
        if not hub.check_app_token():
            return _unauthorized()
        payload = request.get_json(silent=True) or {}
        wlan_id = str(payload.get("wlanId") or "")
        enabled = bool(payload.get("enabled", False))
        days = [d for d in DAYS if d in (payload.get("days") or [])]
        start = str(payload.get("start") or "").strip()
        end = str(payload.get("end") or "").strip()
        if enabled:
            if not wlan_id:
                return jsonify({"ok": False, "error": "invalid_ssid",
                                "message": "缺少 wlanId"}), 400
            if not days:
                return jsonify({"ok": False, "error": "invalid_days",
                                "message": "开启定时开关时至少选择一个星期"}), 400
            for t in (start, end):
                if ":" not in t or len(t.split(":")) != 2:
                    return jsonify({"ok": False, "error": "invalid_time",
                                    "message": "时间格式应为 HH:MM"}), 400
        cli = _client()
        try:
            conf = cli.rpc("devConfig.get", "wireless")
            if not isinstance(conf, dict) or not (conf.get("ssidList") or []):
                return jsonify({"ok": False, "error": "not_supported",
                                "message": "固件未返回无线配置"}), 502
            idx = _ssid_index(conf, wlan_id)
            if idx < 0:
                return jsonify({"ok": False, "error": "invalid_ssid",
                                "message": "SSID 不存在"}), 404
            ssid = conf["ssidList"][idx]
            _backup_wireless(conf)

            if enabled:
                # 复用 SSID 已引用的自定义时间组；否则建/用 app_timer_<wlanId>
                tm_value = ssid.get("tmValue") if isinstance(ssid.get("tmValue"), dict) else {}
                group_name = str(tm_value.get("tmngtName") or "")
                if (not group_name or group_name in _SYSTEM_GROUP_NAMES
                        or group_name == "sys_reboot"):
                    group_name = "app_timer_%s" % wlan_id
                window = {d: [[start, end]] for d in days}
                existing = cli.rpc("acConfig.get", "tmngt") or {}
                names = [x.get("tmngtName") for x in (existing.get("list") or [])]
                entry = {"type": "auto", "tmngtName": group_name,
                         "time": window, "user": "1"}
                if group_name in names:
                    cli.rpc("acConfig.update", "tmngt", {"list": [entry]})
                else:
                    cli.rpc("acConfig.add", "tmngt", {"list": [entry]})
                ssid["tmMode"] = "def"
                ssid["tmValue"] = {"tmngtName": group_name, "slot": ""}
            else:
                ssid["tmMode"] = "all"
                ssid["tmValue"] = {"tmngtName": "所有时段", "slot": ""}

            write = {k: v for k, v in conf.items() if k not in ("configId", "configTime", "currentTime")}
            cli.rpc("devConfig.set", "wireless", write)
            after = cli.rpc("devConfig.get", "wireless")
            if not isinstance(after, dict) or not (after.get("ssidList") or []):
                _restore_wireless_backup(cli)
                return jsonify({"ok": False, "error": "verify_failed",
                                "message": "写入后无法回读，已自动恢复原配置"}), 502
            after_ssid = after["ssidList"][idx] if idx < len(after["ssidList"]) else {}
            after_mode = str(after_ssid.get("tmMode") or "")
            after_value = after_ssid.get("tmValue") if isinstance(after_ssid.get("tmValue"), dict) else {}
            if enabled:
                verified = after_mode == "def" and after_value.get("tmngtName") == ssid["tmValue"]["tmngtName"]
            else:
                verified = after_mode == "all"
            if not verified:
                _restore_wireless_backup(cli)
                return jsonify({"ok": False, "error": "verify_failed",
                                "message": "写入后回读不一致，已自动恢复原配置"}), 502
        except Exception as exc:
            _restore_wireless_backup(cli)
            return _router_error(exc)
        return jsonify({"ok": True, "data": {
            "wlanId": wlan_id,
            "enabled": enabled,
            "groupName": ssid.get("tmValue", {}).get("tmngtName") if enabled else "所有时段",
            "days": days,
            "start": start,
            "end": end,
        }})

    print("[system-tools] reboot / led / schedule-reboot / wifi-timer routes installed")
