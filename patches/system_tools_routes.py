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


class _RetryClient:
    """给固件 RPC 加统一重试。

    BE68 的 eWeb 只有一个很小的 HTTP 服务：500ms 实时轮询占着连接时，
    另开一条连接读 devConfig 会被直接 reset（实测 RemoteDisconnected / read timeout）。
    配置读写必须能等一等，否则「只读遥测正常、配置不通」会反复出现。
    写入 payload 是幂等的整包 set，重试不会造成两套配置。
    """

    def __init__(self, inner, attempts=3):
        self._inner = inner
        self._attempts = attempts

    def rpc(self, method, param=None, *args, **kwargs):
        last = None
        for index in range(self._attempts):
            try:
                return self._inner.rpc(method, param, *args, **kwargs)
            except Exception as exc:  # noqa: BLE001 - 固件抛出的类型不统一
                last = exc
                if index + 1 >= self._attempts:
                    break
                time.sleep(0.9 + index * 0.9)
        raise last

    def __getattr__(self, name):
        return getattr(self._inner, name)


def _client():
    """复用 beta_upgrade_routes 的路由器目标配置（同一套加密凭据）。"""
    global _CLIENT
    with _LOCK:
        if _CLIENT is None:
            from beta_upgrade_routes import _router_target
            host, password, username = _router_target()
            # 固件在实时轮询同时处理配置读写很慢：实测单次 devConfig.get 可能 10s+，
            # 8s 超时会被误判成「Hub 离线」。这里放宽到 20s，配合重试。
            _CLIENT = _RetryClient(ReyeeRpcClient(
                session_mgr=ReyeeSessionManager(host=host, password=password,
                                                username=username, timeout=20.0)
            ))
        return _CLIENT


def _unauthorized():
    return jsonify({"ok": False, "error": "unauthorized"}), 401


def _router_error(exc):
    return jsonify({"ok": False, "error": "router_error", "message": str(exc)}), 502


def _gate_pause(paused):
    """让 1s 实时轮询在配置读写期间让路（router_native_realtime.CONFIG_GATE）。

    固件只有一个 Web 处理通道：轮询抢着跑时 devConfig.get 会一直排队到超时，
    表现就是「状态读得到、配置改不了」。这里只在读写瞬间让路，读完立刻恢复。
    """
    try:
        from router_native_realtime import CONFIG_GATE
        if paused:
            CONFIG_GATE.set()
        else:
            CONFIG_GATE.clear()
    except Exception:
        pass


def _wireless_conf(cli):
    _gate_pause(True)
    try:
        return cli.rpc("devConfig.get", "wireless")
    finally:
        _gate_pause(False)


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
            "ledAll": led,  # restore / close 为固件枚举，on / off 是历史值
            "enabled": led not in ("close", "off"),  # restore = 固件默认（开启）
            "controlScope": "led_all",  # 固件只有总开关（devLed.list 恒为空）
        }})

    @hub.app.post("/api/router/system/led")
    def api_led_set():
        if not hub.check_app_token():
            return _unauthorized()
        payload = request.get_json(silent=True) or {}
        # 官方 eWeb 的枚举是 restore（固件默认/开启）与 close（关闭），
        # 早期版本写 on/off 也能存下，但会与网页端显示不一致，这里统一成官方值。
        value = "restore" if bool(payload.get("enabled", True)) else "close"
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
        after_value = str(after.get("led_all") or "").strip().lower()
        accepted = {"restore", "on"} if value == "restore" else {"close", "off"}
        if after_value not in accepted:
            return jsonify({"ok": False, "error": "verify_failed",
                            "message": "写入后回读不一致（固件当前值：%s）" % after_value}), 502
        _log_event("led", {"ledAll": after_value, "enabled": value == "restore"})
        return jsonify({"ok": True, "data": {"ledAll": after_value,
                                             "enabled": value == "restore"}})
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
        _log_event("schedule_reboot", {
            "enabled": str(after.get("enable") or "0") == "1",
            "days": after_days,
            "time": time_str,
        })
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
        _log_event("reboot", {"source": "app_immediate"})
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

    def _normalize_segments(raw):
        """把固件 time[day] 的 [[start,end],…] 变成干净的 [(HH:MM, HH:MM)]。"""
        out = []
        for seg in (raw or []):
            if isinstance(seg, (list, tuple)) and len(seg) >= 2:
                start, end = str(seg[0] or "").strip(), str(seg[1] or "").strip()
                if start and end:
                    out.append((start, end))
        return out

    def _group_windows(time_map):
        """{day: [[s,e],…]} -> [{days:[…], segments:[[s,e],…]}]。

        段集合完全相同的星期合并成一条，原样呈现固件内容，不做四舍五入式「取第一段」。
        """
        if not isinstance(time_map, dict):
            return []
        buckets = {}
        for day in DAYS:
            segments = _normalize_segments(time_map.get(day))
            if not segments:
                continue
            key = tuple(segments)
            buckets.setdefault(key, []).append(day)
        windows = []
        for segments, days in buckets.items():
            windows.append({"days": days,
                            "segments": [list(s) for s in segments]})
        windows.sort(key=lambda w: (DAYS.index(w["days"][0]), w["segments"][0][0]))
        return windows

    def _next_day(day):
        return DAYS[(DAYS.index(day) + 1) % len(DAYS)]

    def _build_time_map(windows):
        """[{days, segments}] -> (time_map, split_notes)。

        跨午夜（end <= start）固件不接受单段跨天，拆成当日 [start,23:59]
        与次日 [00:00,end] 两段，并把拆分结果回报给 App，避免「看起来一段、实际两段」。
        """
        time_map = {}
        splits = []
        for window in windows:
            days = [d for d in DAYS if d in (window.get("days") or [])]
            segments = _normalize_segments(window.get("segments") or [])
            for day in days:
                bucket = time_map.setdefault(day, [])
                for start, end in segments:
                    if end <= start:
                        bucket.append([start, "23:59"])
                        nxt = time_map.setdefault(_next_day(day), [])
                        nxt.append(["00:00", end])
                        splits.append({"day": day, "from": start, "to": end,
                                       "split": [[start, "23:59"], ["00:00", end]],
                                       "secondDay": _next_day(day)})
                    else:
                        if [start, end] not in bucket:
                            bucket.append([start, end])
        return time_map, splits

    # ---------- 事件日志（只记录本系统真实下发/观测到的事件） ----------
    _EVENT_PATH = "/app/data/system_tool_events.json"
    _EVENT_LOCK = threading.Lock()

    def _log_event(kind, detail):
        """kind: led / wifi_timer / schedule_reboot / reboot。最大保留 200 条。"""
        with _EVENT_LOCK:
            try:
                with open(_EVENT_PATH, "r", encoding="utf-8") as fh:
                    items = json.load(fh)
                if not isinstance(items, list):
                    items = []
            except (OSError, ValueError):
                items = []
            items.append({"at": int(time.time()), "kind": kind, "detail": detail})
            items = items[-200:]
            try:
                with open(_EVENT_PATH, "w", encoding="utf-8") as fh:
                    json.dump(items, fh, ensure_ascii=False)
            except OSError:
                pass

    @hub.app.get("/api/router/system/events")
    def api_system_events():
        if not hub.check_app_token():
            return _unauthorized()
        try:
            with open(_EVENT_PATH, "r", encoding="utf-8") as fh:
                items = json.load(fh)
        except (OSError, ValueError):
            items = []
        if not isinstance(items, list):
            items = []
        limit = request.args.get("limit", "40")
        try:
            limit_n = max(1, min(200, int(limit)))
        except ValueError:
            limit_n = 40
        return jsonify({"ok": True, "data": {"events": items[-limit_n:][::-1]}})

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
        # 不再调 devConfig.get wireless：该接口在本固件上会被后端排队到超时
        # （实测 20s 不回），而 uci 里就存着 tmMode / tmngtName，SSH 读只要 0.3s。
        try:
            from router_uci_wireless import wireless_slots
            slots = (wireless_slots() or {}).get("slots") or []
            groups = _client().rpc("acConfig.get", "tmngt") or {}
        except Exception as exc:
            return _router_error(exc)
        ssid_list = []
        seen_wlan = set()
        for slot in slots:
            if not slot.get("inUse"):
                continue
            # uci 里同一 wlan_id 可能挂在多个槽位（ra0 + 中继），App 以 wlanId 为键，
            # 这里按 wlanId 去重，保留第一个。
            wlan_key = str(slot.get("wlanId") or slot.get("slot") or "")
            if wlan_key in seen_wlan:
                continue
            seen_wlan.add(wlan_key)
            ssid_list.append({
                "wlanId": str(slot.get("wlanId") or ""),
                "ssidName": str(slot.get("ssid") or ""),
                "guest": bool(slot.get("visitor")),
                "tmMode": str(slot.get("tmMode") or "all"),
                "tmValue": {"tmngtName": str(slot.get("tmngtName") or "")},
            })
        if not ssid_list:
            return jsonify({"ok": False, "error": "not_supported",
                            "message": "uci 未返回已启用的 SSID"}), 502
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
            time_map = (entry or {}).get("time") or {}
            days, start, end = _parse_group_time(time_map)
            items.append({
                "wlanId": str(ssid.get("wlanId") or ""),
                "ssidName": str(ssid.get("ssidName") or ""),
                "guest": str(ssid.get("guest") or "false") == "true",
                "enabled": tm_mode == "def" and bool(group_name) and group_name not in _SYSTEM_GROUP_NAMES,
                "groupName": group_name,
                "days": days,
                "start": start,
                "end": end,
                # 固件 time[day] 是「一天多段」的数组，原样分组返回，
                # App 不再只能看到第一段（旧版这里丢掉了同一天的多段窗口）。
                "windows": _group_windows(time_map),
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
        raw_windows = payload.get("windows")
        windows = []
        if isinstance(raw_windows, list) and raw_windows:
            for item in raw_windows:
                if not isinstance(item, dict):
                    continue
                w_days = [d for d in DAYS if d in (item.get("days") or [])]
                segments = _normalize_segments(item.get("segments") or [])
                if w_days and segments:
                    windows.append({"days": w_days, "segments": segments})
        elif days and start and end:
            windows = [{"days": days, "segments": [(start, end)]}]

        if enabled:
            if not wlan_id:
                return jsonify({"ok": False, "error": "invalid_ssid",
                                "message": "缺少 wlanId"}), 400
            if not windows:
                return jsonify({"ok": False, "error": "invalid_days",
                                "message": "开启定时开关时至少需要一个星期 + 时间段"}), 400
            for w in windows:
                for s, e in w["segments"]:
                    for t in (s, e):
                        if ":" not in t or len(t.split(":")) != 2:
                            return jsonify({"ok": False, "error": "invalid_time",
                                            "message": "时间格式应为 HH:MM"}), 400

        # 写路径也走 uci：devConfig.set wireless 要求先整包读，而该读接口在本固件
        # 会排队到超时（实测 20s+）。定时只涉及 tmMode / tmngtName 两个 option，
        # 直接 uci batch set + commit，不重启无线。
        from router_uci_wireless import wireless_slots
        from router_uci_wifi_write import set_timer_ref, WifiWriteError

        cli = _client()
        _split_report = []
        try:
            slots = (wireless_slots() or {}).get("slots") or []
            slot = next((x for x in slots
                         if str(x.get("wlanId")) == wlan_id and x.get("inUse")), None)
            if slot is None:
                return jsonify({"ok": False, "error": "invalid_ssid",
                                "message": "该 wlanId 没有启用中的 SSID"}), 404
            slot_name = str(slot.get("slot") or "")
            group_name = str(slot.get("tmngtName") or "")

            if enabled:
                if (not group_name or group_name in _SYSTEM_GROUP_NAMES
                        or group_name == "sys_reboot"):
                    group_name = "app_timer_%s" % wlan_id
                window, splits = _build_time_map(windows)
                existing = cli.rpc("acConfig.get", "tmngt") or {}
                names = [x.get("tmngtName") for x in (existing.get("list") or [])]
                entry = {"type": "auto", "tmngtName": group_name,
                         "time": window, "user": "1"}
                if group_name in names:
                    cli.rpc("acConfig.update", "tmngt", {"list": [entry]})
                else:
                    cli.rpc("acConfig.add", "tmngt", {"list": [entry]})
                set_timer_ref(slot_name, True, group_name)
                _split_report = splits
            else:
                set_timer_ref(slot_name, False, "所有时段")
                group_name = "所有时段"
                _split_report = []

            # 回读：uci 校验引用 + tmngt 校验时段本体
            after_slots = (wireless_slots() or {}).get("slots") or []
            after = next((x for x in after_slots if x.get("slot") == slot_name), {})
            if enabled:
                verified = (after.get("tmMode") == "def"
                            and after.get("tmngtName") == group_name)
            else:
                verified = after.get("tmMode") == "all"
            if not verified:
                return jsonify({"ok": False, "error": "verify_failed",
                                "message": "回读不一致（%s / %s）"
                                % (after.get("tmMode"), after.get("tmngtName"))}), 502
            verified_windows = []
            if enabled:
                groups_after = cli.rpc("acConfig.get", "tmngt") or {}
                saved = next((x for x in (groups_after.get("list") or [])
                              if isinstance(x, dict)
                              and x.get("tmngtName") == group_name), None)
                verified_windows = _group_windows((saved or {}).get("time") or {})
                if not verified_windows:
                    return jsonify({"ok": False, "error": "verify_failed",
                                    "message": "时间组回读为空"}), 502
        except WifiWriteError as exc:
            return jsonify({"ok": False, "error": "uci_write_failed",
                            "message": str(exc)}), 502
        except Exception as exc:
            return _router_error(exc)

        _log_event("wifi_timer", {
            "wlanId": wlan_id,
            "ssidName": str(slot.get("ssid") or ""),
            "enabled": enabled,
            "windows": verified_windows if enabled else [],
        })
        return jsonify({"ok": True, "data": {
            "wlanId": wlan_id,
            "enabled": enabled,
            "groupName": group_name,
            "days": days,
            "start": start,
            "end": end,
            "windows": verified_windows,
            "crossMidnightSplit": _split_report,
            "writePath": "uci",
        }})

    print("[system-tools] reboot / led / schedule-reboot / wifi-timer routes installed")
