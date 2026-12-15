#!/usr/bin/env python3
"""内网穿透启动补丁：一次性注入全部 tunnel 路由（v1 + v2）。

幂等、失败只告警；不改动已有 apply.py 的补丁内容。
"""
import pathlib
import shutil

APP = pathlib.Path('/app')
HUB = APP / 'hub.py'
ANCHOR = '@app.route("/api/router/push", methods=["POST"])\n'

V1 = (
    '@app.route("/api/router/tunnel/records", methods=["GET"])\n'
    'def api_tunnel_records():\n'
    '    """云端保存的内网穿透应用与真实通道状态（不返回估算值）。"""\n'
    '    if not check_read_token():\n'
    '        return jsonify({"ok": False, "error": "unauthorized"}), 401\n'
    '    try:\n'
    '        import router_tunnel\n'
    '        return jsonify(router_tunnel.records())\n'
    '    except Exception as exc:\n'
    '        code = getattr(exc, "code", 502)\n'
    '        return jsonify({"ok": False, "error": "tunnel_read_failed", "message": str(exc)}), code\n'
    '\n\n'
    '@app.route("/api/router/tunnel/start", methods=["POST"])\n'
    'def api_tunnel_start():\n'
    '    if not check_app_token():\n'
    '        return jsonify({"ok": False, "error": "unauthorized"}), 401\n'
    '    payload = request.get_json(silent=True) or {}\n'
    '    try:\n'
    '        import router_tunnel\n'
    '        return jsonify(router_tunnel.start(payload.get("name"), payload.get("type"),\n'
    '                                            payload.get("ip"), payload.get("port")))\n'
    '    except Exception as exc:\n'
    '        code = getattr(exc, "code", 502)\n'
    '        return jsonify({"ok": False, "error": "tunnel_start_failed", "message": str(exc)}), code\n'
    '\n\n'
    '@app.route("/api/router/tunnel/stop", methods=["POST"])\n'
    'def api_tunnel_stop():\n'
    '    if not check_app_token():\n'
    '        return jsonify({"ok": False, "error": "unauthorized"}), 401\n'
    '    payload = request.get_json(silent=True) or {}\n'
    '    try:\n'
    '        import router_tunnel\n'
    '        return jsonify(router_tunnel.stop(str(payload.get("id") or ""),\n'
    '                                           payload.get("ip"), payload.get("port")))\n'
    '    except Exception as exc:\n'
    '        code = getattr(exc, "code", 502)\n'
    '        return jsonify({"ok": False, "error": "tunnel_stop_failed", "message": str(exc)}), code\n'
    '\n\n'
    '@app.route("/api/router/tunnel/delete", methods=["POST"])\n'
    'def api_tunnel_delete():\n'
    '    if not check_app_token():\n'
    '        return jsonify({"ok": False, "error": "unauthorized"}), 401\n'
    '    payload = request.get_json(silent=True) or {}\n'
    '    try:\n'
    '        import router_tunnel\n'
    '        return jsonify(router_tunnel.delete(str(payload.get("id") or ""),\n'
    '                                             payload.get("ip"), payload.get("port")))\n'
    '    except Exception as exc:\n'
    '        code = getattr(exc, "code", 502)\n'
    '        return jsonify({"ok": False, "error": "tunnel_delete_failed", "message": str(exc)}), code\n'
    '\n\n'
)

V2 = (
    '@app.route("/api/router/tunnel/test", methods=["POST"])\n'
    'def api_tunnel_test():\n'
    '    """从 Hub 所在主机对内网目标做真实 TCP 连接，返回实测耗时。"""\n'
    '    if not check_app_token():\n'
    '        return jsonify({"ok": False, "error": "unauthorized"}), 401\n'
    '    payload = request.get_json(silent=True) or {}\n'
    '    try:\n'
    '        import router_tunnel\n'
    '        return jsonify(router_tunnel.test(payload.get("ip"), payload.get("port")))\n'
    '    except Exception as exc:\n'
    '        code = getattr(exc, "code", 502)\n'
    '        return jsonify({"ok": False, "error": "tunnel_test_failed", "message": str(exc)}), code\n'
    '\n\n'
    '@app.route("/api/router/tunnel/edit", methods=["POST"])\n'
    'def api_tunnel_edit():\n'
    '    if not check_app_token():\n'
    '        return jsonify({"ok": False, "error": "unauthorized"}), 401\n'
    '    payload = request.get_json(silent=True) or {}\n'
    '    try:\n'
    '        import router_tunnel\n'
    '        return jsonify(router_tunnel.edit(str(payload.get("id") or ""), payload.get("name"),\n'
    '                                           payload.get("type"), payload.get("ip"), payload.get("port")))\n'
    '    except Exception as exc:\n'
    '        code = getattr(exc, "code", 502)\n'
    '        return jsonify({"ok": False, "error": "tunnel_edit_failed", "message": str(exc)}), code\n'
    '\n\n'
    '@app.route("/api/router/tunnel/reset", methods=["POST"])\n'
    'def api_tunnel_reset():\n'
    '    if not check_app_token():\n'
    '        return jsonify({"ok": False, "error": "unauthorized"}), 401\n'
    '    payload = request.get_json(silent=True) or {}\n'
    '    try:\n'
    '        import router_tunnel\n'
    '        return jsonify(router_tunnel.reset(str(payload.get("id") or ""), payload.get("name"),\n'
    '                                            payload.get("type"), payload.get("ip"), payload.get("port")))\n'
    '    except Exception as exc:\n'
    '        code = getattr(exc, "code", 502)\n'
    '        return jsonify({"ok": False, "error": "tunnel_reset_failed", "message": str(exc)}), code\n'
    '\n\n'
)

EWEB = (
    '@app.route("/api/router/eweb/status", methods=["GET"])\n'
    'def api_eweb_status():\n'
    '    """官方「远程登录eWeb」隧道状态（真实云端数据）。"""\n'
    '    if not check_read_token():\n'
    '        return jsonify({"ok": False, "error": "unauthorized"}), 401\n'
    '    try:\n'
    '        import router_tunnel\n'
    '        return jsonify(router_tunnel.eweb_status())\n'
    '    except Exception as exc:\n'
    '        code = getattr(exc, "code", 502)\n'
    '        return jsonify({"ok": False, "error": "eweb_status_failed", "message": str(exc)}), code\n'
    '\n\n'
    '@app.route("/api/router/eweb/start", methods=["POST"])\n'
    'def api_eweb_start():\n'
    '    """创建 APP→eWeb 访问隧道；hours 为有效期（1～24 小时，默认 3）。"""\n'
    '    if not check_app_token():\n'
    '        return jsonify({"ok": False, "error": "unauthorized"}), 401\n'
    '    payload = request.get_json(silent=True) or {}\n'
    '    try:\n'
    '        import router_tunnel\n'
    '        return jsonify(router_tunnel.eweb_start(payload.get("hours") or 3))\n'
    '    except Exception as exc:\n'
    '        code = getattr(exc, "code", 502)\n'
    '        return jsonify({"ok": False, "error": "eweb_start_failed", "message": str(exc)}), code\n'
    '\n\n'
)
CHANNEL_SCAN = (
    '@app.route("/api/router/channel-scan", methods=["GET", "POST"])\n'
    'def api_channel_scan():\n'
    '    """固件信道干扰 + 周边 Wi-Fi：后台线程扫描，接口立即返回 + scanning 标记。"""\n'
    '    import threading\n'
    '    if request.method == "GET" and not check_read_token():\n'
    '        return jsonify({"ok": False, "error": "unauthorized"}), 401\n'
    '    if request.method == "POST" and not check_app_token():\n'
    '        return jsonify({"ok": False, "error": "unauthorized"}), 401\n'
    '    payload = request.get_json(silent=True) or {}\n'
    '    radio = str(payload.get("radio") or request.args.get("radio") or "2.4G")\n'
    '    band = "2.4G" if radio == "2.4G" else "5G"\n'
    '    now_ms = int(time.time() * 1000)\n'
    '    cache = getattr(app, "_channel_scan_cache", None)\n'
    '    if cache is None:\n'
    '        cache = {}\n'
    '        app._channel_scan_cache = cache\n'
    '    busy = getattr(app, "_channel_scan_busy", None)\n'
    '    if busy is None:\n'
    '        busy = {}\n'
    '        app._channel_scan_busy = busy\n'
    '    cached = cache.get(radio)\n'
    '    fresh = isinstance(cached, dict) and cached.get("ok") and now_ms - cached.get("scannedAt", 0) < 300000\n'
    '    # 周边扫描命中 5 分钟缓存直接返回；否则交给后台线程执行，\n'
    '    # HTTP 立即返回快照 + scanning 标记，前端轮询。\n'
    '    # （chanIntfc 触发 + repeater_scan 合计 20~30 秒，且射频扫描会让手机\n'
    '    #   Wi-Fi 链路瞬时抖动，长连接会被中断，Android 报 connection abort。）\n'
    '    if request.method == "GET" and fresh and not busy.get(radio):\n'
    '        result = dict(cached)\n'
    '        result["scanning"] = False\n'
    '        return jsonify(result)\n'
    '    if not busy.get(radio):\n'
    '        busy[radio] = True\n'
    '        threading.Thread(target=_channel_scan_worker, args=(app, radio, band), daemon=True).start()\n'
    '    snapshot = dict(cached) if isinstance(cached, dict) else {"ok": True, "radio": radio,\n'
    '                                                             "list": [], "apList": [],\n'
    '                                                             "currentChannel": "", "scannedAt": 0, "apError": ""}\n'
    '    snapshot["scanning"] = True\n'
    '    snapshot["radio"] = radio\n'
    '    return jsonify(snapshot)\n'
    '\n'
    '\n'
    'def _channel_scan_worker(app, radio, band):\n'
    '    """后台执行固件扫描；结果（含失败原因）写回 _channel_scan_cache。"""\n'
    '    try:\n'
    '        lock = getattr(app, "_channel_scan_lock", None)\n'
    '        if lock is None:\n'
    '            import threading as _th\n'
    '            lock = _th.Lock()\n'
    '            app._channel_scan_lock = lock\n'
    '        with lock:\n'
    '            driver = getattr(app, "_channel_scan_client", None)\n'
    '            if driver is None:\n'
    '                driver = _wifi_rpc_client()\n'
    '                app._channel_scan_client = driver\n'
    '            if driver is None:\n'
    '                raise RuntimeError("路由器管理密码未配置")\n'
    '            cached = app._channel_scan_cache.get(radio) or {}\n'
    '            # 固件 chanIntfc 未扫描过时 get 返回空；首次/无指数时主动 set 触发。\n'
    '            if not cached.get("list"):\n'
    '                driver.rpc("devSta.set", "chanIntfc", {"radio": radio, "alg": "3"})\n'
    '                for _ in range(4):\n'
    '                    time.sleep(3)\n'
    '                    answer = driver.rpc("devSta.get", "chanIntfc", {"radio": radio})\n'
    '                    if isinstance(answer, dict) and answer.get("list"):\n'
    '                        break\n'
    '            else:\n'
    '                answer = driver.rpc("devSta.get", "chanIntfc", {"radio": radio})\n'
    '            rows = answer.get("list") if isinstance(answer, dict) else []\n'
    '            clean = []\n'
    '            for row in rows or []:\n'
    '                if not isinstance(row, dict):\n'
    '                    continue\n'
    '                try:\n'
    '                    clean.append({"channel": str(row.get("channel") or ""),\n'
    '                                  "intfc": int(float(row.get("intfc") or 0))})\n'
    '                except (TypeError, ValueError):\n'
    '                    continue\n'
    '            aps = []\n'
    '            ap_error = ""\n'
    '            try:\n'
    '                # 固件周边 AP 扫描实测约 10 秒，默认 8 秒读超时必然失败；\n'
    '                # 必须单独放宽，否则异常被吞掉后页面永远显示「暂无周边 Wi-Fi」。\n'
    '                scanned = driver.rpc("devSta.get", "repeater_scan", {"chanInterf": band}, timeout=(8, 75))\n'
    '                raw_aps = scanned.get("apList") if isinstance(scanned, dict) else []\n'
    '                for item in raw_aps or []:\n'
    '                    if not isinstance(item, dict):\n'
    '                        continue\n'
    '                    aps.append({"ssid": str(item.get("ssid") or ""),\n'
    '                                "channel": str(item.get("channel") or ""),\n'
    '                                "rssi": str(item.get("rssi") or ""),\n'
    '                                "bandwidth": str(item.get("MaxBW") or ""),\n'
    '                                "bssid": str(item.get("bssid") or ""),\n'
    '                                "wmode": str(item.get("WMode") or ""),\n'
    '                                "auth": str(item.get("authMode") or ""),\n'
    '                                "encrypt": str(item.get("encrypType") or ""),\n'
    '                                "extCh": str(item.get("extCh") or ""),\n'
    '                                "chUtil": str(item.get("ChUtil") or ""),\n'
    '                                "staNum": str(item.get("StaNum") or ""),\n'
    '                                "isRuijie": str(item.get("isRuijie") or "")})\n'
    '            except Exception as exc:\n'
    '                ap_error = str(exc)\n'
    '                # 不伪造：读失败时保留上一次成功的真实列表，并把原因交回前端。\n'
    '                aps = cached.get("apList") or []\n'
    '            current_channel = ""\n'
    '            try:\n'
    '                details = (ROUTER_DASHBOARD_CACHE.get("details") or {})\n'
    '                channels = (details.get("ap") or {}).get("channels") or []\n'
    '                if channels:\n'
    '                    raw = str(channels[0] if radio == "2.4G" else channels[1] if len(channels) > 1 else "")\n'
    '                    current_channel = "".join(ch for ch in raw if ch.isdigit())\n'
    '            except Exception:\n'
    '                current_channel = ""\n'
    '        result = {"ok": True, "radio": radio, "list": clean, "apList": aps,\n'
    '                  "currentChannel": current_channel, "scannedAt": int(time.time() * 1000), "apError": ap_error}\n'
    '        app._channel_scan_cache[radio] = result\n'
    '    except Exception as exc:\n'
    '        app._channel_scan_client = None\n'
    '        prev = app._channel_scan_cache.get(radio) if isinstance(getattr(app, "_channel_scan_cache", None), dict) else {}\n'
    '        app._channel_scan_cache[radio] = {"ok": False, "radio": radio,\n'
    '                                          "list": (prev or {}).get("list") or [],\n'
    '                                          "apList": (prev or {}).get("apList") or [],\n'
    '                                          "currentChannel": (prev or {}).get("currentChannel") or "",\n'
    '                                          "scannedAt": (prev or {}).get("scannedAt") or 0,\n'
    '                                          "apError": (prev or {}).get("apError") or "",\n'
    '                                          "message": str(exc)}\n'
    '    finally:\n'
    '        app._channel_scan_busy[radio] = False\n'
    '\n\n'
)
BLOCKS = (
    ('# PATCH_MARKER:TUNNEL_ROUTES', V1),
    ('# PATCH_MARKER:TUNNEL_ROUTES_V2', V2),
    ('# PATCH_MARKER:EWEB_ROUTES', EWEB),
    ('# PATCH_MARKER:CHANNEL_SCAN_ROUTES', CHANNEL_SCAN),
)


def main():
    print('[tunnel-patch] begin')
    try:
        src = pathlib.Path('/patches/router_tunnel.py')
        if src.exists():
            shutil.copy2(src, APP / 'router_tunnel.py')
            print('MODULE_DEPLOY ok')
        else:
            print('WARN module missing')
            return
        text = HUB.read_text(encoding='utf-8')
        # 旧版 channel-scan 在请求线程里同步跑 20~30 秒扫描，手机 Wi-Fi 会被
        # 射频扫描抖断（connection abort）。检测到旧函数（无后台 worker）就整段替换。
        if 'def api_channel_scan():' in text and '_channel_scan_worker' not in text:
            import re as _re
            _pattern = _re.compile(
                r'@app\.route\("/api/router/channel-scan", methods=\["GET", "POST"\]\)\n'
                r'def api_channel_scan\(\):.*?(?=\n@app\.route|\ndef _channel_scan_worker|\n# PATCH_MARKER:|\nif __name__)',
                _re.S,
            )
            text, _n = _pattern.subn(CHANNEL_SCAN.rstrip('\n') + '\n', text, count=1)
            if _n:
                HUB.write_text(text, encoding='utf-8')
                print('UPGRADED channel-scan route (repeater_scan timeout)')
        # 清掉排查时临时加的两条调试日志。
        _debug_removed = False
        for _dbg in (
            "        LOGGER.info('hook device traffic sample=%s', [(d.get('mac'), d.get('todayUpload'), d.get('todayDownload')) for d in online[:3]])\n",
            "        LOGGER.info('persist all-device traffic rows=%d', len(rows))\n",
            "        LOGGER.warning('hook device traffic sample=%s', [(d.get('mac'), d.get('todayUpload'), d.get('todayDownload')) for d in online[:3]])\n",
            "        LOGGER.warning('persist all-device traffic rows=%d', len(rows))\n",
        ):
            if _dbg in text:
                text = text.replace(_dbg, '', 1)
                _debug_removed = True
        if _debug_removed:
            HUB.write_text(text, encoding='utf-8')
            print('REMOVED traffic debug logs')
        # 全量设备日流量：原来只有儿童守护设备的固件日计数器落库，排行榜缺大多数终端。
        # 设备 Hook 每次上报时把全部设备的 today counters max-merge 进 usage.db。
        helper = '''def _persist_all_device_daily_traffic(devices):
    import sqlite3 as _sq
    from datetime import date as _dt
    db = APP / 'data' / 'usage.db'
    if not db.exists():
        return 0
    rows = []
    stamp = int(time.time())
    day = _dt.today().isoformat()
    router_name = primary_router_name() or 'router'
    for dev in devices or []:
        if not isinstance(dev, dict):
            continue
        mac = clean_saved_value(dev.get('mac')).lower().replace('-', ':')
        up = int(dev.get('todayUpload') or 0)
        down = int(dev.get('todayDownload') or 0)
        if not mac or (up <= 0 and down <= 0):
            continue
        rows.append((router_name, mac, day, up, down, stamp))
    if not rows:
        return 0
    conn = _sq.connect(str(db))
    try:
        conn.executemany(
            'INSERT INTO usage_device_traffic(router, mac, date, tx_bytes, rx_bytes, updated_at) '
            'VALUES(?, ?, ?, ?, ?, ?) ON CONFLICT(router, mac, date) DO UPDATE SET '
            'tx_bytes=MAX(tx_bytes, excluded.tx_bytes), '
            'rx_bytes=MAX(rx_bytes, excluded.rx_bytes), '
            'updated_at=MAX(updated_at, excluded.updated_at)', rows)
        conn.commit()
        return len(rows)
    except Exception:
        return 0
    finally:
        conn.close()


'''
        if '    db = APP / \'data\' / \'usage.db\'\n' in text:
            text = text.replace("    db = APP / 'data' / 'usage.db'\n",
                                "    db = Path('/app/data/usage.db')\n", 1)
            HUB.write_text(text, encoding='utf-8')
            print('FIXED daily traffic db path')
        hook_anchor = '@app.route("/hook/ruijie/devices", methods=["POST"])\n'
        parse_old = ('        online, total = parse_ruijie_devices(payload)\n'
                     '        online = update_daily_online_durations(online)\n')
        parse_new = ('        online, total = parse_ruijie_devices(payload)\n'
                     '        _persist_all_device_daily_traffic(online)\n'
                     '        online = update_daily_online_durations(online)\n')
        if '_persist_all_device_daily_traffic' not in text:
            if hook_anchor in text:
                text = text.replace(hook_anchor, helper + hook_anchor, 1)
            if parse_old in text:
                text = text.replace(parse_old, parse_new, 1)
                HUB.write_text(text, encoding='utf-8')
                print('PATCHED all-device daily traffic persistence')
        # 儿童上网：App 用 router=default 传参，但官方授权按主路由器名（be72）保存，
        # 不归一化会让授权成功后所有成员操作仍报 official_auth_required。
        _old_router = ('    router = clean_saved_value(payload.get("router") or request.args.get("router") '
                       'or primary_router_name())\n')
        _new_router = _old_router + ('    if not router or router.casefold() in ("default", "router"):\n'
                                     '        router = primary_router_name() or router\n')
        if _old_router in text and 'router.casefold() in ("default", "router")' not in text:
            text = text.replace(_old_router, _new_router, 1)
            HUB.write_text(text, encoding='utf-8')
            print('FIXED child guard default router alias')
        _old_auth_router = ('    router = clean_saved_value(body.get("router") or request.args.get("router") '
                            'or primary_router_name())\n')
        _new_auth_router = _old_auth_router + ('    if not router or router.casefold() in ("default", "router"):\n'
                                               '        router = primary_router_name() or router\n')
        if _old_auth_router in text and 'router.casefold() in ("default", "router")' not in text.split('def api_child_guard_official_auth')[-1][:600]:
            text = text.replace(_old_auth_router, _new_auth_router, 1)
            HUB.write_text(text, encoding='utf-8')
            print('FIXED official auth router alias')
        # 儿童上网：修复 attention 字段被 str() 包裹后再 .get() 的崩溃。
        _bad_attr = 'item["hasAttention"] = str(entry.get("attention") or {}).get("state") not in ("", "none", "unknown")'
        _good_attr = ('item["hasAttention"] = (entry.get("attention").get("state") '
                      'if isinstance(entry.get("attention"), dict) else "") not in ("", "none", "unknown")')
        if _bad_attr in text:
            text = text.replace(_bad_attr, _good_attr, 1)
            HUB.write_text(text, encoding='utf-8')
            print('FIXED child guard attention bug')
        # 官方账号授权：密文解密失败不能变成 500，要明确提示重新授权。
        guard = APP / 'official_child_guard.py'
        if guard.exists():
            gtext = guard.read_text(encoding='utf-8')
            _bad_dec = '            value, migrated = decrypt_secret_with_migration(encrypted)\n'
            _good_dec = ('            try:\n'
                         '                value, migrated = decrypt_secret_with_migration(encrypted)\n'
                         '            except Exception:\n'
                         '                raise OfficialGuardError("official_auth_required", "官方账号授权已失效，请重新授权")\n')
            changed = False
            if _bad_dec in gtext and '官方账号授权已失效，请重新授权' not in gtext:
                gtext = gtext.replace(_bad_dec, _good_dec, 1)
                changed = True
            _bad_status = ('        except OfficialGuardError as error:\n'
                           '            return {"ok": True, "router": router, "authorized": False,\n'
                           '                    "errorCode": error.code, "error": str(error)}\n')
            _good_status = _bad_status + (
                '        except Exception:\n'
                '            return {"ok": True, "router": router, "authorized": False,\n'
                '                    "errorCode": "official_auth_required",\n'
                '                    "error": "官方账号授权信息读取失败，请重新授权"}\n')
            if _bad_status in gtext and '官方账号授权信息读取失败' not in gtext:
                gtext = gtext.replace(_bad_status, _good_status, 1)
                changed = True
            if changed:
                guard.write_text(gtext, encoding='utf-8')
                print('FIXED official guard auth errors')
        # 终端管理（限速 / 只连 5G / 拉黑）：路由源码单独维护，每次启动同步，
        # 保证修复只需要替换 /patches/station_controls_routes.py，不会残留旧版本。
        # 路由器网管隧道：把 WSS<->UDP 桥模块部署到 /app，并在 WireGuard 服务装好后挂路由。
        admin_src = pathlib.Path('/patches/router_admin_tunnel.py')
        if admin_src.exists():
            shutil.copy2(admin_src, APP / 'router_admin_tunnel.py')
            entry = APP / 'hub_entry.py'
            etext = entry.read_text(encoding='utf-8')
            anchor_wg = 'install_wireguard_service(hub)\n'
            if anchor_wg in etext and 'install_router_admin_tunnel(hub)' not in etext:
                etext = etext.replace(
                    anchor_wg,
                    anchor_wg + 'from router_admin_tunnel import install_router_admin_tunnel\n'
                    'install_router_admin_tunnel(hub)\n', 1)
                entry.write_text(etext, encoding='utf-8')
                print('PATCHED router-admin tunnel route')
        # 网络详情聚合 / Wi-Fi 设置页 / Wi-Fi 体检：三个模块各自独立维护，
        # 每次启动从 /patches 同步到 /app 并接线，保证升级只需替换单个文件，
        # 不会因为镜像里留了旧副本而回退功能。
        _anchor_after = 'install_router_admin_tunnel(hub)\n'
        for _mod, _install in (
            ('router_network_details.py', 'install_network_details'),
            ('router_wifi_page.py', 'install_wifi_page'),
            ('router_wifi_insight.py', 'install_wifi_insight'),
        ):
            _src = pathlib.Path('/patches/' + _mod)
            if not _src.exists():
                continue
            shutil.copy2(_src, APP / _mod)
            _entry = APP / 'hub_entry.py'
            _etext = _entry.read_text(encoding='utf-8')
            _call = _install + '(hub)\n'
            if _call.strip() in _etext:
                continue
            _anchor = _anchor_after
            if _anchor not in _etext:
                _anchor = 'hub.ROUTER_DRIVER = router_driver\n'
            if _anchor not in _etext:
                _anchor = 'if __name__ == "__main__":\n'
            if _anchor not in _etext:
                print('SKIP ' + _mod + ': no install anchor')
                continue
            _etext = _etext.replace(
                _anchor,
                _anchor + 'from ' + _mod[:-3] + ' import ' + _install + '\n' + _call,
                1)
            _entry.write_text(_etext, encoding='utf-8')
            _anchor_after = _call
            print('PATCHED ' + _mod)
        routes_src = pathlib.Path('/patches/station_controls_routes.py')
        if routes_src.exists():
            import re as _re_station
            _marker = '# PATCH_MARKER:STATION_CONTROLS'
            _block = _marker + '\n' + routes_src.read_text(encoding='utf-8').rstrip('\n')
            _pattern = _re_station.compile(
                r'# PATCH_MARKER:STATION_CONTROLS.*?(?=\n@app\.route\("/api/router/push")',
                _re_station.S,
            )
            if _marker in text:
                text, _n = _pattern.subn(_block, text, count=1)
                if _n:
                    HUB.write_text(text, encoding='utf-8')
                    print('SYNCED station-control routes')
            else:
                text = text.replace(ANCHOR, _block + '\n\n' + ANCHOR, 1)
                HUB.write_text(text, encoding='utf-8')
                print('PATCHED station-control routes')
        # 数据锁放行清单：这里列出的都是补丁注入的重接口，单次耗时可能超过
        # Hub 全局数据锁的等待时间，套锁会让它们在并发时撞 503「数据操作繁忙」。
        #   /api/router/tunnel          → 本补丁，云端隧道要等 MACC 回应（最长 25s）
        #   /api/router/channel-scan    → 本补丁，信道扫描是后台线程 + 立即返回
        #   /api/router/network/details → router_network_details.py，要直连路由器 SSH/RPC
        #   /api/router/system          → system_tools_routes.py，重启/定时任务要等路由器
        #   /api/router/wireless/uci    → apply.py，uci 无线读写要落盘 + 回读
        # 按元组首行插入而不是替换末项：hub.py 的后缀列表会随其它补丁增长，
        # 绑定具体末项会在列表变动后静默失效。
        _prefixes = ('"/api/router/tunnel"', '"/api/router/channel-scan"',
                     '"/api/router/network/details"', '"/api/router/system"',
                     '"/api/router/wireless/uci"', '"/api/router/wifi/page"',
                     '"/api/router/wireless/be72"')
        _missing = [item for item in _prefixes if item not in text]
        _tuple_anchor = 'DATA_LOCK_BYPASS_PREFIXES = (\n'
        if _missing and _tuple_anchor in text:
            text = text.replace(
                _tuple_anchor,
                _tuple_anchor + ''.join('    %s,\n' % item for item in _missing),
                1)
            print('PATCHED data lock bypass:', ', '.join(_missing))
        elif _missing:
            print('WARN data lock bypass anchor missing')
        additions = ''
        for marker, routes in BLOCKS:
            if marker in text:
                print('SKIP ' + marker)
                continue
            additions += marker + '\n' + routes
            print('QUEUED ' + marker)
        if additions:
            if ANCHOR not in text:
                print('WARN anchor missing')
                return
            backup = APP / 'hub.py.labprobe.tunnel.bak'
            if not backup.exists():
                shutil.copy2(HUB, backup)
            HUB.write_text(text.replace(ANCHOR, additions + ANCHOR, 1), encoding='utf-8')
            print('PATCHED tunnel routes')
    except Exception as exc:
        print('WARN tunnel patch failed:', repr(exc))


if __name__ == '__main__':
    main()

# PATCH_MARKER:BETA_UPGRADE_APPLY
try:
    import pathlib as _pl
    import shutil as _sh
    _src = _pl.Path('/patches/beta_upgrade_routes.py')
    _dst = _pl.Path('/app/beta_upgrade_routes.py')
    if _src.exists():
        _sh.copy2(_src, _dst)
        _entry = _pl.Path('/app/hub_entry.py')
        _text = _entry.read_text(encoding='utf-8')
        if 'install_beta_upgrade' not in _text:
            _line = ('from beta_upgrade_routes import install_beta_upgrade\n'
                     'install_beta_upgrade(hub)\n')
            _anchor = 'if __name__ == "__main__":'
            _text = _text.replace(_anchor, _line + _anchor, 1)
            _entry.write_text(_text, encoding='utf-8')
            print('[beta-upgrade] hub_entry patched')
        else:
            print('[beta-upgrade] hub_entry already patched')
except Exception as _exc:
    print('[beta-upgrade] patch failed:', _exc)

# PATCH_MARKER:REALTIME_WAN_FALLBACK
try:
    import pathlib as _pl3
    import shutil as _sh3
    _src3 = _pl3.Path('/patches/realtime_wan_fallback.py')
    _dst3 = _pl3.Path('/app/realtime_wan_fallback.py')
    if _src3.exists():
        _sh3.copy2(_src3, _dst3)
        _entry3 = _pl3.Path('/app/hub_entry.py')
        _text3 = _entry3.read_text(encoding='utf-8')
        if 'install_realtime_wan_fallback' not in _text3:
            _line3 = ('from realtime_wan_fallback import install_realtime_wan_fallback\n'
                      'install_realtime_wan_fallback(hub)\n')
            _anchor3 = 'hub.ROUTER_DRIVER = router_driver'
            _text3 = _text3.replace(_anchor3, _line3 + _anchor3, 1)
            _entry3.write_text(_text3, encoding='utf-8')
            print('[wan-fallback] entry patched')
        else:
            print('[wan-fallback] entry already patched')
except Exception as _exc3:
    print('[wan-fallback] patch failed:', _exc3)

# PATCH_MARKER:ROUTER_AGENT_SELFHEAL
try:
    import pathlib as _pl4
    import shutil as _sh4
    _src4 = _pl4.Path('/patches/router_agent_selfheal.py')
    _dst4 = _pl4.Path('/app/router_agent_selfheal.py')
    if _src4.exists() or _dst4.exists():
        _entry4 = _pl4.Path('/app/hub_entry.py')
        _text4 = _entry4.read_text(encoding='utf-8')
        if 'install_router_agent_selfheal' in _text4:
            # 镜像已自带该模块（COPY *.py）并已接线，无需注入。
            print('[agent-selfheal] bundled in image')
        elif _src4.exists():
            _sh4.copy2(_src4, _dst4)
            _line4 = ('from router_agent_selfheal import install_router_agent_selfheal\n'
                      'install_router_agent_selfheal(hub)\n')
            _anchor4 = 'hub.ROUTER_DRIVER = router_driver'
            _text4 = _text4.replace(_anchor4, _line4 + _anchor4, 1)
            _entry4.write_text(_text4, encoding='utf-8')
            print('[agent-selfheal] hub_entry patched')
    else:
        print('[agent-selfheal] not bundled and no patch file')
except Exception as _exc4:
    print('[agent-selfheal] patch failed:', _exc4)

# PATCH_MARKER:ROUTER_NATIVE_REALTIME
try:
    import pathlib as _pl5
    import shutil as _sh5
    _src5 = _pl5.Path('/patches/router_native_realtime.py')
    _dst5 = _pl5.Path('/app/router_native_realtime.py')
    if _src5.exists() or _dst5.exists():
        _entry5 = _pl5.Path('/app/hub_entry.py')
        _text5 = _entry5.read_text(encoding='utf-8')
        if 'install_router_native_realtime' in _text5:
            print('[native-rt] bundled in image')
        elif _src5.exists():
            _sh5.copy2(_src5, _dst5)
            _text5 += ('\nfrom router_native_realtime import install_router_native_realtime\n'
                       'install_router_native_realtime(hub)\n')
            _entry5.write_text(_text5, encoding='utf-8')
            print('[native-rt] hub_entry patched')
    else:
        print('[native-rt] not bundled and no patch file')
except Exception as _exc5:
    print('[native-rt] patch failed:', _exc5)
