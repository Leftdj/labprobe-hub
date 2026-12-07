# 终端管理：单终端限速 / 只连 5G / Wi-Fi 拉黑。
# 全部通过固件原生模块读写，写入后必须回读确认；固件不支持时明确返回 supported=false。
def _station_driver():
    client = _wifi_rpc_client()
    if client is None:
        raise RuntimeError('路由器连接配置缺失')
    return client


def _station_mac(value):
    import re as _re
    mac = str(value or '').strip().lower().replace('-', ':')
    if not _re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', mac):
        raise ValueError('设备 MAC 地址无效')
    if mac == '00:00:00:00:00:00' or int(mac[:2], 16) & 1:
        raise ValueError('设备 MAC 地址无效（不能是组播或空地址）')
    return mac


def _station_ip(value):
    import ipaddress as _ip
    return str(_ip.IPv4Address(str(value or '').strip()))


def _station_readback(client, op, module, verify, tries=5):
    for _ in range(tries):
        time.sleep(1)
        value = client.rpc(op, module)
        if verify(value):
            return value
    raise RuntimeError('固件回读未确认，请稍后刷新核对')


def _station_error(exc, code=502):
    return jsonify({'ok': False, 'error': str(exc)}), code


@app.route('/api/router/station-controls', methods=['GET'])
def api_station_controls_get():
    if not check_read_token():
        return jsonify({'ok': False, 'error': 'unauthorized'}), 401
    try:
        d = _station_driver()
        rates = d.rpc('devCfg.get', 'flowctrl_udp')
        apselect = d.rpc('acCfg.get', 'apselect')
        acl = d.rpc('acCfg.get', 'wirelessMacFilter')
        ssid_acl = d.rpc('acCfg.get', 'ssidMacFilter')
        if not isinstance(rates, dict) or not isinstance(rates.get('list'), list):
            raise RuntimeError('固件未返回有效限速配置')
        if not isinstance(apselect, dict) or not isinstance(apselect.get('apselect_list'), list):
            raise RuntimeError('固件未返回有效频段选择配置')
        if not isinstance(acl, dict) or acl.get('type') not in ('deny', 'allow'):
            raise RuntimeError('固件未返回有效 Wi-Fi 访问规则')
        blacklist = set()
        for scope in [acl] + (ssid_acl.get('ssidList', []) if isinstance(ssid_acl, dict) else []):
            if isinstance(scope, dict) and scope.get('type') == 'deny':
                for name in ('macList', 'axMacList'):
                    for row in scope.get(name, []) or []:
                        if isinstance(row, dict) and row.get('mac'):
                            blacklist.add(str(row['mac']).lower().replace('-', ':'))
        rate_rows = []
        for row in rates['list']:
            parts = str(row.get('ipRange', '')).split('-')
            if not isinstance(row, dict) or len(parts) != 2 or parts[0] != parts[1]:
                continue
            rate_rows.append({'ip': parts[0],
                              'upKbps': str(row.get('upRate', '')),
                              'downKbps': str(row.get('downRate', ''))})
        only5g = []
        for row in apselect['apselect_list']:
            if isinstance(row, dict) and str(row.get('sel_band')) == '5G' and row.get('mac'):
                only5g.append(str(row['mac']).lower().replace('-', ':'))
        return jsonify({'ok': True, 'supported': True,
                        'rates': rate_rows, 'only5g': only5g,
                        'blacklist': sorted(blacklist),
                        'aclMode': acl.get('type')})
    except Exception as exc:
        return jsonify({'ok': False, 'supported': False, 'error': str(exc)}), 502


@app.route('/api/router/station-controls/rate', methods=['POST'])
def api_station_rate_set():
    if not check_app_token():
        return jsonify({'ok': False, 'error': 'unauthorized'}), 401
    payload = request.get_json(silent=True) or {}
    try:
        ip = _station_ip(payload.get('ip'))
        action = str(payload.get('action') or 'set').lower()
        if action not in ('set', 'unset'):
            raise ValueError('限速动作无效')
        d = _station_driver()
        before = d.rpc('devCfg.get', 'flowctrl_udp')
        if not isinstance(before, dict) or not isinstance(before.get('list'), list):
            raise RuntimeError('固件未返回有效限速配置')
        current = before['list']
        key = ip + '-' + ip
        others = [v for v in current
                  if not (isinstance(v, dict) and str(v.get('ipRange')) == key and str(v.get('mode')) == 'per_ip')]
        if action == 'set':
            up = int(payload.get('upKbps') or 0)
            down = int(payload.get('downKbps') or 0)
            if not (1 <= up <= 10000000 and 1 <= down <= 10000000):
                raise ValueError('限速数值须在 1~10000000 Kbps 之间')
            row = {'comment': ip, 'enable': '1', 'pri': '1', 'mode': 'per_ip',
                   'intf': 'br-wan', 'ipRange': key,
                   'upRate': str(up), 'downRate': str(down),
                   'upRateG': str(up), 'downRateG': str(down),
                   'allUpRate': str(up), 'allDownRate': str(down),
                   'allUpRateG': str(up), 'allDownRateG': str(down)}
            merged = others + [row]
        else:
            merged = others
        d.rpc('devCfg.set', 'flowctrl_udp', {'list': merged})

        def ok(value):
            if not isinstance(value, dict) or not isinstance(value.get('list'), list):
                return False
            target = [v for v in value['list']
                      if isinstance(v, dict) and str(v.get('ipRange')) == key and str(v.get('mode')) == 'per_ip']
            if action == 'unset':
                return not target
            return (len(target) == 1 and str(target[0].get('upRate')) == str(up)
                    and str(target[0].get('downRate')) == str(down))

        _station_readback(d, 'devCfg.get', 'flowctrl_udp', ok)
        return jsonify({'ok': True, 'ip': ip, 'action': action, 'verified': True})
    except Exception as exc:
        return _station_error(exc)


@app.route('/api/router/station-controls/only5g', methods=['POST'])
def api_station_only5g_set():
    if not check_app_token():
        return jsonify({'ok': False, 'error': 'unauthorized'}), 401
    payload = request.get_json(silent=True) or {}
    try:
        mac = _station_mac(payload.get('mac'))
        enabled = bool(payload.get('enabled'))
        d = _station_driver()
        before = d.rpc('acCfg.get', 'apselect')
        if not isinstance(before, dict) or not isinstance(before.get('apselect_list'), list):
            raise RuntimeError('固件未返回有效频段选择配置')
        rows = [dict(v) for v in before['apselect_list'] if isinstance(v, dict)]
        matches = [v for v in rows if str(v.get('mac', '')).lower().replace('-', ':') == mac]
        if len(matches) > 1:
            raise RuntimeError('该设备频段规则重复，请先核对固件配置')
        if enabled:
            if matches:
                matches[0]['sel_band'] = '5G'
            else:
                rows.append({'mac': mac, 'sel_ap': 'auto', 'sel_band': '5G'})
        elif matches:
            if str(matches[0].get('sel_ap') or 'auto') not in ('auto', ''):
                matches[0]['sel_band'] = 'auto'
            else:
                rows = [v for v in rows if v is not matches[0]]
        d.rpc('acCfg.set', 'apselect', {'apselect_list': rows})

        def ok(value):
            if not isinstance(value, dict) or not isinstance(value.get('apselect_list'), list):
                return False
            target = [v for v in value['apselect_list']
                      if isinstance(v, dict) and str(v.get('mac', '')).lower().replace('-', ':') == mac]
            if enabled:
                return len(target) == 1 and str(target[0].get('sel_band')) == '5G'
            return not target or all(str(v.get('sel_band')) != '5G' for v in target)

        _station_readback(d, 'acCfg.get', 'apselect', ok)
        return jsonify({'ok': True, 'mac': mac, 'enabled': enabled, 'verified': True})
    except Exception as exc:
        return _station_error(exc)


@app.route('/api/router/station-controls/blacklist', methods=['POST'])
def api_station_blacklist_set():
    if not check_app_token():
        return jsonify({'ok': False, 'error': 'unauthorized'}), 401
    payload = request.get_json(silent=True) or {}
    try:
        mac = _station_mac(payload.get('mac'))
        enabled = bool(payload.get('enabled'))
        d = _station_driver()
        acl = d.rpc('acCfg.get', 'wirelessMacFilter')
        ssid = d.rpc('acCfg.get', 'ssidMacFilter')
        if not isinstance(acl, dict) or acl.get('type') not in ('deny', 'allow'):
            raise RuntimeError('固件未返回有效 Wi-Fi 访问规则')
        if acl.get('type') != 'deny':
            raise RuntimeError('路由器正在使用白名单，不能直接拉黑或解除')
        if not isinstance(ssid, dict) or not isinstance(ssid.get('ssidList'), list):
            raise RuntimeError('固件未返回有效 Wi-Fi 黑名单')
        scopes = [('wirelessMacFilter', acl)] + [('ssidMacFilter', v) for v in ssid['ssidList']
                                                 if isinstance(v, dict)]
        if any(v.get('type') == 'allow' and
               mac not in {str(r.get('mac', '')).lower().replace('-', ':')
                           for n in ('macList', 'axMacList') for r in (v.get(n) or [])
                           if isinstance(r, dict)} for _, v in scopes):
            raise RuntimeError('设备还受到 Wi-Fi 白名单限制，请先核对访问规则')
        if enabled:
            d.rpc('acCfg.add', 'wirelessMacFilter', {'type': 'deny', 'mac': mac.upper(), 'name': ''})
        else:
            for module, scope in scopes:
                if scope.get('type') != 'deny':
                    continue
                members = [str(r.get('mac', '')).lower().replace('-', ':')
                           for n in ('macList', 'axMacList') for r in (scope.get(n) or [])
                           if isinstance(r, dict)]
                if mac not in members:
                    continue
                body = {'type': 'deny', 'macList': [mac.upper()]}
                if module == 'ssidMacFilter':
                    body.update(wlanId=str(scope.get('wlanId', '')),
                                groupId=str(ssid.get('groupId', '0')))
                d.rpc('acCfg.del', module, body)

        def ok(value):
            if not isinstance(value, dict):
                return False
            members = {str(r.get('mac', '')).lower().replace('-', ':')
                       for n in ('macList', 'axMacList') for r in (value.get(n) or [])
                       if isinstance(r, dict)}
            return (mac in members) if enabled else (mac not in members)

        _station_readback(d, 'acCfg.get', 'wirelessMacFilter', ok)
        return jsonify({'ok': True, 'mac': mac, 'enabled': enabled, 'verified': True})
    except Exception as exc:
        return _station_error(exc)


def _persist_current_device_traffic(router_name):
    """流量榜读取前把当前设备快照的今日固件计数器落库（max 合并，幂等）。"""
    import sqlite3 as _sq
    from datetime import date as _dt
    snapshot = Path('/app/data/devices.json')
    db = Path('/app/data/usage.db')
    if not db.exists():
        return
    try:
        payload = load_json(DEVICES_FILE, {})
        rows = []
        stamp = int(time.time())
        day = _dt.today().isoformat()
        for dev in payload.get('online') or []:
            if not isinstance(dev, dict):
                continue
            mac = str(dev.get('mac') or '').strip().lower().replace('-', ':')
            up = int(dev.get('todayUpload') or 0)
            down = int(dev.get('todayDownload') or 0)
            if not mac or (up <= 0 and down <= 0):
                continue
            rows.append((router_name, mac, day, up, down, stamp))
        if not rows:
            return
        conn = _sq.connect(str(db))
        try:
            conn.executemany(
                'INSERT INTO usage_device_traffic(router, mac, date, tx_bytes, rx_bytes, updated_at) '
                'VALUES(?, ?, ?, ?, ?, ?) ON CONFLICT(router, mac, date) DO UPDATE SET '
                'tx_bytes=MAX(tx_bytes, excluded.tx_bytes), '
                'rx_bytes=MAX(rx_bytes, excluded.rx_bytes), '
                'updated_at=MAX(updated_at, excluded.updated_at)', rows)
            conn.commit()
        finally:
            conn.close()
    except Exception:
        return


@app.route('/api/router/traffic-history', methods=['GET'])
def api_traffic_history():
    """按固件日计数器返回设备流量历史；只返回真实落库的数据。"""
    if not check_read_token():
        return jsonify({'ok': False, 'error': 'unauthorized'}), 401
    try:
        import sqlite3 as _sqlite3
        from datetime import date as _date, timedelta as _timedelta
        days = max(1, min(31, int(request.args.get('days') or 7)))
        router = str(request.args.get('router') or primary_router_name() or '').strip()
        _persist_current_device_traffic(router or 'router')
        today = _date.today()
        first = today - _timedelta(days=days - 1)
        db_path = Path('/app/data/usage.db')
        if not db_path.exists():
            return jsonify({'ok': True, 'supported': True, 'devices': [],
                            'from': str(first), 'to': str(today), 'days': days})
        conn = _sqlite3.connect(str(db_path))
        rows = conn.execute(
                'SELECT mac, SUM(tx_bytes), SUM(rx_bytes), COUNT(DISTINCT date) '
                'FROM usage_device_traffic WHERE date BETWEEN ? AND ? '
                "AND (? = '' OR router = ?) GROUP BY mac ORDER BY SUM(tx_bytes + rx_bytes) DESC",
                (str(first), str(today), router, router),
            ).fetchall()
        devices = [{'mac': str(row[0]).lower(),
                    'upBytes': int(row[1] or 0),
                    'downBytes': int(row[2] or 0),
                    'daysWithData': int(row[3] or 0)} for row in rows]
        result = {'ok': True, 'supported': True, 'devices': devices,
                  'from': str(first), 'to': str(today), 'days': days}
        wanted_mac = str(request.args.get('mac') or '').strip().lower().replace('-', ':')
        if wanted_mac:
            series_rows = conn.execute(
                'SELECT date, tx_bytes, rx_bytes FROM usage_device_traffic '
                'WHERE date BETWEEN ? AND ? AND router = ? AND mac = ? ORDER BY date',
                (str(first), str(today), router, wanted_mac),
            ).fetchall()
            result['series'] = [{'date': str(r[0]), 'upBytes': int(r[1] or 0),
                                 'downBytes': int(r[2] or 0)} for r in series_rows]
            result['mac'] = wanted_mac
        return jsonify(result)
    except Exception as exc:
        return jsonify({'ok': False, 'error': str(exc)}), 502
    finally:
        try:
            conn.close()
        except Exception:
            pass
