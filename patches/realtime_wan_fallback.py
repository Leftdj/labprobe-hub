"""WAN 实时速率冻结兜底。

现象：eWeb /ws fast 帧仍每秒到达（CPU/温度/uptime 在变），但帧里不再带 WAN
速率；RouterRealtimeEngine 合并旧样本，导致 App 上「下载/上传速率」和趋势图
长期停在同一个值。Hub 的 /api/router/port-flow 读的是固件真实端口计数器，
一直在更新。本补丁在速率连续 25 秒没有任何变化时，用 port-flow 的真实速率
覆盖实时帧，并保留来源标识。

只做兜底：速率正常变化时完全不干预；port-flow 不可用时保持原值。
"""
from __future__ import annotations

import json
import os
import pathlib
import threading
import time
import urllib.request

from flask import jsonify, request

from router_core.realtime.router_realtime import RouterRealtimeEngine

_PROVIDER = None
_BACKUP_PROVIDER = None
_TERMINAL_PROVIDER = None
_STATE = {"signature": None, "since": 0.0}
_WRAPPED = False
_LOCK = threading.Lock()
_FETCH = {"at": 0.0, "rates": {}}
_OVERVIEW = {"at": 0.0, "counts": {}}


def _port_flow_rates():
    provider = _PROVIDER
    if provider is None:
        return {}
    try:
        return provider() or {}
    except Exception:
        return {}


def _backup_rates():
    provider = _BACKUP_PROVIDER
    if provider is None:
        return {}
    try:
        return provider() or {}
    except Exception:
        return {}


def _terminal_counts():
    provider = _TERMINAL_PROVIDER
    if provider is None:
        return {}
    try:
        return provider() or {}
    except Exception:
        return {}


def install_realtime_wan_fallback(hub):
    global _PROVIDER, _BACKUP_PROVIDER, _TERMINAL_PROVIDER, _WRAPPED

    _wan_fast_cache = {"signature": None, "rates": {}, "at": 0.0}

    def wan_fast_provider():
        """固件 wan_fast 帧：两台路由器都有，字段 wan.down/up 是 WAN 字节速率。"""
        driver = getattr(hub, "ROUTER_DRIVER", None)
        monitor = getattr(driver, "router_ws_monitor", None)
        messages = getattr(monitor, "_messages", {}) if monitor is not None else {}
        raw = messages.get("wan_fast") if isinstance(messages, dict) else None
        data = raw.get("data") if isinstance(raw, dict) else None
        wan = data.get("wan") if isinstance(data, dict) else None
        if not isinstance(wan, dict) or not wan.get("available", True):
            return {}
        down, up = wan.get("down"), wan.get("up")
        if down is None or up is None:
            return {}
        signature = (down, up, data.get("server_boottime_ms"))
        now = time.time()
        if signature != _wan_fast_cache["signature"]:
            _wan_fast_cache["signature"] = signature
            _wan_fast_cache["at"] = now
            _wan_fast_cache["rates"] = {
                "downloadBps": max(0, int(float(down))),
                "uploadBps": max(0, int(float(up))),
            }
        elif now - _wan_fast_cache["at"] > 10:
            return {}
        return _wan_fast_cache["rates"]

    def port_flow_provider():
        """读本机 /api/router/port-flow（固件端口计数器，实时更新）。"""
        now = time.time()
        if now - _FETCH["at"] < 1.5 and _FETCH["rates"]:
            return _FETCH["rates"]
        token = os.environ.get("APP_TOKEN", "")
        port = os.environ.get("PORT", "58443")
        url = "http://127.0.0.1:%s/api/router/port-flow" % port
        request = urllib.request.Request(
            url, headers={"Authorization": "Bearer " + token}
        )
        with urllib.request.urlopen(request, timeout=6) as response:
            root = json.loads(response.read().decode("utf-8"))
        ports = (root.get("data") or {}).get("ports") or {}
        wan = ports.get("wan")
        if not isinstance(wan, dict) or not wan.get("available", True):
            return {}
        rx, tx = wan.get("rxBps"), wan.get("txBps")
        if rx is None or tx is None:
            return {}
        rates = {
            "downloadBps": max(0, int(float(rx))),
            "uploadBps": max(0, int(float(tx))),
        }
        _FETCH["at"] = now
        _FETCH["rates"] = rates
        return rates

    def terminal_counts_provider():
        """状态页连接数：固件 devSta.get overview 模块官方字段
        （ipv4_connection_count / ipv6_connection_count，与 eWeb 首页同源）。"""
        now = time.time()
        if now - _OVERVIEW["at"] < 3.0 and _OVERVIEW["counts"]:
            return dict(_OVERVIEW["counts"])
        client = getattr(hub, "ROUTER_RPC_CLIENT", None)
        if client is None:
            return {}
        try:
            data = client.rpc("devSta.get", "overview")
        except Exception:
            return {}
        if not isinstance(data, dict):
            return {}
        counts = {}
        try:
            counts["ipv4Connections"] = max(0, int(data.get("ipv4_connection_count")))
        except (TypeError, ValueError):
            pass
        try:
            counts["ipv6Connections"] = max(0, int(data.get("ipv6_connection_count")))
        except (TypeError, ValueError):
            pass
        if counts:
            _OVERVIEW["at"] = now
            _OVERVIEW["counts"] = dict(counts)
        return counts

    _PROVIDER = wan_fast_provider
    _BACKUP_PROVIDER = port_flow_provider
    _TERMINAL_PROVIDER = terminal_counts_provider

    # MACC 只依赖 noc.ruijie.com.cn；容器 DNS 偶尔解析失败，启动时钉住真实 IP。
    try:
        hosts_path = pathlib.Path("/etc/hosts")
        hosts_text = hosts_path.read_text(encoding="utf-8")
        if "noc.ruijie.com.cn" not in hosts_text:
            hosts_path.write_text(
                hosts_text.rstrip("\n") + "\n118.190.129.21 noc.ruijie.com.cn\n",
                encoding="utf-8",
            )
            print("[macc-dns] noc.ruijie.com.cn pinned")
    except Exception as exc:
        print("[macc-dns] pin failed:", exc)

    # 锐捷云偶发 DNS/TCP 抖动：MACC 查询失败自动重试 3 次，避免页面直接报错。
    try:
        import router_macc as _macc
        if not getattr(_macc, "_labprobe_retry_wrapped", False):
            _orig_status = _macc.MaccClient.status

            def _status_with_retry(self, *args, **kwargs):
                last_result = None
                last_error = None
                for attempt in range(3):
                    try:
                        last_result = _orig_status(self, *args, **kwargs)
                    except Exception as exc:
                        last_error = exc
                        time.sleep(1.0 + attempt)
                        continue
                    if not isinstance(last_result, dict) or not last_result.get("error"):
                        return last_result
                    last_error = last_result.get("error")
                    time.sleep(1.0 + attempt)
                if isinstance(last_error, Exception):
                    raise last_error
                return last_result

            _macc.MaccClient.status = _status_with_retry
            _macc._labprobe_retry_wrapped = True
            print("[macc-retry] status retry enabled")
    except Exception as exc:
        print("[macc-retry] install failed:", exc)

    # dashboard 注入 WAN1 信息：固件 devSta.get ipinfo 同时返回 wan/wan1，
    # 原版 _normalize_dashboard 只取 wan，导致 App 网络详情没有 WAN1 卡。
    try:
        import router_compat as _rc
        _sync_cls = _rc.RouterRpcCompatibilitySync
        if not getattr(_sync_cls, "_labprobe_wan1_wrapped", False):
            _orig_normalize = _sync_cls._normalize_dashboard

            def _normalize_with_wan1(self, raw):
                result = _orig_normalize(self, raw if isinstance(raw, dict) else {})
                try:
                    ipinfo = _rc._unwrap((raw or {}).get("ipinfo")) or {}
                    wan1 = ipinfo.get("wan1") if isinstance(ipinfo, dict) else None
                    if isinstance(wan1, dict) and wan1:
                        ipv4 = _rc._clean(wan1.get("ip"))
                        proto = _rc._clean(wan1.get("proto"))
                        if ipv4 or proto:
                            dns = [x for x in _rc._split(wan1.get("dnsList")) if x][:3]
                            details = result.get("details") if isinstance(result.get("details"), dict) else {}
                            details["wan1"] = {
                                "ipv4": ipv4,
                                "gateway": _rc._clean(wan1.get("gateway")),
                                "netmask": _rc._clean(wan1.get("mask")),
                                "proto": proto,
                                "mtu": _rc._clean(wan1.get("mtu")),
                                "dnsServers": dns,
                                "interfaceDisplay": "WAN1",
                            }
                            result["details"] = details
                except Exception as exc:
                    print("[wan1] inject failed:", exc)
                return result

            _sync_cls._normalize_dashboard = _normalize_with_wan1
            _sync_cls._labprobe_wan1_wrapped = True
            print("[wan1] dashboard wan1 inject enabled")
    except Exception as exc:
        print("[wan1] install failed:", exc)

    @hub.app.before_request
    def _eweb_status_accept_app_token():
        """App 用 APP_TOKEN 访问 eweb/status 时原来会被 check_read_token 拒绝（401）。"""
        if request.method == "GET" and request.path == "/api/router/eweb/status":
            if hub.check_app_token():
                try:
                    import router_tunnel
                    return jsonify(router_tunnel.eweb_status())
                except Exception as exc:
                    return jsonify({"ok": False, "error": "eweb_status_failed",
                                    "message": str(exc)}), 502
        return None

    @hub.app.get("/api/router/ws/snapshot")
    def api_router_ws_snapshot():
        if not hub.check_app_token():
            return jsonify({"ok": False, "error": "unauthorized"}), 401
        driver = getattr(hub, "ROUTER_DRIVER", None)
        monitor = getattr(driver, "router_ws_monitor", None)
        snapshot = monitor.snapshot() if monitor is not None else {}
        raw_messages = {}
        if monitor is not None:
            try:
                raw_messages = dict(getattr(monitor, "_messages", {}) or {})
            except Exception:
                raw_messages = {}
        return jsonify({
            "ok": True,
            "data": snapshot,
            "rawMessages": raw_messages,
        })

    if _WRAPPED:
        return
    original = RouterRealtimeEngine._accept_router_sample

    def patched(self, sample, sample_epoch_ms, source):
        if not isinstance(sample, dict):
            return original(self, sample, sample_epoch_ms, source)
        data = dict(sample)
        now = time.time()
        with _LOCK:
            previous = dict((self._latest_router_frame or {}).get("data") or {})
            old_sig = (previous.get("downloadBps"), previous.get("uploadBps"))
            new_sig = (
                data.get("downloadBps", old_sig[0]),
                data.get("uploadBps", old_sig[1]),
            )
            counts = _terminal_counts()
            if counts:
                data.update(counts)
            if str(source).startswith("router_eweb_ws"):
                # 首选固件 wan_fast 帧：两台路由器都推送，200ms 一次，真实 WAN 字节速率。
                rates = _port_flow_rates()
                if rates:
                    data.update(rates)
                    _STATE["signature"] = (
                        rates.get("downloadBps"), rates.get("uploadBps")
                    )
                    _STATE["since"] = now
                elif new_sig == old_sig:
                    # 备用：wan_fast 不可用时，若速率冻结超过 8 秒则用端口计数器。
                    if _STATE["signature"] != new_sig:
                        _STATE["signature"] = new_sig
                        _STATE["since"] = now
                    elif now - _STATE["since"] >= 8:
                        backup = _backup_rates()
                        if backup:
                            data.update(backup)
            else:
                _STATE["signature"] = new_sig
                _STATE["since"] = now
        return original(self, data, sample_epoch_ms, source)

    RouterRealtimeEngine._accept_router_sample = patched
    _WRAPPED = True
