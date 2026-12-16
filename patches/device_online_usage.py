"""Per-device online-duration report for ALL stations.

The child-guard ``usage-report`` only sees DPI minute buckets, which the router
samples exclusively for devices inside the child-guard list.  That is why a
normal phone/PC shows "no data" unless it is added to 儿童上网.

This patch exposes the Hub's own device on/off events (``events.json``) as a
per-MAC online-duration report.  Every device the Hub has ever seen is covered;
no child-guard membership is required.  The algorithm is an exact mirror of the
App's ``FollowedDevicePresence`` (buildPresenceSessions / dailyPresence /
hourlyPresence), so switching the client to read this endpoint produces exactly
the same numbers it computed locally.

Endpoint (mounted by install_device_online_usage(hub)):
  GET /api/device/online-usage?mac=AA:BB:..&days=10
    -> { ok, mac, date, router, today:[{hour,minutes}], days:[{date,minutes}],
         source:"hub_events", hasData, hasPresenceEvents, generatedAt }
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

from flask import jsonify, request

_BEIJING_TZ = None


def _tz():
    global _BEIJING_TZ
    if _BEIJING_TZ is None:
        try:
            from zoneinfo import ZoneInfo
            _BEIJING_TZ = ZoneInfo("Asia/Shanghai")
        except Exception:
            _BEIJING_TZ = None
    return _BEIJING_TZ


def _now_local() -> datetime:
    tz = _tz()
    if tz is not None:
        return datetime.now(tz).replace(tzinfo=None)
    return datetime.utcnow() + timedelta(hours=8)


def _norm_mac(value: Any) -> str:
    s = "".join(ch for ch in str(value or "") if ch.isalnum())
    return s.lower()


def _event_time(e: Dict[str, Any]) -> Optional[datetime]:
    raw = str(e.get("time") or e.get("timestamp") or e.get("ts") or "").strip()
    if not raw:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return datetime.strptime(raw[:19], fmt)
        except ValueError:
            continue
    return None


def _build_sessions(events: List[Dict[str, Any]], now: datetime, device_online: bool):
    """Mirror App buildPresenceSessions: online->offline timestamp deltas."""
    ordered = sorted(events, key=lambda e: (_event_time(e) or datetime.min, _to_int(e.get("id"))))
    sessions: List[Tuple[datetime, Optional[datetime]]] = []
    active: Optional[datetime] = None
    for e in ordered:
        at = _event_time(e)
        if at is None or at > now:
            continue
        typ = str(e.get("type") or "")
        if typ == "device_online":
            if active is None:
                active = at
        elif typ == "device_offline":
            if active is None:
                continue
            if at >= active:
                sessions.append((active, at))
            active = None
    if active is not None and device_online and active <= now:
        sessions.append((active, None))
    return sessions


def _to_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _session_end(end: Optional[datetime], now: datetime) -> datetime:
    return end if end is not None else now


def _overlap_minutes(s: datetime, e: datetime, rs: datetime, re: datetime) -> int:
    start = max(s, rs)
    end = min(e, re)
    if end > start:
        return int((end - start).total_seconds() // 60)
    return 0


def _hourly(sessions, day, now) -> List[int]:
    out = []
    for hour in range(24):
        hs = datetime.combine(day, datetime.min.time()) + timedelta(hours=hour)
        he = hs + timedelta(hours=1)
        if he > now:
            he = now
        total = 0
        if he > hs:
            for s, e in sessions:
                total += _overlap_minutes(s, _session_end(e, now), hs, he)
        out.append(total)
    return out


def _daily(sessions, today, days, now) -> List[Dict[str, Any]]:
    out = []
    first = today - timedelta(days=days - 1)
    for offset in range(days):
        d = first + timedelta(days=offset)
        ds = datetime.combine(d, datetime.min.time())
        de = datetime.combine(d + timedelta(days=1), datetime.min.time())
        if de > now:
            de = now
        total = 0
        if de > ds:
            for s, e in sessions:
                total += _overlap_minutes(s, _session_end(e, now), ds, de)
        out.append({"date": d.isoformat(), "minutes": total})
    return out


def install_device_online_usage(hub):
    """Mount the all-device online usage endpoint onto the running Hub."""

    @hub.app.get("/api/device/online-usage")
    def api_device_online_usage():
        try:
            if not hub.check_read_token():
                return jsonify({"ok": False, "error": "unauthorized"}), 401
            mac_raw = str(request.args.get("mac") or "").strip()
            mac_norm = _norm_mac(mac_raw)
            if len(mac_norm) < 12:
                return jsonify({"ok": False, "errorCode": "invalid_request",
                                "error": "mac required"}), 400
            try:
                days = int(request.args.get("days") or "10")
            except (TypeError, ValueError):
                days = 10
            days = max(1, min(days, 30))

            now = _now_local()
            events = hub.load_json(hub.EVENTS_FILE, [])
            if not isinstance(events, list):
                events = []

            # App 端还会用设备当前 online 状态闭合最后一次上线；Hub 的 devices.json 有它。
            device_online = False
            try:
                state = hub.load_json(hub.DEVICES_FILE, {})
                all_devices = (state.get("online") or []) + (state.get("watched") or []) if isinstance(state, dict) else []
                for dev in all_devices:
                    if isinstance(dev, dict) and _norm_mac(dev.get("mac")) == mac_norm:
                        if bool(dev.get("online")):
                            device_online = True
                            break
            except Exception:
                device_online = False

            rel = []
            for e in events:
                typ = str(e.get("type") or "")
                if typ not in ("device_online", "device_offline"):
                    continue
                if _norm_mac(e.get("mac")) != mac_norm:
                    continue
                rel.append(e)

            sessions = _build_sessions(rel, now, device_online)
            today = now.date()
            hour_minutes = _hourly(sessions, today, now)
            today_payload = [{"hour": h, "minutes": hour_minutes[h]} for h in range(24)]
            days_payload = _daily(sessions, today, days, now)

            has_data = any(m > 0 for m in hour_minutes) or any(d["minutes"] > 0 for d in days_payload)
            router = ""
            try:
                router = str(hub._child_guard_router() or "")
            except Exception:
                router = ""

            return jsonify({
                "ok": True,
                "mac": mac_raw,
                "date": today.isoformat(),
                "router": router,
                "today": today_payload,
                "days": days_payload,
                "source": "hub_events",
                "hasData": bool(has_data),
                "hasPresenceEvents": bool(rel),
                "generatedAt": int(now.timestamp()),
            })
        except Exception as exc:  # never break the Hub on a report call
            return jsonify({"ok": False, "errorCode": "internal",
                            "error": str(exc)[:200]}), 200
