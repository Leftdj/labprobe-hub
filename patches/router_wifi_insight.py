"""Wi-Fi 能力快照（只读）。

只读固件真实字段，不做任何推算：
  radioList[]        -> 频段 / 频宽 / 工作模式 / 国家码 / 最大终端数
  radio_channel.cur_channel -> 当前信道（逗号分隔，顺序与 radioList 一致）
  encryption_list.status    -> 是否支持 WPA3 扩展枚举（5/6/7）
  ssidList[].ofdma / mumimo / axMode / beMode / roam / guest -> SSID 级高级项

为什么单独做一个模块：
  1. eWeb 的 radio_channel / encryption_list 不在 devConfig.get wireless 里，
     得单独调用；App 直连路由器会绕开 Hub 的会话，容易触发固件限流。
  2. 这些字段变化很慢（只有改配置才会变），15 秒缓存足够，
     不必占用 500ms 实时通道。

拿不到就如实返回 available=false + reason，不用空数组或默认值冒充。
"""

import threading
import time

from flask import jsonify

_TTL_SECONDS = 15.0
_CACHE = {"at": 0.0, "data": None, "reason": ""}
_LOCK = threading.Lock()

# 固件 eWeb 自己的枚举（wifi*.js: encObj），只列能确认含义的前四项；
# 5/6/7 属于 WPA3 扩展，具体名称固件未在接口里返回，故只给编号。
ENC_BASE = [
    {"code": "1", "label": "不加密", "wpa3": False},
    {"code": "2", "label": "WPA-PSK", "wpa3": False},
    {"code": "3", "label": "WPA/WPA2-PSK", "wpa3": False},
    {"code": "4", "label": "WPA2-PSK", "wpa3": False},
]
ENC_WPA3 = [
    {"code": "5", "label": "WPA3 扩展 · 码 5", "wpa3": True},
    {"code": "6", "label": "WPA3 扩展 · 码 6", "wpa3": True},
    {"code": "7", "label": "WPA3 扩展 · 码 7", "wpa3": True},
]


def _bool(value):
    return str(value).strip().lower() in ("1", "true", "on", "yes")


def _read(client):
    wireless = client.rpc("devConfig.get", "wireless")
    if not isinstance(wireless, dict):
        raise RuntimeError("固件未返回无线配置")

    radios_raw = wireless.get("radioList") or []
    channels = []
    channel_reason = ""
    try:
        rc = client.rpc("radio_channel", {})
        if isinstance(rc, dict):
            channels = [c.strip() for c in str(rc.get("cur_channel") or "").split(",")]
        else:
            channel_reason = "固件未返回 radio_channel"
    except Exception as exc:
        channel_reason = "读取信道失败：%s" % exc

    radios = []
    for idx, radio in enumerate(radios_raw):
        if not isinstance(radio, dict):
            continue
        channel = channels[idx] if idx < len(channels) else ""
        radios.append({
            "index": str(radio.get("radioIndex") or idx + 1),
            "type": str(radio.get("type") or ""),
            "country": str(radio.get("country") or ""),
            "hwmode": str(radio.get("hwmode") or ""),
            "bandWidth": str(radio.get("bandWidth") or ""),
            "channel": channel,
            "channelKnown": bool(channel),
            "enabled": _bool(radio.get("enable")),
            "maxSta": str(radio.get("maxSta") or ""),
        })

    wpa3 = None
    enc_reason = ""
    try:
        enc = client.rpc("encryption_list", {})
        if isinstance(enc, dict) and "status" in enc:
            wpa3 = _bool(enc.get("status"))
        else:
            enc_reason = "固件未返回加密能力"
    except Exception as exc:
        enc_reason = "读取加密能力失败：%s" % exc

    modes = list(ENC_BASE)
    if wpa3:
        modes.extend(ENC_WPA3)

    ssids = []
    for item in (wireless.get("ssidList") or []):
        if not isinstance(item, dict):
            continue
        ssids.append({
            "wlanId": str(item.get("wlanId") or ""),
            "ssidName": str(item.get("ssidName") or ""),
            "relatedRadio": str(item.get("relatedRadio") or ""),
            "encryptionMode": str(item.get("encryptionMode") or ""),
            "ofdma": str(item.get("ofdma") or ""),
            "mumimo": str(item.get("mumimo") or ""),
            "axMode": str(item.get("axMode") or ""),
            "beMode": str(item.get("beMode") or ""),
            "roam": str(item.get("roam") or ""),
            "guest": _bool(item.get("guest")),
            "bandSelectEnable": str(item.get("bandSelectEnable") or ""),
            "hasAdvancedFields": "ofdma" in item and "mumimo" in item,
        })

    return {
        "radios": radios,
        "channelSource": "radio_channel" if not channel_reason else "",
        "channelReason": channel_reason,
        "encryption": {
            "wpa3": wpa3,
            "modes": modes,
            "reason": enc_reason,
        },
        "ssids": ssids,
        "readAt": int(time.time()),
    }


def install_wifi_insight(hub):
    def _payload(force=False):
        now = time.time()
        with _LOCK:
            if not force and _CACHE["data"] and now - _CACHE["at"] < _TTL_SECONDS:
                return {"ok": True, "data": _CACHE["data"]}
            if not force and _CACHE["reason"] and now - _CACHE["at"] < 5.0:
                return {"ok": False, "error": "firmware_unavailable",
                        "message": _CACHE["reason"]}
            from system_tools_routes import _client
            try:
                data = _read(_client())
            except Exception as exc:
                _CACHE.update(at=now, data=None, reason=str(exc)[:200])
                return {"ok": False, "error": "firmware_unavailable",
                        "message": "固件无线信息读取失败：%s" % str(exc)[:160]}
            _CACHE.update(at=now, data=data, reason="")
            return {"ok": True, "data": data}

    @hub.app.get("/api/router/wifi/insight")
    def api_wifi_insight():
        if not hub.check_app_token():
            return jsonify({"ok": False, "error": "unauthorized"}), 401
        result = _payload(force=False)
        return jsonify(result)

    @hub.app.post("/api/router/wifi/insight/refresh")
    def api_wifi_insight_refresh():
        if not hub.check_app_token():
            return jsonify({"ok": False, "error": "unauthorized"}), 401
        return jsonify(_payload(force=True))

    print("[wifi-insight] /api/router/wifi/insight installed")
