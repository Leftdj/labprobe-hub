"""Wi-Fi 设置 / 访客 Wi-Fi 读写接口（官方无线模型，BE68 + BE72）。

为什么不用 uci 直写：
  - 「双频合一」(bandSelectEnable)、「MLO」(mld)、「频段开关」(radioList.enable)
    只存在于固件官方无线模型里，uci 没有对应 option；
  - 官方模型同时是锐捷 App / 云端的配置源，分开写会造成两份配置漂移。

两台路由器的模型结构一致，只是 RPC 不同：
  - BE68-Ultra：devConfig.get / set wireless
  - BE72-PRO ：acConfig.get / set wireless（写前剥掉 configId 等元数据）

写流程：
  1. 读当前整包配置（读写期间让 1s 实时轮询让路）
  2. 只改 ssidList / radioList 的指定字段，其余原样保留
  3. 写回
  4. 3.5 秒后回读，逐字段比对；不一致则把原始配置写回并报错

二维码：容器里没有 qrcode / PIL，且不能把访客密码发到第三方服务，
这里内置标准库实现的 QR（字节模式 / 纠错 L / 掩码 0，版本 1-9），
App 只按矩阵画方块。矩阵已与标准实现逐位比对过。
"""
from __future__ import annotations

import copy
import os
import re
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from flask import jsonify, request

_INSTALLED = False
_HUB = None
_LOG = None
_FAMILY: Optional[str] = None
_LOCK = threading.RLock()
_CACHE: Dict[str, Any] = {"at": 0.0, "data": {}}
_CACHE_TTL = 3.0
_QR_CACHE: Dict[str, Any] = {}

# 固件 encryptionMode 的全部取值（BE72 用 "open" 表示不加密，读取时归一化）。
# WPA3 两种已在 BE68-Ultra 实测：写入后回读一致，可用。
ENCRYPTION_MODES: List[Tuple[str, str]] = [
    ("wpa_wpa2-psk", "WPA/WPA2-PSK"),
    ("wpa-psk", "WPA-PSK"),
    ("wpa2-psk", "WPA2-PSK"),
    ("wpa2-psk_wpa3-sae", "WPA2/WPA3-SAE"),
    ("wpa3-sae", "WPA3-SAE"),
    ("none", "不加密"),
]
ENCRYPTION_LABELS = dict(ENCRYPTION_MODES)
MIN_KEY = 8
MAX_KEY = 64
MAX_NAME = 32

# 官方 App 的 Wi-Fi 密码字符集（逆向自锐捷星耀 1.9.15 的 checkHomeWifiPassword）：
#   /^[a-zA-Z0-9@<=>[]!#$*().]{8,64}$/
# 固件对字符集外的字符只回一个笼统的"密码错误"，所以在 Hub 这里先拦住并说明原因。
PASSWORD_CHARSET = re.compile(r"^[a-zA-Z0-9@<=>\[\]!#$*().]+$")


def _check_password(password: str) -> Optional[str]:
    """返回中文错误原因；None 表示通过。"""
    if len(password) < MIN_KEY or len(password) > MAX_KEY:
        return "Wi-Fi 密码需为 %d-%d 位，当前 %d 位" % (MIN_KEY, MAX_KEY, len(password))
    if not PASSWORD_CHARSET.match(password):
        return ("Wi-Fi 密码含固件不支持的字符。仅允许：字母、数字和 "
                "@ < = > [ ] ! # $ * ( ) .")
    return None

# 访客限速：不在 wireless 模型里，而是独立的 acConfig 模块 guest_flowctrl
# （实测 BE72：acConfig.get guest_flowctrl -> guest_enable/upload_band/download_band，
#  单位 Kbps，默认 1024000；BE68 无此模块，返回 rcode 03510001）。
GUEST_FLOW_MODULE = "guest_flowctrl"
GUEST_FLOW_META = ("configId", "configTime", "currentTime", "subConfigId", "version",
                   "networkId", "groupId")
RATE_MIN_KBPS = 1
RATE_MAX_KBPS = 1024000
RATE_LIMIT_REASON = "该固件没有访客限速模块（acConfig guest_flowctrl 不存在）"
SCHEDULE_REASON = "固件只读返回 tmMode / tmngtName，本页不提供改期"


class WifiPageError(Exception):
    def __init__(self, message: str, code: int = 400):
        super().__init__(message)
        self.code = code


# ---------------------------------------------------------------------------
# QR（纯标准库）
# ---------------------------------------------------------------------------
_VERSION_L: Dict[int, Tuple[int, int, int]] = {
    1: (19, 7, 1), 2: (34, 10, 1), 3: (55, 15, 1), 4: (80, 20, 1), 5: (108, 26, 1),
    6: (68, 18, 2), 7: (78, 20, 2), 8: (97, 24, 2), 9: (116, 30, 2),
}
_ALIGNMENT: Dict[int, List[int]] = {
    1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30],
    6: [6, 34], 7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46],
}


def _gf_mul(a: int, b: int) -> int:
    result = 0
    while b:
        if b & 1:
            result ^= a
        b >>= 1
        a <<= 1
        if a & 0x100:
            a ^= 0x11D
    return result


def _rs_generator(degree: int) -> List[int]:
    poly = [1]
    root = 1
    for _ in range(degree):
        new = [0] * (len(poly) + 1)
        for i, coef in enumerate(poly):
            new[i] ^= coef
            new[i + 1] ^= _gf_mul(coef, root)
        poly = new
        root = _gf_mul(root, 2)
    return poly


def _rs_remainder(data: List[int], degree: int) -> List[int]:
    gen = _rs_generator(degree)
    rem = [0] * degree
    for byte in data:
        factor = byte ^ rem[0]
        rem = rem[1:] + [0]
        for i in range(degree):
            rem[i] ^= _gf_mul(gen[i + 1], factor)
    return rem


def _pick_version(length: int) -> int:
    for version in range(1, 10):
        data_codewords, _, blocks = _VERSION_L[version]
        if length <= data_codewords * blocks - 2:
            return version
    raise WifiPageError("二维码内容过长", 400)


def _bit_stream(payload: bytes, version: int) -> List[int]:
    bits: List[int] = []

    def push(value: int, width: int) -> None:
        for i in range(width - 1, -1, -1):
            bits.append((value >> i) & 1)

    push(0b0100, 4)
    push(len(payload), 8)
    for byte in payload:
        push(byte, 8)
    data_codewords, _, blocks = _VERSION_L[version]
    total = data_codewords * blocks
    capacity_bits = total * 8
    push(0, min(4, capacity_bits - len(bits)))
    while len(bits) % 8:
        bits.append(0)
    codewords = [int("".join(str(b) for b in bits[i:i + 8]), 2) for i in range(0, len(bits), 8)]
    pads = (0xEC, 0x11)
    index = 0
    while len(codewords) < total:
        codewords.append(pads[index % 2])
        index += 1
    return codewords


def _interleave(codewords: List[int], version: int) -> List[int]:
    data_codewords, ec_codewords, blocks = _VERSION_L[version]
    data_blocks = [codewords[i * data_codewords:(i + 1) * data_codewords] for i in range(blocks)]
    ec_blocks = [_rs_remainder(block, ec_codewords) for block in data_blocks]
    out: List[int] = []
    for i in range(data_codewords):
        for block in data_blocks:
            out.append(block[i])
    for i in range(ec_codewords):
        for block in ec_blocks:
            out.append(block[i])
    return out


def _format_bits(mask: int = 0) -> int:
    data = (0b01 << 3) | mask
    value = data << 10
    poly = 0b10100110111
    for shift in range(14, 9, -1):
        if (value >> shift) & 1:
            value ^= poly << (shift - 10)
    return ((data << 10) | value) ^ 0b101010000010010


def qr_matrix(text: str, mask: int = 0) -> Dict[str, Any]:
    payload = text.encode("utf-8")
    version = _pick_version(len(payload))
    size = 17 + version * 4
    modules = [[False] * size for _ in range(size)]
    reserved = [[False] * size for _ in range(size)]

    def set_module(r: int, c: int, dark: bool) -> None:
        if 0 <= r < size and 0 <= c < size:
            modules[r][c] = dark
            reserved[r][c] = True

    def finder(top: int, left: int) -> None:
        for r in range(-1, 8):
            for c in range(-1, 8):
                rr, cc = top + r, left + c
                if not (0 <= rr < size and 0 <= cc < size):
                    continue
                inside = 0 <= r <= 6 and 0 <= c <= 6
                border = r in (0, 6) or c in (0, 6)
                center = 2 <= r <= 4 and 2 <= c <= 4
                set_module(rr, cc, inside and (border or center))

    finder(0, 0)
    finder(0, size - 7)
    finder(size - 7, 0)

    for i in range(8, size - 8):
        dark = i % 2 == 0
        set_module(6, i, dark)
        set_module(i, 6, dark)

    for row in _ALIGNMENT[version]:
        for col in _ALIGNMENT[version]:
            if (row < 8 and col < 8) or (row < 8 and col > size - 9) or (row > size - 9 and col < 8):
                continue
            for r in range(-2, 3):
                for c in range(-2, 3):
                    set_module(row + r, col + c, max(abs(r), abs(c)) != 1)

    set_module(size - 8, 8, True)

    fmt = _format_bits(mask)
    for i in range(15):
        bit = (fmt >> i) & 1 == 1
        if i < 6:
            set_module(i, 8, bit)
        elif i < 8:
            set_module(i + 1, 8, bit)
        else:
            set_module(size - 15 + i, 8, bit)
        if i < 8:
            set_module(8, size - 1 - i, bit)
        elif i < 9:
            set_module(8, 15 - i - 1 + 1, bit)
        else:
            set_module(8, 15 - i - 1, bit)

    data = _interleave(_bit_stream(payload, version), version)
    total_bits = len(data) * 8
    index = 0
    col = size - 1
    upward = True
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for row in rows:
            for offset in (0, 1):
                c = col - offset
                if reserved[row][c]:
                    continue
                bit = False
                if index < total_bits:
                    bit = (data[index >> 3] >> (7 - (index & 7))) & 1 == 1
                    index += 1
                if mask == 0 and (row + c) % 2 == 0:
                    bit = not bit
                modules[row][c] = bit
        upward = not upward
        col -= 2

    return {
        "version": version,
        "size": size,
        "mask": mask,
        "modules": ["".join("1" if cell else "0" for cell in row) for row in modules],
    }


# ---------------------------------------------------------------------------
# 固件读写
# ---------------------------------------------------------------------------

def _now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def _flag(value: Any) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _text(value: Any) -> str:
    return str(value or "").strip()


def _be72_markers() -> Tuple[str, ...]:
    """主路由器名的额外 BE72 识别关键字（部署方按需配置，默认空）。"""
    raw = os.environ.get("LABPROBE_BE72_ROUTER_MARKERS", "")
    return tuple(item.strip().lower() for item in raw.split(",") if item.strip())


def _family() -> str:
    global _FAMILY
    if _FAMILY:
        return _FAMILY
    name = ""
    try:
        name = str(_HUB.primary_router_name() or "")
    except Exception:
        pass
    low = name.lower()
    _FAMILY = "be72" if ("be72" in low or any(m in low for m in _be72_markers())) else "be68"
    return _FAMILY


def _client():
    from system_tools_routes import _client as build_client

    return build_client()


def _gate(paused: bool) -> None:
    try:
        from router_native_realtime import CONFIG_GATE

        if paused:
            CONFIG_GATE.set()
        else:
            CONFIG_GATE.clear()
    except Exception:
        pass


def _be72():
    import router_be72_wireless as module

    return module


def _read_config() -> Dict[str, Any]:
    global _FAMILY
    _gate(True)
    try:
        try:
            if _family() == "be72":
                cfg = _be72()._read()
            else:
                cfg = _client().rpc("devConfig.get", "wireless")
        except Exception:
            # 主路由器名不含机型标记时，按名字判定的机型族可能不准：
            # 换一个 RPC 入口再试一次，成功才把判定结果固化。读配置是幂等只读操作，
            # 两次都失败会原样抛出，不会掩盖真实错误。
            switched = "be68" if _family() == "be72" else "be72"
            if switched == "be72":
                cfg = _be72()._read()
            else:
                cfg = _client().rpc("devConfig.get", "wireless")
            _FAMILY = switched
            try:
                if _LOG is not None:
                    _LOG.info("[wifi-page] router family switched to %s after read failure", switched)
            except Exception:
                pass
    finally:
        _gate(False)
    if not isinstance(cfg, dict) or not isinstance(cfg.get("ssidList"), list):
        raise WifiPageError("固件未返回无线配置", 502)
    return cfg


def _write_config(config: Dict[str, Any]) -> None:
    _gate(True)
    try:
        if _family() == "be72":
            module = _be72()
            payload = {k: v for k, v in config.items() if k not in module.META}
            module._rpc().rpc("acConfig.set", "wireless", payload)
        else:
            _client().rpc("devConfig.set", "wireless", config)
    finally:
        _gate(False)


def _flow_root() -> Dict[str, Any]:
    """读访客限速模块的原始响应（两家固件 RPC 入口不同）。"""
    _gate(True)
    try:
        if _family() == "be72":
            return _be72()._rpc().rpc("acConfig.get", GUEST_FLOW_MODULE) or {}
        return _client().rpc("acConfig.get", GUEST_FLOW_MODULE) or {}
    finally:
        _gate(False)


def _flow_data(root: Any) -> Optional[Dict[str, Any]]:
    """从响应里取出限速对象；模块不存在或读取失败返回 None。"""
    if not isinstance(root, dict):
        return None
    data = root.get("data")
    if isinstance(data, dict):
        if _text(data.get("rcode")):
            return None
        if "guest_enable" in data or "upload_band" in data:
            return data
        return None
    if "guest_enable" in root or "upload_band" in root:
        return root
    return None


def _kbps_int(value: Any) -> int:
    try:
        number = int(float(str(value).strip()))
    except (TypeError, ValueError):
        return 0
    return max(0, min(number, RATE_MAX_KBPS))


def _rate_limit_read() -> Dict[str, Any]:
    try:
        data = _flow_data(_flow_root())
    except Exception as exc:  # noqa: BLE001
        return {"supported": False, "enabled": False, "uploadKbps": 0,
                "downloadKbps": 0, "maxKbps": RATE_MAX_KBPS,
                "reason": "读取限速配置失败：%s" % str(exc)[:60],
                "source": "acConfig.get " + GUEST_FLOW_MODULE}
    if data is None:
        return {"supported": False, "enabled": False, "uploadKbps": 0,
                "downloadKbps": 0, "maxKbps": RATE_MAX_KBPS,
                "reason": RATE_LIMIT_REASON,
                "source": "acConfig.get " + GUEST_FLOW_MODULE}
    return {
        "supported": True,
        "enabled": _flag(data.get("guest_enable")),
        "uploadKbps": _kbps_int(data.get("upload_band")),
        "downloadKbps": _kbps_int(data.get("download_band")),
        "maxKbps": RATE_MAX_KBPS,
        "reason": "",
        "source": "acConfig.get " + GUEST_FLOW_MODULE,
    }


def _rate_limit_write(enabled: bool, upload: int, download: int) -> None:
    data = _flow_data(_flow_root())
    if data is None:
        raise WifiPageError(RATE_LIMIT_REASON, 400)
    body = {k: v for k, v in data.items() if k not in GUEST_FLOW_META}
    body["guest_enable"] = "on" if enabled else "off"
    body["upload_band"] = str(int(upload))
    body["download_band"] = str(int(download))
    _gate(True)
    try:
        if _family() == "be72":
            _be72()._rpc().rpc("acConfig.set", GUEST_FLOW_MODULE, body)
        else:
            _client().rpc("acConfig.set", GUEST_FLOW_MODULE, body)
    finally:
        _gate(False)


def _rate_limit_validate(patch: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """校验并归一化限速字段，返回 (变更, 期望值)。"""
    current = _rate_limit_read()
    if not current["supported"]:
        raise WifiPageError(current["reason"] or RATE_LIMIT_REASON, 400)
    enabled = bool(patch.get("enabled", current["enabled"]))
    upload = _kbps_int(patch.get("uploadKbps", current["uploadKbps"]))
    download = _kbps_int(patch.get("downloadKbps", current["downloadKbps"]))
    if enabled:
        for label, value in (("最大上传速度", upload), ("最大下载速度", download)):
            if value < RATE_MIN_KBPS:
                raise WifiPageError("%s需填写 1-%d Kbps" % (label, RATE_MAX_KBPS), 400)
    return (
        {"enabled": enabled, "uploadKbps": upload, "downloadKbps": download},
        {"enabled": enabled, "uploadKbps": upload, "downloadKbps": download},
    )


def _ssid_rows(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [row for row in (config.get("ssidList") or []) if isinstance(row, dict)]


def _radio_rows(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [row for row in (config.get("radioList") or []) if isinstance(row, dict)]


def _primary_ssid(config: Dict[str, Any]) -> Dict[str, Any]:
    rows = _ssid_rows(config)
    for row in rows:
        if not _flag(row.get("guest")) and "," in _text(row.get("relatedRadio")):
            return row
    for row in rows:
        if not _flag(row.get("guest")):
            return row
    return rows[0] if rows else {}


def _guest_rows(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [row for row in _ssid_rows(config) if _flag(row.get("guest"))]


def _game_rows(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Game Wi-Fi = 官方固件里的 5G 专用独立 SSID。

    实测（BE68-Ultra）：wlanId=5, relatedRadio='2', guest=false,
    ssidName='@Ruijie-sCD7B_Game'。识别规则不依赖硬编码 wlanId：
    排除访客 SSID 与主 SSID（双频或单频的普通 SSID），
    仅保留 relatedRadio 只有 '2'（5G）的条目，这样 BE72 也能适配。
    """
    primary = _primary_ssid(config)
    primary_id = _text(primary.get("wlanId")) if primary else ""
    out: List[Dict[str, Any]] = []
    for row in _ssid_rows(config):
        if _flag(row.get("guest")):
            continue
        if primary_id and _text(row.get("wlanId")) == primary_id:
            continue
        parts = [p.strip() for p in _text(row.get("relatedRadio")).split(",") if p.strip()]
        if set(parts) == {"2"}:
            out.append(row)
    return out


_BAND_BY_INDEX = {"1": "2.4G", "2": "5G"}


def _bands_of(row: Dict[str, Any]) -> List[str]:
    parts = [p.strip() for p in _text(row.get("relatedRadio")).split(",") if p.strip()]
    bands = sorted({_BAND_BY_INDEX.get(p, "") for p in parts} - {""},
                   key=lambda b: 0 if b == "2.4G" else 1)
    return bands or ["2.4G"]


def _enc_key(raw: Any) -> str:
    value = _text(raw).lower()
    return "none" if value in ("open", "none", "") else value


def _enc_value(key: str) -> str:
    if key == "none":
        return "open" if _family() == "be72" else "none"
    return key


def _view(config: Dict[str, Any], rate_limit: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    ssid = _primary_ssid(config)
    radios = _radio_rows(config)
    enc = _enc_key(ssid.get("encryptionMode"))
    mlo_field = "mld" in ssid
    mlo_allowed = enc not in ("none", "wpa-psk")
    mlo_reason = ""
    if not mlo_field:
        mlo_reason = "固件无线配置未提供 MLO 字段"
    elif not mlo_allowed:
        mlo_reason = "固件不允许 %s 加密下开启 MLO" % ENCRYPTION_LABELS.get(enc, enc)

    game_rows = _game_rows(config)
    game_slots = []
    for row in game_rows:
        game_slots.append({
            "wlanId": _text(row.get("wlanId")),
            "band": "5G",
            "name": _text(row.get("ssidName")),
            "password": _text(row.get("password")),
            "hidden": _flag(row.get("ishidden")),
            "enabled": _flag(row.get("enable")),
            "encryptionMode": _enc_key(row.get("encryptionMode")),
            "encryptionLabel": ENCRYPTION_LABELS.get(
                _enc_key(row.get("encryptionMode")), _enc_key(row.get("encryptionMode"))),
        })

    guest_rows = _guest_rows(config)
    guest_slots = []
    for row in guest_rows:
        for band in _bands_of(row):
            guest_slots.append({
                "wlanId": _text(row.get("wlanId")),
                "band": band,
                "name": _text(row.get("ssidName")),
                "password": _text(row.get("password")),
                "hidden": _flag(row.get("ishidden")),
                "enabled": _flag(row.get("enable")),
                "encryptionMode": _enc_key(row.get("encryptionMode")),
                "encryptionLabel": ENCRYPTION_LABELS.get(
                    _enc_key(row.get("encryptionMode")), _enc_key(row.get("encryptionMode"))),
                "timeName": _text((row.get("tmValue") or {}).get("tmngtName")),
                "timeMode": _text(row.get("tmMode")),
            })

    return {
        "ssid": {
            "wlanId": _text(ssid.get("wlanId")),
            "name": _text(ssid.get("ssidName")),
            "password": _text(ssid.get("password")),
            "hidden": _flag(ssid.get("ishidden")),
            "encryptionMode": enc,
            "encryptionLabel": ENCRYPTION_LABELS.get(enc, enc),
            "bandSelect": _flag(ssid.get("bandSelectEnable")),
            "mlo": _flag(ssid.get("mld")),
            "relatedRadio": _text(ssid.get("relatedRadio")),
            "guest": _flag(ssid.get("guest")),
        },
        "radios": [
            {
                "band": _text(row.get("type")),
                "index": _text(row.get("radioIndex")),
                "enabled": _flag(row.get("enable")),
                "hwmode": _text(row.get("hwmode")),
                "bandWidth": _text(row.get("bandWidth")),
            }
            for row in radios
        ],
        "encryptionModes": [{"key": key, "label": label} for key, label in ENCRYPTION_MODES],
        "mloAvailable": bool(mlo_field),
        "mloAllowed": bool(mlo_field and mlo_allowed),
        "mloReason": mlo_reason,
        "guest": {
            "configured": bool(guest_rows),
            "enabled": any(_flag(row.get("enable")) for row in guest_rows),
            "slots": guest_slots,
            "rateLimit": rate_limit if rate_limit is not None else _rate_limit_read(),
            "schedule": {
                "supported": False,
                "reason": SCHEDULE_REASON,
                "value": guest_slots[0]["timeName"] if guest_slots else "",
            },
            "reason": "" if guest_rows else (
                "该固件支持访客 Wi-Fi，但当前没有已保存的访客 SSID"
                "（后台里看到的 @Ruijie-guest-XXXX 只是未保存的默认名）"),
        },
        "game": {
            "configured": bool(game_slots),
            "enabled": any(slot["enabled"] for slot in game_slots),
            "slots": game_slots,
            "reason": "" if game_slots else (
                "固件未提供 5 GHz 游戏 Wi-Fi 专用 SSID；不显示该功能，不伪造开关"),
        },
        "router": _family(),
        "readAt": _now_iso(),
        "source": "devConfig.get wireless" if _family() == "be68" else "acConfig.get wireless",
    }



# 访客 SSID 的槽位约定（与 BE72 实测一致）：wlanId 7 = 5G，wlanId 8 = 2.4G。
# 双频合一用一条 relatedRadio="1,2" 的条目，与主 SSID 同结构。
GUEST_SLOT_BY_BAND = {"2.4G": "8", "5G": "7"}
ENC_CODE = {"none": "1", "wpa-psk": "2", "wpa_wpa2-psk": "3", "wpa2-psk": "4"}


def _guest_template(config: Dict[str, Any], wlan_id: str, related: str,
                    name: str, password: str, encryption: str,
                    hidden: bool = False) -> Dict[str, Any]:
    """以主 SSID 为模板造一条访客条目，避免漏字段导致固件拒绝。"""
    base = copy.deepcopy(_primary_ssid(config))
    if not base:
        raise WifiPageError("固件未返回可复制的 SSID 模板", 502)
    base["wlanId"] = wlan_id
    base["relatedRadio"] = related
    base["ssidName"] = name
    base["password"] = password
    base["encryptionMode"] = _enc_value(encryption)
    base["enc"] = ENC_CODE.get(encryption, "3")
    base["guest"] = "true"
    base["enable"] = "true"
    base["bandSelectEnable"] = "false"
    base["mld"] = "0"
    base["use_wifi_pwd"] = "true" if encryption != "none" else "false"
    base["ishidden"] = "true" if hidden else "false"
    radios = {part.strip() for part in related.split(",") if part.strip()}
    apply_list = base.get("apply")
    if isinstance(apply_list, list):
        kept = [item for item in apply_list
                if isinstance(item, dict) and _text(item.get("ra")) in radios]
        base["apply"] = kept or apply_list
    return base


def _create_guest(config: Dict[str, Any], spec: Dict[str, Any]) -> Dict[str, Any]:
    """在 ssidList 追加访客条目；支持双频合一单条，或多条独立命名。"""
    if _guest_rows(config):
        raise WifiPageError("该路由器已存在访客 SSID，请直接编辑", 409)

    plans: List[Tuple[str, str, Dict[str, Any]]] = []
    items = spec.get("items")
    if isinstance(items, list) and items:
        for item in items:
            if not isinstance(item, dict):
                continue
            band = _text(item.get("band")).replace("GHz", "G").replace("ghz", "g").upper()
            slot = GUEST_SLOT_BY_BAND.get(band)
            if not slot:
                raise WifiPageError("未知频段：%s" % band, 400)
            plans.append((slot, "1" if band == "2.4G" else "2", item))
    elif bool(spec.get("dualBand", True)):
        plans.append(("7", "1,2", spec))
    else:
        plans.append(("8", "1", spec))
        plans.append(("7", "2", spec))

    if not plans:
        raise WifiPageError("没有可创建的频段", 400)

    used = {_text(row.get("wlanId")) for row in _ssid_rows(config)}
    expect = []
    for wlan_id, related, item in plans:
        if wlan_id in used:
            raise WifiPageError("槽位 %s 已被占用，无法创建访客 Wi-Fi" % wlan_id, 409)
        name = _text(item.get("name"))
        password = str(item.get("password") or "")
        encryption = _text(item.get("encryptionMode")).lower() or "wpa_wpa2-psk"
        if not name:
            raise WifiPageError("访客 Wi-Fi 名称不能为空", 400)
        if len(name) > MAX_NAME:
            raise WifiPageError("访客 Wi-Fi 名称不能超过 %d 个字符" % MAX_NAME, 400)
        if encryption not in ENCRYPTION_LABELS:
            raise WifiPageError("固件不支持该加密方式：%s" % encryption, 400)
        if encryption != "none":
            reason = _check_password(password)
            if reason:
                raise WifiPageError("访客 " + reason, 400)
        config["ssidList"].append(
            _guest_template(config, wlan_id, related, name, password, encryption,
                            bool(item.get("hidden", spec.get("hidden", False)))))
        used.add(wlan_id)
        expect.append((wlan_id, {"name": name, "encryptionMode": encryption}))
    return {"expect": expect}


def _delete_guest(config: Dict[str, Any], spec: Dict[str, Any]) -> List[str]:
    """从 ssidList 移除指定访客条目；未指定则移除全部访客。"""
    rows = _guest_rows(config)
    if not rows:
        raise WifiPageError("当前没有可删除的访客 SSID", 400)
    wanted = [_text(x) for x in (spec.get("wlanIds") or []) if _text(x)]
    targets = [r for r in rows if not wanted or _text(r.get("wlanId")) in wanted]
    if not targets:
        raise WifiPageError("指定的访客槽位不存在", 404)
    ids = {_text(r.get("wlanId")) for r in targets}
    config["ssidList"] = [r for r in _ssid_rows(config) if _text(r.get("wlanId")) not in ids]
    return sorted(ids)


def _validate_ssid(row: Dict[str, Any], patch: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """把 patch 应用到单条 SSID，返回 (变更字典, 用于回读比对的期望值)。"""
    changed: Dict[str, Any] = {}
    expect: Dict[str, Any] = {}
    name = _text(row.get("ssidName"))
    password = _text(row.get("password"))
    encryption = _enc_key(row.get("encryptionMode"))
    mlo = _flag(row.get("mld"))

    if "name" in patch:
        name = _text(patch.get("name"))
        if not name:
            raise WifiPageError("Wi-Fi 名称不能为空", 400)
        if len(name) > MAX_NAME:
            raise WifiPageError("Wi-Fi 名称不能超过 %d 个字符" % MAX_NAME, 400)
    if "password" in patch:
        password = str(patch.get("password") or "")
    if "encryptionMode" in patch:
        encryption = _text(patch.get("encryptionMode")).lower()
        if encryption not in ENCRYPTION_LABELS:
            raise WifiPageError("固件不支持该加密方式：%s" % encryption, 400)
    if "password" in patch or "encryptionMode" in patch:
        if encryption != "none":
            # 长度 + 字符集一起校验，避免用户只看到固件那句笼统的"密码错误"。
            reason = _check_password(password)
            if reason:
                raise WifiPageError(reason, 400)
    if "mlo" in patch:
        mlo = bool(patch.get("mlo"))
        if mlo and encryption in ("none", "wpa-psk"):
            raise WifiPageError("固件不允许 %s 加密下开启 MLO" % ENCRYPTION_LABELS[encryption], 400)

    if "name" in patch:
        row["ssidName"] = name
        changed["name"] = name
        expect["name"] = name
    if "password" in patch:
        row["password"] = password
        changed["password"] = "***"
        expect["password"] = password
    if "encryptionMode" in patch:
        row["encryptionMode"] = _enc_value(encryption)
        changed["encryptionMode"] = encryption
        expect["encryptionMode"] = encryption
    if "hidden" in patch:
        value = bool(patch.get("hidden"))
        row["ishidden"] = "true" if value else "false"
        changed["hidden"] = value
        expect["hidden"] = value
    if "mlo" in patch:
        row["mld"] = "1" if mlo else "0"
        changed["mlo"] = mlo
        expect["mlo"] = mlo
    return changed, expect


def _apply(config: Dict[str, Any], payload: Dict[str, Any]) -> Dict[str, Any]:
    ssid = _primary_ssid(config)
    if not ssid:
        raise WifiPageError("固件未返回可编辑的 SSID", 502)

    changed: Dict[str, Any] = {}
    expect: Dict[str, Any] = {}

    ssid_patch = {k: payload[k] for k in ("name", "password", "encryptionMode", "hidden", "mlo") if k in payload}
    if ssid_patch:
        part_changed, part_expect = _validate_ssid(ssid, ssid_patch)
        changed.update(part_changed)
        expect.update(part_expect)

    if "bandSelect" in payload:
        value = bool(payload.get("bandSelect"))
        ssid["bandSelectEnable"] = "true" if value else "false"
        changed["bandSelect"] = value
        expect["bandSelect"] = value

    radios = payload.get("radios")
    if isinstance(radios, dict) and radios:
        for row in _radio_rows(config):
            band = _text(row.get("type"))
            if band in radios:
                enabled = bool(radios[band])
                row["enable"] = "true" if enabled else "false"
                changed.setdefault("radios", {})[band] = enabled
                expect.setdefault("radios", {})[band] = enabled

    guest = payload.get("guest")
    if isinstance(guest, dict) and guest:
        removal = guest.get("delete")
        if isinstance(removal, dict):
            removed = _delete_guest(config, removal)
            changed["guestDeleted"] = removed
            expect["guestDeleted"] = removed
        spec = guest.get("create")
        if isinstance(spec, dict) and spec:
            created = _create_guest(config, spec)
            changed["guestCreated"] = [wlan_id for wlan_id, _ in created["expect"]]
            expect["guestCreated"] = created["expect"]
        rows = _guest_rows(config)
        # 刚删除完则允许为空；其余情况说明本来就没有访客可改。
        if not rows and not changed.get("guestDeleted"):
            raise WifiPageError("该路由器未配置访客 Wi-Fi；请先添加一条访客 SSID", 400)
        if "enabled" in guest:
            value = bool(guest.get("enabled"))
            for row in rows:
                row["enable"] = "true" if value else "false"
            changed["guestEnabled"] = value
            expect["guestEnabled"] = value
        rate = guest.get("rateLimit")
        if isinstance(rate, dict) and rate:
            part_changed, part_expect = _rate_limit_validate(rate)
            changed["rateLimit"] = part_changed
            expect["rateLimit"] = part_expect
        slots = guest.get("slots")
        if isinstance(slots, list):
            expect_slots = []
            for item in slots:
                if not isinstance(item, dict):
                    continue
                wlan_id = _text(item.get("wlanId"))
                target = next((row for row in rows if _text(row.get("wlanId")) == wlan_id), None)
                if target is None:
                    raise WifiPageError("访客 SSID %s 不存在" % wlan_id, 404)
                patch = {k: item[k] for k in ("name", "password", "encryptionMode", "hidden") if k in item}
                part_changed, part_expect = _validate_ssid(target, patch)
                changed.setdefault("guestSlots", {})[wlan_id] = part_changed
                expect_slots.append((wlan_id, part_expect))
            if expect_slots:
                expect["guestSlots"] = expect_slots

    game = payload.get("game")
    if isinstance(game, dict) and game:
        rows = _game_rows(config)
        if not rows:
            raise WifiPageError("该路由器未提供 Game Wi-Fi 专用 SSID", 404)
        if "enabled" in game:
            value = bool(game.get("enabled"))
            for row in rows:
                row["enable"] = "true" if value else "false"
            changed["gameEnabled"] = value
            expect["gameEnabled"] = value
        slots = game.get("slots")
        if isinstance(slots, list):
            expect_slots = []
            for item in slots:
                if not isinstance(item, dict):
                    continue
                wlan_id = _text(item.get("wlanId"))
                target = next((r for r in rows if _text(r.get("wlanId")) == wlan_id), None)
                if target is None:
                    raise WifiPageError("Game Wi-Fi SSID %s 不存在" % wlan_id, 404)
                patch = {k: item[k] for k in ("name", "password", "encryptionMode", "hidden") if k in item}
                part_changed, part_expect = _validate_ssid(target, patch)
                changed.setdefault("gameSlots", {})[wlan_id] = part_changed
                expect_slots.append((wlan_id, part_expect))
            if expect_slots:
                expect["gameSlots"] = expect_slots

    return {"changed": changed, "expect": expect}


def _matches(config: Dict[str, Any], expect: Dict[str, Any]) -> Tuple[bool, List[str]]:
    ssid = _primary_ssid(config)
    bad: List[str] = []
    if "name" in expect and _text(ssid.get("ssidName")) != expect["name"]:
        bad.append("name")
    if "password" in expect and _text(ssid.get("password")) != expect["password"]:
        bad.append("password")
    if "encryptionMode" in expect and _enc_key(ssid.get("encryptionMode")) != expect["encryptionMode"]:
        bad.append("encryptionMode")
    if "hidden" in expect and _flag(ssid.get("ishidden")) != expect["hidden"]:
        bad.append("hidden")
    if "bandSelect" in expect and _flag(ssid.get("bandSelectEnable")) != expect["bandSelect"]:
        bad.append("bandSelect")
    if "mlo" in expect and _flag(ssid.get("mld")) != expect["mlo"]:
        bad.append("mlo")
    if "radios" in expect:
        actual = {_text(row.get("type")): _flag(row.get("enable")) for row in _radio_rows(config)}
        for band, enabled in expect["radios"].items():
            if actual.get(band) != enabled:
                bad.append("radio:%s" % band)
    if "guestEnabled" in expect:
        rows = _guest_rows(config)
        if not rows or any(_flag(row.get("enable")) != expect["guestEnabled"] for row in rows):
            bad.append("guest:enabled")
    for wlan_id in expect.get("guestDeleted", []):
        if any(_text(r.get("wlanId")) == wlan_id for r in _guest_rows(config)):
            bad.append("delete:%s" % wlan_id)
    for wlan_id, part in expect.get("guestCreated", []):
        row = next((r for r in _guest_rows(config) if _text(r.get("wlanId")) == wlan_id), None)
        if row is None:
            bad.append("create:%s" % wlan_id)
            continue
        if "name" in part and _text(row.get("ssidName")) != part["name"]:
            bad.append("create:%s:name" % wlan_id)
        if "encryptionMode" in part and _enc_key(row.get("encryptionMode")) != part["encryptionMode"]:
            bad.append("create:%s:encryption" % wlan_id)
    for wlan_id, part in expect.get("guestSlots", []):
        row = next((r for r in _guest_rows(config) if _text(r.get("wlanId")) == wlan_id), None)
        if row is None:
            bad.append("guest:%s" % wlan_id)
            continue
        if "name" in part and _text(row.get("ssidName")) != part["name"]:
            bad.append("guest:%s:name" % wlan_id)
        if "password" in part and _text(row.get("password")) != part["password"]:
            bad.append("guest:%s:password" % wlan_id)
        if "encryptionMode" in part and _enc_key(row.get("encryptionMode")) != part["encryptionMode"]:
            bad.append("guest:%s:encryption" % wlan_id)
        if "hidden" in part and _flag(row.get("ishidden")) != part["hidden"]:
            bad.append("guest:%s:hidden" % wlan_id)
    if "gameEnabled" in expect:
        rows = _game_rows(config)
        if not rows or any(_flag(row.get("enable")) != expect["gameEnabled"] for row in rows):
            bad.append("game:enabled")
    for wlan_id, part in expect.get("gameSlots", []):
        row = next((r for r in _game_rows(config) if _text(r.get("wlanId")) == wlan_id), None)
        if row is None:
            bad.append("game:%s" % wlan_id)
            continue
        if "name" in part and _text(row.get("ssidName")) != part["name"]:
            bad.append("game:%s:name" % wlan_id)
        if "password" in part and _text(row.get("password")) != part["password"]:
            bad.append("game:%s:password" % wlan_id)
        if "encryptionMode" in part and _enc_key(row.get("encryptionMode")) != part["encryptionMode"]:
            bad.append("game:%s:encryption" % wlan_id)
        if "hidden" in part and _flag(row.get("ishidden")) != part["hidden"]:
            bad.append("game:%s:hidden" % wlan_id)
    if "rateLimit" in expect:
        actual = _rate_limit_read()
        if not actual.get("supported"):
            bad.append("rateLimit")
        else:
            if bool(actual.get("enabled")) != expect["rateLimit"]["enabled"]:
                bad.append("rateLimit:enabled")
            if int(actual.get("uploadKbps") or 0) != expect["rateLimit"]["uploadKbps"]:
                bad.append("rateLimit:upload")
            if int(actual.get("downloadKbps") or 0) != expect["rateLimit"]["downloadKbps"]:
                bad.append("rateLimit:download")
    return (not bad), bad


def install_wifi_page(hub) -> None:
    global _INSTALLED, _HUB, _LOG, _FAMILY
    if _INSTALLED:
        return
    _INSTALLED = True
    _HUB = hub
    _LOG = getattr(hub, "LOGGER", None)
    _FAMILY = None

    bypass = getattr(hub, "DATA_LOCK_BYPASS_PREFIXES", ())
    for path in ("/api/router/wifi/page", "/api/router/wifi/qr"):
        if path not in bypass:
            try:
                hub.DATA_LOCK_BYPASS_PREFIXES = tuple(hub.DATA_LOCK_BYPASS_PREFIXES) + (path,)
            except Exception:
                pass

    @hub.app.get("/api/router/wifi/page")
    def api_wifi_page_get():
        if not hub.check_app_token():
            return jsonify({"ok": False, "error": "unauthorized"}), 401
        try:
            with _LOCK:
                now = time.time()
                if _CACHE.get("data") and now - _CACHE.get("at", 0.0) < _CACHE_TTL:
                    return jsonify(_CACHE["data"])
            payload = {"ok": True, "data": _view(_read_config())}
            with _LOCK:
                _CACHE.update({"at": time.time(), "data": payload})
            return jsonify(payload)
        except WifiPageError as exc:
            return jsonify({"ok": False, "error": "wifi_page_failed", "message": str(exc)}), exc.code
        except Exception as exc:  # noqa: BLE001
            if _LOG is not None:
                _LOG.warning("wifi page read failed: %s", exc)
            return jsonify({"ok": False, "error": "wifi_page_failed", "message": str(exc)[:200]}), 502

    @hub.app.get("/api/router/wifi/qr")
    def api_wifi_qr():
        if not hub.check_app_token():
            return jsonify({"ok": False, "error": "unauthorized"}), 401
        text = _text(request.args.get("text"))
        if not text or len(text.encode("utf-8")) > 200:
            return jsonify({"ok": False, "error": "invalid_text", "message": "二维码内容为空或过长"}), 400
        with _LOCK:
            cached = _QR_CACHE.get(text)
        if cached:
            return jsonify({"ok": True, "data": cached})
        try:
            data = qr_matrix(text)
        except WifiPageError as exc:
            return jsonify({"ok": False, "error": "qr_failed", "message": str(exc)}), 400
        with _LOCK:
            if len(_QR_CACHE) > 32:
                _QR_CACHE.clear()
            _QR_CACHE[text] = data
        return jsonify({"ok": True, "data": data})

    @hub.app.post("/api/router/wifi/page")
    def api_wifi_page_set():
        if not hub.check_app_token():
            return jsonify({"ok": False, "error": "unauthorized"}), 401
        body = request.get_json(silent=True) or {}
        if not isinstance(body, dict) or not body:
            return jsonify({"ok": False, "error": "empty_payload", "message": "没有要保存的字段"}), 400
        with _LOCK:
            try:
                config = _read_config()
                original = copy.deepcopy(config)
                original_rate = _rate_limit_read() if isinstance(body.get("guest"), dict) else None
                result = _apply(config, body)
                changed = result["changed"]
                if not changed:
                    return jsonify({"ok": False, "error": "no_change", "message": "没有可识别的字段"}), 400

                # 只改限速时不重写无线配置，避免整段无线重启掉线。
                if any(key != "rateLimit" for key in changed):
                    _write_config(config)
                expect = result["expect"]
                if "rateLimit" in expect:
                    _rate_limit_write(expect["rateLimit"]["enabled"],
                                      expect["rateLimit"]["uploadKbps"],
                                      expect["rateLimit"]["downloadKbps"])
                time.sleep(3.5)
                after = _read_config()
                ok, mismatched = _matches(after, expect)
                if not ok:
                    try:
                        if any(key != "rateLimit" for key in changed):
                            _write_config(original)
                        if "rateLimit" in expect and original_rate and original_rate.get("supported"):
                            _rate_limit_write(bool(original_rate.get("enabled")),
                                              int(original_rate.get("uploadKbps") or 0),
                                              int(original_rate.get("downloadKbps") or 0))
                    except Exception:
                        pass
                    raise WifiPageError("固件未按新配置生效（%s），已回滚" % "、".join(mismatched), 502)

                with _LOCK:
                    _CACHE.update({"at": 0.0, "data": {}})
                return jsonify({
                    "ok": True,
                    "data": {
                        "verified": True,
                        "changed": changed,
                        "view": _view(after),
                        "readAt": _now_iso(),
                    },
                })
            except WifiPageError as exc:
                if _LOG is not None:
                    _LOG.warning("wifi page write rejected: %s", exc)
                return jsonify({"ok": False, "error": "wifi_write_failed", "message": str(exc)}), exc.code
            except Exception as exc:  # noqa: BLE001
                if _LOG is not None:
                    _LOG.warning("wifi page write failed: %s", exc)
                return jsonify({"ok": False, "error": "wifi_write_failed", "message": str(exc)[:200]}), 502

    if _LOG is not None:
        _LOG.info("wifi page route installed (family=%s)", _family())
