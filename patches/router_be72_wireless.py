"""BE72-PRO 主路由（http://192.168.110.1）无线配置读写。

为什么需要：
  本 Hub（labprobe-hub-be68）只管 BE68-Ultra，Wi-Fi 设置页原来读的是
  BE68 的 uci；而星耀家分类（默认 / 游戏 / 访客 / 智能家居）实际配置在
  主路由 BE72-PRO 上。BE72 没开 root SSH，只能走本地 eWeb API
  （与官方 Web 后台同一套 RPC，登录信封 BE72 由 router_core 支持）。

数据源选择（2026-11-27 实测）：
  - devConfig.get wireless：只有 MLO 之前的旧数据（@Ruijie-s7F27 /
    Rj671630），与实际广播不符，不能用；
  - acConfig.get wireless：@Ruijie-s7F27-MLO / @Ruijie-s7F27-Game，
    与 shinya_exec survey 实际探测到的 beacon 完全一致，密码为真实值。

读：acConfig.get wireless → 映射成与 /api/router/wireless/uci 相同的
    slot 结构（slot=wlanId），App 端复用现有分类逻辑。
写：acConfig.set wireless（官方 Web 后台保存时用的同一接口）。
    写前备份到 DATA_DIR，写后回读校验；目标字段之外发生任何变化
    立即回滚。
"""

import copy
import json
import os
import time

from router_core.driver.reyee_session import ReyeeSessionManager
from router_core.driver.reyee_rpc import ReyeeRpcClient

BE72_ADDRESS = os.environ.get("BE72_ROUTER_ADDRESS", "http://192.168.110.1")
BE72_PASSWORD = os.environ.get("BE72_ROUTER_PASSWORD", "Re884203")
BE72_USERNAME = os.environ.get("BE72_ROUTER_USERNAME", "admin")
# 与 shinya_hub.signal_tools 的 META 一致：固件自己管理的元数据，
# set 时必须剥掉，否则固件拒绝或产生无谓的字段变化。
META = {"configId", "configTime", "currentTime", "subConfigId", "version"}
DATA_DIR = os.environ.get("DATA_DIR", "/app/data")
_RADIO_BAND = {"1": "2.4G", "2": "5G"}

_client = None


def _rpc():
    global _client
    if _client is None:
        mgr = ReyeeSessionManager(address=BE72_ADDRESS, password=BE72_PASSWORD,
                                  username=BE72_USERNAME, timeout=8.0)
        _client = ReyeeRpcClient(mgr)
    return _client


def _strip(value):
    return {k: v for k, v in value.items() if k not in META}


def _band(related):
    parts = [p.strip() for p in str(related or "").split(",") if p.strip()]
    bands = sorted({_RADIO_BAND.get(p, "") for p in parts} - {""},
                   key=lambda b: 0 if b == "2.4G" else 1)
    return " + ".join(bands)


def _read():
    data = _rpc().rpc("acConfig.get", "wireless")
    if not isinstance(data, dict) or not isinstance(data.get("ssidList"), list):
        raise RuntimeError("BE72 wireless 配置读取失败（返回结构异常）")
    return data


def _target(wlan_id, raw):
    matches = [s for s in raw.get("ssidList") or []
               if str(s.get("wlanId") or "") == str(wlan_id)]
    if len(matches) != 1:
        raise LookupError("BE72 上未找到 wlanId=%s 的 Wi-Fi（匹配 %d 条）" % (wlan_id, len(matches)))
    return matches[0]


def be72_slots():
    """全部 SSID，字段结构与 router_uci_wireless.slots 一致。"""
    raw = _read()
    slots = []
    for section in raw.get("ssidList") or []:
        if not isinstance(section, dict):
            continue
        ssid = str(section.get("ssidName") or "").strip()
        used = bool(ssid)
        guest = str(section.get("guest") or "") == "true"
        slots.append({
            "slot": str(section.get("wlanId") or ""),
            "ssid": ssid,
            "key": str(section.get("password") or "") if used else "",
            "band": _band(section.get("relatedRadio")),
            "enabled": used and str(section.get("enable") or "") == "true",
            "hidden": str(section.get("ishidden") or "") == "true",
            "isolate": False,
            "visitor": guest,
            "encryption": str(section.get("encryptionMode") or ""),
            "mlo": str(section.get("mld") or "") == "1",
            "inUse": used,
        })
    used_count = sum(1 for s in slots if s["inUse"])
    enabled_count = sum(1 for s in slots if s["enabled"])
    return {
        "router": "be72",
        "routerName": "BE72-PRO 主路由",
        "source": "acConfig.get wireless (BE72 local eweb)",
        "slotCount": len(slots),
        "usedCount": used_count,
        "enabledCount": enabled_count,
        "freeCount": len(slots) - used_count,
        "slots": slots,
    }


def _backup(raw):
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        path = os.path.join(DATA_DIR, "be72_wireless_backup.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"at": int(time.time()), "config": raw}, fh, ensure_ascii=False)
    except Exception:
        pass


_ENCRYPTION_MODES = ("wpa_wpa2-psk", "wpa-psk", "wpa2-psk",
                     "wpa2-psk_wpa3-sae", "wpa3-sae", "open", "none")


def _norm_encryption(raw):
    value = str(raw or "").strip().lower()
    if value in ("", "open", "none"):
        return "open"
    return value


def set_be72_ssid(wlan_id, ssid=None, key=None, hidden=None, enable=None,
                  encryption_mode=None):
    """修改一个 SSID。参数为 None 表示不改动该字段。

    encryption_mode 支持 wpa_wpa2-psk / wpa-psk / wpa2-psk /
    wpa2-psk_wpa3-sae / wpa3-sae / none（固件内部不加密写作 open）。
    enable=True 时校验：加密网络必须有密码（已存或本次提供）。
    全部值都没变时直接返回 saved=False，不触发无线重载。
    """
    wlan_id = str(wlan_id or "").strip()
    if not wlan_id:
        raise ValueError("slot 不能为空")
    current = _read()
    target = _target(wlan_id, current)
    stored_key = str(target.get("password") or "")
    stored_ssid = str(target.get("ssidName") or "").strip()
    stored_enc = _norm_encryption(target.get("encryptionMode"))

    explicit_enc = None
    if encryption_mode is not None:
        explicit_enc = _norm_encryption(encryption_mode)
        if explicit_enc not in _ENCRYPTION_MODES:
            raise ValueError("不支持的加密方式：%s" % encryption_mode)
    effective_enc = explicit_enc if explicit_enc is not None else stored_enc
    open_network = effective_enc == "open"

    effective_ssid = ssid if ssid is not None else stored_ssid
    effective_key = key if key not in (None, "") else stored_key
    if enable is True:
        if not effective_ssid:
            raise ValueError("请先设置 Wi-Fi 名称再开启")
        if not effective_key and not open_network:
            raise ValueError("该 Wi-Fi 是加密网络，开启前需要先设置密码")

    changed = copy.deepcopy(current)
    entry = _target(wlan_id, changed)
    if ssid is not None:
        entry["ssidName"] = ssid
    if explicit_enc is not None:
        entry["encryptionMode"] = explicit_enc
        if open_network:
            entry["password"] = ""
    if key not in (None, "") and not open_network:
        entry["password"] = key
        if explicit_enc is None and "wpa" not in str(entry.get("encryptionMode") or ""):
            entry["encryptionMode"] = "wpa_wpa2-psk"
    if hidden is not None:
        entry["ishidden"] = "true" if hidden else "false"
    if enable is not None:
        entry["enable"] = "true" if enable else "false"

    if _strip(changed) == _strip(current):
        return {"saved": False, "unchanged": True, "slots": be72_slots()["slots"]}

    _backup(_strip(current))
    _rpc().rpc("acConfig.set", "wireless", _strip(changed))
    verified = _read()

    def others(value):
        body = copy.deepcopy(_strip(value))
        rows = body.get("ssidList") or []
        body["ssidList"] = [s for s in rows if str(s.get("wlanId") or "") != wlan_id]
        return body

    if others(verified) != others(current):
        _rpc().rpc("acConfig.set", "wireless", _strip(current))
        raise RuntimeError("BE72 配置回读发现其他字段变化，已回滚，请核对路由器")

    after = _target(wlan_id, verified)
    problems = []
    if ssid is not None and str(after.get("ssidName") or "") != ssid:
        problems.append("ssid")
    if hidden is not None and (str(after.get("ishidden") or "") == "true") != hidden:
        problems.append("hidden")
    if enable is not None and (str(after.get("enable") or "") == "true") != enable:
        problems.append("enable")
    if explicit_enc is not None and _norm_encryption(after.get("encryptionMode")) != explicit_enc:
        problems.append("encryptionMode")
    if key not in (None, "") and not open_network and str(after.get("password") or "") != key:
        problems.append("key")
    if problems:
        _rpc().rpc("acConfig.set", "wireless", _strip(current))
        raise RuntimeError("BE72 字段回读不一致（%s），已回滚" % ",".join(problems))
    return {"saved": True, "slots": be72_slots()["slots"]}
