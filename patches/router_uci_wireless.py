"""读取路由器 OpenWrt 的 uci 无线配置，拿到全部 SSID 槽位与真实密码。

为什么需要这个：
  固件 RPC（devConfig.get wireless）返回的 password 字段是过期值
  （实测为过期值），而 /var/run/hostapd/*.conf 里同样是旧值；
  真正生效的密码在 uci 配置 /tmp/etc/config/wireless 的 option key
  （与官方 App 一致）。固件 RPC 也没有把全部
  wifi-iface 槽位（ra0-ra7 / rai0-rai7）返回，只给已启用的少数几条。

只读：不写路由器任何文件。
"""

import os
import re

import paramiko

ROUTER_SSH_HOST = os.environ.get("ROUTER_SSH_HOST", "")
ROUTER_SSH_PORT = int(os.environ.get("ROUTER_SSH_PORT") or 22)
ROUTER_SSH_USER = os.environ.get("ROUTER_SSH_USER", "")
ROUTER_SSH_PASSWORD = os.environ.get("ROUTER_SSH_PASSWORD", "")
UCI_WIRELESS_PATH = "/tmp/etc/config/wireless"


class WirelessConfigError(RuntimeError):
    """Hub 未配置路由器 SSH 凭据。"""


def ssh_credentials():
    """统一读取路由器 SSH 凭据；未配置时明确报错，不猜测默认值。"""
    if not (ROUTER_SSH_HOST and ROUTER_SSH_USER and ROUTER_SSH_PASSWORD):
        raise WirelessConfigError(
            "该 Hub 未配置路由器 SSH（ROUTER_SSH_HOST/USER/PASSWORD），无法读取 uci 无线配置")
    return ROUTER_SSH_HOST, ROUTER_SSH_PORT, ROUTER_SSH_USER, ROUTER_SSH_PASSWORD


def read_remote_file(path, timeout=15):
    host, port, user, password = ssh_credentials()
    transport = paramiko.Transport((host, port))
    transport.connect(username=user, password=password)
    try:
        channel = transport.open_session()
        channel.settimeout(timeout)
        channel.exec_command("cat " + path)
        buf = b""
        while True:
            chunk = channel.recv(65536)
            if not chunk:
                break
            buf += chunk
        try:
            channel.close()
        except Exception:
            pass
        return buf.decode("utf-8", "replace")
    finally:
        try:
            transport.close()
        except Exception:
            pass


def parse_uci(text):
    """解析 uci 配置文本，返回 [{type, name, options}]。"""
    sections = []
    current = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = re.match(r"^config\s+(\S+)(?:\s+'([^']*)')?", line)
        if match:
            current = {"type": match.group(1), "name": match.group(2) or "", "options": {}}
            sections.append(current)
            continue
        match = re.match(r"^option\s+(\S+)\s+(.*)$", line)
        if match and current is not None:
            value = match.group(2).strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
                value = value[1:-1]
            current["options"][match.group(1)] = value
    return sections


def wireless_slots():
    """返回全部 wifi-iface 槽位，含 ssid / 真实密码 / 频段 / 启用与隐藏状态。"""
    text = read_remote_file(UCI_WIRELESS_PATH)
    sections = parse_uci(text)

    radios = {}
    for section in sections:
        if section["type"] == "wifi-device":
            radios[section["name"]] = section["options"]

    slots = []
    for section in sections:
        if section["type"] != "wifi-iface":
            continue
        options = section["options"]
        ifname = options.get("ifname", "")
        band = "5G" if ifname.startswith("rai") else ("2.4G" if ifname.startswith("ra") else "")
        ssid = options.get("ssid", "")
        used = bool(ssid) and ssid != "down"
        slots.append({
            "slot": section["name"],
            "ssid": ssid if used else "",
            "key": options.get("key", "") if used else "",
            "band": band,
            "enabled": used and options.get("disabled", "1") != "1",
            "hidden": options.get("hidden", "0") == "1",
            "isolate": options.get("isolate", "0") == "1",
            "visitor": options.get("NoForwardingVISITOR", "0") == "1",
            "encryption": options.get("encryption", ""),
            # 定时开关的真实落点：uci 里就是这两个 option，与 RPC 的
            # ssidList[].tmMode / tmValue.tmngtName 一一对应（实测 ra0）。
            # 双频合一：uci option bandsel（'1' 合一 / '0' 分开）。
            "bandsel": options.get("bandsel", ""),
            "tmMode": options.get("tmMode", ""),
            "tmngtName": options.get("tmngtName", ""),
            # 频宽与工作模式：wifi-device 上的 htmode（如 EHT40 / EHT160）。
            "htmode": radios.get(options.get("device", ""), {}).get("htmode", ""),
            "wlanId": options.get("wlan_id", ""),
            "network": options.get("network", ""),
            "mode": options.get("mode", ""),
            "inUse": used,
        })

    used_count = sum(1 for s in slots if s["inUse"])
    return {
        "source": UCI_WIRELESS_PATH,
        "radioCount": len(radios),
        "slotCount": len(slots),
        "usedCount": used_count,
        "freeCount": len(slots) - used_count,
        "slots": slots,
    }
