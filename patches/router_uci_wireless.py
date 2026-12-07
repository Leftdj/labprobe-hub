"""读取路由器 OpenWrt 的 uci 无线配置，拿到全部 SSID 槽位与真实密码。

为什么需要这个：
  固件 RPC（devConfig.get wireless）返回的 password 字段是过期值，
  而 /var/run/hostapd/*.conf 里同样是旧值；
  真正生效的密码在 uci 配置 /tmp/etc/config/wireless 的 option key。
  固件 RPC 也没有把全部 wifi-iface 槽位（ra0-ra7 / rai0-rai7）返回，
  只给已启用的少数几条。

只读：不写路由器任何文件。
"""

import os
import re

import paramiko

# 路由器 SSH 通道：由部署环境提供，代码中不留地址与密码。
# 未配置时本模块直接报错，不猜测、不残留默认值。
ROUTER_SSH_HOST = os.environ.get("ROUTER_SSH_HOST", "")
ROUTER_SSH_PORT = int(os.environ.get("ROUTER_SSH_PORT", "54133") or "54133")
ROUTER_SSH_USER = os.environ.get("ROUTER_SSH_USER", "root")
ROUTER_SSH_PASSWORD = os.environ.get("ROUTER_SSH_PASSWORD", "")
UCI_WIRELESS_PATH = "/tmp/etc/config/wireless"


def read_remote_file(path, timeout=15):
    transport = paramiko.Transport((ROUTER_SSH_HOST, ROUTER_SSH_PORT))
    transport.connect(username=ROUTER_SSH_USER, password=ROUTER_SSH_PASSWORD)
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
