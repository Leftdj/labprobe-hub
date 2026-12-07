#!/usr/bin/env python3
"""采集路由器各逻辑口（按 VLAN）实时速率 -> /app/data/port_flow.json。

单位：rxBps / txBps 是 bits/s。/proc/net/dev 计数是 bytes，必须 *8。

口径说明（重要）：
  路由器的物理口 eth2 承载多个 VLAN 子接口，单看物理口无法区分是谁在跑流量。
  这里按逻辑口分别统计，映射来自路由器自己的 OpenWrt 配置：
    /etc/config/vlan_ref   vlan_4094 -> wan1, vlan_1 -> wan, vlan_233 -> lan ...
    /etc/config/network    wan -> eth2.1, wan1 -> eth2.4094, lan -> eth2.233 ...
  同时保留 br-wan / br-wan1 两个网桥，供旧版 App 兼容读取。
"""
import json
import os
import re
import sys
import time

import paramiko

# 路由器 SSH 通道：全部来自部署环境，代码中不留任何凭据。
# 未配置时该采集器不工作（不会猜测地址或密码）。
HOST = os.environ.get("ROUTER_SSH_HOST", "")
PORT = int(os.environ.get("ROUTER_SSH_PORT", "54133") or "54133")
USER = os.environ.get("ROUTER_SSH_USER", "root")
PWD = os.environ.get("ROUTER_SSH_PASSWORD", "")
OUT = "/app/data/port_flow.json"
STATE = "/app/data/port_flow_prev.json"

# 固定关注的接口：逻辑名由配置解析得出，这里是兜底顺序
FALLBACK_LOGICAL = [
    ("wan", "eth2.1"),
    ("wan1", "eth2.4094"),
    ("lan", "eth2.233"),
    ("lan_4033", "eth2.4033"),
]
# 兼容旧 App 的网桥名
BRIDGE_NAMES = ("br-wan", "br-wan1")


def ssh_exec(command, timeout=12):
    transport = paramiko.Transport((HOST, PORT))
    transport.connect(username=USER, password=PWD)
    try:
        channel = transport.open_session()
        channel.settimeout(timeout)
        channel.exec_command(command)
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


def build_mapping():
    """逻辑名 -> ifname。取自路由器 OpenWrt 配置。"""
    mapping = {}
    try:
        vlan_ref = parse_uci(ssh_exec("cat /etc/config/vlan_ref"))
        network = parse_uci(ssh_exec("cat /etc/config/network"))
    except Exception as exc:
        print("mapping read failed:", exc, file=sys.stderr)
        return dict(FALLBACK_LOGICAL)

    vlan_to_logical = {}
    for section in vlan_ref:
        if section["type"] != "vlan":
            continue
        for key, value in section["options"].items():
            if value == "1":
                vlan_to_logical[section["name"].replace("vlan_", "")] = key
                break

    for section in network:
        if section["type"] != "interface":
            continue
        ifname = section["options"].get("ifname", "")
        if not ifname or "." not in ifname:
            continue
        vlan = ifname.split(".", 1)[1]
        logical = vlan_to_logical.get(vlan)
        if logical:
            mapping[logical] = ifname
    for logical, ifname in FALLBACK_LOGICAL:
        mapping.setdefault(logical, ifname)
    return mapping


def read_counters(ifnames):
    text = ssh_exec("cat /proc/net/dev")
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 17 and parts[0].rstrip(":") in ifnames:
            name = parts[0].rstrip(":")
            out[name] = {"rx": int(parts[1]), "tx": int(parts[9])}
    return out


def main():
    mapping = build_mapping()
    ifnames = set(mapping.values()) | set(BRIDGE_NAMES)
    print("logical mapping:", mapping, flush=True)

    previous = {}
    if os.path.exists(STATE):
        try:
            previous = json.load(open(STATE, encoding="utf-8"))
        except Exception:
            previous = {}

    while True:
        try:
            now_ts = time.time()
            counters = read_counters(ifnames)
            prev_ts = previous.get("ts", now_ts)
            prev_counters = previous.get("counters", {})
            result = {"updatedAt": int(now_ts), "ports": {}, "logical": mapping}
            for logical, ifname in mapping.items():
                cur = counters.get(ifname)
                old = prev_counters.get(ifname)
                entry = {"ifname": ifname, "rxBps": None, "txBps": None, "available": cur is not None}
                if cur and old:
                    dt = now_ts - prev_ts
                    if dt > 0.2:
                        entry["rxBps"] = max(0, (cur["rx"] - old["rx"]) * 8 / dt)
                        entry["txBps"] = max(0, (cur["tx"] - old["tx"]) * 8 / dt)
                result["ports"][logical] = entry
            for bridge in BRIDGE_NAMES:
                cur = counters.get(bridge)
                old = prev_counters.get(bridge)
                entry = {"ifname": bridge, "rxBps": None, "txBps": None, "available": cur is not None}
                if cur and old:
                    dt = now_ts - prev_ts
                    if dt > 0.2:
                        entry["rxBps"] = max(0, (cur["rx"] - old["rx"]) * 8 / dt)
                        entry["txBps"] = max(0, (cur["tx"] - old["tx"]) * 8 / dt)
                result["ports"][bridge] = entry

            tmp = OUT + ".tmp"
            json.dump(result, open(tmp, "w", encoding="utf-8"), ensure_ascii=False)
            os.replace(tmp, OUT)
            json.dump({"ts": now_ts, "counters": counters},
                      open(STATE + ".tmp", "w", encoding="utf-8"), ensure_ascii=False)
            os.replace(STATE + ".tmp", STATE)
            # 关键：把本轮计数作为下一轮的基准，否则速率永远算不出来
            previous = {"ts": now_ts, "counters": counters}
        except Exception as exc:
            print("tick error:", exc, file=sys.stderr, flush=True)
        time.sleep(1)


if __name__ == "__main__":
    main()
