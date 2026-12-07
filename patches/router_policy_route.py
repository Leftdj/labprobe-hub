"""BE68 设备指定 WAN 出口（策略路由）——官方 eWeb RPC 通道读写。

官方 Web 前端（eweb-ehr-exp）的 apiConfig 对 policy_route 的声明（从
eweb_app.js 提取）：
    policy_route:        dev_sta    get    -m policy_route
    policy_route.add:    dev_config add    -m policy_route $data  {list:[rule]}
    policy_route.update: dev_config update -m policy_route $data  {list:[rule]}
    policy_route.del:    dev_config del    -m policy_route $data  {rulename:[name]}

本模块通过与官方 App / Web 完全相同的 Reyee JSON-RPC 通道
（登录 eWeb 后 POST /cgi-bin/luci/api/cmd）执行同样的模块调用：

- 不依赖 SSH（固件升级会重置 SSH，但官方 RPC 接口天然存在）；
- 不依赖任何网页插件（devwan.html/dewart.html 升级固件会被清掉，本模块不用它）；
- 写入走固件框架（dev_config add/update/del），与官方管理页改的是同一份配置，
  由框架统一 commit 并触发 policy_route 服务重载，官方页面立即可见。

凭据来自 Hub 已加密保存的路由器管理配置（router_rpc.EncryptedRouterConfigStore，
即 Wi-Fi 配置功能保存的同一份路由器管理密码）。
"""

import os
import re
import time
from pathlib import Path

VALID_INTF = ("wan", "wan1")
_IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

# 本应用创建的绑定规则名前缀（官方/历史插件创建的规则同样参与读写）。
RULE_NAME_PREFIX = "LabProbe_"


def _valid_ip(value):
    if not _IP_RE.match(str(value or "")):
        return False
    return all(int(part) <= 255 for part in str(value).split("."))


def _config_dir():
    try:
        import hub

        return str(hub.CONFIG_DIR)
    except Exception:
        import os

        return os.environ.get("CONFIG_DIR", "/app/config")


def _rpc_client():
    """与官方 App/Web 同一条 Reyee JSON-RPC 通道的客户端。"""
    from router_rpc import EncryptedRouterConfigStore
    from router_core.driver.reyee_session import ReyeeSessionManager
    from router_core.driver.reyee_rpc import ReyeeRpcClient

    cfg = EncryptedRouterConfigStore(Path(_config_dir())).load() or {}
    password = cfg.get("password")
    if not password:
        raise RuntimeError(
            "Hub 未保存路由器管理密码（请在 App 的 Wi-Fi 设置里重新登录一次路由器）"
        )
    host = (
        cfg.get("address")
        or os.environ.get("ROUTER_EWEB_URL")
        or os.environ.get("ROUTER_HOST")
        or ""
    ).strip()
    if not host:
        raise RuntimeError(
            "Hub 未保存路由器管理地址（请在 App 的路由器设置里填写地址并登录一次）"
        )
    if not str(host).startswith("http"):
        host = "http://" + host
    mgr = ReyeeSessionManager(
        host=host,
        password=password,
        username=cfg.get("username") or "admin",
        timeout=8.0,
    )
    return ReyeeRpcClient(session_mgr=mgr)


def _rpc(client, method, module, data=None):
    result = client.rpc(method, module, data)
    # 框架层错误：{"code":"-1","msg":...} 形态
    if isinstance(result, dict):
        code = result.get("code")
        if code not in (None, 0, "0"):
            msg = str(result.get("msg") or result.get("error") or "")
            raise RuntimeError("路由器拒绝 %s %s：%s" % (method, module, msg or code))
    return result


def _raw_rules(client):
    """官方只读接口：devSta.get policy_route（live UCI 状态）。"""
    data = _rpc(client, "devSta.get", "policy_route")
    rows = []
    for item in (data or {}).get("list") or []:
        if not isinstance(item, dict):
            continue
        rows.append({
            "name": str(item.get("name") or ""),
            "enable": str(item.get("enable") or "off").lower() == "on",
            "proto": str(item.get("proto") or "ip"),
            "ip": str(item.get("sipRange") or ""),
            "dip": str(item.get("dip") or "all"),
            "intf": str(item.get("intf") or "").lower(),
        })
    return rows


def _wan_lines(client):
    """wan / wan1 线路的协议、地址与在线状态。

    - devConfig.get network：两条 WAN 的协议（dhcp/static）与静态地址；
    - devSta.get port_status：端口名（WAN/WAN1）、实际地址与在线状态。
    """
    wan_cfg = []
    try:
        data = _rpc(client, "devConfig.get", "network") or {}
        wan_cfg = data.get("wan") or []
    except Exception:
        wan_cfg = []
    ports = []
    try:
        data = _rpc(client, "devSta.get", "port_status") or {}
        ports = data.get("List") or []
    except Exception:
        ports = []

    # 协议按端口实际 IP 匹配（static 有 ipaddr；dhcp 用剩余协议兜底）
    proto_by_ip = {}
    leftovers = []
    for entry in wan_cfg:
        if not isinstance(entry, dict):
            continue
        ip = str(entry.get("ipaddr") or "")
        proto = str(entry.get("proto") or "")
        if ip:
            proto_by_ip[ip] = proto
        else:
            leftovers.append(proto)

    rows = []
    for port in ports:
        if not isinstance(port, dict):
            continue
        name = str(port.get("name") or "")
        wid = name.lower() if re.match(r"^wan\d*$", name.lower()) else ""
        if not wid:
            continue
        ip = str(port.get("ipaddr") or "")
        proto = proto_by_ip.get(ip, "")
        if not proto and leftovers:
            proto = leftovers.pop(0)
        rows.append({
            "id": wid,
            "proto": proto,
            "ip": ip,
            "up": str(port.get("status") or "") == "on" and bool(ip),
            "label": name.upper(),
        })
    return rows


def policy_routes():
    """读出当前 WAN 线路列表与全部终端绑定规则（官方只读接口）。"""
    client = _rpc_client()
    rules = _raw_rules(client)
    return {
        "router": "be68",
        "routerName": "BE68-Ultra（龙勃）",
        "source": "官方 eWeb RPC (devSta/devConfig policy_route)",
        "wanList": _wan_lines(client),
        "rules": rules,
    }


def _unique_name(base, rules):
    names = {r["name"] for r in rules}
    if base not in names:
        return base
    idx = 2
    while "%s_%d" % (base, idx) in names:
        idx += 1
    return "%s_%d" % (base, idx)


def _rule_payload(name, ip, intf):
    """构造与官方 Web 完全一致的规则字段（ip 协议、自定义源 IP）。"""
    return {
        "enable": "on",
        "name": name,
        "proto": "ip",
        "sip": "udef_src",
        "sipRange": ip,
        "dip": "all",
        "intf": intf,
    }


def set_device_wan(ip, intf):
    """把终端 IP 绑定到指定 WAN 出口；intf='auto' 表示删除绑定（回到负载策略）。

    写入走官方 dev_config add/update/del（与官方管理页同一命令），写后立即
    用官方只读接口回读校验，不通过则抛错——绝不静默返回成功。
    """
    ip = str(ip or "").strip()
    intf = str(intf or "").strip().lower()
    if not _valid_ip(ip):
        raise ValueError("终端 IP 无效：%r" % ip)
    if intf not in VALID_INTF and intf != "auto":
        raise ValueError("出口线路只支持 wan / wan1 / auto，收到：%r" % intf)

    client = _rpc_client()
    rules = _raw_rules(client)

    if intf == "auto":
        names = [r["name"] for r in rules if r["ip"] == ip]
        if not names:
            return {"saved": True, "ip": ip, "intf": "auto", "changed": False,
                    "rules": rules}
        _rpc(client, "devConfig.del", "policy_route", {"rulename": names})
        time.sleep(1)
        verify = _raw_rules(client)
        if any(r["ip"] == ip for r in verify):
            raise RuntimeError("删除绑定后回读校验不通过，请重试")
        return {"saved": True, "ip": ip, "intf": "auto", "changed": True,
                "rules": verify}

    existing = [r for r in rules if r["ip"] == ip]
    if existing:
        rule = dict(existing[0])
        data = _rule_payload(rule["name"], ip, intf)
        # update 按名称整段重建：保留原协议/端口字段，避免丢信息
        for key in ("proto", "sip", "dip"):
            data[key] = rule.get(key) or data[key]
        for key in ("udef_proto", "sport", "dport"):
            if rule.get(key):
                data[key] = rule[key]
        _rpc(client, "devConfig.update", "policy_route", {"list": [data]})
    else:
        name = _unique_name(RULE_NAME_PREFIX + ip.replace(".", "_"), rules)
        _rpc(client, "devConfig.add", "policy_route",
             {"list": [_rule_payload(name, ip, intf)]})

    time.sleep(1)
    verify = _raw_rules(client)
    if not any(r["ip"] == ip and r["intf"] == intf and r["enable"] for r in verify):
        raise RuntimeError("写入后回读校验不通过，请重试")
    return {"saved": True, "ip": ip, "intf": intf, "changed": True,
            "rules": verify}
