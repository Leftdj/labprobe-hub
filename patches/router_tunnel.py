"""锐捷云「内网穿透」目录与通道操作（真实云端数据，不缓存估算）。

数据来自当前 Hub 已绑定的 MACC 会话：
  - 历史应用：/tunnel/custom_terminal/list?groupId=&pag=1&size=1000
  - 通道状态：POST /tunnel/get_list {groupId|tunnelId}
  - 开通通道：POST /tunnel/custom_terminal/create?client_source=web3
  - 关闭通道：POST /tunnel/destroy {tunnelId}
  - 删除应用：DELETE /tunnel/custom_terminal/del?groupId=&id=
"""
import ipaddress
import os
import socket
import time

from router_macc import MaccClient, MaccError, MaccStore

_TYPES = ("SSH", "HTTP", "HTTPS")
_ICON = "SERVER"


def _client():
    return MaccClient(MaccStore(os.environ.get("CONFIG_DIR", "/app/config")))


def _project(client):
    status = client.status()
    if not status.get("bound"):
        raise MaccError("请先绑定锐捷云账号", 401)
    if status.get("verified") is False:
        raise MaccError("锐捷云会话已失效，请重新绑定", 401)
    devices = status.get("devices") or []
    if devices and devices[0].get("groupId"):
        return int(devices[0]["groupId"])
    projects = status.get("projects") or []
    if projects and projects[0].get("groupId"):
        return int(projects[0]["groupId"])
    raise MaccError("未找到该路由器对应的官方项目")


def _directory(client, gid):
    data = client.call("/tunnel/custom_terminal/list?groupId=%d&pag=1&size=1000" % gid)
    if str(data.get("code")) != "0" or not isinstance(data.get("list"), list):
        raise MaccError("云端应用列表读取失败")
    return data


def _channels(client, gid):
    data = client.call("/tunnel/get_list", "POST", {"groupId": gid})
    if str(data.get("code")) != "0" or not isinstance(data.get("list"), list):
        return []
    return [v for v in data["list"] if isinstance(v, dict)]


def _endpoint(row):
    """只在云端明确给出公网出口且未过期时返回地址，否则不猜。"""
    if str(row.get("tunnelStatus") or "") != "ESTABLISHED":
        return None
    host = str(row.get("localHost") or "").strip()
    try:
        port = int(row.get("localPort") or 0)
        start = float(row.get("finishTime") or 0)
        hours = float(row.get("vaildTime") or 0)
    except (TypeError, ValueError):
        return None
    if not host or not (1 <= port <= 65535) or start < 1e12 or not (0 < hours <= 24):
        return None
    try:
        if not ipaddress.ip_address(host).is_global:
            return None
    except ValueError:
        return None
    end = int(start + hours * 3600000)
    remain = max(0, int((end - time.time() * 1000) / 1000))
    if remain <= 0:
        return None
    return {"host": host, "port": port, "endTime": end, "validSeconds": remain}


def records():
    client = _client()
    gid = _project(client)
    directory = _directory(client, gid)
    channels = _channels(client, gid)
    by_target = {}
    for ch in channels:
        key = (str(ch.get("remoteHost") or ""), str(ch.get("remotePort") or ""))
        by_target.setdefault(key, []).append(ch)
    rows = []
    for value in directory["list"]:
        if str(value.get("groupId")) != str(gid):
            continue
        host = str(value.get("ip") or "")
        port = str(value.get("port") or "")
        matches = by_target.get((host, port), [])
        active = None
        pending = None
        for ch in matches:
            endpoint = _endpoint(ch)
            if endpoint:
                active = dict(ch, **{"_endpoint": endpoint})
                break
            status = str(ch.get("tunnelStatus") or "").upper()
            if pending is None and status not in ("CLOSED", "DESTROYED", "EXPIRED"):
                pending = ch
        # 通道还在建立时没有公网地址，但 id 已经存在，必须一起返回；
        # 否则 App 关闭时 tunnelId 为空，第一次 stop 会假成功、通道仍在。
        chosen = active or pending
        row = {
            "id": str(value.get("id") or ""),
            "name": str(value.get("name") or host),
            "type": str(value.get("type") or "UNKOWN"),
            "ip": host,
            "port": port,
            "tunnelId": str((chosen or {}).get("id") or (chosen or {}).get("tunnelId")
                            or value.get("tunnelId") or ""),
            "state": "ESTABLISHED" if active else str((chosen or {}).get("tunnelStatus")
                                                      or value.get("tunnelStatus") or "OFF"),
            "createTime": str(value.get("createTime") or ""),
            "updateTime": str(value.get("updateTime") or ""),
        }
        if active:
            row["endpoint"] = active["_endpoint"]
        rows.append(row)
    return {"ok": True, "projectId": gid, "records": rows,
            "source": "macc-custom-terminal-directory"}


def start(name, app_type, host, port, valid_time=1):
    client = _client()
    gid = _project(client)
    host = str(host or "").strip()
    try:
        port = int(port)
    except (TypeError, ValueError):
        raise MaccError("端口必须是数字", 400)
    if not host or not (1 <= port <= 65535):
        raise MaccError("内网主机或端口不合法", 400)
    try:
        hours = int(valid_time)
    except (TypeError, ValueError):
        hours = 1
    if not (1 <= hours <= 24):
        raise MaccError("有效期需在 1～24 小时之间", 400)
    provider_type = str(app_type or "").upper()
    if provider_type not in _TYPES:
        provider_type = "UNKOWN"
    # 1) 仅在云端目录还没有该目标时保存应用；已存在时再 upsert 会返回
    #    code 23「记录已存在」，导致开关打开直接 409（实测踩过）。
    rows = _directory(client, gid)["list"]
    exists = any(isinstance(v, dict) and str(v.get("groupId")) == str(gid)
                 and str(v.get("ip")) == host and str(v.get("port")) == str(port) for v in rows)
    if not exists:
        saved = client.call("/tunnel/custom_terminal/upsert", "POST", {
            "groupId": gid, "ip": host, "port": str(port),
            "name": str(name or host)[:40], "icon": _ICON, "type": provider_type,
        })
        if str(saved.get("code")) != "0":
            raise MaccError(str(saved.get("msg") or "官方未接受此次应用保存"), 409)
    # 2) 申请真实通道，只申请一次，超时不重试以免重复开通
    result = client.call("/tunnel/custom_terminal/create?client_source=web3", "POST", {
        "groupId": gid, "remoteHost": host, "remotePort": port,
        "remoteService": "UNKOWN", "vaildTime": hours,
        "operation_source": "penetrate_custom_eweb",
    })
    if str(result.get("code")) not in ("0", "22008"):
        raise MaccError(str(result.get("msg") or "官方未接受此次通道请求"), 409)
    value = result.get("data") or {}
    # 云端明确返回终止状态时，把它的原因原样带给 App，不要伪装成「建立中」。
    if str(value.get("tunnelStatus") or "") in ("CLOSED", "DESTROYED", "EXPIRED"):
        raise MaccError(str(value.get("failMsg") or value.get("msg")
                            or "官方已拒绝此次通道请求"), 409)
    tunnel_id = str(value.get("id") or value.get("tunnelId") or "")
    endpoint = _endpoint(value)
    # 3) 短暂轮询确认，仍建立中就如实返回建立中，不谎报成功
    for _ in range(3):
        if endpoint or not tunnel_id:
            break
        time.sleep(3)
        state = client.call("/tunnel/get_list", "POST", {"tunnelId": tunnel_id})
        if str(state.get("code")) != "0":
            break
        for row in state.get("list") or []:
            if isinstance(row, dict) and str(row.get("id") or row.get("tunnelId")) == tunnel_id:
                endpoint = _endpoint(row)
                break
    answer = {"ok": True, "tunnelId": tunnel_id,
              "state": "ESTABLISHED" if endpoint else "BUILDING"}
    if endpoint:
        answer["endpoint"] = endpoint
    return answer


def _router_web_ip():
    """路由器网管（eWeb）真实地址：优先 WAN IPv4，回退 LAN IPv4。

    与官方 App「设备详情-IP」一致（本机实测 BE72-PRO 为 WAN 侧
    192.168.1.2）；读不到就报错，不猜测。
    """
    import hub
    dash_file = getattr(hub, "ROUTER_DASHBOARD_FILE", None)
    if dash_file is None:
        return ""
    # hub.load_json 走 SQLite STORE，router_dashboard 不在库里会返回空；
    # 磁盘文件才是最新快照，直接读。
    import json
    try:
        with open(dash_file, encoding="utf-8") as fh:
            dash = json.load(fh) or {}
    except Exception:
        return ""
    details = dash.get("details") if isinstance(dash, dict) else None
    details = details if isinstance(details, dict) else {}
    for section in ("wan", "lan"):
        ip = str((details.get(section) or {}).get("ipv4") or "").strip()
        if ip:
            return ip
    return ""


def eweb_start(hours):
    """官方「远程登录eWeb」：创建 APP→eWeb 的 HTTPS 访问隧道。"""
    ip = _router_web_ip()
    if not ip:
        raise MaccError("未读到路由器管理 IP，请稍后重试", 503)
    # eWeb 实测监听 HTTP 80（443/8443 等均拒绝连接）
    return start("远程登录eWeb", "HTTP", ip, 80, valid_time=hours)


def eweb_status():
    """eWeb 隧道当前状态：真实云端数据，不存在时返回 record=None。"""
    ip = _router_web_ip()
    answer = {"ok": True, "ip": ip, "port": 80, "record": None}
    if not ip:
        answer["error"] = "未读到路由器管理 IP"
        return answer
    for row in records()["records"]:
        if str(row.get("ip")) == ip and str(row.get("port")) == "80" \
                and str(row.get("name")) == "远程登录eWeb":
            answer["record"] = row
            break
    return answer


def stop(id, host, port):
    client = _client()
    gid = _project(client)
    tunnel_id = str(id or "").strip()
    if not tunnel_id:
        # App 记录里的 tunnelId 可能还没补上；按目标反查真实通道，避免假成功。
        for ch in _channels(client, gid):
            if str(ch.get("remoteHost") or "") != str(host) \
                    or str(ch.get("remotePort") or "") != str(port):
                continue
            if str(ch.get("tunnelStatus") or "").upper() in ("CLOSED", "DESTROYED", "EXPIRED"):
                continue
            tunnel_id = str(ch.get("id") or ch.get("tunnelId") or "")
            if tunnel_id:
                break
        if not tunnel_id:
            return {"ok": True, "state": "OFF"}
    state = client.call("/tunnel/get_list", "POST", {"tunnelId": tunnel_id})
    if str(state.get("code")) != "0" or not isinstance(state.get("list"), list):
        raise MaccError("通道状态读取失败")
    matches = [v for v in state["list"] if isinstance(v, dict)
               and str(v.get("id") or v.get("tunnelId")) == tunnel_id]
    if matches and (str(matches[0].get("remoteHost") or "") != str(host)
                    or str(matches[0].get("remotePort") or "") != str(port)):
        raise MaccError("通道目标与当前应用不一致", 403)
    if not matches or str(matches[0].get("tunnelStatus")) in ("CLOSED", "DESTROYED", "EXPIRED"):
        return {"ok": True, "state": "OFF", "tunnelId": tunnel_id}
    result = client.call("/tunnel/destroy", "POST", {"tunnelId": tunnel_id})
    if str(result.get("code")) != "0":
        msg = str(result.get("msg") or "")
        # 云端已经关闭时按成功处理，避免用户反复点关闭。
        if any(k in msg.lower() for k in ("不存在", "已关闭", "not exist", "not found", "closed")):
            return {"ok": True, "state": "OFF", "tunnelId": tunnel_id}
        raise MaccError("官方未确认关闭通道：" + (msg or "未知原因"), 409)
    # 关闭已被受理后等状态真正翻转再返回；否则 App 立即刷新会又看到
    # ESTABLISHED，把开关弹回“开”，用户以为第一次没点上。
    for _ in range(3):
        time.sleep(2)
        confirm = client.call("/tunnel/get_list", "POST", {"tunnelId": tunnel_id})
        if str(confirm.get("code")) != "0":
            break
        rows = [v for v in confirm.get("list") or [] if isinstance(v, dict)
                and str(v.get("id") or v.get("tunnelId")) == tunnel_id]
        if not rows or str(rows[0].get("tunnelStatus")) in ("CLOSED", "DESTROYED", "EXPIRED"):
            return {"ok": True, "state": "OFF", "tunnelId": tunnel_id}
    return {"ok": True, "state": "CLOSING", "tunnelId": tunnel_id}


def delete(id, host, port):
    client = _client()
    gid = _project(client)
    record_id = str(id or "").strip()
    if not record_id:
        raise MaccError("缺少应用标识", 400)
    rows = _directory(client, gid)["list"]
    matches = [v for v in rows if isinstance(v, dict) and str(v.get("id")) == record_id]
    if not matches:
        return {"ok": True, "state": "DELETED"}
    if len(matches) != 1 or str(matches[0].get("groupId")) != str(gid) \
            or str(matches[0].get("ip")) != str(host) or str(matches[0].get("port")) != str(port):
        raise MaccError("历史应用与当前项目或目标不匹配", 403)
    tunnel_id = str(matches[0].get("tunnelId") or "")
    if tunnel_id:
        try:
            stop(tunnel_id, host, port)
        except MaccError:
            pass
    result = client.call("/tunnel/custom_terminal/del?groupId=%d&id=%s" % (gid, record_id), "DELETE")
    if str(result.get("code")) != "0":
        raise MaccError("官方未确认删除应用", 409)
    return {"ok": True, "state": "DELETED"}


def test(host, port):
    """从 Hub 所在主机对内网目标做一次真实 TCP 连接，返回实测耗时。

    注意：出口在云端/路由器侧时，Hub 的可达性不等于通道必然成功；
    返回值会明确标注探测来源，避免把 Hub 的结果当成手机或云端的结果。
    """
    host = str(host or "").strip()
    try:
        port = int(port)
    except (TypeError, ValueError):
        raise MaccError("端口必须是数字", 400)
    if not host or not (1 <= port <= 65535):
        raise MaccError("内网主机或端口不合法", 400)
    began = time.monotonic()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(3.0)
    try:
        sock.connect((host, port))
        return {"ok": True, "reachable": True,
                "elapsedMs": int((time.monotonic() - began) * 1000),
                "source": "hub", "target": "%s:%d" % (host, port)}
    except (OSError, socket.timeout) as exc:
        return {"ok": True, "reachable": False,
                "elapsedMs": int((time.monotonic() - began) * 1000),
                "source": "hub", "target": "%s:%d" % (host, port),
                "error": str(exc) or type(exc).__name__}
    finally:
        sock.close()


def edit(id, name, app_type, host, port):
    """修改云端保存的应用名称/类型；已开通通道时拒绝，避免影响在用通道。"""
    client = _client()
    gid = _project(client)
    record_id = str(id or "").strip()
    host = str(host or "").strip()
    try:
        port = int(port)
    except (TypeError, ValueError):
        raise MaccError("端口必须是数字", 400)
    rows = _directory(client, gid)["list"]
    matches = [v for v in rows if isinstance(v, dict) and str(v.get("id")) == record_id]
    if len(matches) != 1 or str(matches[0].get("groupId")) != str(gid) \
            or str(matches[0].get("ip")) != host or str(matches[0].get("port")) != str(port):
        raise MaccError("历史应用与当前项目或目标不匹配", 403)
    provider_type = str(app_type or "").upper()
    if provider_type not in _TYPES:
        provider_type = "UNKOWN"
    for ch in _channels(client, gid):
        if str(ch.get("remoteHost")) == host and str(ch.get("remotePort")) == str(port) \
                and str(ch.get("tunnelStatus") or "") == "ESTABLISHED":
            raise MaccError("请先关闭通道再编辑应用", 409)
    # 修改已有记录必须带 id；不带 id 的 upsert 会被云端当作新增并返回
    # code 23「记录已存在」，编辑永远保存不了（实测）。
    saved = client.call("/tunnel/custom_terminal/upsert", "POST", {
        "id": record_id, "groupId": gid, "ip": host, "port": str(port),
        "name": str(name or host)[:40], "icon": _ICON, "type": provider_type,
    })
    if str(saved.get("code")) != "0":
        raise MaccError(str(saved.get("msg") or "官方未确认修改"), 409)
    after = [v for v in _directory(client, gid)["list"]
             if isinstance(v, dict) and str(v.get("ip")) == host and str(v.get("port")) == str(port)]
    if len(after) != 1:
        raise MaccError("修改结果尚未确认，请稍后刷新")
    return {"ok": True, "state": "SAVED"}


def reset(id, name, app_type, host, port):
    """重建通道：关闭旧通道后重新申请，云端返回的新地址才算重置成功。"""
    client = _client()
    gid = _project(client)
    record_id = str(id or "").strip()
    rows = _directory(client, gid)["list"]
    matches = [v for v in rows if isinstance(v, dict) and str(v.get("id")) == record_id]
    if len(matches) != 1 or str(matches[0].get("groupId")) != str(gid) \
            or str(matches[0].get("ip")) != str(host) or str(matches[0].get("port")) != str(port):
        raise MaccError("历史应用与当前项目或目标不匹配", 403)
    old = str(matches[0].get("tunnelId") or "")
    if old:
        try:
            stop(old, host, port)
        except MaccError as exc:
            if exc.code not in (404, 409):
                raise
    return start(name, app_type, host, port)
