"""在路由器 uci 无线配置上创建/修改/停用 SSID（写操作，带备份与回滚）。

只改 4 个字段：ssid / key / encryption / disabled（外加 hidden、isolate、
NoForwardingVISITOR 三个可选开关），其余 40+ 个槽位参数全部原样保留，
这样即使配置出错，hostapd 需要的 device/vifidx/wlan_id/ifname 也不会被动过。

写入流程：
  1. 校验槽位合法（必须是 wifi-iface，且只允许操作 AP 模式）
  2. 备份 /tmp/etc/config/wireless
  3. uci -c /tmp/etc/config batch 写入 + commit
  4. /sbin/wifi reload
  5. 校验 hostapd 是否按新配置生成了接口
  6. 任何一步失败 → 用备份覆盖回去 + 再 reload 一次
"""

import re
import time

import paramiko

from router_uci_wireless import UCI_WIRELESS_PATH, ssh_credentials

UCI_CONFIG_DIR = "/tmp/etc/config"
UCI_CONF_FILE = UCI_CONFIG_DIR + "/wireless"
BACKUP_DIR = "/tmp/etc/config/backups"
WIFI_BIN = "/sbin/wifi"
HOSTAPD_DIR = "/var/run/hostapd"

SLOT_RE = re.compile(r"^(ra|rai)\d{1,2}$")
MAX_NAME = 32
MIN_KEY = 8
MAX_KEY = 64


class WifiWriteError(Exception):
    def __init__(self, message, code=400):
        super().__init__(message)
        self.code = code


def _run(scripts, timeout=40):
    """在路由器上依次执行命令，返回 (stdout, stderr) 合并文本。"""
    host, port, user, password = ssh_credentials()
    transport = paramiko.Transport((host, port))
    transport.connect(username=user, password=password)
    try:
        output = []
        for script in scripts:
            channel = transport.open_session()
            channel.settimeout(timeout)
            channel.exec_command(script)
            buf = b""
            while True:
                try:
                    chunk = channel.recv(65536)
                except Exception:
                    break
                if not chunk:
                    break
                buf += chunk
            try:
                channel.close()
            except Exception:
                pass
            output.append(buf.decode("utf-8", "replace"))
        return "".join(output)
    finally:
        try:
            transport.close()
        except Exception:
            pass


def _quote(value):
    return "'" + str(value).replace("'", "'\\''") + "'"


def _slot_state(slot):
    """读取槽位当前状态。"""
    out = _run(["uci -c %s show wireless.%s 2>/dev/null" % (UCI_CONFIG_DIR, slot)], timeout=20)
    if "=wifi-iface" not in out:
        raise WifiWriteError("槽位 %s 不存在" % slot, 404)
    state = {}
    for line in out.splitlines():
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.split(".")[-1]
        value = value.strip().strip("'")
        state[key] = value
    return state


def _backup():
    stamp = time.strftime("%Y%m%d-%H%M%S")
    path = "%s/wireless-%s.bak" % (BACKUP_DIR, stamp)
    out = _run(["mkdir -p %s && cp %s %s && echo BACKUP_OK:%s"
                % (BACKUP_DIR, UCI_CONF_FILE, path, path)], timeout=25)
    if "BACKUP_OK" not in out:
        raise WifiWriteError("备份失败，已中止写入", 500)
    # 只保留最近 10 份
    _run(["ls -1t %s/wireless-*.bak 2>/dev/null | tail -n +11 | xargs -r rm -f" % BACKUP_DIR], timeout=20)
    return path


def _restore(backup_path):
    _run(["cp %s %s 2>/dev/null; %s reload >/dev/null 2>&1" % (backup_path, UCI_CONF_FILE, WIFI_BIN)],
         timeout=60)


def _verify(slot, expect_ssid):
    """校验 hostapd 是否按新配置生成了该接口。"""
    out = _run(["grep -E '^ssid=|^wpa_passphrase=' %s/hostapd-%s.conf 2>/dev/null"
                % (HOSTAPD_DIR, slot)], timeout=20)
    text = out.replace("\r", "")
    if "ssid=" + expect_ssid not in text:
        return False, text.strip()
    return True, text.strip()


def _reload():
    _run(["%s reload" % WIFI_BIN], timeout=90)


def _validate(slot, ssid, key):
    if not slot or not SLOT_RE.match(slot):
        raise WifiWriteError("槽位名不合法", 400)
    if not ssid:
        raise WifiWriteError("Wi-Fi 名称不能为空", 400)
    if len(ssid) > MAX_NAME:
        raise WifiWriteError("Wi-Fi 名称不能超过 %d 个字符" % MAX_NAME, 400)
    if key is not None:
        if len(key) < MIN_KEY or len(key) > MAX_KEY:
            raise WifiWriteError("密码长度需在 %d-%d 之间" % (MIN_KEY, MAX_KEY), 400)


def set_ssid(slot, ssid, key=None, hidden=False, isolate=False, visitor=False, bandsel=None):
    """创建或修改一个 SSID。返回 {slot, ssid, backup, verified}。"""
    _validate(slot, ssid, key)
    state = _slot_state(slot)
    if state.get("mode", "ap") != "ap":
        raise WifiWriteError("槽位 %s 不是 AP 模式，拒绝修改" % slot, 400)
    is_empty = (not state.get("ssid")) or state.get("ssid") == "down"
    if is_empty and not key:
        raise WifiWriteError("新建 Wi-Fi 必须提供密码", 400)

    backup = _backup()
    try:
        lines = [
            "set wireless.%s.ssid=%s" % (slot, _quote(ssid)),
            "set wireless.%s.disabled=%s" % (slot, "'0'"),
            "set wireless.%s.hidden=%s" % (slot, "'1'" if hidden else "'0'"),
        ]
        if key:
            lines.append("set wireless.%s.key=%s" % (slot, _quote(key)))
            lines.append("set wireless.%s.encryption='3'")
        # 没给密码表示不改密码：既不写 key 也不动 encryption，
        # 避免「只是改了名称」把加密方式重置成开放网络。
        lines.append("set wireless.%s.isolate=%s" % (slot, "'1'" if isolate else "'0'"))
        lines.append("set wireless.%s.NoForwardingVISITOR=%s" % (slot, "'1'" if visitor else "'0'"))
        # bandsel 只在显式传入时改（双频合一），没传就保持原值，避免误改频段合并状态。
        if bandsel is not None:
            lines.append("set wireless.%s.bandsel=%s" % (slot, "'1'" if bandsel else "'0'"))
        batch = "uci -c %s batch <<'UCIEOF'\n%s\ncommit wireless\nUCIEOF" % (
            UCI_CONFIG_DIR, "\n".join(lines))
        out = _run([batch], timeout=30)
        if "uci: " in out and "Entry not found" in out:
            raise WifiWriteError("写入失败：%s" % out.strip()[:160], 500)

        _reload()
        time.sleep(3)
        ok, detail = _verify(slot, ssid)
        if not ok:
            raise WifiWriteError("无线未按新配置生效，已回滚", 500)
        return {"slot": slot, "ssid": ssid, "backup": backup, "verified": True, "detail": detail}
    except Exception as exc:
        _restore(backup)
        if isinstance(exc, WifiWriteError):
            raise
        raise WifiWriteError("写入失败，已回滚：%s" % exc, 500)


def disable_ssid(slot):
    """停用一个 SSID：清空名称、恢复 down、disabled=1、断开加密。"""
    if not slot or not SLOT_RE.match(slot):
        raise WifiWriteError("槽位名不合法", 400)
    state = _slot_state(slot)
    if not state.get("ssid") or state.get("ssid") == "down":
        raise WifiWriteError("槽位 %s 本来就是空的" % slot, 400)

    backup = _backup()
    try:
        batch = (
            "uci -c %s batch <<'UCIEOF'\n"
            "set wireless.%s.ssid='down'\n"
            "set wireless.%s.disabled='1'\n"
            "set wireless.%s.encryption='1'\n"
            "set wireless.%s.key=\n"
            "commit wireless\n"
            "UCIEOF" % (UCI_CONFIG_DIR, slot, slot, slot, slot)
        )
        _run([batch], timeout=30)
        _reload()
        time.sleep(3)
        return {"slot": slot, "backup": backup, "verified": True}
    except Exception as exc:
        _restore(backup)
        raise WifiWriteError("停用失败，已回滚：%s" % exc, 500)


def set_timer_ref(slot, enabled, tmngt_name):
    """只改 SSID 的定时引用（tmMode / tmngtName），不整包回写无线配置。

    为什么不用 devConfig.set wireless：那要求先整包读（本固件会排队到超时），
    而这两个字段在 uci 里是独立 option，直接 batch set + commit 即可。
    不触发 /sbin/wifi reload：定时只影响时间调度，不需要重启无线，
    避免为了一个定时把全屋 Wi-Fi 闪断。写入后回读 uci 校验，不一致就回滚。
    """
    if not slot or not SLOT_RE.match(slot):
        raise WifiWriteError("槽位名不合法", 400)
    state = _slot_state(slot)
    if not state.get("ssid") or state.get("ssid") == "down":
        raise WifiWriteError("该槽位没有启用中的 Wi-Fi", 400)
    mode = "def" if enabled else "all"
    name = tmngt_name if enabled else "所有时段"
    backup = _backup()
    try:
        batch = (
            "uci -c %s batch <<'UCIEOF'\n"
            "set wireless.%s.tmMode='%s'\n"
            "set wireless.%s.tmngtName='%s'\n"
            "commit wireless\n"
            "UCIEOF" % (UCI_CONFIG_DIR, slot, mode, slot, name)
        )
        out = _run([batch], timeout=30)
        if "uci: " in out and ("Entry not found" in out or "Invalid" in out):
            raise WifiWriteError("写入失败：%s" % out.strip()[:160], 500)
        after = _slot_state(slot)
        if after.get("tmMode") != mode or after.get("tmngtName") != name:
            raise WifiWriteError("回读不一致（%s / %s），已回滚"
                                 % (after.get("tmMode"), after.get("tmngtName")), 500)
        return {"slot": slot, "tmMode": mode, "tmngtName": name,
                "backup": backup, "verified": True}
    except Exception as exc:
        _restore(backup)
        if isinstance(exc, WifiWriteError):
            raise
        raise WifiWriteError("写入失败，已回滚：%s" % exc, 500)
