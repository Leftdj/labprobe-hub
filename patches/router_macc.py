"""MACC / 锐捷云账号：SSO 登录 + 项目与设备读取。

登录流程（实测）：
  1. GET  /webproxy/sso/back?rewrite=off&back=.../macc5/admin/
  2. 未登录会停在 /sso/login，页面里有 RSA 公钥 apiserverRsa128EncryptPublickey
  3. RSA(PKCS1_v1_5) 加密密码 → POST /sso/api/server/login/2factor 检查二次验证
  4. 解析 CAS 表单（lt / execution / sign）→ POST 提交
  5. 跳转 /macc5/ 表示成功；之后业务接口统一 POST /webproxy/common/api?<path>

安全：账号密码用 AES-GCM 加密后落盘，Key 从环境变量/机器标识派生，
与 Hub 现有的 router_eweb.json 同一套思路；接口只回账号掩码，不回密码。
"""

import base64
import hashlib
import json
import os
import re
import threading
import time
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

import requests
from Crypto.Cipher import AES, PKCS1_v1_5
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

BASE = "https://noc.ruijie.com.cn"
STORE_NAME = "macc_account.json"
_LEGACY_SEED = "labprobe-macc-account"


class MaccError(Exception):
    def __init__(self, message, code=502):
        super().__init__(message)
        self.code = code


class _LoginForm(HTMLParser):
    def __init__(self):
        super().__init__()
        self.inside = False
        self.values = {}

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form" and attrs.get("id") == "login-form":
            self.inside = True
        if self.inside and tag == "input" and attrs.get("name"):
            self.values[attrs["name"]] = attrs.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form":
            self.inside = False


class MaccStore:
    """AES-GCM 加密保存账号密码与会话 cookie。"""

    def __init__(self, config_dir):
        self.path = Path(config_dir) / STORE_NAME
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.key = self._resolve_key()
        self._lock = threading.RLock()

    @staticmethod
    def _resolve_key():
        configured = os.environ.get("ROUTER_CONFIG_KEY") or os.environ.get("APP_TOKEN")
        if configured:
            return hashlib.sha256(configured.encode("utf-8")).digest()
        # 无环境密钥时用机器标识派生，避免固定常量导致换机器就能解。
        seed = _LEGACY_SEED
        for candidate in ("/etc/machine-id", "/proc/sys/kernel/hostname"):
            try:
                seed += Path(candidate).read_text(encoding="utf-8").strip()
                break
            except Exception:
                continue
        return hashlib.sha256(seed.encode("utf-8")).digest()

    def save(self, account, password, cookies):
        payload = json.dumps({
            "account": account,
            "password": password,
            "cookies": cookies,
            "savedAt": int(time.time()),
        }, ensure_ascii=False).encode("utf-8")
        nonce = get_random_bytes(12)
        cipher = AES.new(self.key, AES.MODE_GCM, nonce=nonce)
        body, tag = cipher.encrypt_and_digest(payload)
        blob = {
            "v": 1,
            "nonce": base64.b64encode(nonce).decode(),
            "tag": base64.b64encode(tag).decode(),
            "body": base64.b64encode(body).decode(),
        }
        with self._lock:
            self.path.write_text(json.dumps(blob), encoding="utf-8")
            try:
                os.chmod(self.path, 0o600)
            except Exception:
                pass

    def load(self):
        if not self.path.exists():
            return {}
        try:
            blob = json.loads(self.path.read_text(encoding="utf-8"))
            nonce = base64.b64decode(blob["nonce"])
            tag = base64.b64decode(blob["tag"])
            body = base64.b64decode(blob["body"])
            cipher = AES.new(self.key, AES.MODE_GCM, nonce=nonce)
            raw = cipher.decrypt_and_verify(body, tag)
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {}

    def clear(self):
        with self._lock:
            try:
                self.path.unlink()
            except FileNotFoundError:
                pass


def mask_account(account):
    text = str(account or "")
    if len(text) < 7:
        return text[:2] + "****" if text else ""
    return text[:3] + "****" + text[-4:]


class MaccClient:
    def __init__(self, store):
        self.store = store
        self._lock = threading.RLock()
        self._session = None

    # --- 会话 ---
    def _new_session(self, cookies=None):
        s = requests.Session()
        s.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                          "(KHTML, like Gecko) Chrome/120.0 Safari/537.36",
        })
        if isinstance(cookies, dict):
            for k, v in cookies.items():
                try:
                    s.cookies.set(k, v, domain="noc.ruijie.com.cn")
                except Exception:
                    pass
        return s

    def _cookies(self, session):
        return {c.name: c.value for c in session.cookies}

    def _is_logged_in(self, session):
        try:
            r = session.get(BASE + "/webproxy/sso/back",
                            params={"rewrite": "off", "back": BASE + "/macc5/admin/"},
                            timeout=(6, 20), allow_redirects=True)
            return urlsplit(r.url).path.startswith("/macc5/")
        except Exception:
            return False

    # --- 登录 ---
    def login(self, account, password):
        account = str(account or "").strip()
        password = str(password or "")
        if not account or not password:
            raise MaccError("账号和密码不能为空", 400)

        session = self._new_session()
        try:
            page = session.get(BASE + "/webproxy/sso/back",
                               params={"rewrite": "off", "back": BASE + "/macc5/admin/"},
                               timeout=(6, 20), allow_redirects=True)
        except requests.RequestException as exc:
            raise MaccError("无法连接锐捷云：%s" % exc, 502) from exc
        page.encoding = "utf8"
        address = urlsplit(page.url)

        if address.path.startswith("/macc5/"):
            # 已有会话但账号可能不同，仍按新账号重新登录一次更可靠
            session = self._new_session()
            try:
                page = session.get(BASE + "/webproxy/sso/back",
                                   params={"rewrite": "off", "back": BASE + "/macc5/admin/"},
                                   timeout=(6, 20), allow_redirects=True)
            except requests.RequestException as exc:
                raise MaccError("无法连接锐捷云：%s" % exc, 502) from exc
            page.encoding = "utf8"
            address = urlsplit(page.url)

        if address.scheme != "https" or address.hostname != "noc.ruijie.com.cn" \
                or address.path != "/sso/login":
            raise MaccError("锐捷云登录入口发生变化，暂不可用", 502)

        key = re.search(r'var apiserverRsa128EncryptPublickey\s*=\s*"([^"]+)"', page.text)
        if key is None:
            raise MaccError("锐捷云登录页结构变化，暂不可用", 502)

        encrypted = base64.b64encode(
            PKCS1_v1_5.new(RSA.import_key(base64.b64decode(key.group(1))))
            .encrypt(password.encode("utf-8"))
        ).decode()

        try:
            check = session.post(BASE + "/sso/api/server/login/2factor",
                                 json={"method": "GET",
                                       "requestParams": {"account": account, "password": encrypted}},
                                 timeout=(6, 20), allow_redirects=False)
            checked = check.json()
        except Exception as exc:
            raise MaccError("锐捷云登录校验暂时不可用", 502) from exc

        if not isinstance(checked, dict) or checked.get("code") != 0:
            message = ""
            if isinstance(checked, dict):
                message = str(checked.get("msg") or "")
            raise MaccError("登录校验被拒绝：%s" % (message or "账号或密码不正确"), 401)
        if checked.get("twoFactorCheck"):
            raise MaccError("该账号需要二次验证（短信/App 确认），请先在电脑网页完成一次登录", 401)

        form = _LoginForm()
        form.feed(page.text)
        if not form.values.get("lt") or not form.values.get("execution"):
            raise MaccError("锐捷云登录表单结构变化，暂不可用", 502)

        form.values.update(username=account, password=encrypted,
                           originalPassword="", timeZone="Asia/Shanghai")
        try:
            resp = session.post(page.url, data=form.values, timeout=(6, 25), allow_redirects=True)
        except requests.RequestException as exc:
            raise MaccError("提交登录失败：%s" % exc, 502) from exc

        if not urlsplit(resp.url).path.startswith("/macc5/"):
            raise MaccError("登录失败：账号或密码不正确", 401)

        with self._lock:
            self._session = session
        self.store.save(account, password, self._cookies(session))
        return {"account": mask_account(account)}

    def ensure_session(self):
        with self._lock:
            if self._session is not None:
                return self._session
            saved = self.store.load()
            if not saved:
                raise MaccError("尚未绑定 MACC 账号", 401)
            session = self._new_session(saved.get("cookies"))
            if self._is_logged_in(session):
                self._session = session
                return session
            account = saved.get("account")
            password = saved.get("password")
            if not account or not password:
                raise MaccError("会话已过期，请重新输入密码绑定", 401)
        # 会话失效则用加密保存的凭据静默续期
        self.login(account, password)
        with self._lock:
            return self._session

    # --- 业务调用 ---
    def call(self, path, method="GET", params=None):
        session = self.ensure_session()
        body = {"api": path, "method": method, "module": "default",
                "querys": {"lang": "zh", "cloudType": "smb"}}
        if params is not None:
            body["params"] = params
        try:
            r = session.post(BASE + "/webproxy/common/api?" + path.split("?")[0],
                             json=body, timeout=(6, 25), allow_redirects=False)
        except requests.RequestException as exc:
            raise MaccError("锐捷云接口不可达：%s" % exc, 502) from exc
        if r.status_code in (301, 302, 303, 307, 308, 401, 403):
            with self._lock:
                self._session = None
            raise MaccError("MACC 会话已失效，请重新绑定", 401)
        if r.status_code != 200 or len(r.content) > 1024 * 1024:
            raise MaccError("MACC 接口返回异常（HTTP %s）" % r.status_code, 502)
        try:
            return r.json()
        except Exception as exc:
            raise MaccError("MACC 返回非 JSON 内容", 502) from exc

    def projects(self):
        data = self.call("/group/all/tree?1=1&group_id=0")
        if not isinstance(data, dict) or data.get("code") != 0:
            raise MaccError("读取官方项目失败", 502)
        out = []

        def walk(node):
            if not isinstance(node, dict):
                return
            for sub in node.get("subGroups") or []:
                if isinstance(sub, dict):
                    if sub.get("type") == "BUILDING" or sub.get("lvl") == 2:
                        out.append({
                            "groupId": sub.get("groupId"),
                            "name": sub.get("name") or "",
                            "type": sub.get("type") or "",
                            "createTime": sub.get("createTime") or "",
                        })
                    walk(sub)

        walk((data.get("groups") or {}))
        return out

    def match_device(self, sn):
        """按 SN 读取云端设备归属（groupId / 在线状态 / 型号 / 公网 IP 等）。"""
        sn = str(sn or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", sn):
            raise MaccError("路由器序列号格式无效", 400)
        data = self.call("/maint/device/" + sn)
        if not isinstance(data, dict) or str(data.get("code")) != "0":
            raise MaccError("云端无法读取该路由器", 502)
        group = str(data.get("groupId") or "")
        if str(data.get("serialNumber")) != sn or not group.isdecimal() or int(group) <= 0:
            raise MaccError("路由器归属验证失败", 403)
        ssids = []
        for item in (data.get("ssidList") or []):
            if not isinstance(item, dict):
                continue
            name = str(item.get("ssid") or "").strip()
            if not name:
                continue
            ssids.append({
                "ssid": name,
                "radioIndex": str(item.get("radioIndex") or "").strip(),
                "hidden": bool(item.get("hidden")),
            })
        return {
            "sn": data.get("serialNumber"),
            "name": (data.get("aliasName") or data.get("name") or "").strip(),
            "productClass": data.get("productClass") or "",
            "groupId": data.get("groupId"),
            "onlineStatus": data.get("onlineStatus") or "",
            "cpeIp": data.get("cpeIp") or "",
            "isp": data.get("isp") or "",
            "softwareVersion": data.get("softwareVersion") or "",
            "ssidList": ssids,
        }

    def _local_sn(self):
        """从 Hub 的 dashboard 缓存读本地路由器序列号。"""
        try:
            path = "/app/data/router_dashboard.json"
            if not os.path.exists(path):
                return None
            data = json.load(open(path, encoding="utf-8"))
            identity = (data.get("details") or {}).get("identity") or {}
            sn = str(identity.get("serialNumber") or "").strip()
            return sn or None
        except Exception:
            return None

    def status(self, local_sn=None):
        saved = self.store.load()
        if not saved:
            return {"bound": False, "provider": "macc"}
        try:
            items = self.projects()
            result = {
                "bound": True,
                "verified": True,
                "provider": "macc",
                "account": mask_account(saved.get("account")),
                "projects": items,
                "projectCount": len(items),
            }
            local_sn = local_sn or self._local_sn()
            if local_sn:
                try:
                    dev = self.match_device(local_sn)
                    for p in items:
                        if str(p.get("groupId")) == str(dev.get("groupId")):
                            dev["projectName"] = p.get("name")
                            break
                    result["devices"] = [dev]
                    result["deviceCount"] = 1
                except MaccError:
                    # 单台匹配失败不拖垮整体状态
                    result["deviceCount"] = 0
            return result
        except MaccError as exc:
            return {
                "bound": True,
                "verified": False,
                "provider": "macc",
                "account": mask_account(saved.get("account")),
                "error": str(exc),
            }

    def logout(self):
        with self._lock:
            self._session = None
        self.store.clear()
        return {"bound": False}
