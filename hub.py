import os
import copy
import json
import socket
import struct
import subprocess
import ipaddress
import re
import time
import threading
import secrets
import hmac
import logging
import platform
import sys
from logging.handlers import TimedRotatingFileHandler
from datetime import datetime, date
from zoneinfo import ZoneInfo
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import yaml
import requests
import dns.resolver
import paho.mqtt.client as mqtt
from flask import Flask, request, jsonify, g
from labprobe_storage import SQLiteStore
from child_guard_schedule import clean_pass_until
from official_child_guard import OfficialGuardCoordinator, OfficialGuardError
from child_guard_service import (
    RouterCommandStore,
    ChildGuardValidationError,
    clean_plan as clean_child_guard_plan,
    router_alias as child_guard_router_alias,
    validate_plan_id as validate_child_guard_plan_id,
    validate_uid as validate_child_guard_uid,
)

BEIJING_TZ = ZoneInfo("Asia/Shanghai")
APP_VERSION = "0.14.3"
PORT = int(os.environ.get("PORT", "58443"))
BASE_DIR = Path(os.environ.get("LABPROBE_BASE_DIR", ".")).resolve()
CONFIG_DIR = Path(os.environ.get("CONFIG_DIR", str(BASE_DIR / "config"))).resolve()
DATA_DIR = Path(os.environ.get("DATA_DIR", str(BASE_DIR / "data"))).resolve()
BACKUPS_DIR = Path(os.environ.get("BACKUPS_DIR", str(BASE_DIR / "backups"))).resolve()
LOGS_DIR = Path(os.environ.get("LOGS_DIR", str(BASE_DIR / "logs"))).resolve()
CONFIG_PATH = Path(os.environ.get("CONFIG_PATH", str(CONFIG_DIR / "config.yaml"))).resolve()
DB_PATH = Path(os.environ.get("DATABASE_PATH", str(DATA_DIR / "labprobe.db"))).resolve()
for directory in (CONFIG_DIR, DATA_DIR, BACKUPS_DIR, LOGS_DIR):
    directory.mkdir(parents=True, exist_ok=True)
DATA_DIR.mkdir(parents=True, exist_ok=True)

EVENTS_FILE = DATA_DIR / "events.json"
STATE_FILE = DATA_DIR / "state.json"
VPN_STATE_FILE = DATA_DIR / "vpn_stun_addresses.json"
DEVICES_FILE = DATA_DIR / "devices.json"
DEVICE_ARCHIVE_FILE = DATA_DIR / "device_archive.json"
DAILY_FILE = DATA_DIR / "daily.json"
DAILY_ONLINE_FILE = DATA_DIR / "daily_online.json"
GEO_CACHE_FILE = DATA_DIR / "geo_cache.json"
PORTMAP_RULES_FILE = DATA_DIR / "portmaps.json"
PORTMAP_COMMANDS_FILE = DATA_DIR / "portmap_commands.json"
PORTMAP_ROUTER_STATUS_FILE = DATA_DIR / "portmap_router_status.json"
PORTMAP_HISTORY_FILE = DATA_DIR / "portmap_history.json"
AGENT_STATUS_FILE = DATA_DIR / "agent_status.json"
AGENT_UPDATE_COMMANDS_FILE = DATA_DIR / "agent_update_commands.json"
ROUTER_DASHBOARD_FILE = DATA_DIR / "router_dashboard.json"
NOTES_DIR = DATA_DIR / "notes"
NOTES_DIR.mkdir(parents=True, exist_ok=True)

app = Flask(__name__)
from http_response_compression import install_json_compression
install_json_compression(app)

DATA_LOCK = threading.RLock()
ROUTER_DASHBOARD_LOCK = threading.RLock()
REFRESH_LOCK = threading.RLock()
PORTMAP_MUTATION_LOCK = threading.RLock()

# The request-wide lock exists for legacy load/modify/save handlers that do not
# yet own a narrower service lock. Never hold it while a request streams or
# waits for router/network I/O: one stalled operation would otherwise queue the
# health check and every unrelated API behind it until the process is restarted.
DATA_LOCK_REQUEST_TIMEOUT_SECONDS = 3.0
DATA_LOCK_BYPASS_PREFIXES = (
    "/api/ai/chat",
    "/api/ai/notifications",
    "/api/ai/notifications/stream",
    "/api/agent/update/status",
    "/api/stun",
    "/api/router/stun",
    "/api/wireguard",
    "/api/router/wireguard",
    "/api/tcp-session-test",
    "/api/router/tcp-session-test",
    "/api/router/child-guard",
    "/api/router/rdpi",
)
REFRESH_RUNNING = False
STATUS_REFRESH_TTL_SEC = int(os.environ.get("STATUS_REFRESH_TTL_SEC", "180"))
STORE = SQLiteStore(DATA_DIR, BACKUPS_DIR, DB_PATH)
CHILD_GUARD_COMMANDS = RouterCommandStore(DATA_DIR)
UPDATE_REPOSITORY_ROOT = (os.environ.get("UPDATE_REPOSITORY_ROOT") or "").strip().rstrip("/") or "https://github.com/OnlyChallgener/labprobe-hub/releases/latest/download"
_AGENT_REPOSITORY_ASSET_PREFIX = "" if "/releases/" in UPDATE_REPOSITORY_ROOT else "/agent"
AGENT_MANIFEST_URL = f"{UPDATE_REPOSITORY_ROOT}{_AGENT_REPOSITORY_ASSET_PREFIX}/latest.json"
AGENT_INSTALLER_URL = f"{UPDATE_REPOSITORY_ROOT}{_AGENT_REPOSITORY_ASSET_PREFIX}/install.sh"
AGENT_GITHUB_MANIFEST_URL = (
    os.environ.get("AGENT_GITHUB_MANIFEST_URL") or
    "https://github.com/OnlyChallgener/labprobe-hub/releases/latest/download/latest.json"
).strip()
AGENT_RELEASE_CACHE: Dict[str, Any] = {"at": 0.0, "data": None}
MQTT_PUBLIC_URL = (os.environ.get("MQTT_PUBLIC_URL") or "").strip()
MQTT_INTERNAL_HOST = (os.environ.get("MQTT_INTERNAL_HOST") or "127.0.0.1").strip()
MQTT_INTERNAL_PORT = int(os.environ.get("MQTT_INTERNAL_PORT", "1883"))
MQTT_USERNAME = (os.environ.get("MQTT_USERNAME") or "labprobe").strip()
MQTT_PASSWORD = (os.environ.get("MQTT_PASSWORD") or "").strip()
MQTT_TOPIC_PREFIX = re.sub(r"[^A-Za-z0-9._/-]+", "-", (os.environ.get("MQTT_TOPIC_PREFIX") or "labprobe/hub").strip()).strip("/")
MQTT_REVISION_TOPIC = f"{MQTT_TOPIC_PREFIX}/sync/revision"
MQTT_AVAILABILITY_TOPIC = f"{MQTT_TOPIC_PREFIX}/availability"
MQTT_ROUTER_DASHBOARD_TOPIC = f"{MQTT_TOPIC_PREFIX}/router/dashboard"
MQTT_ROUTER_REALTIME_TOPIC = f"{MQTT_TOPIC_PREFIX}/router/realtime"
MQTT_DEVICES_REALTIME_TOPIC = f"{MQTT_TOPIC_PREFIX}/devices/realtime"
MQTT_REALTIME_DEMAND_TOPIC = f"{MQTT_TOPIC_PREFIX}/app/realtime-demand"


class SecretRedactionFilter(logging.Filter):
    patterns = [
        re.compile(r"(?i)(authorization:\s*bearer\s+)[^\s,;]+"),
        re.compile(r"(?i)(\b(?:token|app_token|hook_token|key)=)[^&\s]+"),
        re.compile(r"(?i)(\b(?:password|passwd|pwd)=)[^&\s]+"),
        re.compile(r'(?i)("(?:password|passwd|pwd)"\s*:\s*")[^"]*'),
        re.compile(r"\blp_[A-Za-z0-9_-]{12,}\b"),
    ]

    @classmethod
    def redact(cls, value: Any) -> Any:
        if not isinstance(value, str):
            return value
        result = value
        for pattern in cls.patterns:
            if pattern.pattern.startswith("\\blp_"):
                result = pattern.sub("lp_***", result)
            else:
                result = pattern.sub(r"\1***", result)
        return result

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = self.redact(record.msg)
        if isinstance(record.args, tuple):
            record.args = tuple(self.redact(v) for v in record.args)
        elif isinstance(record.args, dict):
            record.args = {k: self.redact(v) for k, v in record.args.items()}
        return True


def configure_logging() -> logging.Logger:
    level_name = os.environ.get("LOG_LEVEL", "INFO").upper()
    level = getattr(logging, level_name, logging.INFO)
    retention = max(1, int(os.environ.get("LOG_RETENTION_DAYS", "14")))
    logger = logging.getLogger("labprobe")
    logger.setLevel(level)
    logger.handlers.clear()
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    redactor = SecretRedactionFilter()
    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(formatter)
    console.addFilter(redactor)
    file_handler = TimedRotatingFileHandler(
        LOGS_DIR / "hub.log", when="midnight", backupCount=retention, encoding="utf-8", utc=False
    )
    file_handler.setFormatter(formatter)
    file_handler.addFilter(redactor)
    logger.addHandler(console)
    logger.addHandler(file_handler)
    werkzeug_logger = logging.getLogger("werkzeug")
    werkzeug_logger.setLevel(level)
    werkzeug_logger.addFilter(redactor)
    return logger


LOGGER = configure_logging()
MIGRATION_RESULT = STORE.initialize()


def _load_router_dashboard_cache() -> Dict[str, Any]:
    try:
        if ROUTER_DASHBOARD_FILE.exists():
            value = json.loads(ROUTER_DASHBOARD_FILE.read_text(encoding="utf-8"))
            if not isinstance(value, dict):
                return {}
            # Fast telemetry is runtime-only and must not survive restarts.
            for key in ["telemetry", "telemetryAt", "telemetryEpoch", "receivedAt", "receivedEpoch"]:
                value.pop(key, None)
            return value
    except Exception as exc:
        LOGGER.warning("router dashboard cache load failed: %s", exc)
    return {}


ROUTER_DASHBOARD_CACHE: Dict[str, Any] = _load_router_dashboard_cache()
ROUTER_DASHBOARD_LAST_PERSIST_AT = 0.0
ROUTER_DASHBOARD_REFRESH_NONCE = int(ROUTER_DASHBOARD_CACHE.get("refreshNonce") or 0)
ROUTER_OPERATOR_PROBE_LOCK = threading.Lock()
ROUTER_OPERATOR_PROBE_LAST_AT = 0.0
# Broadband credentials are intentionally memory-only: never persisted, revised, backed up or published to MQTT.
ROUTER_CREDENTIALS_CACHE: Dict[str, Any] = {}
# Start from an epoch-based nonce so Hub restarts cannot collide with Relay's last acknowledged nonce.
ROUTER_CREDENTIALS_REFRESH_NONCE = int(time.time() * 1000)
ROUTER_CREDENTIALS_LOCK = threading.RLock()
ROUTER_CREDENTIALS_TTL_SEC = max(30, int(os.environ.get("ROUTER_CREDENTIALS_TTL_SEC", "120")))


class MqttRevisionPublisher:
    """Publish sync signals and compact realtime samples over the single WSS path."""

    @staticmethod
    def _timestamp() -> str:
        # This publisher starts while the module is still loading, so avoid
        # depending on helpers declared later in the file from callback threads.
        return datetime.now(BEIJING_TZ).strftime("%Y-%m-%d %H:%M:%S")

    def __init__(self):
        self.enabled = bool(MQTT_PUBLIC_URL and MQTT_INTERNAL_HOST and MQTT_USERNAME and MQTT_PASSWORD)
        self.connected = False
        self._lock = threading.RLock()
        self._latest_revision = STORE.revision_info()["revision"]
        self._client = None
        self._last_error = ""
        self._connected_at = None
        self._disconnected_at = None
        self._last_publish_at = None
        self._last_published_revision = 0
        self._latest_dashboard: Dict[str, Any] = dict(ROUTER_DASHBOARD_CACHE)
        self._realtime_demand_handler = None

    def start(self) -> None:
        if not self.enabled:
            LOGGER.info("mqtt realtime disabled; configure MQTT_PUBLIC_URL and MQTT_PASSWORD to enable")
            return
        client = mqtt.Client(
            callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
            client_id=f"labprobe-hub-{secrets.token_hex(6)}",
            protocol=mqtt.MQTTv311,
        )
        client.username_pw_set(MQTT_USERNAME, MQTT_PASSWORD)
        client.will_set(MQTT_AVAILABILITY_TOPIC, payload="offline", qos=1, retain=True)

        def on_connect(active, _userdata, _flags, reason_code, _properties):
            self.connected = not reason_code.is_failure
            if not self.connected:
                with self._lock:
                    self._last_error = f"connect rejected: {reason_code}"
                    self._disconnected_at = self._timestamp()
                LOGGER.warning("mqtt connect rejected reason=%s", reason_code)
                return
            with self._lock:
                self._last_error = ""
                self._connected_at = self._timestamp()
            LOGGER.info("mqtt realtime connected host=%s port=%s topic=%s", MQTT_INTERNAL_HOST, MQTT_INTERNAL_PORT, MQTT_REVISION_TOPIC)
            active.subscribe(f"{MQTT_REALTIME_DEMAND_TOPIC}/+", qos=1)
            active.publish(MQTT_AVAILABILITY_TOPIC, payload="online", qos=1, retain=True)
            with self._lock:
                revision = max(self._latest_revision, STORE.revision_info()["revision"])
                self._latest_revision = revision
            info = active.publish(MQTT_REVISION_TOPIC, json.dumps({"revision": revision}, separators=(",", ":")), qos=1, retain=True)
            if info.rc == mqtt.MQTT_ERR_SUCCESS:
                with self._lock:
                    self._last_publish_at = self._timestamp()
                    self._last_published_revision = revision
            with self._lock:
                dashboard = dict(self._latest_dashboard)
            if dashboard:
                active.publish(
                    MQTT_ROUTER_DASHBOARD_TOPIC,
                    json.dumps(dashboard, ensure_ascii=False, separators=(",", ":")),
                    qos=0,
                    retain=True,
                )

        def on_disconnect(_active, _userdata, _flags, reason_code, _properties):
            self.connected = False
            with self._lock:
                self._disconnected_at = self._timestamp()
                self._last_error = "" if not reason_code else str(reason_code)
            if reason_code:
                LOGGER.warning("mqtt realtime disconnected reason=%s; reconnecting in background", reason_code)
            else:
                LOGGER.info("mqtt realtime disconnected cleanly")

        client.on_connect = on_connect
        client.on_disconnect = on_disconnect

        def on_message(_active, _userdata, message):
            topic = str(getattr(message, "topic", "") or "")
            prefix = f"{MQTT_REALTIME_DEMAND_TOPIC}/"
            if not topic.startswith(prefix):
                return
            client_id = topic[len(prefix):].strip()
            if not client_id:
                return
            payload = bytes(getattr(message, "payload", b"") or b"").decode("utf-8", errors="replace")
            active = payload.strip().lower() not in {"", "0", "false", "offline", "stop"}
            with self._lock:
                handler = self._realtime_demand_handler
            if handler is not None:
                try:
                    handler(client_id, active)
                except Exception as exc:
                    LOGGER.warning("mqtt realtime demand rejected client=%s error=%s", client_id[:32], exc)

        client.on_message = on_message
        client.reconnect_delay_set(min_delay=1, max_delay=60)
        client.connect_async(MQTT_INTERNAL_HOST, MQTT_INTERNAL_PORT, keepalive=25)
        client.loop_start()
        self._client = client

    def notify_revision(self, revision: int) -> None:
        if not self.enabled or revision <= 0:
            return
        with self._lock:
            if revision <= self._latest_revision:
                return
            self._latest_revision = revision
        if self.connected and self._client is not None:
            info = self._client.publish(
                MQTT_REVISION_TOPIC,
                json.dumps({"revision": revision}, separators=(",", ":")),
                qos=1,
                retain=True,
            )
            if info.rc != mqtt.MQTT_ERR_SUCCESS:
                with self._lock:
                    self._last_error = f"publish failed rc={info.rc}"
                LOGGER.warning("mqtt revision publish queued/failed rc=%s revision=%s", info.rc, revision)
            else:
                with self._lock:
                    self._last_publish_at = self._timestamp()
                    self._last_published_revision = revision

    def publish_dashboard(self, payload: Dict[str, Any]) -> None:
        if not isinstance(payload, dict) or not payload:
            return
        with self._lock:
            self._latest_dashboard = dict(payload)
        if self.enabled and self.connected and self._client is not None:
            info = self._client.publish(
                MQTT_ROUTER_DASHBOARD_TOPIC,
                json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
                qos=0,
                retain=True,
            )
            if info.rc != mqtt.MQTT_ERR_SUCCESS:
                with self._lock:
                    self._last_error = f"dashboard publish failed rc={info.rc}"

    def set_realtime_demand_handler(self, handler) -> None:
        with self._lock:
            self._realtime_demand_handler = handler

    def _publish_realtime(self, topic: str, payload: Dict[str, Any]) -> None:
        if not isinstance(payload, dict) or not payload:
            return
        if self.enabled and self.connected and self._client is not None:
            info = self._client.publish(
                topic,
                json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
                qos=0,
                retain=False,
            )
            if info.rc != mqtt.MQTT_ERR_SUCCESS:
                with self._lock:
                    self._last_error = f"realtime publish failed rc={info.rc}"

    def publish_router_realtime(self, payload: Dict[str, Any]) -> None:
        self._publish_realtime(MQTT_ROUTER_REALTIME_TOPIC, payload)

    def publish_devices_realtime(self, payload: Dict[str, Any]) -> None:
        self._publish_realtime(MQTT_DEVICES_REALTIME_TOPIC, payload)

    def status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "enabled": self.enabled,
                "connected": self.connected,
                "publicUrlConfigured": bool(MQTT_PUBLIC_URL),
                "revisionTopic": MQTT_REVISION_TOPIC if self.enabled else "",
                "dashboardTopic": MQTT_ROUTER_DASHBOARD_TOPIC if self.enabled else "",
                "routerRealtimeTopic": MQTT_ROUTER_REALTIME_TOPIC if self.enabled else "",
                "devicesRealtimeTopic": MQTT_DEVICES_REALTIME_TOPIC if self.enabled else "",
                "realtimeDemandTopic": MQTT_REALTIME_DEMAND_TOPIC if self.enabled else "",
                "connectedAt": self._connected_at,
                "disconnectedAt": self._disconnected_at,
                "lastPublishAt": self._last_publish_at,
                "lastPublishedRevision": self._last_published_revision,
                "lastError": self._last_error,
            }


MQTT_PUBLISHER = MqttRevisionPublisher()
MQTT_PUBLISHER.start()


def request_uses_data_lock(path: str) -> bool:
    """Return whether a request needs the legacy request-wide data lock."""
    normalized = str(path or "")
    if (
        normalized == "/health"
        or normalized.startswith("/api/router/dashboard")
        or normalized.startswith("/api/router/realtime")
        or normalized.startswith("/api/devices/realtime")
        or normalized == "/api/realtime"
        or normalized.startswith("/api/realtime/ws")
    ):
        return False
    return not any(
        normalized == prefix or normalized.startswith(prefix + "/")
        for prefix in DATA_LOCK_BYPASS_PREFIXES
    )


@app.before_request
def lock_request_data():
    # High-frequency telemetry and services with their own narrow locks must not
    # be coupled to unrelated state synchronization.
    g.data_lock_acquired = False
    if not request_uses_data_lock(request.path):
        return
    if not DATA_LOCK.acquire(timeout=DATA_LOCK_REQUEST_TIMEOUT_SECONDS):
        LOGGER.error("request data lock timeout method=%s path=%s", request.method, request.path)
        response = jsonify({
            "ok": False,
            "error": "HUB_DATA_BUSY",
            "message": "Hub 数据操作繁忙，请稍后重试",
        })
        response.headers["Retry-After"] = "2"
        return response, 503
    g.data_lock_acquired = True


@app.teardown_request
def unlock_request_data(_error=None):
    if getattr(g, "data_lock_acquired", False):
        DATA_LOCK.release()



def now_str() -> str:
    return datetime.now(BEIJING_TZ).strftime("%Y-%m-%d %H:%M:%S")


def today_str() -> str:
    return datetime.now(BEIJING_TZ).date().isoformat()


def time_to_epoch(v: Any) -> float:
    parsed = parse_time_safe(v)
    return parsed.replace(tzinfo=BEIJING_TZ).timestamp() if parsed else 0.0


def load_json(path: Path, default: Any) -> Any:
    with DATA_LOCK:
        try:
            return STORE.load(path, default)
        except Exception as exc:
            LOGGER.error("database read failed key=%s error=%s", path.name, exc)
            return default


def _compact_runtime_document(value: Any) -> Any:
    """Remove bulky diagnostics that are not consumed by the App or sync API."""
    if isinstance(value, list):
        return [_compact_runtime_document(item) for item in value]
    if not isinstance(value, dict):
        if isinstance(value, str) and len(value) > 65536:
            return value[:65536]
        return value
    blocked = {"raw", "rawData", "debug", "debugInfo", "packetSamples", "scanResults", "samples"}
    return {
        key: _compact_runtime_document(child)
        for key, child in value.items()
        if key not in blocked
    }


def save_json(path: Path, data: Any) -> None:
    # SQLite 事务同时保存文档和 revision；旧 JSON 仅保留在迁移备份中。
    if path in {STATE_FILE, DEVICES_FILE}:
        data = _compact_runtime_document(data)
    with DATA_LOCK:
        revision = STORE.save(path, data)
        if path in {STATE_FILE, DEVICES_FILE, EVENTS_FILE}:
            MQTT_PUBLISHER.notify_revision(revision)


def load_config() -> Dict[str, Any]:
    cfg: Dict[str, Any] = {}
    if CONFIG_PATH.exists():
        try:
            cfg = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8")) or {}
        except Exception as e:
            LOGGER.error("config load failed: %s", e)
            cfg = {}
    return cfg


def cfg_get(path: str, default: Any = None) -> Any:
    cfg = load_config()
    cur: Any = cfg
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return default
        cur = cur[part]
    return cur


def get_app_token() -> str:
    return os.environ.get("APP_TOKEN") or cfg_get("server.app_token", "change-app-token")


def get_hook_token() -> str:
    return os.environ.get("HOOK_TOKEN") or cfg_get("server.hook_token", "change-hook-token")


def env_compat(primary: str, *legacy: str, default: str = "") -> str:
    for key in (primary, *legacy):
        value = str(os.environ.get(key, "") or "").strip()
        if value:
            return value
    return default


def hub_name() -> str:
    return env_compat("HUB_NAME", default=str(cfg_get("home.name", "LabProbe Hub")))


def primary_router_name() -> str:
    runtime_name = str(globals().get("ROUTER_RUNTIME_NAME", "") or "").strip()
    if runtime_name:
        return runtime_name
    return env_compat(
        "PRIMARY_ROUTER_NAME", "PORTMAP_ROUTER_NAME",
        default=str(cfg_get("router.name", "")),
    )


def host_ipv4() -> str:
    return env_compat("HUB_HOST_IPV4", "NAS_IPV4", "LABPROBE_NAS_IPV4", "EXIT_IPV4")


def host_ipv6() -> str:
    return env_compat("HUB_HOST_IPV6", "NAS_IPV6", "LABPROBE_NAS_IPV6", "EXIT_IPV6")


def host_mac() -> str:
    return env_compat("HUB_HOST_MAC", "NAS_MAC", "LABPROBE_NAS_MAC")


def advertise_url() -> str:
    return env_compat("HUB_ADVERTISE_URL", default=f"http://127.0.0.1:{PORT}").rstrip("/")


def parse_default_gateway_ipv4(route_text: str) -> str:
    """从 /proc/net/route 的文本里取默认网关。

    拆成纯函数是因为 Windows 上根本没有这个文件 —— 直接读文件的版本在非 Linux 上
    永远走 except 分支，`struct` 忘了 import 也能把测试跑绿（这次就是这么翻车的）。
    第二列是目的网络，00000000 即默认路由；第三列是网关的小端十六进制。
    """
    for line in route_text.splitlines()[1:]:
        fields = line.split()
        if len(fields) > 2 and fields[1] == "00000000":
            try:
                return socket.inet_ntoa(struct.pack("<I", int(fields[2], 16)))
            except (ValueError, struct.error):
                return ""
    return ""


def _default_gateway_ipv4() -> str:
    try:
        with open("/proc/net/route", "r", encoding="utf-8") as handle:
            return parse_default_gateway_ipv4(handle.read())
    except OSError:
        return ""


def hub_lan_ipv4() -> str:
    """Hub 自己所在的局域网 IPv4。

    容器跑在 host 网络里，所以朝默认路由开一个**不发包**的 UDP socket，内核选中的出口
    地址就是宿主机内网地址（实测 192.168.5.46）。不用配置、不用猜网段，也不用枚举网卡
    —— 多网卡/多 VLAN 时内核给的就是"能出默认路由的那一个"，正是设备该连的那个。
    """
    for peer in (_default_gateway_ipv4(), "8.8.8.8"):
        if not peer:
            continue
        try:
            probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                probe.settimeout(0.2)
                probe.connect((peer, 53))
                local = str(probe.getsockname()[0])
            finally:
                probe.close()
        except OSError:
            continue
        if local and not local.startswith("127."):
            return local
    return ""


def hub_reachability() -> Dict[str, Any]:
    """告诉 App「家里该用哪个地址连 Hub」。

    只报局域网直连地址：公网那条要等 Hub 有证书才有意义（App 侧
    ``HubTransportSecurity`` 明确拒绝公网 http），所以现在故意不报，也不猜。
    """
    advertised = advertise_url()
    lan_ip = hub_lan_ipv4()
    lan = ""
    source = ""
    if advertised and "://127." not in advertised and "://localhost" not in advertised:
        lan, source = advertised, "advertise"
    elif lan_ip:
        lan, source = f"http://{lan_ip}:{PORT}", "detected"
    return {"ok": True, "lan": lan, "lanSource": source, "lanIp": lan_ip,
            "port": PORT, "detectedAt": int(time.time())}


_QUERY_TOKEN_WARNED: set = set()


def _warn_query_string_token() -> None:
    """Tokens in URLs leak through reverse-proxy access logs; headers are the
    supported form. Query tokens stay accepted for third-party senders that
    cannot set headers, but each affected route is surfaced once per process."""
    route = request.path
    if route in _QUERY_TOKEN_WARNED or len(_QUERY_TOKEN_WARNED) >= 64:
        return
    _QUERY_TOKEN_WARNED.add(route)
    app.logger.warning(
        "auth: %s received a token via query string; switch to 'Authorization: Bearer <token>' "
        "or the X-LabProbe-Token header (query tokens will be rejected in a future release)",
        route,
    )


def _auth_tokens_from_request() -> List[str]:
    """Collect all supported auth token locations.

    APP pages normally use Authorization: Bearer <APP_TOKEN>.
    Router scripts use X-LabProbe-Token / URL token with HOOK_TOKEN.
    Debugging from router shell is easier when GET APIs accept the same token
    headers as /api/router/push, so read-only APIs can accept either app or hook
    token without weakening POST/WOL behavior.
    """
    tokens: List[str] = []

    auth = request.headers.get("Authorization", "").strip()
    if auth.lower().startswith("bearer "):
        tokens.append(auth[7:].strip())
    elif auth:
        tokens.append(auth)

    for header in [
        "X-LabProbe-Token",
        "X-Labprobe-Token",
        "X-Hook-Token",
        "X-Api-Token",
        "X-API-Key",
        "X-LabProbe-Hook-Token",
    ]:
        v = request.headers.get(header, "").strip()
        if v:
            tokens.append(v)

    for arg in ["token", "app_token", "appToken", "hook_token", "hookToken", "key"]:
        v = request.args.get(arg, "").strip()
        if v:
            _warn_query_string_token()
            tokens.append(v)

    return [t for t in tokens if t]


def _token_matches(candidate: Any, expected: Any) -> bool:
    """Compare tokens without allowing malformed Unicode input to crash Flask.

    Python's ``hmac.compare_digest`` rejects non-ASCII ``str`` inputs. Router
    requests must receive a normal authentication failure in that case, rather
    than turning every protected endpoint into an HTTP 500 response. Comparing
    UTF-8 bytes retains constant-time comparison and also supports an existing
    non-ASCII token during a controlled token rotation.
    """
    if not isinstance(candidate, str) or not isinstance(expected, str):
        return False
    try:
        return hmac.compare_digest(candidate.encode("utf-8"), expected.encode("utf-8"))
    except UnicodeError:
        return False


def get_app_tokens() -> List[str]:
    """Tokens accepted for APP-authenticated calls.

    ``APP_TOKEN_PREVIOUS`` keeps rotation zero-downtime: set it to the old
    token, restart, update every client, then remove it and restart again.
    """
    tokens = [get_app_token()]
    if os.environ.get("STRICT_TOKEN_SEPARATION") != "1":
        tokens.append(get_hook_token())
    previous = str(os.environ.get("APP_TOKEN_PREVIOUS", "") or "").strip()
    if previous:
        tokens.append(previous)
    return [t for t in tokens if t]


def get_hook_tokens() -> List[str]:
    tokens = [get_hook_token()]
    if os.environ.get("STRICT_TOKEN_SEPARATION") != "1":
        tokens.append(get_app_token())
    previous = str(os.environ.get("HOOK_TOKEN_PREVIOUS", "") or "").strip()
    if previous:
        tokens.append(previous)
    return [t for t in tokens if t]


_AUTH_FAILURE_WINDOW_SEC = 600
_AUTH_FAILURE_LIMIT = 15
_AUTH_BLOCK_SEC = 600
_AUTH_FAILURES: Dict[str, List[float]] = {}
_AUTH_BLOCKED: Dict[str, float] = {}
_AUTH_FAILURE_LOCK = threading.Lock()


def _auth_throttled() -> bool:
    """Bounded brute-force guard for token auth. Thresholds are generous so a
    shared NAT or the local reverse proxy never locks out normal clients."""
    ip = request.remote_addr or "unknown"
    now = time.time()
    with _AUTH_FAILURE_LOCK:
        blocked_until = _AUTH_BLOCKED.get(ip, 0.0)
        if blocked_until:
            if now < blocked_until:
                return True
            _AUTH_BLOCKED.pop(ip, None)
        if len(_AUTH_FAILURES) > 4096:
            stale = [key for key, hits in _AUTH_FAILURES.items()
                     if not hits or now - hits[-1] > _AUTH_FAILURE_WINDOW_SEC]
            for key in stale:
                _AUTH_FAILURES.pop(key, None)
    return False


def _register_auth_failure() -> None:
    ip = request.remote_addr or "unknown"
    now = time.time()
    with _AUTH_FAILURE_LOCK:
        hits = [t for t in _AUTH_FAILURES.get(ip, []) if now - t < _AUTH_FAILURE_WINDOW_SEC]
        hits.append(now)
        if len(hits) >= _AUTH_FAILURE_LIMIT:
            _AUTH_BLOCKED[ip] = now + _AUTH_BLOCK_SEC
            hits = []
            LOGGER.warning("auth: %s temporarily blocked after %s failed token attempts", ip, _AUTH_FAILURE_LIMIT)
        _AUTH_FAILURES[ip] = hits


def _authorized(allowed: List[str]) -> bool:
    if _auth_throttled():
        return False
    provided = _auth_tokens_from_request()
    ok = any(any(_token_matches(t, token) for token in allowed if token) for t in provided)
    if ok:
        with _AUTH_FAILURE_LOCK:
            _AUTH_FAILURES.pop(request.remote_addr or "unknown", None)
    else:
        _register_auth_failure()
    return ok


def check_app_token() -> bool:
    return _authorized(get_app_tokens())


def check_hook_token() -> bool:
    return _authorized(get_hook_tokens())


def check_read_token() -> bool:
    return _authorized(get_app_tokens())


def add_event(event: Dict[str, Any]) -> Dict[str, Any]:
    with DATA_LOCK:
        events: List[Dict[str, Any]] = load_json(EVENTS_FILE, [])
        next_id = int(events[-1].get("id", 0)) + 1 if events else 1
        event["id"] = next_id
        event.setdefault("createdAt", now_str())
        event.setdefault("level", "normal")
        events.append(event)
        events = events[-1000:]
        save_json(EVENTS_FILE, events)
        return event


def norm_mac(mac: Optional[str]) -> str:
    if not mac:
        return ""
    m = str(mac).lower().replace("-", ":").replace(".", "").strip()
    if ":" not in m and len(m) == 12:
        m = ":".join([m[i:i+2] for i in range(0, 12, 2)])
    return m


def prefer_name(item: Dict[str, Any]) -> str:
    for key in ["devUserDefine", "devRecommend", "hostName", "name", "manufacture", "mac"]:
        v = item.get(key)
        if v not in [None, ""]:
            return str(v)
    return "未知设备"


def to_int(v: Any, default: int = 0) -> int:
    try:
        return int(str(v))
    except Exception:
        return default


def human_bytes(v: Any) -> str:
    n = to_int(v, 0)
    units = ["B", "KB", "MB", "GB", "TB"]
    size = float(n)
    for unit in units:
        if size < 1024 or unit == units[-1]:
            return f"{size:.0f}{unit}" if unit == "B" else f"{size:.1f}{unit}"
        size /= 1024
    return str(n)


TRAFFIC_UNIT_BYTES = {
    "": 1,
    "B": 1,
    "K": 1024,
    "KB": 1024,
    "KIB": 1024,
    "M": 1024 ** 2,
    "MB": 1024 ** 2,
    "MIB": 1024 ** 2,
    "G": 1024 ** 3,
    "GB": 1024 ** 3,
    "GIB": 1024 ** 3,
    "T": 1024 ** 4,
    "TB": 1024 ** 4,
    "TIB": 1024 ** 4,
}


def traffic_bytes(v: Any) -> Optional[int]:
    """Convert Ruijie traffic values to bytes without turning missing data into zero."""
    if v is None or isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return max(0, int(v))
    text = str(v).strip().replace(",", "")
    if not text:
        return None
    match = re.search(r"(?i)([0-9]+(?:\.[0-9]+)?)\s*(TIB|TB|T|GIB|GB|G|MIB|MB|M|KIB|KB|K|B)?", text)
    if not match:
        return None
    number = float(match.group(1))
    unit = (match.group(2) or "").upper()
    return max(0, int(number * TRAFFIC_UNIT_BYTES.get(unit, 1)))


def first_traffic_value(item: Dict[str, Any], keys: List[str]) -> Any:
    containers = [item]
    for container_key in ["traffic", "flow", "trafficStats", "flowStats", "statistics", "stats"]:
        container = item.get(container_key)
        if isinstance(container, dict):
            containers.append(container)
    for container in containers:
        for key in keys:
            if key in container and container.get(key) not in [None, ""]:
                return container.get(key)
    return None


def normalize_device_traffic(item: Dict[str, Any]) -> Dict[str, Any]:
    """Expose stable traffic keys consumed by LabProbeApp.

    Ruijie user_list uses dailyUp/dailyDown for today's counters and up/down
    for the current router-uptime counters. Extra aliases keep this compatible
    with firmware variants without changing the raw payload.
    """
    today_upload = traffic_bytes(first_traffic_value(item, [
        "dailyUp", "todayUp", "dayUp", "dailyUpload", "todayUpload",
        "daily_up", "today_up", "todayTx", "todayTxBytes",
    ]))
    today_download = traffic_bytes(first_traffic_value(item, [
        "dailyDown", "todayDown", "dayDown", "dailyDownload", "todayDownload",
        "daily_down", "today_down", "todayRx", "todayRxBytes",
    ]))
    total_upload = traffic_bytes(first_traffic_value(item, [
        "up", "totalUp", "realtimeUp", "realTimeUp", "totalUpload",
        "total_up", "realtime_up", "totalTx", "totalTxBytes",
    ]))
    total_download = traffic_bytes(first_traffic_value(item, [
        "down", "totalDown", "realtimeDown", "realTimeDown", "totalDownload",
        "total_down", "realtime_down", "totalRx", "totalRxBytes",
    ]))

    out: Dict[str, Any] = {}
    today_group: Dict[str, int] = {}
    total_group: Dict[str, int] = {}
    if today_upload is not None:
        out["todayUpload"] = today_upload
        out["dailyUpBytes"] = today_upload
        today_group["upload"] = today_upload
    if today_download is not None:
        out["todayDownload"] = today_download
        out["dailyDownBytes"] = today_download
        today_group["download"] = today_download
    if total_upload is not None:
        out["totalUpload"] = total_upload
        out["upBytes"] = total_upload
        total_group["upload"] = total_upload
    if total_download is not None:
        out["totalDownload"] = total_download
        out["downBytes"] = total_download
        total_group["download"] = total_download
    if today_group:
        out["todayTraffic"] = today_group
        out["trafficDate"] = today_str()
    if total_group:
        out["realtimeTraffic"] = total_group
    if today_group or total_group:
        out["trafficUpdatedAt"] = now_str()
    return out



def human_duration(seconds: Any) -> str:
    sec = to_int(seconds, 0)
    if sec <= 0:
        return ""
    h = sec // 3600
    m = (sec % 3600) // 60
    if h > 0:
        return f"{h}小时{m:02d}分"
    return f"{m}分"


def human_duration_precise(seconds: Any) -> str:
    sec = to_int(seconds, 0)
    if sec <= 0:
        return ""
    h = sec // 3600
    m = (sec % 3600) // 60
    s = sec % 60
    if h > 0:
        return f"{h}小时{m:02d}分{s:02d}秒"
    if m > 0:
        return f"{m}分{s:02d}秒"
    return f"{s}秒"


def today_online_seconds_from_item(item: Dict[str, Any], now: Optional[datetime] = None) -> int:
    """Return a safe same-day seed from one Ruijie user_list record.

    Wireless clients usually expose onlinetime/activeTime. Wired clients often
    leave both empty, so their real daily duration is maintained separately by
    update_daily_online_durations().
    """
    now = now or datetime.now(BEIJING_TZ).replace(tzinfo=None)
    if now.tzinfo is not None:
        now = now.astimezone(BEIJING_TZ).replace(tzinfo=None)
    midnight = datetime.combine(now.date(), datetime.min.time())
    seconds_since_midnight = max(0, int((now - midnight).total_seconds()))

    active = to_int(item.get("activeTime") or item.get("onlineDurationSec") or item.get("durationSec"), 0)
    start = parse_time_safe(item.get("onlinetime") or item.get("onlineSince") or item.get("startTime"))
    if start:
        window_start = max(start, midnight)
        return max(0, min(seconds_since_midnight, int((now - window_start).total_seconds())))
    if active > 0:
        return min(active, seconds_since_midnight)
    return 0


def update_daily_online_durations(devices: List[Dict[str, Any]], now: Optional[datetime] = None) -> List[Dict[str, Any]]:
    """Persist per-MAC online seconds for the current local calendar day.

    The router snapshot arrives about once per minute. We accumulate only while
    the same MAC is present in consecutive snapshots. A small gap cap prevents a
    long Hub outage from being counted as confirmed online time. Wireless
    onlinetime/activeTime remains a useful lower-bound seed; wired devices are
    tracked entirely by Hub snapshots.

    Scope: this is *presence* sampling, so ``todayOnlineDurationSec`` and
    ``daily_online.json`` can only ever answer "has the Hub seen this MAC
    lately". It is a display aid for the device list and device-history screens
    and is deliberately **not** a source for 儿童上网 usage numbers: the child
    guard report reads minute buckets and the firmware counters in
    :mod:`usage_aggregate` (``/api/router/child-guard/usage``) instead, because a
    sampled approximation cannot state a natural minute as fact. Never route a
    child-guard duration through this function.
    """
    now = now or datetime.now(BEIJING_TZ).replace(tzinfo=None)
    if now.tzinfo is not None:
        now = now.astimezone(BEIJING_TZ).replace(tzinfo=None)
    day = now.date().isoformat()
    now_epoch = int(now.replace(tzinfo=BEIJING_TZ).timestamp())
    state = load_json(DAILY_ONLINE_FILE, {})
    if not isinstance(state, dict) or state.get("date") != day:
        state = {"date": day, "devices": {}, "updatedAt": now_str()}
    entries = state.get("devices") if isinstance(state.get("devices"), dict) else {}

    by_mac: Dict[str, Dict[str, Any]] = {}
    for dev in devices or []:
        mac = norm_mac(dev.get("mac"))
        if mac:
            by_mac[mac] = dev

    # Close devices absent from this authoritative online snapshot.
    for mac, entry in list(entries.items()):
        if not isinstance(entry, dict):
            entries[mac] = {"seconds": 0, "online": False, "lastSampleEpoch": now_epoch}
            continue
        if mac not in by_mac:
            entry["online"] = False
            entry["lastSampleEpoch"] = now_epoch

    for mac, dev in by_mac.items():
        raw = dev.get("raw") if isinstance(dev.get("raw"), dict) else dev
        seed = today_online_seconds_from_item(raw, now)
        entry = entries.get(mac) if isinstance(entries.get(mac), dict) else {}
        seconds = max(0, to_int(entry.get("seconds"), 0))
        last_epoch = to_int(entry.get("lastSampleEpoch"), 0)
        if bool(entry.get("online")) and last_epoch > 0:
            delta = max(0, now_epoch - last_epoch)
            # Normal cadence is 60 s. Count short restart/network gaps, but do
            # not claim hours of unobserved wired-device uptime.
            seconds += min(delta, 300)
        if seed > seconds:
            seconds = seed

        first_seen = clean_saved_value(entry.get("firstSeenAt")) or now.strftime("%Y-%m-%d %H:%M:%S")
        entries[mac] = {
            "seconds": seconds,
            "online": True,
            "firstSeenAt": first_seen,
            "lastSeenAt": now.strftime("%Y-%m-%d %H:%M:%S"),
            "lastSampleEpoch": now_epoch,
        }
        dev["todayOnlineDurationSec"] = seconds
        dev["todayOnlineDurationText"] = human_duration(seconds)
        dev["todayOnlineDate"] = day

    state["date"] = day
    state["devices"] = entries
    state["updatedAt"] = now.strftime("%Y-%m-%d %H:%M:%S")
    save_json(DAILY_ONLINE_FILE, state)
    return devices


def clean_saved_value(v: Any) -> str:
    text = "" if v is None else str(v).strip()
    if text.lower() in ["", "null", "none", "nan"] or text == "-":
        return ""
    return text


def strip_ip_prefix(v: Any) -> str:
    text = clean_saved_value(v)
    if not text:
        return ""
    # 允许手动配置 2409:.../64，展示和 WireGuard 只需要纯地址。
    if "/" in text and not text.startswith("http"):
        text = text.split("/", 1)[0].strip()
    if text.startswith("[") and "]" in text:
        text = text[1:text.index("]")].strip()
    return text


def is_public_ip_text(v: Any, ipv6: bool = False) -> bool:
    text = strip_ip_prefix(v)
    if not text:
        return False
    try:
        ip = ipaddress.ip_address(text)
        if ipv6 and ip.version != 6:
            return False
        if not ipv6 and ip.version != 4:
            return False
        return ip.is_global
    except Exception:
        return False


def get_manual_nas_ip(ipv6: bool = False) -> str:
    # 新变量描述 Hub 宿主机；旧 NAS_* 变量继续兼容。
    keys = ["HUB_HOST_IPV6", "NAS_IPV6", "LABPROBE_NAS_IPV6", "EXIT_IPV6"] if ipv6 else ["HUB_HOST_IPV4", "NAS_IPV4", "LABPROBE_NAS_IPV4", "EXIT_IPV4"]
    for k in keys:
        v = strip_ip_prefix(os.environ.get(k))
        if v and is_public_ip_text(v, ipv6=ipv6):
            return v
    cfg_keys = [
        "nas.exit_ipv6", "nas.exitIpv6", "nas.ipv6", "exit_ip.manual_ipv6", "exit_ip.ipv6_manual"
    ] if ipv6 else [
        "nas.exit_ipv4", "nas.exitIpv4", "nas.ipv4", "exit_ip.manual_ipv4", "exit_ip.ipv4_manual"
    ]
    for k in cfg_keys:
        v = strip_ip_prefix(cfg_get(k, ""))
        if v and is_public_ip_text(v, ipv6=ipv6):
            return v
    return ""


def get_route_source_ipv6() -> str:
    """Return the IPv6 source address the NAS kernel would actually use."""
    for target in ["2606:4700:4700::1111", "2001:4860:4860::8888"]:
        try:
            out = subprocess.check_output(["ip", "-6", "route", "get", target], text=True, timeout=3)
        except Exception:
            continue
        match = re.search(r"(?:^|\s)src\s+([0-9a-fA-F:]+)(?:\s|$)", out)
        ip = strip_ip_prefix(match.group(1)) if match else ""
        if ip and is_public_ip_text(ip, ipv6=True):
            return ip
    return ""


def get_local_lan_ipv4() -> str:
    """Return the host LAN IPv4, including RFC1918 addresses."""
    for target in ["1.1.1.1", "8.8.8.8"]:
        try:
            out = subprocess.check_output(["ip", "-4", "route", "get", target], text=True, timeout=3)
        except Exception:
            continue
        match = re.search(r"(?:^|\s)src\s+(\d+(?:\.\d+){3})(?:\s|$)", out)
        if not match:
            continue
        try:
            addr = ipaddress.ip_address(match.group(1))
            if addr.version == 4 and not addr.is_loopback and not addr.is_unspecified:
                return str(addr)
        except Exception:
            pass
    return ""


def get_local_global_ip(ipv6: bool = False) -> str:
    # For IPv6, route-source selection is authoritative. It avoids choosing an
    # arbitrary first address (often the old EUI-64) from a multi-address NIC.
    if ipv6:
        route_src = get_route_source_ipv6()
        if route_src:
            return route_src

    cmd = ["ip", "-6" if ipv6 else "-4", "addr", "show", "scope", "global"]
    try:
        out = subprocess.check_output(cmd, text=True, timeout=3)
    except Exception:
        return ""
    candidates = []
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("inet6 " if ipv6 else "inet "):
            continue
        if any(x in line for x in ["tentative", "deprecated"]):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        ip = strip_ip_prefix(parts[1])
        if is_public_ip_text(ip, ipv6=ipv6):
            score = 10 if "temporary" in line.lower() else 0
            candidates.append((score, ip))
    candidates.sort(key=lambda x: x[0])
    return candidates[0][1] if candidates else ""


def clean_vpn_address(v: Any) -> str:
    text = clean_saved_value(v)
    if not text:
        return ""
    low = text.lower()
    bad_parts = ["#{", "{stun_", "token=", "bearer ", "authorization"]
    if any(b in low for b in bad_parts):
        return ""
    return text


def vpn_service_key(name: Any) -> str:
    raw = clean_saved_value(name) or "STUN"
    key = raw.lower().strip().replace(" ", "_").replace("/", "_")
    key = re.sub(r"[^a-z0-9_一-鿿-]+", "_", key)
    return key.strip("_") or "stun"


def load_vpn_addresses() -> Dict[str, Dict[str, Any]]:
    raw = load_json(VPN_STATE_FILE, {})
    return raw if isinstance(raw, dict) else {}


def save_vpn_addresses(data: Dict[str, Dict[str, Any]]) -> None:
    clean: Dict[str, Dict[str, Any]] = {}
    for k, item in (data or {}).items():
        if not isinstance(item, dict):
            continue
        name = clean_saved_value(item.get("name")) or k
        address = clean_vpn_address(item.get("address") or item.get("stun"))
        if not address:
            continue
        clean[vpn_service_key(name)] = {
            "name": name,
            "address": address,
            "stun": address,
            "source": clean_saved_value(item.get("source")) or "webhook",
            "updatedAt": clean_saved_value(item.get("updatedAt")) or now_str(),
        }
    save_json(VPN_STATE_FILE, clean)


def upsert_vpn_address(name: Any, address: Any, source: str = "webhook") -> Tuple[Dict[str, Any], str]:
    service = clean_saved_value(name) or "STUN"
    addr = clean_vpn_address(address)
    if not addr:
        return {}, ""
    key = vpn_service_key(service)
    data = load_vpn_addresses()
    old = clean_vpn_address((data.get(key) or {}).get("address"))
    item = {
        "name": service,
        "address": addr,
        "stun": addr,
        "source": source,
        "updatedAt": now_str(),
    }
    data[key] = item
    save_vpn_addresses(data)
    return item, old


def resolve_placeholder_ipv6_address(addr: str, state: Optional[Dict[str, Any]] = None) -> str:
    clean = clean_saved_value(addr)
    if not clean:
        return ""
    low = clean.lower()
    if low.startswith("ipv6:") or low.startswith("[ipv6]:"):
        port = clean.split(":")[-1]
        st = state if isinstance(state, dict) else load_json(STATE_FILE, {})
        nas_v6 = (
            clean_saved_value(st.get("nas", {}).get("exitIpv6"))
            or clean_saved_value(st.get("nas", {}).get("ipv6"))
            or clean_saved_value(st.get("router", {}).get("wanIpv6"))
            or clean_saved_value(st.get("router", {}).get("exitIpv6"))
        )
        if nas_v6:
            return f"[{nas_v6}]:{port}"
    return clean


def vpn_addresses_list(state: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    merged: Dict[str, Dict[str, Any]] = {}
    if isinstance(state, dict):
        vpn = state.get("vpn")
        if isinstance(vpn, dict):
            for k, item in vpn.items():
                if isinstance(item, dict):
                    name = clean_saved_value(item.get("name")) or k
                    addr = resolve_placeholder_ipv6_address(clean_vpn_address(item.get("address") or item.get("stun")), state)
                    if addr:
                        merged[vpn_service_key(name)] = {"name": name, "address": addr, "stun": addr, "source": clean_saved_value(item.get("source")) or "state", "updatedAt": clean_saved_value(item.get("updatedAt"))}
        for legacy_key, default_name in [("luckyStun", "Lucky"), ("stun", "STUN")]:
            item = state.get(legacy_key)
            if isinstance(item, dict):
                name = clean_saved_value(item.get("name")) or default_name
                addr = resolve_placeholder_ipv6_address(clean_vpn_address(item.get("address") or item.get("stun") or item.get("publicAddress")), state)
                if addr:
                    merged.setdefault(vpn_service_key(name), {"name": name, "address": addr, "stun": addr, "source": clean_saved_value(item.get("source")) or "legacy", "updatedAt": clean_saved_value(item.get("updatedAt"))})
    for k, item in load_vpn_addresses().items():
        name = clean_saved_value(item.get("name")) or k
        addr = resolve_placeholder_ipv6_address(clean_vpn_address(item.get("address") or item.get("stun")), state)
        if addr:
            merged[vpn_service_key(name)] = {"name": name, "address": addr, "stun": addr, "source": clean_saved_value(item.get("source")) or "webhook", "updatedAt": clean_saved_value(item.get("updatedAt"))}
    preferred = {"wireguard": 0, "openvpn": 1, "lucky": 2, "easytier": 3, "stun": 4}
    return sorted(merged.values(), key=lambda x: (preferred.get(vpn_service_key(x.get("name")), 50), str(x.get("name", ""))))


def parse_vpn_text_content(text: Any) -> Tuple[str, str]:
    raw = str(text or "").strip().replace("\r", " ").replace("\n", " ")
    if not raw:
        return "", ""
    m = re.search(r"^\s*([^:：]{1,32})\s*[:：]\s*(.+?)\s*$", raw)
    if m:
        return clean_saved_value(m.group(1)), clean_vpn_address(m.group(2))
    return "", clean_vpn_address(raw)


def vpn_address_from_event(event: Dict[str, Any]) -> Tuple[str, str]:
    if not isinstance(event, dict):
        return "", ""
    typ = str(event.get("type") or "")
    title = str(event.get("title") or "")
    content = event.get("content") or event.get("text") or ""
    name = clean_saved_value(event.get("name") or event.get("service"))
    addr = clean_vpn_address(event.get("address") or event.get("newValue") or event.get("value") or event.get("stun"))
    parsed_name, parsed_addr = parse_vpn_text_content(content)
    if not name:
        name = parsed_name
    if not addr:
        addr = parsed_addr
    if not name and title:
        # 兼容“OpenVPN STUN 地址变化”这类标题。
        name = clean_saved_value(title.replace("STUN 地址变化", "").replace("地址变化", "").strip())
    if not name:
        return "", ""
    low_name = name.lower()
    low_type = typ.lower()
    known = ["wireguard", "openvpn", "open_vpn", "lucky", "easytier", "easy_tier", "stun"]
    if not any(k in low_name.replace(" ", "_") for k in known) and "stun" not in low_type and "vpn" not in low_type and "lucky" not in low_type:
        return "", ""
    return name, addr


def ensure_vpn_addresses_from_events(state: Dict[str, Any]) -> Dict[str, Any]:
    """Repair current VPN/STUN state from recent event history.

    首页读的是 /api/status 当前状态；记录页/每日总结读的是 events。
    如果老版本只保存了事件、或同地址 webhook 没有新增变化事件，这里会把最近事件补进 current state。
    """
    current = {vpn_service_key(x.get("name")): x for x in vpn_addresses_list(state)}
    changed = False
    events = load_json(EVENTS_FILE, [])
    for e in reversed(events[-300:]):
        name, addr = vpn_address_from_event(e)
        if not name or not addr:
            continue
        addr = resolve_placeholder_ipv6_address(addr, state)
        key = vpn_service_key(name)
        if key not in current or not clean_vpn_address(current.get(key, {}).get("address")):
            item, _ = upsert_vpn_address(name, addr, clean_saved_value(e.get("source")) or "event_repair")
            if item:
                current[key] = item
                state.setdefault("vpn", {})[key] = item
                changed = True
    if changed:
        state["vpnStunAddresses"] = vpn_addresses_list(state)
        state["vpnAddresses"] = state["vpnStunAddresses"]
        state["updatedAt"] = now_str()
        save_json(STATE_FILE, state)
    return state



def merge_non_empty(base: Dict[str, Any], overlay: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(base or {})
    for k, v in (overlay or {}).items():
        if clean_saved_value(v):
            out[k] = v
        elif k not in out:
            out[k] = v
    return out


def load_device_archive() -> Dict[str, Dict[str, Any]]:
    raw = load_json(DEVICE_ARCHIVE_FILE, {})
    return raw if isinstance(raw, dict) else {}


def save_device_archive(data: Dict[str, Dict[str, Any]]) -> None:
    # MAC 数量很少，但仍然限制一下，避免无限增长。
    items = list(data.items())[-500:]
    save_json(DEVICE_ARCHIVE_FILE, dict(items))


def archive_device_snapshot(dev: Dict[str, Any]) -> None:
    mac = norm_mac(dev.get("mac"))
    if not mac:
        return
    archive = load_device_archive()
    old = archive.get(mac, {})
    keep_keys = [
        "name", "mac", "ip", "lastIp", "ssid", "band", "rssi", "rxrate", "channel",
        "connectType", "onlineSince", "onlineDurationText", "lastSeenAt", "offlineAt",
        "todayOnlineDurationSec", "todayOnlineDurationText", "todayOnlineDate",
        "hostName", "devType", "osType", "manufacture", "devRecommend", "ipv6", "ipv6Address", "globalIpv6",
        "ipv6List", "ipv6Records", "ipv6UpdatedAt", "ndpState", "ndpDev", "wolMode",
        "todayUpload", "todayDownload", "totalUpload", "totalDownload", "todayTraffic", "realtimeTraffic",
        "dailyUpBytes", "dailyDownBytes", "upBytes", "downBytes", "trafficDate", "trafficUpdatedAt", "trafficText"
    ]
    snap = {k: dev.get(k) for k in keep_keys if k in dev}
    if clean_saved_value(snap.get("trafficDate")) and snap.get("trafficDate") != old.get("trafficDate"):
        old = dict(old)
        for key in ["todayUpload", "todayDownload", "todayTraffic", "dailyUpBytes", "dailyDownBytes"]:
            old.pop(key, None)
    # 在线时把 ip 同步成 lastIp；离线时保留旧 lastIp，不被 None 覆盖。
    if clean_saved_value(snap.get("ip")):
        snap["lastIp"] = snap.get("ip")
    merged = merge_non_empty(old, snap)
    merged["mac"] = mac
    merged["archivedAt"] = now_str()
    archive[mac] = merged
    save_device_archive(archive)


def hydrate_device_with_archive(dev: Dict[str, Any], archive: Optional[Dict[str, Dict[str, Any]]] = None) -> Dict[str, Any]:
    mac = norm_mac(dev.get("mac"))
    if not mac:
        return dev
    archive = archive if archive is not None else load_device_archive()
    old = archive.get(mac, {})
    if not old:
        return dev
    out = dict(dev)
    # 离线设备长期保留最后一次有效信息；在线设备只补缺失字段。
    hydrate_keys = [
        "name", "lastIp", "ssid", "band", "rssi", "rxrate", "channel", "connectType", "onlineSince",
        "onlineDurationText", "lastSeenAt",
        "hostName", "devType", "osType", "manufacture", "devRecommend",
        "ipv6", "ipv6Address", "globalIpv6", "ipv6List", "ipv6Records", "ipv6UpdatedAt", "ndpState", "ndpDev", "wolMode",
        "totalUpload", "totalDownload", "realtimeTraffic", "upBytes", "downBytes", "trafficUpdatedAt", "trafficText",
    ]
    if old.get("trafficDate") == today_str():
        hydrate_keys.extend(["todayUpload", "todayDownload", "todayTraffic", "dailyUpBytes", "dailyDownBytes", "trafficDate"])
    if old.get("todayOnlineDate") == today_str():
        hydrate_keys.extend(["todayOnlineDurationSec", "todayOnlineDurationText", "todayOnlineDate"])
    for k in hydrate_keys:
        if not clean_saved_value(out.get(k)) and clean_saved_value(old.get(k)):
            out[k] = old.get(k)

    # v0.7.9: expose the preferred global IPv6 as flat fields too, because
    # older/newer APP builds may read either ipv6 or ipv6List.
    current_prefixes = normalize_ipv6_prefixes((load_json(STATE_FILE, {}).get("router") or {}).get("lanIpv6Prefixes") or [])
    ipv6_records = normalize_ipv6_records(out.get("ipv6Records") or old.get("ipv6Records") or [], current_prefixes)
    if ipv6_records:
        best = pick_primary_ipv6(ipv6_records)
        ordered = [best] + [r["ip"] for r in sorted(ipv6_records, key=score_ipv6_record, reverse=True) if r.get("ip") != best]
        out["ipv6Records"] = ipv6_records
        out["ipv6List"] = normalize_ipv6_list(ordered)
        if best:
            out["ipv6"] = best
            out["ipv6Address"] = best
            out["globalIpv6"] = best

    ipv6_list = normalize_ipv6_list(out.get("ipv6List") or old.get("ipv6List") or [])
    if ipv6_list:
        out["ipv6List"] = ipv6_list
        if not clean_saved_value(out.get("ipv6")):
            out["ipv6"] = ipv6_list[0]
        if not clean_saved_value(out.get("ipv6Address")):
            out["ipv6Address"] = ipv6_list[0]
        if not clean_saved_value(out.get("globalIpv6")):
            out["globalIpv6"] = ipv6_list[0]
    if not bool(out.get("online")):
        if not clean_saved_value(out.get("ip")) and clean_saved_value(old.get("lastIp") or old.get("ip")):
            out["lastIp"] = old.get("lastIp") or old.get("ip")
        if not clean_saved_value(out.get("offlineAt")) and clean_saved_value(old.get("offlineAt")):
            out["offlineAt"] = old.get("offlineAt")
    return out


def hydrate_watched_list(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    archive = load_device_archive()
    return [hydrate_device_with_archive(d, archive) for d in (items or [])]


def archived_offline_devices(
    online: Optional[List[Dict[str, Any]]] = None,
    archive: Optional[Dict[str, Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Return the last known snapshot for devices no longer reported online.

    The Hub keeps one durable snapshot per MAC.  APP-side presentation performs
    conservative stable-name grouping for privacy/randomized MAC addresses and
    keeps per-client dismissals local, so deleting a card never destroys history.
    """
    archive = archive if archive is not None else load_device_archive()
    online_macs = {norm_mac(item.get("mac")) for item in (online or []) if norm_mac(item.get("mac"))}
    rows: List[Dict[str, Any]] = []
    for mac, snapshot in archive.items():
        normalized_mac = norm_mac(mac or snapshot.get("mac"))
        if not normalized_mac or normalized_mac in online_macs:
            continue
        item = dict(snapshot)
        item["mac"] = normalized_mac
        item["online"] = False
        item["offlineAt"] = clean_saved_value(item.get("offlineAt")) or clean_saved_value(item.get("archivedAt"))
        item["lastSeenAt"] = clean_saved_value(item.get("lastSeenAt")) or item["offlineAt"]
        rows.append(hydrate_device_with_archive(item, archive))
    rows.sort(
        key=lambda item: clean_saved_value(item.get("offlineAt") or item.get("lastSeenAt") or item.get("archivedAt")),
        reverse=True,
    )
    return rows[:500]


def parse_time_safe(v: Any) -> Optional[datetime]:
    if not v:
        return None
    text = str(v).strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=BEIJING_TZ)
        return parsed.astimezone(BEIJING_TZ).replace(tzinfo=None)
    except (TypeError, ValueError):
        pass
    return None


def duration_between(start: Any, end: Any) -> str:
    st = parse_time_safe(start)
    et = parse_time_safe(end)
    if not st or not et:
        return ""
    sec = int((et - st).total_seconds())
    return human_duration_precise(sec)


def is_public_ipv6(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr.split("/")[0].strip())
        return ip.version == 6 and ip.is_global and not ip.is_link_local and not ip.is_multicast and not ip.is_loopback
    except Exception:
        return False


def extract_public_ipv6(text: str) -> Optional[str]:
    # 优先从 `inet6 xxxx/64 scope global` 中提取，过滤 fe80/fd/fc/ff 等非公网地址。
    candidates: List[Tuple[int, str]] = []
    for line in text.splitlines():
        if "inet6" not in line:
            continue
        m = re.search(r"inet6\s+([0-9a-fA-F:]+)(?:/\d+)?", line)
        if not m:
            continue
        addr = m.group(1)
        if not is_public_ipv6(addr):
            continue
        score = 0
        low = line.lower()
        if "scope global" in low:
            score += 10
        if "temporary" in low:
            score -= 3
        if "deprecated" in low:
            score -= 5
        candidates.append((score, addr))
    if candidates:
        candidates.sort(key=lambda x: x[0], reverse=True)
        return candidates[0][1]
    # 兜底：从任意文本里找公网 v6。
    for token in re.findall(r"[0-9a-fA-F:]{3,}", text):
        if ":" in token and is_public_ipv6(token):
            return token
    return None



def normalize_ip(ip: str) -> Optional[ipaddress._BaseAddress]:
    try:
        return ipaddress.ip_address(str(ip).split("/")[0].strip())
    except Exception:
        return None


def local_geo_match(ip: str) -> Optional[Dict[str, Any]]:
    addr = normalize_ip(ip)
    if not addr:
        return None
    for item in (cfg_get("geo.local_prefixes", []) or []):
        try:
            net = ipaddress.ip_network(str(item.get("prefix")), strict=False)
            if addr in net:
                return {
                    "localLabel": item.get("label") or item.get("name") or "本地标记",
                    "operator": item.get("operator") or item.get("isp") or "",
                    "source": "local_prefix",
                    "confidence": "本地标记最高",
                }
        except Exception:
            continue
    return None


def operator_from_text(asn: Any = None, org: str = "") -> str:
    org_l = str(org or "").lower()
    asn_s = str(asn or "")
    if any(k in org_l for k in ["unicom", "联通", "china169"]) or asn_s in {"4837", "9929", "10099", "136958"}:
        return "中国联通"
    if any(k in org_l for k in ["telecom", "chinanet", "电信"]) or asn_s in {"4134", "4812", "58466", "4809"}:
        return "中国电信"
    if any(k in org_l for k in ["mobile", "cmcc", "移动"]) or asn_s in {"9808", "56040", "56046", "56048", "24400"}:
        return "中国移动"
    if "cernet" in org_l or "教育" in org_l:
        return "教育网"
    return str(org or "")


def lookup_geo(ip: str) -> Dict[str, Any]:
    # v0.6.1：只返回本地标记、运营商与 ASN，不再返回城市 Geo，避免家宽/IPv6 城市漂移误导。
    cache = load_json(GEO_CACHE_FILE, {})
    cached = cache.get(ip)
    if cached and cached.get("cachedAt"):
        # 兼容旧缓存：去掉城市字段。
        cached.pop("geoText", None)
        cached.pop("location", None)
        return cached

    local = local_geo_match(ip)
    if local:
        result = {
            "ip": ip,
            "localLabel": local.get("localLabel", ""),
            "operator": local.get("operator", ""),
            "asn": "",
            "source": local.get("source", "local_prefix"),
            "confidence": "本地标记最高",
            "note": "命中 config.yaml 的 geo.local_prefixes；仅显示运营商/本地标记，不显示城市 Geo。",
            "cachedAt": now_str(),
        }
        cache[ip] = result
        save_json(GEO_CACHE_FILE, cache)
        return result

    operator = ""
    asn = ""
    source = "ipwho.is_connection"
    try:
        r = requests.get(f"https://ipwho.is/{ip}", timeout=4)
        data = r.json()
        if data.get("success"):
            conn = data.get("connection") or {}
            asn = str(conn.get("asn") or "")
            org = conn.get("org") or data.get("org") or ""
            operator = operator_from_text(asn, org)
    except Exception:
        pass

    result = {
        "ip": ip,
        "localLabel": "",
        "operator": operator,
        "asn": asn,
        "source": source,
        "confidence": "运营商识别" if operator else "运营商未知",
        "note": "已移除城市 Geo，仅返回运营商/ASN，避免城市漂移误导。",
        "cachedAt": now_str(),
    }
    cache[ip] = result
    cache = dict(list(cache.items())[-1000:])
    save_json(GEO_CACHE_FILE, cache)
    return result

def normalize_ipv6_list(values: Any) -> List[str]:
    raw: List[str] = []
    if isinstance(values, list):
        raw = [str(x or "") for x in values]
    elif isinstance(values, str):
        raw = re.split(r"[\s,]+", values)
    out: List[str] = []
    for v in raw:
        ip = str(v or "").strip().split("/")[0]
        if not ip or ":" not in ip or ip.lower().startswith("fe80:"):
            continue
        try:
            addr = ipaddress.ip_address(ip)
            if (
                addr.version == 6
                and not addr.is_link_local
                and not addr.is_multicast
                and not addr.is_loopback
                and not addr.ipv4_mapped
            ):
                out.append(str(addr))
        except Exception:
            continue
    return list(dict.fromkeys(out))[:8]


def normalize_ipv6_prefixes(values: Any) -> List[str]:
    raw: List[str] = []
    if isinstance(values, list):
        raw = [str(x.get("prefix") if isinstance(x, dict) else x) for x in values]
    elif isinstance(values, str):
        raw = re.split(r"[\s,]+", values)
    out: List[str] = []
    for v in raw:
        text = clean_saved_value(v)
        if not text or ":" not in text:
            continue
        try:
            net = ipaddress.ip_network(text, strict=False)
            if net.version == 6 and not net.is_link_local and not net.is_multicast and not net.is_loopback:
                out.append(str(net))
        except Exception:
            continue
    return list(dict.fromkeys(out))[:16]


def normalize_ipv6_items(values: Any, default_name: str = "IPv6") -> List[Dict[str, Any]]:
    items: List[Any] = values if isinstance(values, list) else []
    out: List[Dict[str, Any]] = []
    seen = set()
    for i, item in enumerate(items):
        if isinstance(item, str):
            item = {"ip": item}
        if not isinstance(item, dict):
            continue
        ips = normalize_ipv6_list([item.get("ip") or item.get("address") or item.get("ipv6") or item.get("value")])
        if not ips or ips[0] in seen:
            continue
        seen.add(ips[0])
        name = clean_saved_value(item.get("name")) or (default_name if i == 0 else f"{default_name} {i + 1}")
        out.append({
            "name": name,
            "ip": ips[0],
            "dev": clean_saved_value(item.get("dev") or item.get("iface") or item.get("ifname")),
            "primary": bool(item.get("primary")) or (i == 0),
        })
    if out and not any(x.get("primary") for x in out):
        out[0]["primary"] = True
    return out[:16]


def ipv6_in_prefixes(ip: str, prefixes: List[str]) -> bool:
    if not ip or not prefixes:
        return False
    try:
        addr = ipaddress.ip_address(ip)
        return any(addr in ipaddress.ip_network(p, strict=False) for p in prefixes)
    except Exception:
        return False


def is_ula_ipv6(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return addr.version == 6 and addr.is_private and str(addr).lower().startswith(("fc", "fd"))
    except Exception:
        return False


def is_temporary_ipv6(ip: str, source: str = "") -> bool:
    # A random-looking IID can be a stable RFC 7217 address. Only explicit
    # metadata may classify an address as temporary/privacy.
    source_l = str(source or "").lower()
    return any(token in source_l for token in ["temporary", "privacy", " temp", "临时", "隐私"])


def ipv6_reachability_score(state: Any) -> int:
    s = clean_saved_value(state).upper()
    if s == "REACHABLE":
        return 20
    if s in ["DELAY", "PROBE"]:
        return 12
    if s == "STALE":
        return 4
    if s == "FAILED":
        return -30
    return 0


def score_ipv6_record(rec: Dict[str, Any]) -> int:
    ip = clean_saved_value(rec.get("ip"))
    if not ip:
        return -9999
    score = 0
    try:
        addr = ipaddress.ip_address(ip)
        if addr.version != 6 or addr.is_link_local or addr.is_multicast or addr.is_loopback or addr.ipv4_mapped:
            return -9999
        if addr.is_global:
            score += 100
        elif is_ula_ipv6(ip):
            score += 40
    except Exception:
        return -9999
    if rec.get("currentPrefix"):
        score += 25
    if rec.get("historical"):
        score -= 35
    score += ipv6_reachability_score(rec.get("state") or rec.get("ndState"))
    source = str(rec.get("source") or "")
    if "hub_local" in source:
        score += 160
    if rec.get("primary"):
        score += 120
    if "crosscheck" in source.lower():
        score -= 80
    if "dhcp" in source.lower():
        score += 10
    if not is_temporary_ipv6(ip, source):
        score += 8
    else:
        score -= 10
    score += min(5, int(time_to_epoch(rec.get("lastSeen") or rec.get("lastSeenAt")) // 86400) % 6)
    return score


def pick_primary_ipv6(records: List[Dict[str, Any]]) -> str:
    valid = [r for r in records if score_ipv6_record(r) > -9999]
    if not valid:
        return ""
    valid.sort(key=lambda r: (score_ipv6_record(r), time_to_epoch(r.get("lastReachable") or r.get("lastSeen"))), reverse=True)
    return clean_saved_value(valid[0].get("ip"))


def normalize_ipv6_records(records: Any, current_prefixes: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    current_prefixes = current_prefixes or []
    out: List[Dict[str, Any]] = []
    if isinstance(records, dict):
        records = list(records.values())
    if not isinstance(records, list):
        records = []
    for item in records:
        if isinstance(item, str):
            item = {"ip": item}
        if not isinstance(item, dict):
            continue
        ips = normalize_ipv6_list([item.get("ip") or item.get("ipv6") or item.get("address") or item.get("addr")])
        if not ips:
            continue
        ip = ips[0]
        state = clean_saved_value(item.get("state") or item.get("ndState"))
        source = clean_saved_value(item.get("source")) or "unknown"
        current_prefix = ipv6_in_prefixes(ip, current_prefixes) if current_prefixes else bool(item.get("currentPrefix"))
        rec = {
            "ip": ip,
            "firstSeen": clean_saved_value(item.get("firstSeen") or item.get("seenAt") or item.get("lastSeen")) or now_str(),
            "lastSeen": clean_saved_value(item.get("lastSeen") or item.get("seenAt")) or now_str(),
            "lastReachable": clean_saved_value(item.get("lastReachable")),
            "source": source,
            "state": state,
            "dev": clean_saved_value(item.get("dev") or item.get("iface") or item.get("ifname")),
            "currentPrefix": current_prefix,
            "temporary": bool(item.get("temporary")) or is_temporary_ipv6(ip, source),
            "primary": bool(item.get("primary")),
        }
        if not rec["lastReachable"] and state.upper() in ["REACHABLE", "DELAY", "PROBE"]:
            rec["lastReachable"] = rec["lastSeen"]
        rec["historical"] = (
            bool(not rec["currentPrefix"] and not is_ula_ipv6(ip))
            if current_prefixes else bool(item.get("historical"))
        )
        out.append(rec)
    dedup: Dict[str, Dict[str, Any]] = {}
    for rec in out:
        dedup[rec["ip"]] = rec
    return list(dedup.values())[:24]


def local_hub_ipv6_records() -> List[Dict[str, Any]]:
    """Return every usable global IPv6 currently configured on the Hub host.

    Route-source selection remains the primary signal, but exposing only that
    one address hid stable/compact addresses such as ``prefix::1c3b`` from the
    APP.  Keep all live global addresses with explicit state/prefix metadata so
    the APP can prefer a compact stable address while rejecting deprecated or
    tentative ones.
    """
    stamp = now_str()
    route_src = normalize_ipv6_list([get_route_source_ipv6()])
    primary_ip = route_src[0] if route_src else ""
    primary_prefix = ""
    if primary_ip:
        try:
            primary_prefix = str(ipaddress.IPv6Network(f"{primary_ip}/64", strict=False))
        except Exception:
            primary_prefix = ""

    rows: List[Dict[str, Any]] = []
    try:
        output = subprocess.check_output(
            ["ip", "-6", "-o", "addr", "show", "scope", "global"],
            text=True,
            timeout=3,
        )
    except Exception:
        output = ""

    for line in output.splitlines():
        match = re.search(r"\binet6\s+([0-9A-Fa-f:]+)/\d+", line)
        if not match:
            continue
        values = normalize_ipv6_list([match.group(1)])
        if not values:
            continue
        ip = values[0]
        lowered = line.lower()
        if "dadfailed" in lowered:
            state = "DADFAILED"
        elif "tentative" in lowered:
            state = "TENTATIVE"
        elif "deprecated" in lowered:
            state = "DEPRECATED"
        else:
            state = "REACHABLE"
        current_prefix = True
        if primary_prefix:
            try:
                current_prefix = str(ipaddress.IPv6Network(f"{ip}/64", strict=False)) == primary_prefix
            except Exception:
                current_prefix = False
        temporary = " temporary " in f" {lowered} " or is_temporary_ipv6(ip, "hub_local_probe")
        rows.append({
            "ip": ip,
            "firstSeen": stamp,
            "lastSeen": stamp,
            "lastReachable": stamp if state == "REACHABLE" else "",
            "source": "hub_local_probe",
            "state": state,
            "dev": "hub",
            "currentPrefix": current_prefix,
            "temporary": temporary,
            "historical": bool(primary_prefix and not current_prefix and not is_ula_ipv6(ip)),
            "primary": bool(primary_ip and ip == primary_ip),
        })

    # Route-source is authoritative fallback if iproute did not expose it.
    if primary_ip and not any(row.get("ip") == primary_ip for row in rows):
        rows.append({
            "ip": primary_ip,
            "firstSeen": stamp,
            "lastSeen": stamp,
            "lastReachable": stamp,
            "source": "hub_local_probe",
            "state": "REACHABLE",
            "dev": "hub",
            "currentPrefix": True,
            "temporary": is_temporary_ipv6(primary_ip, "hub_local_probe"),
            "historical": False,
            "primary": True,
        })

    dedup: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        dedup[row["ip"]] = row
    return list(dedup.values())[:24]


def configured_nas_macs() -> set:
    vals: List[str] = []
    env_raw = host_mac()
    if env_raw:
        vals.extend(re.split(r"[\s,;]+", env_raw))
    for key in ["nas.mac", "nas.macs", "nas.device_mac"]:
        raw = cfg_get(key, None)
        if isinstance(raw, list):
            vals.extend(str(x) for x in raw)
        elif raw:
            vals.extend(re.split(r"[\s,;]+", str(raw)))

    return {norm_mac(x) for x in vals if norm_mac(x)}


def parse_ipv6_neighbor_text(text: str) -> List[Dict[str, Any]]:
    """Parse `ip -6 neigh show` text lines from router agent."""
    out: List[Dict[str, Any]] = []
    for line in str(text or "").splitlines():
        raw = line.strip()
        if not raw:
            continue
        m = re.search(r"(?P<ip>[0-9a-fA-F:]{3,})(?:/\d+)?\s+dev\s+(?P<dev>\S+).*?lladdr\s+(?P<mac>[0-9a-fA-F:]{2}(?::[0-9a-fA-F:]{2}){5})(?:\s+(?P<state>[A-Z_]+))?", raw)
        if not m:
            continue
        mac = norm_mac(m.group("mac"))
        ips = normalize_ipv6_list([m.group("ip")])
        if mac and ips:
            out.append({"mac": mac, "ip": ips[0], "state": clean_saved_value(m.group("state")), "dev": clean_saved_value(m.group("dev")), "seenAt": now_str(), "source": "router_ndp"})
    return out


def parse_ipv6_neighbors(payload: Any) -> List[Dict[str, Any]]:
    if not isinstance(payload, dict):
        return []
    items = payload.get("ipv6_neighbors") or payload.get("ipv6Neighbors") or payload.get("ndp") or payload.get("neighbors")
    leases = payload.get("dhcpv6_leases") or payload.get("dhcpv6Leases") or payload.get("leases") or []
    text = payload.get("ipv6_neighbors_text") or payload.get("ipv6NeighborsText") or payload.get("ip6_neigh") or payload.get("ip6Neigh") or payload.get("ndpText")

    out: List[Dict[str, Any]] = []
    if isinstance(items, str):
        out += parse_ipv6_neighbor_text(items)
        items = []
    if isinstance(text, str):
        out += parse_ipv6_neighbor_text(text)
    if not isinstance(items, list):
        items = []

    for item in items:
        if not isinstance(item, dict):
            continue
        mac = norm_mac(item.get("mac") or item.get("lladdr") or item.get("linkLayerAddress"))
        ip = clean_saved_value(item.get("ip") or item.get("ipv6") or item.get("address") or item.get("addr"))
        ips = normalize_ipv6_list([ip])
        if mac and ips:
            out.append({
                "mac": mac,
                "ip": ips[0],
                "state": clean_saved_value(item.get("state")),
                "dev": clean_saved_value(item.get("dev") or item.get("iface") or item.get("ifname")),
                "seenAt": clean_saved_value(item.get("seenAt") or item.get("collectedAt")) or now_str(),
                "source": clean_saved_value(item.get("source")) or "router_ndp",
            })

    if isinstance(leases, list):
        for item in leases:
            if not isinstance(item, dict):
                continue
            mac = norm_mac(item.get("mac") or item.get("duidMac") or item.get("lladdr"))
            ip = clean_saved_value(item.get("ip") or item.get("ipv6") or item.get("address") or item.get("addr"))
            ips = normalize_ipv6_list([ip])
            if mac and ips:
                out.append({
                    "mac": mac,
                    "ip": ips[0],
                    "state": clean_saved_value(item.get("state")) or "LEASED",
                    "dev": clean_saved_value(item.get("dev") or item.get("iface") or item.get("ifname")) or "dhcpv6",
                    "seenAt": clean_saved_value(item.get("seenAt") or item.get("collectedAt")) or now_str(),
                    "source": "dhcpv6_lease",
                })

    dedup: Dict[str, Dict[str, Any]] = {}
    for n in out:
        key = f"{norm_mac(n.get('mac'))}|{clean_saved_value(n.get('ip'))}"
        if key.strip("|"):
            dedup[key] = n
    return list(dedup.values())

def attach_hub_local_ipv6_to_nas_devices(devices: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Attach Hub-host IPv6 as the authoritative primary on the NAS device."""
    if not devices:
        return devices
    local_records = local_hub_ipv6_records()
    if not local_records:
        return devices
    nas_macs = configured_nas_macs()
    local_lan_ipv4 = get_local_lan_ipv4()
    state = load_json(STATE_FILE, {})
    current_prefixes = normalize_ipv6_prefixes((state.get("router") or {}).get("lanIpv6Prefixes") or [])
    archive = load_device_archive()

    for dev in devices:
        mac = norm_mac(dev.get("mac"))
        is_nas = mac in nas_macs or bool(local_lan_ipv4 and clean_saved_value(dev.get("ip")) == local_lan_ipv4)
        if not is_nas:
            continue
        old = archive.get(mac, {}) if mac else {}
        records = normalize_ipv6_records(
            dev.get("ipv6Records") or old.get("ipv6Records") or dev.get("ipv6List") or old.get("ipv6List") or [],
            current_prefixes,
        )
        by_ip = {r.get("ip"): r for r in records if r.get("ip")}
        for local_rec in local_records:
            local_ip = local_rec.get("ip")
            if not local_ip:
                continue
            existing = by_ip.get(local_ip, {"ip": local_ip, "firstSeen": local_rec.get("firstSeen")})
            existing.update(local_rec)
            by_ip[local_ip] = existing
        merged = normalize_ipv6_records(list(by_ip.values()), current_prefixes)
        best = pick_primary_ipv6(merged)
        for record in merged:
            record["primary"] = bool(best and record.get("ip") == best)
        ordered = [best] + [r["ip"] for r in sorted(merged, key=score_ipv6_record, reverse=True) if r.get("ip") != best]
        dev["ipv6Records"] = merged
        dev["ipv6List"] = normalize_ipv6_list(ordered)
        if best:
            dev["ipv6"] = best
            dev["ipv6Address"] = best
            dev["globalIpv6"] = best
            dev["ipv6UpdatedAt"] = now_str()
    return devices


def parse_ruijie_devices(payload: Any) -> Tuple[List[Dict[str, Any]], int]:
    if isinstance(payload, str):
        payload = json.loads(payload)
    raw_list = payload.get("list", []) if isinstance(payload, dict) else []
    devices: List[Dict[str, Any]] = []
    for item in raw_list:
        if not isinstance(item, dict):
            continue
        mac = norm_mac(item.get("mac"))
        if not mac:
            continue
        traffic = normalize_device_traffic(item)
        today_online_sec = today_online_seconds_from_item(item)
        device = {
            "name": prefer_name(item),
            "mac": mac,
            "online": True,
            "ip": item.get("userIp"),
            "ipv6List": normalize_ipv6_list(item.get("ipv6") or item.get("ipv6List") or item.get("userIpv6") or item.get("userIPv6") or []),
            "connectType": item.get("connectType"),
            "ssid": item.get("ssid"),
            "band": item.get("band"),
            "rssi": item.get("rssi"),
            "rxrate": item.get("rxrate"),
            "channel": item.get("channel"),
            "onlinetime": item.get("onlinetime"),
            "onlineSince": item.get("onlinetime"),
            "activeTimeSec": to_int(item.get("activeTime"), 0),
            "onlineDurationText": human_duration(item.get("activeTime")),
            "todayOnlineDurationSec": today_online_sec,
            "todayOnlineDurationText": human_duration(today_online_sec),
            "todayOnlineDate": today_str(),
            "lastSeenAt": now_str(),
            "hostName": item.get("hostName"),
            "manufacture": item.get("manufacture"),
            "osType": item.get("osType"),
            "devType": item.get("devType"),
            "devRecommend": item.get("devRecommend"),
            "deviceAliasName": item.get("deviceAliasName"),
            "trafficText": f"↑{human_bytes(traffic.get('totalUpload'))} ↓{human_bytes(traffic.get('totalDownload'))}",
            "raw": item,
        }
        device.update(traffic)
        devices.append(device)
    total = to_int(payload.get("total"), len(devices)) if isinstance(payload, dict) else len(devices)
    return devices, total


def build_watched_devices(online_devices: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    watched = cfg_get("watched_devices", []) or []
    by_mac = {norm_mac(d.get("mac")): d for d in online_devices}
    result: List[Dict[str, Any]] = []
    previous_state = load_json(DEVICES_FILE, {})
    previous = previous_state.get("watched", [])
    previous_by_mac = {norm_mac(d.get("mac")): d for d in previous}
    archive = load_device_archive()
    now = now_str()

    for w in watched:
        wmac = norm_mac(w.get("mac"))
        # 历史归档作为底座，devices.json 当前状态作为覆盖。避免离线半小时后锐捷快照缺字段导致 APP 丢失最后 IP / 信号。
        old = merge_non_empty(archive.get(wmac, {}), previous_by_mac.get(wmac, {}))
        match = by_mac.get(wmac)
        old_online = old.get("online")

        if match:
            dev = dict(match)
            dev.update({
                "name": w.get("name") or match.get("name"),
                "online": True,
                "lastSeenAt": now,
                "offlineAt": None,
                "onlineSince": match.get("onlineSince") or old.get("onlineSince") or now,
                "onlineDurationText": match.get("onlineDurationText") or human_duration(match.get("activeTimeSec")),
                "lastChangedAt": old.get("lastChangedAt") or now,
            })
            archive_device_snapshot(dev)
            if old_online is not None and old_online is False:
                dev["lastChangedAt"] = now
                add_event({
                    "type": "device_online",
                    "title": f"{dev.get('name')} 上线",
                    "name": dev.get("name"),
                    "mac": wmac,
                    "oldValue": "offline",
                    "newValue": "online",
                    "ip": dev.get("ip"),
                    "rssi": dev.get("rssi"),
                    "band": dev.get("band"),
                    "rxrate": dev.get("rxrate"),
                    "ssid": dev.get("ssid"),
                    "connectType": dev.get("connectType"),
                    "onlineSince": dev.get("onlineSince"),
                    "onlineDurationText": "0分",
                    "device": {k: dev.get(k) for k in ["name", "mac", "ip", "rssi", "band", "rxrate", "ssid", "connectType", "onlineSince", "hostName", "devType"]},
                })
        else:
            was_online = bool(old.get("online")) if old_online is not None else False
            offline_at = now if was_online else old.get("offlineAt")
            dev = {
                "name": w.get("name") or old.get("name") or wmac,
                "mac": wmac,
                "online": False,
                "ip": None,
                "lastIp": old.get("ip") or old.get("lastIp"),
                "ssid": old.get("ssid"),
                "band": old.get("band"),
                "rssi": old.get("rssi"),
                "rxrate": old.get("rxrate"),
                "onlineSince": old.get("onlineSince"),
                "onlineDurationText": old.get("onlineDurationText"),
                "lastSeenAt": old.get("lastSeenAt"),
                "offlineAt": offline_at,
                "lastChangedAt": now if was_online else old.get("lastChangedAt") or now,
            }
            dev = hydrate_device_with_archive(dev, archive)
            archive_device_snapshot(dev)
            if was_online:
                duration_text = duration_between(old.get("onlineSince"), offline_at) or old.get("onlineDurationText") or ""
                add_event({
                    "type": "device_offline",
                    "title": f"{dev.get('name')} 离线",
                    "name": dev.get("name"),
                    "mac": wmac,
                    "oldValue": "online",
                    "newValue": "offline",
                    "ip": old.get("ip") or old.get("lastIp"),
                    "lastIp": old.get("ip") or old.get("lastIp"),
                    "rssi": old.get("rssi"),
                    "band": old.get("band"),
                    "rxrate": old.get("rxrate"),
                    "ssid": old.get("ssid"),
                    "connectType": old.get("connectType"),
                    "onlineSince": old.get("onlineSince"),
                    "offlineAt": offline_at,
                    "onlineDurationText": duration_text,
                    "device": {k: old.get(k) for k in ["name", "mac", "ip", "rssi", "band", "rxrate", "ssid", "connectType", "onlineSince", "hostName", "devType"]},
                })
        result.append(dev)
    return result



def device_snapshot_from_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize ruijie agent device_event payload into the same field names used by /api/devices."""
    nested = payload.get("device") if isinstance(payload.get("device"), dict) else {}
    if nested:
        merged = dict(nested)
        merged.update({key: value for key, value in payload.items() if key != "device"})
        payload = merged
    mac = norm_mac(payload.get("mac"))
    name = payload.get("name") or payload.get("devRecommend") or payload.get("hostName") or mac or "未知设备"
    ip = payload.get("ip") or payload.get("userIp") or payload.get("lastIp") or ""
    rssi = payload.get("rssi") or ""
    band = payload.get("band") or ""
    rxrate = payload.get("rxrate") or payload.get("rate") or ""
    ssid = payload.get("ssid") or ""
    connect_type = payload.get("connectType") or payload.get("connect_type") or ""
    now = payload.get("time") or now_str()
    online_since = payload.get("onlineSince") or payload.get("onlinetime") or payload.get("startTime") or now
    offline_at = payload.get("offlineAt") or (now if str(payload.get("type", "")).endswith("offline") else "")
    duration_text = payload.get("onlineDurationText") or ""
    duration_sec = payload.get("onlineDurationSec") or payload.get("durationSec") or ""
    if not duration_text and duration_sec not in [None, ""]:
        duration_text = human_duration_precise(duration_sec)
    if not duration_text and offline_at:
        duration_text = duration_between(online_since, offline_at)
    snapshot = {
        "name": str(name),
        "mac": mac,
        "ip": str(ip) if ip else "",
        "lastIp": str(ip) if ip else "",
        "rssi": str(rssi) if rssi else "",
        "band": str(band) if band else "",
        "rxrate": str(rxrate) if rxrate else "",
        "ssid": str(ssid) if ssid else "",
        "connectType": str(connect_type) if connect_type else "",
        "onlineSince": str(online_since) if online_since else "",
        "offlineAt": str(offline_at) if offline_at else "",
        "onlineDurationText": str(duration_text) if duration_text else "",
        "lastSeenAt": str(payload.get("lastSeenAt") or now),
        "hostName": str(payload.get("hostName") or ""),
        "devType": str(payload.get("devType") or ""),
        "raw": payload,
    }
    snapshot.update(normalize_device_traffic(payload))
    return snapshot


def upsert_watched_device_from_event(snapshot: Dict[str, Any], online: bool, event_time: str) -> None:
    devices_state = load_json(DEVICES_FILE, {"online": [], "watched": [], "updatedAt": None})
    watched = devices_state.get("watched", []) or []
    mac = norm_mac(snapshot.get("mac"))
    archive = load_device_archive()
    found = False
    next_watched = []
    for d in watched:
        if norm_mac(d.get("mac")) == mac:
            nd = merge_non_empty(archive.get(mac, {}), d)
            nd.update({k: v for k, v in snapshot.items() if clean_saved_value(v)})
            nd["online"] = online
            nd["lastChangedAt"] = event_time
            if online:
                nd["ip"] = snapshot.get("ip") or snapshot.get("lastIp") or d.get("ip")
                nd["offlineAt"] = None
                nd["onlineSince"] = snapshot.get("onlineSince") or event_time
                nd["lastSeenAt"] = event_time
            else:
                nd["lastIp"] = snapshot.get("lastIp") or snapshot.get("ip") or d.get("ip") or d.get("lastIp") or archive.get(mac, {}).get("lastIp")
                nd["ip"] = None
                nd["offlineAt"] = snapshot.get("offlineAt") or event_time
                nd["lastSeenAt"] = snapshot.get("lastSeenAt") or d.get("lastSeenAt") or event_time
                nd = hydrate_device_with_archive(nd, archive)
            archive_device_snapshot(nd)
            next_watched.append(nd)
            found = True
        else:
            next_watched.append(d)
    if not found and mac:
        nd = dict(snapshot)
        nd["online"] = online
        nd["lastChangedAt"] = event_time
        if online:
            nd["offlineAt"] = None
            nd["onlineSince"] = snapshot.get("onlineSince") or event_time
        else:
            nd["ip"] = None
            nd["offlineAt"] = snapshot.get("offlineAt") or event_time
            nd = hydrate_device_with_archive(nd, archive)
        archive_device_snapshot(nd)
        next_watched.append(nd)
    devices_state["watched"] = next_watched
    devices_state["updatedAt"] = now_str()
    save_json(DEVICES_FILE, devices_state)

    state = load_json(STATE_FILE, {})
    state["devices"] = next_watched
    state["updatedAt"] = now_str()
    save_json(STATE_FILE, state)


def get_exit_ip(ipv6: bool = False) -> Optional[str]:
    # NAS 出口地址只能由 Hub/NAS 自己获取或手动配置，绝不从 router_wan6 兜底。
    # 优先级：手动配置 > curl 外网出口 > 本机全局地址。
    manual = get_manual_nas_ip(ipv6)
    if manual:
        return manual

    cfg_url = cfg_get("exit_ip.ipv6_url" if ipv6 else "exit_ip.ipv4_url", None)
    urls = []
    if cfg_url:
        urls.append(cfg_url)
    if ipv6:
        urls += ["https://api6.ipify.org", "https://api64.ipify.org", "https://ipv6.icanhazip.com", "https://v6.ident.me", "https://6.ipw.cn"]
    else:
        urls += ["https://api.ipify.org", "https://ipv4.icanhazip.com", "https://v4.ident.me", "https://4.ipw.cn"]
    seen = set()
    for url in urls:
        if not url or url in seen:
            continue
        seen.add(url)
        cmd = ["curl", "-6" if ipv6 else "-4", "-s", "--max-time", "6", url]
        try:
            out = strip_ip_prefix(subprocess.check_output(cmd, text=True, timeout=8))
            if out and is_public_ip_text(out, ipv6=ipv6):
                return out
        except Exception:
            pass

    local_ip = get_local_global_ip(ipv6)
    if local_ip:
        return local_ip
    return None


def resolve_records(domain: str, record_type: str) -> List[str]:
    try:
        answers = dns.resolver.resolve(domain, record_type, lifetime=4)
        return [str(a).rstrip(".") for a in answers]
    except Exception:
        return []


def refresh_ddns_and_exit(state: Dict[str, Any]) -> Dict[str, Any]:
    nas_ipv4 = get_exit_ip(False)
    nas_ipv6 = get_exit_ip(True)
    state.setdefault("nas", {})

    # v0.7.6：NAS IPv4 / IPv6 只由 Hub/NAS 自己获取或手动配置。
    # 检测失败时保留旧值，不清空，避免 APP 里 NAS IPv6 / WireGuard 突然消失。
    nas_update = {"updatedAt": now_str()}
    if nas_ipv4:
        nas_update["exitIpv4"] = nas_ipv4
        nas_update["exitIpv4Source"] = "manual_or_hub"
    else:
        nas_update["exitIpv4LastError"] = "detect_failed_keep_previous"
    if nas_ipv6:
        nas_update["exitIpv6"] = nas_ipv6
        nas_update["localIpv6List"] = normalize_ipv6_list([nas_ipv6])
        nas_update["exitIpv6Source"] = "manual_or_hub"
    else:
        nas_update["exitIpv6LastError"] = "detect_failed_keep_previous"
    state["nas"].update(nas_update)

    # 路由器 WAN6 由路由脚本推送；只保留 router.*，不参与 NAS 字段。
    state.setdefault("router", {})
    state["router"].setdefault("exitIpv4", None)
    state["router"].setdefault("exitIpv6", state["router"].get("wanIpv6"))

    ddns_cfg = cfg_get("ddns", []) or []
    ddns_list = []
    for item in ddns_cfg:
        domain = item.get("domain")
        if not domain:
            continue
        a = resolve_records(domain, "A") if "A" in (item.get("record_types") or ["A", "AAAA"]) else []
        aaaa = resolve_records(domain, "AAAA") if "AAAA" in (item.get("record_types") or ["A", "AAAA"]) else []
        expect = item.get("expect")
        expected_value = None
        if expect in ["host_ipv6", "nas_ipv6"]:
            expected_value = nas_ipv6
        elif expect in ["host_ipv4", "nas_ipv4"]:
            expected_value = nas_ipv4
        elif expect == "router_ipv6":
            expected_value = state.get("router", {}).get("exitIpv6")
        elif expect == "router_ipv4":
            expected_value = state.get("router", {}).get("exitIpv4")
        matched = None
        if expected_value:
            matched = expected_value in a or expected_value in aaaa
        ddns_list.append({
            "name": item.get("name") or domain,
            "domain": domain,
            "a": a,
            "aaaa": aaaa,
            "expect": expect,
            "expectedValue": expected_value,
            "matched": matched,
            "updatedAt": now_str(),
        })
    state["ddnsResolved"] = ddns_list
    return state


def check_push_token() -> bool:
    token = request.headers.get("X-LabProbe-Token", "").strip()
    if token and token in {get_hook_token(), get_app_token()}:
        return True
    return check_hook_token()


@app.route("/api/router/push", methods=["POST"])
def api_router_push():
    # 极简路由脚本入口：路由器只 POST snapshot / device_event，Hub 负责保存和去重。
    if not check_push_token():
        return jsonify({"ok": False, "error": "bad token"}), 401
    payload = request.get_json(silent=True) or {}
    typ = str(payload.get("type") or "snapshot").strip()
    ts = payload.get("ts")
    # Router timestamps are epoch seconds; always render them in the same
    # Beijing calendar used by /api/daily and the assistant tool.
    event_time = datetime.fromtimestamp(float(ts), tz=BEIJING_TZ).strftime("%Y-%m-%d %H:%M:%S") if ts else now_str()

    if typ == "snapshot":
        state = load_json(STATE_FILE, {})
        state.setdefault("router", {})
        state.setdefault("nas", {})
        router_name = clean_saved_value(payload.get("router")) or primary_router_name()
        wan_items = normalize_ipv6_items(
            payload.get("wan_ipv6_list") or payload.get("wanIpv6List") or payload.get("router_wan6_list") or payload.get("routerWan6List") or payload.get("wan6List"),
            "WAN IPv6",
        )
        has_new_ipv6_snapshot = any(k in payload for k in ["ipv6_mode", "ipv6Mode", "wan_ipv6_list", "wanIpv6List", "lan_ipv6_prefixes", "lanIpv6Prefixes"])
        router_items = normalize_ipv6_items(payload.get("router_ipv6_list") or payload.get("routerIpv6List"), "Router IPv6")
        lan_items = normalize_ipv6_items(payload.get("lan_ipv6_list") or payload.get("lanIpv6List"), "LAN IPv6")
        lan_prefixes = normalize_ipv6_prefixes(payload.get("lan_ipv6_prefixes") or payload.get("lanIpv6Prefixes"))
        router_wan6 = (
            clean_saved_value(payload.get("router_wan6") or payload.get("routerWanIpv6") or payload.get("wanIpv6"))
            or next((x.get("ip") for x in wan_items if x.get("primary")), "")
            or (wan_items[0].get("ip") if wan_items else "")
            or ("" if has_new_ipv6_snapshot else state.get("router", {}).get("wanIpv6"))
        )

        # v0.7.4：路由器脚本只允许更新“路由 WAN6”类字段。
        # 注意：wan_ipv4 / wan_ipv6 是路由器侧外网探测结果，不能写入 nas.exitIpv4/exitIpv6，
        # 否则会把 NAS IPv6 错显示成路由 WAN6。
        router_update = {
            "name": router_name,
            "lanIp": clean_saved_value(payload.get("lan_ip")),
            "ipv6Mode": clean_saved_value(payload.get("ipv6_mode") or payload.get("ipv6Mode")) or "unknown",
            "ipv6DefaultIf": clean_saved_value(payload.get("ipv6_default_if") or payload.get("ipv6DefaultIf")),
            "wanIpv6": router_wan6,
            "routerUpdatedAt": event_time,
            "routerStatus": "ok",
        }
        if router_items or ("router_ipv6_list" in payload or "routerIpv6List" in payload):
            router_update["routerIpv6List"] = router_items
        if wan_items or ("wan_ipv6_list" in payload or "wanIpv6List" in payload):
            router_update["wanIpv6List"] = wan_items
            router_update["wan6List"] = [{"name": x.get("name"), "ip": x.get("ip"), "primary": x.get("primary")} for x in wan_items]
        if lan_items or ("lan_ipv6_list" in payload or "lanIpv6List" in payload):
            router_update["lanIpv6List"] = lan_items
        if lan_prefixes or ("lan_ipv6_prefixes" in payload or "lanIpv6Prefixes" in payload):
            router_update["lanIpv6Prefixes"] = lan_prefixes
        wan6_list = payload.get("router_wan6_list") or payload.get("routerWan6List") or payload.get("wan6List")
        if isinstance(wan6_list, list) and not wan_items:
            cleaned = []
            seen = set()
            for i, item in enumerate(wan6_list):
                if not isinstance(item, dict):
                    continue
                ip = clean_saved_value(item.get("ip") or item.get("address") or item.get("value"))
                if not ip or ip in seen:
                    continue
                seen.add(ip)
                name = clean_saved_value(item.get("name")) or ("主用 WAN" if item.get("primary") or i == 0 else "备用 WAN")
                cleaned.append({"name": name, "ip": ip, "primary": bool(item.get("primary") or (not cleaned and ip == router_wan6))})
            if cleaned:
                if not any(x.get("primary") for x in cleaned):
                    cleaned[0]["primary"] = True
                router_update["wan6List"] = cleaned
        state["router"].update(router_update)

        # v0.7.7：路由脚本可附带 IPv6 邻居表；Hub 只按 MAC 合并到设备归档。
        neighbors = parse_ipv6_neighbors(payload)
        ipv6_changed = merge_ipv6_neighbors_to_archive(neighbors, lan_prefixes or state.get("router", {}).get("lanIpv6Prefixes") or [])
        if neighbors:
            devices_state = load_json(DEVICES_FILE, {"online": [], "watched": [], "updatedAt": None})
            archive = load_device_archive()
            devices_state["online"] = [hydrate_device_with_archive(d, archive) for d in (devices_state.get("online") or [])]
            devices_state["watched"] = [hydrate_device_with_archive(d, archive) for d in (devices_state.get("watched") or [])]
            devices_state["updatedAt"] = event_time
            save_json(DEVICES_FILE, devices_state)

        # v0.7.5：/api/router/push 只允许更新 router.*。
        # NAS IPv4 / NAS IPv6 是 Hub/NAS 本机出口，不能由路由脚本清空，也不能因为和路由 WAN6 相同就隐藏。
        # 某些桥接场景下 NAS 出口 IPv6 与路由 WAN6 可能相同，这仍然是有效的 NAS IPv6。

        state["updatedAt"] = event_time
        save_json(STATE_FILE, state)

        nas_state = state.get("nas") if isinstance(state.get("nas"), dict) else {}
        if not clean_saved_value(nas_state.get("exitIpv4")) or not clean_saved_value(nas_state.get("exitIpv6")):
            try:
                trigger_status_refresh_if_needed(state, force=True)
            except Exception:
                pass

        return jsonify({"ok": True, "message": "snapshot saved", "ipv6NeighborCount": len(neighbors), "ipv6Changed": ipv6_changed, "time": now_str()})

    if typ in ["device_event", "device"]:
        event_name = clean_saved_value(payload.get("event"))
        mapped = "device_online" if event_name == "online" else "device_offline" if event_name == "offline" else event_name
        if mapped not in ["device_online", "device_offline"]:
            return jsonify({"ok": False, "error": "event must be online/offline"}), 400
        fake_payload = dict(payload)
        fake_payload["type"] = mapped
        fake_payload["time"] = event_time
        fake_payload["lastIp"] = payload.get("ip")
        # 使用下方内联保存逻辑，避免嵌套请求上下文干扰事务锁。
        snap = device_snapshot_from_payload(fake_payload)
        online = mapped == "device_online"
        name = snap.get("name") or snap.get("mac") or "未知设备"
        event = {
            "type": mapped, "source": "router_push", "title": f"{name} {'上线' if online else '离线'}",
            "name": name, "mac": snap.get("mac"), "time": event_time, "createdAt": event_time,
            "ip": snap.get("ip") if online else (snap.get("lastIp") or snap.get("ip")),
            "lastIp": snap.get("lastIp") or snap.get("ip"),
            "rssi": snap.get("rssi"), "band": snap.get("band"), "rxrate": snap.get("rxrate"), "ssid": snap.get("ssid"),
            "onlineSince": snap.get("onlineSince"), "offlineAt": snap.get("offlineAt") or (event_time if not online else ""),
            "onlineDurationText": snap.get("onlineDurationText"), "oldValue": "offline" if online else "online", "newValue": "online" if online else "offline",
            "device": snap,
        }
        if not online and not event.get("onlineDurationText"):
            event["onlineDurationText"] = duration_between(event.get("onlineSince"), event.get("offlineAt"))
        events = load_json(EVENTS_FILE, [])
        last = next((e for e in reversed(events) if norm_mac(e.get("mac")) == norm_mac(event.get("mac")) and e.get("type") == event.get("type")), None)
        if last:
            lt = parse_time_safe(last.get("createdAt") or last.get("time")); nt = parse_time_safe(event_time)
            if lt and nt and abs((nt - lt).total_seconds()) <= 300 and mapped == "device_offline":
                upsert_watched_device_from_event(snap, online, event_time)
                return jsonify({"ok": True, "dedup": True, "message": "duplicate offline ignored", "time": now_str()})
        saved = add_event(event)
        upsert_watched_device_from_event(snap, online, event_time)
        return jsonify({"ok": True, "message": "device event saved", "event": saved, "time": now_str()})

    return jsonify({"ok": False, "error": "unknown type"}), 400


def configuration_report() -> Dict[str, Any]:
    errors: List[str] = []
    warnings: List[str] = []
    for name, directory in [("data", DATA_DIR), ("config", CONFIG_DIR), ("backups", BACKUPS_DIR), ("logs", LOGS_DIR)]:
        if not directory.exists() or not os.access(directory, os.W_OK):
            errors.append(f"{name} directory is not writable: {directory}")
    if get_app_token() == "change-app-token":
        warnings.append("APP_TOKEN uses the default placeholder; configure APP_TOKEN")
    if get_hook_token() == "change-hook-token":
        warnings.append("HOOK_TOKEN uses the default placeholder; configure HOOK_TOKEN")
    if advertise_url().startswith("http://127."):
        warnings.append("HUB_ADVERTISE_URL is not configured")
    if MQTT_PUBLIC_URL and not MQTT_PASSWORD:
        errors.append("MQTT_PUBLIC_URL is configured but MQTT_PASSWORD is empty")
    if MQTT_PASSWORD == "change-mqtt-password":
        warnings.append("MQTT_PASSWORD uses the default placeholder")
    return {
        "ok": not errors,
        "errors": errors,
        "warnings": warnings,
        "directories": {"data": str(DATA_DIR), "config": str(CONFIG_DIR), "backups": str(BACKUPS_DIR), "logs": str(LOGS_DIR)},
    }


def status_document() -> Dict[str, Any]:
    state = load_json(STATE_FILE, {})
    state["hub"] = {
        **(state.get("hub") if isinstance(state.get("hub"), dict) else {}),
        "name": hub_name(),
        "version": APP_VERSION,
        "updatedAt": state.get("updatedAt"),
        "statusMode": "cache_first",
        "refreshRunning": REFRESH_RUNNING,
        "advertiseUrl": advertise_url(),
    }
    state["vpnStunAddresses"] = vpn_addresses_list(state)
    state["vpnAddresses"] = state["vpnStunAddresses"]
    stun_srv = globals().get("STUN_SERVICE")
    if stun_srv is not None:
        try:
            state["stunRules"] = stun_srv.rows()
        except Exception:
            pass
    devices_state = load_json(DEVICES_FILE, {"updatedAt": None})
    state["devicesUpdatedAt"] = devices_state.get("updatedAt")
    if isinstance(state.get("hub"), dict):
        state["hub"]["updatedAt"] = state.get("updatedAt") or devices_state.get("updatedAt")
    return state


def mqtt_client_config(include_secret: bool = True) -> Dict[str, Any]:
    enabled = bool(MQTT_PUBLIC_URL and MQTT_USERNAME and MQTT_PASSWORD)
    result = {
        "enabled": enabled,
        "publicUrl": MQTT_PUBLIC_URL if enabled else "",
        "username": MQTT_USERNAME if enabled else "",
        "revisionTopic": MQTT_REVISION_TOPIC if enabled else "",
        "availabilityTopic": MQTT_AVAILABILITY_TOPIC if enabled else "",
        "dashboardTopic": MQTT_ROUTER_DASHBOARD_TOPIC if enabled else "",
        "routerRealtimeTopic": MQTT_ROUTER_REALTIME_TOPIC if enabled else "",
        "devicesRealtimeTopic": MQTT_DEVICES_REALTIME_TOPIC if enabled else "",
        "realtimeDemandTopic": MQTT_REALTIME_DEMAND_TOPIC if enabled else "",
        "transport": "wss" if MQTT_PUBLIC_URL.lower().startswith("wss://") else "mqtt",
        "keepAliveSeconds": 25,
    }
    if include_secret:
        result["password"] = MQTT_PASSWORD if enabled else ""
    return result


def build_sync_snapshot() -> Dict[str, Any]:
    # Retry if a writer advances the revision between document reads.
    for _ in range(3):
        before = STORE.revision_info()["revision"]
        state = status_document()
        devices_state = load_json(DEVICES_FILE, {"online": [], "watched": [], "updatedAt": None})
        if isinstance(state.get("hub"), dict):
            state["hub"]["updatedAt"] = state.get("updatedAt") or devices_state.get("updatedAt")
        archive = load_device_archive()
        online = [hydrate_device_with_archive(d, archive) for d in (devices_state.get("online", []) or [])]
        watched = [hydrate_device_with_archive(d, archive) for d in (devices_state.get("watched", []) or [])]
        offline = archived_offline_devices(online, archive)
        events = [e for e in load_json(EVENTS_FILE, []) if not e.get("deleted")]
        after = STORE.revision_info()["revision"]
        if before == after:
            break
    return {
        "ok": True,
        "revision": after,
        "sequence": after,
        "generatedAt": now_str(),
        "status": state,
        "devices": {
            "updatedAt": devices_state.get("updatedAt"),
            "onlineDeviceCount": devices_state.get("onlineDeviceCount", len(online)),
            "online": online,
            "offline": offline,
            "watched": watched,
        },
        "events": events,
    }


def version_parts(value: Any) -> Tuple[int, ...]:
    parts = [int(x) for x in re.findall(r"\d+", str(value or ""))]
    return tuple(parts[:4] or [0])


def _normalized_agent_manifest(root: Any, source_url: str) -> Dict[str, Any]:
    if not isinstance(root, dict):
        raise ValueError("agent latest.json is invalid")
    manifest = dict(root)
    version = clean_saved_value(manifest.get("versionName") or manifest.get("version"))
    binaries = manifest.get("binaries")
    arm64 = binaries.get("arm64") if isinstance(binaries, dict) else None
    if not version or not isinstance(arm64, dict):
        raise ValueError("agent latest.json is invalid")

    installer_url = clean_saved_value(manifest.get("installUrl")) or AGENT_INSTALLER_URL
    binary_url = clean_saved_value(arm64.get("url"))
    repository_root = UPDATE_REPOSITORY_ROOT
    release_asset_url = binary_url or installer_url
    if "/releases/download/" in release_asset_url and "/" in release_asset_url:
        repository_root = release_asset_url.rsplit("/", 1)[0]

    manifest["_manifestUrl"] = source_url
    manifest["_installerUrl"] = installer_url
    manifest["_repositoryRoot"] = repository_root
    manifest["_stale"] = False
    return manifest


def agent_release_manifest(force: bool = False) -> Dict[str, Any]:
    now = time.time()
    cached = AGENT_RELEASE_CACHE.get("data")
    if not force and isinstance(cached, dict) and now - float(AGENT_RELEASE_CACHE.get("at") or 0) < 600:
        return cached

    errors = []
    sources = list(dict.fromkeys(url for url in (AGENT_MANIFEST_URL, AGENT_GITHUB_MANIFEST_URL) if url))
    for source_url in sources:
        try:
            response = requests.get(
                source_url,
                timeout=(4, 8),
                headers={"User-Agent": f"LabProbe-Hub/{APP_VERSION}"},
            )
            response.raise_for_status()
            manifest = _normalized_agent_manifest(response.json(), source_url)
            AGENT_RELEASE_CACHE.update({"at": now, "data": manifest})
            return manifest
        except Exception as exc:
            errors.append(f"{source_url}: {exc}")

    if isinstance(cached, dict):
        stale = dict(cached)
        stale["_stale"] = True
        AGENT_RELEASE_CACHE.update({"at": now, "data": stale})
        LOGGER.warning("agent manifest sources unavailable; using stale cache: %s", " | ".join(errors))
        return stale
    raise RuntimeError("agent manifest sources unavailable: " + " | ".join(errors))


def agent_status_for(router: str) -> Dict[str, Any]:
    statuses = load_json(AGENT_STATUS_FILE, {})
    return statuses.get(router, {}) if isinstance(statuses, dict) and isinstance(statuses.get(router), dict) else {}


def _normalize_router_alias(name: str) -> str:
    cleaned = clean_saved_value(name).casefold()
    for prefix in ("ruijie-", "ruijie_", "ruijie ", "rg-", "rg_"):
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix):].strip("-_ ")
    return cleaned.replace("-", "").replace("_", "").replace(" ", "")


def resolve_agent_router(preferred: str) -> str:
    statuses = load_json(AGENT_STATUS_FILE, {})
    if not isinstance(statuses, dict):
        return preferred
    preferred = clean_saved_value(preferred)
    now_epoch = time.time()
    pref_status = statuses.get(preferred) if preferred and isinstance(statuses.get(preferred), dict) else None
    pref_epoch = time_to_epoch(pref_status.get("lastSeenAt") or pref_status.get("time") or 0) if pref_status else 0
    if pref_status and (now_epoch - pref_epoch) <= 180:
        return preferred

    reported = [
        (clean_saved_value(name), value)
        for name, value in statuses.items()
        if clean_saved_value(name) and isinstance(value, dict)
    ]
    if not reported:
        return preferred

    if preferred:
        pref_norm = _normalize_router_alias(preferred)
        for name, value in reported:
            if _normalize_router_alias(name) == pref_norm:
                c_epoch = time_to_epoch(value.get("lastSeenAt") or value.get("time") or 0)
                if c_epoch > pref_epoch:
                    return name

    online = sorted(
        reported,
        key=lambda item: time_to_epoch(item[1].get("lastSeenAt") or item[1].get("time") or 0),
        reverse=True,
    )
    if online:
        top_name, top_val = online[0]
        top_epoch = time_to_epoch(top_val.get("lastSeenAt") or top_val.get("time") or 0)
        if top_epoch > 0 and (pref_epoch == 0 or (now_epoch - pref_epoch > 600 and (now_epoch - top_epoch) <= 180)):
            return top_name

    return preferred if pref_status else (online[0][0] if online else preferred)


def latest_agent_command(router: str, action: str = "update") -> Dict[str, Any]:
    data = load_json(AGENT_UPDATE_COMMANDS_FILE, {"commands": []})
    rows = data.get("commands", []) if isinstance(data, dict) else []
    return next(
        (
            row
            for row in reversed(rows)
            if isinstance(row, dict)
            and row.get("router") == router
            and (not action or row.get("action") == action)
        ),
        {},
    )


def notify_agent_commands_changed() -> None:
    cond = globals().get("_AGENT_COMMAND_CONDITION")
    if cond is not None:
        try:
            with cond:
                cond.notify_all()
        except Exception:
            pass


def agent_command_by_id(command_id: str, router: str = "", action: str = "") -> Dict[str, Any]:
    data = load_json(AGENT_UPDATE_COMMANDS_FILE, {"commands": []})
    rows = data.get("commands", []) if isinstance(data, dict) else []
    return next(
        (
            row
            for row in reversed(rows)
            if isinstance(row, dict)
            and row.get("id") == command_id
            and (not action or row.get("action") == action)
        ),
        {},
    )


@app.route("/api/agent/update/status", methods=["GET"])
def api_agent_update_status():
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    router = resolve_agent_router(clean_saved_value(request.args.get("router")) or primary_router_name()) or "router"
    status = agent_status_for(router)
    command = latest_agent_command(router, "update")
    try:
        manifest = agent_release_manifest(force=request.args.get("refresh") == "1")
        latest = clean_saved_value(manifest.get("versionName") or manifest.get("version"))
        current = clean_saved_value(status.get("version")) or "未知"
        available = current != "未知" and version_parts(latest) > version_parts(current)
        message = clean_saved_value(manifest.get("changelog")) or ("发现新版本" if available else "当前已是最新版本")
        return jsonify({
            "ok": True, "router": router, "currentVersion": current, "latestVersion": latest,
            "updateAvailable": available, "state": command.get("state") or status.get("updateState") or "idle",
            "message": message, "lastSeenAt": status.get("lastSeenAt", ""),
            "manifestUrl": manifest.get("_manifestUrl") or AGENT_MANIFEST_URL,
            "installerUrl": manifest.get("_installerUrl") or AGENT_INSTALLER_URL,
            "manifestStale": bool(manifest.get("_stale")),
        })
    except Exception as exc:
        LOGGER.warning("agent manifest check failed: %s", exc)
        return jsonify({
            "ok": False, "router": router, "currentVersion": status.get("version", "未知"),
            "latestVersion": "未知", "updateAvailable": False,
            "state": command.get("state") or status.get("updateState") or "idle",
            "message": f"更新仓检查失败：{exc}", "lastSeenAt": status.get("lastSeenAt", ""),
        })


@app.route("/api/agent/update", methods=["POST"])
def api_agent_update_request():
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    payload = request.get_json(silent=True) or {}
    router = resolve_agent_router(clean_saved_value(payload.get("router")) or primary_router_name()) or "router"
    try:
        manifest = agent_release_manifest(force=True)
    except Exception as exc:
        return jsonify({"ok": False, "error": "manifest_unavailable", "message": f"更新仓检查失败：{exc}"}), 502
    target = clean_saved_value(manifest.get("versionName") or manifest.get("version"))
    command = {
        "id": secrets.token_hex(12), "router": router, "action": "update", "state": "pending",
        "targetVersion": target, "repositoryRoot": manifest.get("_repositoryRoot") or UPDATE_REPOSITORY_ROOT,
        "manifestUrl": manifest.get("_manifestUrl") or AGENT_MANIFEST_URL,
        "installerUrl": manifest.get("_installerUrl") or AGENT_INSTALLER_URL,
        "createdAt": now_str(), "updatedAt": now_str(), "message": "等待路由器领取更新指令",
    }
    data = load_json(AGENT_UPDATE_COMMANDS_FILE, {"commands": []})
    commands = data.get("commands", []) if isinstance(data, dict) else []
    commands.append(command)
    save_json(AGENT_UPDATE_COMMANDS_FILE, {"commands": commands[-100:]})
    notify_agent_commands_changed()
    return jsonify({"ok": True, "commandId": command["id"], "targetVersion": target, "message": "Rust Agent 更新指令已发送"})


@app.route("/api/agent/update/check", methods=["POST"])
def api_agent_update_check():
    """Refresh the release manifest for the APP's explicit check action."""
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    try:
        agent_release_manifest(force=True)
    except Exception as exc:
        LOGGER.warning("agent manifest refresh failed: %s", exc)
        return jsonify({"ok": False, "error": "manifest_unavailable", "message": f"更新仓检查失败：{exc}"}), 502
    return api_agent_update_status()


@app.route("/api/agent/cleanup", methods=["POST"])
def api_agent_cleanup_request():
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    payload = request.get_json(silent=True) or {}
    router = resolve_agent_router(clean_saved_value(payload.get("router")) or primary_router_name()) or "router"
    command = {
        "id": secrets.token_hex(12),
        "router": router,
        "action": "cleanup",
        "state": "pending",
        "createdAt": now_str(),
        "updatedAt": now_str(),
        "message": "等待路由器清理 Agent 备份和临时日志",
        "result": {},
    }
    data = load_json(AGENT_UPDATE_COMMANDS_FILE, {"commands": []})
    commands = data.get("commands", []) if isinstance(data, dict) else []
    commands.append(command)
    save_json(AGENT_UPDATE_COMMANDS_FILE, {"commands": commands[-100:]})
    notify_agent_commands_changed()
    return jsonify({
        "ok": True,
        "commandId": command["id"],
        "router": router,
        "state": command["state"],
        "message": "清理指令已发送",
    })


@app.route("/api/agent/cleanup/status", methods=["GET"])
def api_agent_cleanup_status():
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    router = resolve_agent_router(clean_saved_value(request.args.get("router")) or primary_router_name()) or "router"
    command_id = clean_saved_value(request.args.get("commandId"))
    command = (
        agent_command_by_id(command_id, router, "cleanup")
        if command_id
        else latest_agent_command(router, "cleanup")
    )
    if not command:
        return jsonify({"ok": False, "state": "missing", "message": "未找到清理任务"}), 404
    result = command.get("result") if isinstance(command.get("result"), dict) else {}
    return jsonify({
        "ok": True,
        "commandId": command.get("id", ""),
        "router": router,
        "state": command.get("state", "pending"),
        "message": command.get("message", ""),
        "cleanedItems": result.get("cleanedItems", []),
        "reclaimedBytes": to_int(result.get("reclaimedBytes"), 0),
        "reclaimedText": clean_saved_value(result.get("reclaimedText")),
        "errors": result.get("errors", []),
        "createdAt": command.get("createdAt", ""),
        "updatedAt": command.get("updatedAt", ""),
    })


@app.route("/api/router/agent/commands", methods=["GET"])
def api_router_agent_commands():
    if not check_hook_token():
        return jsonify({"ok": False, "error": "bad agent token"}), 401
    router = clean_saved_value(request.args.get("router")) or primary_router_name()
    data = load_json(AGENT_UPDATE_COMMANDS_FILE, {"commands": []})
    commands = data.get("commands", []) if isinstance(data, dict) else []

    def matches_router(cmd_router: str) -> bool:
        cmd_r = clean_saved_value(cmd_router)
        if not cmd_r or cmd_r in ("router", "default"):
            return True
        if not router or router in ("router", "default"):
            return True
        primary = primary_router_name()
        return (
            cmd_r.lower() == router.lower()
            or (primary and cmd_r.lower() == primary.lower())
            or (primary and router.lower() == primary.lower())
        )

    pending = [
        row for row in commands
        if isinstance(row, dict)
        and matches_router(row.get("router", ""))
        and row.get("state") == "pending"
    ][:5]
    return jsonify({"ok": True, "commands": pending, "time": now_str()})


@app.route("/api/router/agent/ack", methods=["POST"])
def api_router_agent_ack():
    if not check_hook_token():
        return jsonify({"ok": False, "error": "bad agent token"}), 401
    payload = request.get_json(silent=True) or {}
    command_id = clean_saved_value(payload.get("id"))
    state_value = clean_saved_value(payload.get("state")) or "accepted"
    if state_value not in {"accepted", "completed", "failed"}:
        return jsonify({"ok": False, "error": "invalid state"}), 400
    data = load_json(AGENT_UPDATE_COMMANDS_FILE, {"commands": []})
    commands = data.get("commands", []) if isinstance(data, dict) else []
    changed = False
    for row in commands:
        if isinstance(row, dict) and row.get("id") == command_id:
            update = {
                "state": state_value,
                "message": clean_saved_value(payload.get("message")),
                "updatedAt": now_str(),
            }
            if isinstance(payload.get("result"), dict):
                update["result"] = payload.get("result")
            row.update(update)
            changed = True
            break
    if changed:
        save_json(AGENT_UPDATE_COMMANDS_FILE, {"commands": commands})
        notify_agent_commands_changed()
    return jsonify({"ok": True, "acknowledged": changed})


@app.route("/api/router/agent/status", methods=["POST"])
def api_router_agent_status():
    if not check_hook_token():
        return jsonify({"ok": False, "error": "bad agent token"}), 401
    payload = request.get_json(silent=True) or {}
    router = clean_saved_value(payload.get("router")) or primary_router_name()
    status = {
        "router": router, "version": clean_saved_value(payload.get("version")) or "未知",
        "architecture": clean_saved_value(payload.get("architecture")),
        "updateState": clean_saved_value(payload.get("updateState")) or "idle",
        "message": clean_saved_value(payload.get("message")), "lastSeenAt": now_str(),
    }
    statuses = load_json(AGENT_STATUS_FILE, {})
    if not isinstance(statuses, dict):
        statuses = {}
    statuses[router] = status
    save_json(AGENT_STATUS_FILE, statuses)
    data = load_json(AGENT_UPDATE_COMMANDS_FILE, {"commands": []})
    commands = data.get("commands", []) if isinstance(data, dict) else []
    changed = False
    for row in commands:
        if (
            isinstance(row, dict)
            and row.get("router") == router
            and row.get("action") == "update"
            and row.get("state") == "accepted"
            and version_parts(status["version"]) >= version_parts(row.get("targetVersion"))
        ):
            row.update({"state": "completed", "message": f"已更新到 {status['version']}", "updatedAt": now_str()})
            changed = True
    if changed:
        save_json(AGENT_UPDATE_COMMANDS_FILE, {"commands": commands})
    return jsonify({"ok": True, "time": now_str()})


def _child_guard_router(payload: Optional[Dict[str, Any]] = None) -> str:
    body = payload if isinstance(payload, dict) else {}
    requested = clean_saved_value(
        body.get("router") or request.args.get("router") or primary_router_name()
    ) or "router"
    return resolve_agent_router(requested) or requested


def child_guard_usage_router(payload: Optional[Dict[str, Any]] = None) -> str:
    """Hub 侧 usage 数据的归属键：写入与读取必须用同一个规范化名字。

    中继推送 body/query 里都没有 router（它只会 POST 桶数据），所以写入只能
    落到 ``primary_router_name()``；App 读取时却常常带 ``?router=Ruijie BE72``。
    不规范化就会变成两台互不相干的设备。
    """
    return child_guard_router_alias(_child_guard_router(payload)) or "router"


# usage_aggregate 的 ingest 路由需要同一个键，但它在自己的模块里，所以这里挂
# 一个显式的钩子而不是让它猜。
CHILD_GUARD_USAGE_ROUTER: Callable[..., str] = child_guard_usage_router


# 同步等多久。反代（Lucky）的 upstream 超时比这短得多，等满 35 秒它会先放弃，
# 用户看到的是整页 502 而不是「路由器还在处理」。超过这个时间就交回 commandId。
CHILD_GUARD_SYNC_WAIT_SECONDS = 8.0

# 命令 backed 的读接口里只有 get_users 需要 Hub 补统计字段。注册表而不是参数，
# 是为了让「同步返回」和「异步轮询」两条路补的是同一份字段 —— 否则 App 轮询拿到的
# 设备列表会缺 todayMinutes，把「暂无数据」显示成 0 分钟。
_CHILD_GUARD_ENRICHERS: Dict[str, Callable[[Dict[str, Any], str], Dict[str, Any]]] = {}


def _child_guard_finalize(action: str, result: Dict[str, Any], router: str,
                          body: Dict[str, Any]) -> Dict[str, Any]:
    result.setdefault("ok", True)
    result.setdefault("router", router)
    _child_guard_remember_devices(action, result, router, body)
    enrich = _CHILD_GUARD_ENRICHERS.get(action)
    if enrich is not None:
        try:
            result = enrich(result, router)
        except Exception:  # pragma: no cover - 页面读取不能因为补充字段失败
            LOGGER.warning("child guard enrich failed for %s", action, exc_info=True)
    return result


def _child_guard_execute(action: str, payload: Optional[Dict[str, Any]] = None, *,
                         success_status: int = 200,
                         enrich: Optional[Callable[[Dict[str, Any], str], Dict[str, Any]]] = None,
                         wait_seconds: Optional[float] = None):
    if enrich is not None:
        _CHILD_GUARD_ENRICHERS.setdefault(action, enrich)
    body = payload if isinstance(payload, dict) else {}
    router = _child_guard_router(body)
    command = CHILD_GUARD_COMMANDS.enqueue(router, action, body)
    notify_agent_commands_changed()
    timeout = CHILD_GUARD_SYNC_WAIT_SECONDS if wait_seconds is None else max(0.0, float(wait_seconds))
    completed = CHILD_GUARD_COMMANDS.wait(command["id"], timeout_seconds=timeout)
    if completed.state == "done":
        return jsonify(_child_guard_finalize(action, dict(completed.result), router, body)), success_status
    if completed.state == "timeout":
        return jsonify({"ok": True, "pending": True, "commandId": command["id"],
                        "action": action, "router": router}), 202
    result = dict(completed.result)
    return jsonify({"ok": False, "router": router, "commandId": command["id"],
                    "errorCode": clean_saved_value(result.get("errorCode")) or "agent_failed",
                    "error": completed.error or clean_saved_value(result.get("error")) or "儿童上网操作失败",
                    "rollback": result.get("rollback")}), 409


#: 计划与运行态这两读要穿过 Lucky 反向代理：Hub 等路由器等到第 35 秒，反代早
#: 就回了一整页 502 HTML，App 拿到的比「旧一点的真数据」更没用。所以读接口一律
#: 缓存优先 —— 有快照就立刻返回，把真读丢到后台，ack 到达时观察者刷新缓存。
CHILD_GUARD_PLANS_TTL_SECONDS = 900
CHILD_GUARD_RUNTIME_TTL_SECONDS = 60
#: 同一台设备、同一个动作，这么久之内只替用户补读一次路由器。
CHILD_GUARD_REFRESH_GAP_SECONDS = 30.0
_CHILD_GUARD_REFRESH_AT: Dict[str, float] = {}
_CHILD_GUARD_REFRESH_LOCK = threading.Lock()


def _child_guard_refresh_async(key: str, action: str,
                               payload: Dict[str, Any]) -> None:
    """把一次读丢进队列就走，不占这次 HTTP 请求的时间。"""
    signature = f"{key}|{action}|{payload.get('uid') or ''}"
    now = time.time()
    with _CHILD_GUARD_REFRESH_LOCK:
        if now - _CHILD_GUARD_REFRESH_AT.get(signature, 0.0) < CHILD_GUARD_REFRESH_GAP_SECONDS:
            return
        _CHILD_GUARD_REFRESH_AT[signature] = now
    try:
        CHILD_GUARD_COMMANDS.enqueue(key, action, payload)
        notify_agent_commands_changed()
    except Exception:  # pragma: no cover - 补读失败下次还会再试
        LOGGER.debug("child guard background refresh enqueue failed (%s)", action,
                     exc_info=True)


def _child_guard_plans_snapshot(key: str, uid: str) -> Optional[Dict[str, Any]]:
    """Hub 读过的这份计划列表；None = 这台设备从没成功读到过计划。"""
    store = _usage_aggregate_store()
    if store is None:
        return None
    plans = store.guard_plan_snapshot(key, uid)
    if plans is None:
        return None
    return {"uid": uid, "plans": plans, "updatedAt": store.guard_plans_updated_at(key, uid)}


def _child_guard_runtime_snapshot(key: str, uid: str) -> Optional[Dict[str, Any]]:
    """设备目录里的封禁状态 —— ``get_users`` 和禁网 ack 都会更新它。

    App 只从 runtime 读「有没有被禁网、禁到什么时候」这两个数（``policyIds``
    一类字段界面上没人用），而这两个数 Hub 已经有一份和列表页同源的。
    """
    store = _usage_aggregate_store()
    row = store.guard_device(key, uid) if store is not None else None
    if not row:
        return None
    passed = int(row.get("passUntilEpoch") or 0)
    on_pass = passed > int(time.time())
    return {
        "uid": uid,
        "runtime": {
            "uid": row.get("uid") or uid,
            # 放行期间固件的 skip ipset 让 block 不生效，所以「此刻能不能上网」必须
            # 同时看两个字段，不能只抄 block。
            "blocked": bool(row.get("blocked")) and not on_pass,
            "blockedUntilEpoch": 0 if on_pass else int(row.get("blockedUntilEpoch") or 0),
            "passUntilEpoch": passed,
        },
        "updatedAt": int(row.get("updatedAt") or 0),
    }


def _child_guard_cached_read(action: str, agent_router: str, payload: Dict[str, Any],
                             snapshot: Optional[Dict[str, Any]],
                             ttl_seconds: int, *, refresh_when_stale: bool = True):
    """命中缓存就直接回 Flask 响应，没命中回 ``None`` 让调用方去问路由器。

    ``snapshot`` 过期时照样返回它，只是顺手补一次后台读：界面上「3 分钟前的计划」
    远好过一整页 HTML。``refresh_when_stale=False`` 留给那些「问了路由器也只会
    失败」的读 —— 见 ``get_runtime_state``。
    """
    if not snapshot:
        return None
    age = max(0, int(time.time()) - int(snapshot.get("updatedAt") or 0))
    stale = age > ttl_seconds
    body = {**snapshot, "ok": True, "router": agent_router,
            "cached": True, "cacheAgeSeconds": age, "stale": stale}
    if stale and refresh_when_stale:
        _child_guard_refresh_async(agent_router, action, payload)
    return jsonify(body), 200


@app.route("/api/router/child-guard/command/<command_id>", methods=["GET"])
def api_child_guard_command(command_id: str):
    """异步命令的结果查询：``pending`` 表示路由器还没 ack，App 继续轮询这个地址。"""
    if not check_read_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    cid = str(command_id or "").strip()
    if not re.fullmatch(r"[0-9a-f]{24}", cid):
        return jsonify({"ok": False, "errorCode": "invalid_request", "error": "unknown command"}), 400
    official = OFFICIAL_CHILD_GUARD.status(cid)
    if official is not None:
        return jsonify(official), 200 if official.get("ok") else 409
    row = CHILD_GUARD_COMMANDS.record(cid)
    if not row:
        return jsonify({"ok": False, "errorCode": "not_found", "error": "command not found"}), 404
    action = str(row.get("action") or "")
    state = str(row.get("status") or "pending")
    if state not in {"done", "failed"}:
        return jsonify({"ok": True, "pending": True, "commandId": cid,
                        "state": state, "action": action}), 200
    router = str(row.get("router") or "")
    body = row.get("payload") if isinstance(row.get("payload"), dict) else {}
    result = row.get("result") if isinstance(row.get("result"), dict) else {}
    if state == "done":
        return jsonify(_child_guard_finalize(action, dict(result), router, body)), 200
    return jsonify({"ok": False, "commandId": cid, "state": "failed", "action": action,
                    "errorCode": clean_saved_value(result.get("errorCode")) or "agent_failed",
                    "error": str(row.get("error") or clean_saved_value(result.get("error")) or "儿童上网操作失败"),
                    "rollback": result.get("rollback")}), 409


@app.route("/api/router/child-guard/master", methods=["GET", "POST"])
def api_child_guard_master():
    if request.method == "GET":
        if not check_read_token():
            return jsonify({"ok": False, "error": "unauthorized"}), 401
        return _child_guard_execute("get_master_state")
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    body = request.get_json(silent=True) or {}
    if not isinstance(body.get("enabled"), bool):
        return jsonify({"ok": False, "error": "enabled must be boolean"}), 400
    return _child_guard_execute("set_master_enabled", {"enabled": body["enabled"], "router": body.get("router")})


@app.route("/api/router/child-guard/capabilities", methods=["GET"])
def api_child_guard_capabilities():
    if not check_read_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    return _child_guard_execute("get_capabilities")


@app.route("/api/router/child-guard/devices", methods=["GET"])
def api_child_guard_devices():
    """受管控设备列表。成员关系来自路由器，但 ``todayMinutes`` / ``hasAttention`` /
    ``online`` 这些统计字段只能由 Hub 的分钟行算出 —— 缺了它们 App 会把
    ``optInt("todayMinutes", 0)`` 静默显示成 0 分钟。"""
    if not check_read_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    return _child_guard_execute("get_users", enrich=_child_guard_devices_enriched)



@app.route("/api/router/child-guard/devices/<uid>/plans", methods=["GET", "POST"])
def api_child_guard_plans(uid: str):
    try:
        normalized_uid = validate_child_guard_uid(uid)
    except ChildGuardValidationError as error:
        return jsonify({"ok": False, "errorCode": "invalid_request", "error": str(error)}), 400
    if request.method == "GET":
        if not check_read_token():
            return jsonify({"ok": False, "error": "unauthorized"}), 401
        payload = {"uid": normalized_uid}
        agent_router = _child_guard_router(payload)
        cached = _child_guard_cached_read(
            "get_plans", agent_router, payload,
            _child_guard_plans_snapshot(_child_guard_router_key(agent_router), normalized_uid),
            CHILD_GUARD_PLANS_TTL_SECONDS)
        if cached is not None:
            return cached
        return _child_guard_execute("get_plans", payload)
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    try:
        body = request.get_json(silent=True) or {}
        plan = clean_child_guard_plan(body)
    except ChildGuardValidationError as error:
        return jsonify({"ok": False, "errorCode": "invalid_request", "error": str(error)}), 400
    return _child_guard_execute("create_plan", {"uid": normalized_uid, "plan": plan,
                                                 "router": body.get("router")}, success_status=201)


@app.route("/api/router/child-guard/devices/<uid>/plans/enabled-all", methods=["POST"])
def api_child_guard_plans_enabled_all(uid: str):
    """一台设备的开关一次写完它所有计划。

    逐条发 ``set_plan_enabled`` 看着等价，实际每条写都要中继跑一轮
    ``/etc/init.d/child_guard reload`` —— 真机 40 秒以上，还会先把 iptables 的
    child_guard 链拆下来。四台设备各两条规则就是 8 次写、路由器连续 busy 一分多钟，
    这期间所有 Hub 请求都卡住，界面上反复弹「儿童守护请求失败」。
    """
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    try:
        normalized_uid = validate_child_guard_uid(uid)
    except ChildGuardValidationError as error:
        return jsonify({"ok": False, "errorCode": "invalid_request", "error": str(error)}), 400
    body = request.get_json(silent=True) or {}
    return _child_guard_execute("set_all_plans_enabled", {
        "uid": normalized_uid,
        "enabled": bool(body.get("enabled")),
        "router": body.get("router"),
    })


@app.route("/api/router/child-guard/devices/<uid>/plans/<plan_id>", methods=["PUT", "DELETE"])
def api_child_guard_plan_item(uid: str, plan_id: str):
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    try:
        normalized_uid = validate_child_guard_uid(uid)
        normalized_plan_id = validate_child_guard_plan_id(plan_id)
        body = request.get_json(silent=True) or {}
        if request.method == "PUT":
            plan = clean_child_guard_plan(body, plan_id=normalized_plan_id)
            return _child_guard_execute("update_plan", {"uid": normalized_uid,
                                                         "planId": normalized_plan_id,
                                                         "plan": plan, "router": body.get("router")})
        return _child_guard_execute("delete_plan", {"uid": normalized_uid,
                                                     "planId": normalized_plan_id,
                                                     "router": body.get("router")})
    except ChildGuardValidationError as error:
        return jsonify({"ok": False, "errorCode": "invalid_request", "error": str(error)}), 400


@app.route("/api/router/child-guard/devices/<uid>/plans/<plan_id>/enabled", methods=["POST"])
def api_child_guard_plan_enabled(uid: str, plan_id: str):
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    try:
        normalized_uid = validate_child_guard_uid(uid)
        normalized_plan_id = validate_child_guard_plan_id(plan_id)
        body = request.get_json(silent=True) or {}
        if not isinstance(body.get("enabled"), bool):
            raise ChildGuardValidationError("enabled must be a boolean")
    except ChildGuardValidationError as error:
        return jsonify({"ok": False, "errorCode": "invalid_request", "error": str(error)}), 400
    return _child_guard_execute("set_plan_enabled", {"uid": normalized_uid,
                                                      "planId": normalized_plan_id,
                                                      "enabled": body["enabled"],
                                                      "router": body.get("router")})


@app.route("/api/router/child-guard/devices/<uid>/runtime", methods=["GET"])
def api_child_guard_runtime(uid: str):
    if not check_read_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    try:
        normalized_uid = validate_child_guard_uid(uid)
    except ChildGuardValidationError as error:
        return jsonify({"ok": False, "errorCode": "invalid_request", "error": str(error)}), 400
    payload = {"uid": normalized_uid}
    agent_router = _child_guard_router(payload)
    cached = _child_guard_cached_read(
        "get_runtime_state", agent_router, payload,
        _child_guard_runtime_snapshot(_child_guard_router_key(agent_router), normalized_uid),
        CHILD_GUARD_RUNTIME_TTL_SECONDS,
        # BE72 上的 ``ubus call sniffer.user show`` / ``sniffer.policy show`` 实测
        # 8 秒必超时（2026-09-20 直接在路由器上跑过），所以这一读的后台补读只会
        # 稳定制造失败：封禁状态本来就由 ``get_users`` 和禁网 ack 从 UCI 里带回来。
        refresh_when_stale=False)
    if cached is not None:
        return cached
    return _child_guard_execute("get_runtime_state", payload)


@app.route("/api/router/child-guard/devices/<uid>/usage", methods=["GET"])
def api_child_guard_usage(uid: str):
    """Per-device traffic usage (daily totals + recent rates) from flow_audit."""
    if not check_read_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    try:
        normalized_uid = validate_child_guard_uid(uid)
    except ChildGuardValidationError as error:
        return jsonify({"ok": False, "errorCode": "invalid_request", "error": str(error)}), 400
    return _child_guard_execute("get_usage", {"uid": normalized_uid})


# --- 上网统计 (official-style usage report) ---------------------------------
#
# The router samples the sniffer dump every 60s, folds it into hourly/app
# buckets and pushes them here; the Hub is our cloud. The App reads this
# endpoint, so the page keeps working when the router reboots or is briefly
# unreachable — and it never has to wait on a router round-trip for history.

_CHILD_GUARD_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _child_guard_raw(action: str, payload: Optional[Dict[str, Any]] = None,
                     timeout_seconds: float = 35.0) -> Optional[Dict[str, Any]]:
    """Like ``_child_guard_execute`` but returns the raw result instead of a
    Flask response, for callers that only need the data."""
    body = payload if isinstance(payload, dict) else {}
    router = _child_guard_router(body)
    command = CHILD_GUARD_COMMANDS.enqueue(router, action, body)
    notify_agent_commands_changed()
    completed = CHILD_GUARD_COMMANDS.wait(command["id"], timeout_seconds=timeout_seconds)
    if completed.state != "done":
        return None
    result = dict(completed.result)
    _child_guard_remember_devices(action, result, router, body)
    return result


# --- Hub-side child-guard state (reads never touch the router) ---------------


def _child_guard_router_key(router: Optional[str] = None) -> str:
    """usage/device 表共用的 router 归属键；无请求上下文时用主路由器名。"""
    if router is not None:
        return child_guard_router_alias(router) or "router"
    try:
        return child_guard_usage_router()
    except Exception:  # pragma: no cover - 后台线程里没有请求上下文
        return child_guard_router_alias(primary_router_name()) or "router"


def _child_guard_remember_devices(action: str, result: Dict[str, Any],
                                  router: str,
                                  payload: Optional[Dict[str, Any]] = None) -> None:
    """把 uid -> MACs/名称/封禁 写进 Hub 的 SQLite。

    挂载点就是「Hub 确实拿到了一次路由器结果」的地方：``get_users`` 的整表快照、
    ``add_device`` 的新增成员、``pause_device``/``resume_device`` 的封禁时间、
    ``remove_device`` 的注销，以及中继异步 ack 回来的同一批结果。之后
    ``_child_guard_macs_for_uid``、设备列表和 overview 都是纯本地读。

    计划（``get_plans`` 和增删改）走 ``_child_guard_remember_plans``，同一份快照
    让总览能在不碰路由器的前提下说出「禁网中 · 还有 139 分钟」。
    """
    store = _usage_aggregate_store()
    if store is None or not isinstance(result, dict):
        return
    key = child_guard_router_alias(router) or "router"
    body = payload if isinstance(payload, dict) else {}
    try:
        if isinstance(result.get("masterEnabled"), bool) and result.get("masterSupported") is True:
            store.remember_guard_master(key, result["masterEnabled"], to_int(result.get("masterRevision"), 0))
        if action in ("get_users", "add_device", "remove_device"):
            version = int(result.get("membershipVersion") or 0)
            devices = result.get("devices") if action == "get_users" else [{
                "uid": result.get("uid") or body.get("uid"),
                "macs": result.get("macs") or body.get("macs"),
                "name": result.get("name") or body.get("deviceName") or body.get("name"),
            }]
            if isinstance(devices, list):
                store.reconcile_guard_membership(key, action, devices,
                    result.get("removedUids") or result.get("uid") or body.get("uid"), version)
        elif action in ("pause_device", "resume_device"):
            until = to_int(result.get("blockedUntilEpoch"), 0) or to_int(body.get("untilEpoch"), 0)
            store.remember_guard_devices(key, [{
                "uid": result.get("uid") or body.get("uid"),
                "blocked": action == "pause_device",
                "blockedUntilEpoch": until if action == "pause_device" else 0,
            }])
        elif action == "set_device_pass":
            # 只更新放行截止时间：block 是另一件事，不能顺手改写。
            store.remember_guard_devices(key, [{
                "uid": result.get("uid") or body.get("uid"),
                "pausedUntilEpoch": to_int(result.get("passUntilEpoch"),
                                           to_int(body.get("untilEpoch"), 0)),
            }])
        else:
            _child_guard_remember_plans(store, key, action, result, body)
    except Exception:  # pragma: no cover - 缓存失败不能拖垮业务响应
        LOGGER.warning("child guard device cache write failed (%s)", action, exc_info=True)


def _child_guard_remember_plans(store: Any, key: str, action: str,
                                result: Dict[str, Any],
                                body: Dict[str, Any]) -> None:
    """缓存「这台设备的计划列表」，供 overview 离线算生效态。

    只有 ``get_plans`` 给的是完整快照；增/改/删是在已有快照上打补丁。缓存里
    没有这台设备时**不**凭空写一条 —— 「只见过 1 条计划」和「一共 3 条计划」
    会被总览说成两句完全不同的话，宁可留空让界面显示未知。
    """
    uid = result.get("uid") or body.get("uid")
    if not str(uid or "").strip():
        return
    if action in ("get_plans", "set_all_plans_enabled"):
        # 「全设备开关」一次写完，回的就是这台设备的完整计划快照，和 get_plans 同源。
        plans = result.get("plans")
        if isinstance(plans, list):
            store.remember_guard_plans(key, uid, [p for p in plans if isinstance(p, dict)])
        return
    if action not in ("create_plan", "update_plan", "delete_plan", "set_plan_enabled"):
        return
    # 增删改的 ack 只带回收被改的那一条，总览要的是「这台设备一共有哪几条计划」，
    # 所以在本地缓存的那份完整快照上做替换/删除。读的是本地 SQLite，不碰路由器。
    cached = store.guard_plan_snapshot(key, uid)
    if cached is None:
        return
    plan = result.get("plan") if isinstance(result.get("plan"), dict) else None
    plan_id = str((plan or {}).get("id") or body.get("planId") or "").strip().lower()
    if not plan_id:
        return

    def is_wanted(item: Dict[str, Any]) -> bool:
        return str(item.get("id") or "").strip().lower() == plan_id

    kept = [item for item in cached if not is_wanted(item)]
    if action == "delete_plan" or plan is None:
        store.remember_guard_plans(key, uid, kept)
        return
    previous = next((item for item in cached if is_wanted(item)), None)
    store.remember_guard_plans(key, uid, kept + [{**(previous or {}), **plan}])


def _child_guard_on_command_result(command: Dict[str, Any]) -> None:
    """``RouterCommandStore`` 观察者：ack 到达时就落盘。

    等待方超时不代表结果没回来；只在响应路径上落盘会让 Hub 重启后有一段
    「认不出 uid」的空窗，所以这里也补一份。
    """
    if not isinstance(command, dict) or command.get("status") != "done":
        return
    result = command.get("result")
    if not isinstance(result, dict):
        return
    _child_guard_remember_devices(
        str(command.get("action") or ""), result,
        str(command.get("router") or ""), command.get("payload") or {},
    )
    if command.get("action") == "get_users":
        try:
            OFFICIAL_CHILD_GUARD.observe(str(command.get("router") or ""), result.get("devices"))
        except Exception:
            LOGGER.warning("official child guard reconciliation could not inspect router list")


CHILD_GUARD_COMMANDS.add_result_observer(_child_guard_on_command_result)


def _official_child_guard_identity(router: str) -> str:
    # Each deployed Hub serves one router. Never borrow another router's serial
    # or use an APP-supplied serial to select an official network.
    key = child_guard_router_alias(router)
    if not key or key != child_guard_router_alias(primary_router_name()):
        return ""
    with ROUTER_DASHBOARD_LOCK:
        dashboard = copy.deepcopy(ROUTER_DASHBOARD_CACHE)
    dashboard_key = child_guard_router_alias(dashboard.get("router"))
    # eWeb reports its generic hostname "Ruijie" on BE50. It is not a model
    # identity; the independently verified serial remains the binding boundary.
    if dashboard_key and dashboard_key not in {key, "ruijie", "router", "primary", "default"}:
        return ""
    details = dashboard.get("details") or {}
    ap = details.get("ap") or {}
    return str(ap.get("serialNumber") or "").strip()


OFFICIAL_CHILD_GUARD = OfficialGuardCoordinator(
    DATA_DIR, CHILD_GUARD_COMMANDS, _official_child_guard_identity,
    lambda: notify_agent_commands_changed(),
)
OFFICIAL_CHILD_GUARD.start()


def _child_guard_official_membership(action: str, payload: Dict[str, Any]):
    router = clean_saved_value(payload.get("router") or request.args.get("router") or primary_router_name())
    try:
        result = OFFICIAL_CHILD_GUARD.submit(router, action, payload)
    except OfficialGuardError as error:
        return jsonify({"ok": False, "router": router, "errorCode": error.code,
                        "error": str(error)}), 400 if error.code == "invalid_request" else 409
    return jsonify(result), 202 if result.get("pending") else 200


@app.route("/api/router/child-guard/official/auth", methods=["GET", "POST"])
def api_child_guard_official_auth():
    if not (check_app_token() if request.method == "POST" else check_read_token()):
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    body = request.get_json(silent=True) or {} if request.method == "POST" else {}
    router = clean_saved_value(body.get("router") or request.args.get("router") or primary_router_name())
    if request.method == "GET":
        return jsonify(OFFICIAL_CHILD_GUARD.authorization_status(router))
    account, password = str(body.get("account") or ""), str(body.get("password") or "")
    if not account or not password or len(account) > 128 or len(password) > 256:
        return jsonify({"ok": False, "errorCode": "invalid_request", "error": "请填写官方账号和密码"}), 400
    try:
        return jsonify(OFFICIAL_CHILD_GUARD.connect(router, account, password))
    except OfficialGuardError as error:
        return jsonify({"ok": False, "errorCode": error.code, "error": str(error)}), 409


def _child_guard_directory(router: Optional[str] = None) -> List[Dict[str, Any]]:
    """Hub 已知的受管控设备；空列表意味着「还没见过」，不是「没有设备」。"""
    store = _usage_aggregate_store()
    if store is None:
        return []
    try:
        return store.guard_devices(_child_guard_router_key(router))
    except Exception:  # pragma: no cover - defensive only
        LOGGER.warning("child guard device cache read failed", exc_info=True)
        return []


_CHILD_GUARD_MACS_CACHE: Dict[str, Tuple[float, List[str]]] = {}
_CHILD_GUARD_MACS_CACHE_LOCK = threading.RLock()


def _child_guard_macs_for_uid(uid: str) -> List[str]:
    """uid -> MACs：先查 SQLite，再查 60s 内存缓存，最后才问路由器。

    路由器兜底只给「Hub 从未见过的设备」付这 2 秒，并且结果会立刻落盘，
    所以一次冷启动之后同样的读取就不再阻塞。
    """
    key = _child_guard_router_key()
    directory = _child_guard_directory(key)
    for entry in directory:
        if str(entry.get("uid") or "") == str(uid):
            macs = [mac for mac in entry.get("macs") or [] if mac]
            if macs:
                return macs

    now = time.monotonic()
    with _CHILD_GUARD_MACS_CACHE_LOCK:
        cached = _CHILD_GUARD_MACS_CACHE.get(uid)
    if cached and now - cached[0] < 60.0:
        return list(cached[1])

    result = _child_guard_raw("get_users", timeout_seconds=2.0)
    refreshed: Dict[str, Tuple[float, List[str]]] = {}
    if result and isinstance(result.get("devices"), list):
        for device in result["devices"]:
            if not isinstance(device, dict):
                continue
            device_uid = str(device.get("uid") or "")
            device_macs = device.get("macs")
            if device_uid and isinstance(device_macs, list):
                cleaned = [str(mac).strip().lower() for mac in device_macs if str(mac).strip()]
                refreshed[device_uid] = (now, cleaned)
        with _CHILD_GUARD_MACS_CACHE_LOCK:
            _CHILD_GUARD_MACS_CACHE.clear()
            _CHILD_GUARD_MACS_CACHE.update(refreshed)
    with _CHILD_GUARD_MACS_CACHE_LOCK:
        return list(_CHILD_GUARD_MACS_CACHE.get(uid, (0.0, []))[1])


def _usage_aggregate_store():
    """The Hub-side aggregate store, or None when usage collection is off.

    Resolved against *this module* (not the Flask app) so it shares its cache
    with the `install_usage_aggregate(hub)` call in ``hub_entry``.
    """
    try:
        from usage_aggregate import resolve_store

        return resolve_store(sys.modules[__name__])
    except Exception:  # pragma: no cover - defensive only
        LOGGER.warning("child guard usage report: aggregate store unavailable", exc_info=True)
        return None


def _child_guard_presence_by_mac(max_age_seconds: int = 1800) -> Optional[Dict[str, bool]]:
    """设备此刻是否连着路由器：只用 Hub 已经收到的设备快照。

    ``None`` = Hub 这边根本没有可信的在线状态（快照缺失或太久没更新），调用方
    必须把它当 unknown 交给 App，而不是当「全部离线」。为了一次 ``online``
    去问路由器正是「打开页面等分钟级」的根因。
    """
    state = load_json(DEVICES_FILE, {})
    if not isinstance(state, dict):
        return None
    online = state.get("online")
    if not isinstance(online, list):
        return None
    updated = time_to_epoch(state.get("updatedAt") or state.get("devicesUpdatedAt") or 0)
    if not updated or time.time() - updated > max(1, max_age_seconds):
        return None
    presence: Dict[str, bool] = {}
    for item in online:
        if isinstance(item, dict):
            mac = norm_mac(item.get("mac"))
            if mac:
                presence[mac] = True
    for item in state.get("watched") or []:
        if not isinstance(item, dict):
            continue
        mac = norm_mac(item.get("mac"))
        if mac:
            presence.setdefault(mac, bool(item.get("online")))
    return presence or None


def _child_guard_overview_payload(router: Optional[str] = None,
                                  devices: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """一次 SQL 读取凑齐整台路由器的孩子上网概览；零路由器流量。"""
    from usage_aggregate import build_guard_overview

    key = _child_guard_router_key(router)
    store = _usage_aggregate_store()
    rows = devices if devices is not None else (
        (store.guard_devices(key) if store is not None else [])
    )
    overview = build_guard_overview(store, router=key, devices=rows,
                                    presence=_child_guard_presence_by_mac())
    master = store.guard_master(key) if store is not None else None
    if master is not None:
        overview.update(master)
        if not master["masterEnabled"]:
            for device in overview.get("devices") or []:
                if not device.get("blocked"):
                    device.update(schedule="unrestricted", currentRange=None, blockedRange=None,
                                  nextChangeAtEpoch=None, minutesToChange=None)
    else:
        overview["masterSupported"] = False
        _child_guard_refresh_async(key, "get_master_state", {})
    return overview


def _child_guard_devices_enriched(result: Dict[str, Any], router: str) -> Dict[str, Any]:
    """把 overview 的 per-device 字段并进 ``get_users`` 的设备列表。"""
    devices = result.get("devices")
    if not isinstance(devices, list) or not devices:
        return result
    overview = _child_guard_overview_payload(router, devices)
    by_uid = {str(item.get("uid") or ""): item for item in overview.get("devices") or []}
    merged: List[Dict[str, Any]] = []
    for device in devices:
        if not isinstance(device, dict):
            merged.append(device)
            continue
        entry = by_uid.get(str(device.get("uid") or ""), {})
        item = dict(device)
        item.setdefault("macs", entry.get("macs") or [])
        item["todayMinutes"] = int(entry.get("todayMinutes") or 0)
        item["hasData"] = bool(entry.get("hasData"))
        item["hasAttention"] = str(entry.get("attention") or {}).get("state") not in ("", "none", "unknown")
        item["activeNow"] = bool(entry.get("activeNow"))
        if entry.get("online") is not None:
            item["online"] = bool(entry.get("online"))
        item["attention"] = entry.get("attention") or {"state": "unknown", "lateNightMinutes": 0, "text": ""}
        for field in ("currentRange", "blockedRange", "nextChangeAtEpoch", "minutesToChange"):
            item[field] = entry.get(field)
        item["planCount"] = int(entry.get("planCount") or 0)
        item["schedule"] = str(entry.get("schedule") or "unknown")
        item["lastSampleAt"] = int(entry.get("lastSampleAt") or 0)
        item["updatedAt"] = int(entry.get("updatedAt") or 0)
        item["stale"] = bool(entry.get("stale"))
        merged.append(item)
    result["devices"] = merged
    result["generatedAt"] = int(overview.get("generatedAt") or 0)
    result["lastSampleAt"] = int(overview.get("lastSampleAt") or 0)
    result["stale"] = bool(overview.get("stale"))
    return result


@app.route("/api/router/child-guard/overview", methods=["GET"])
def api_child_guard_overview():
    """孩子上网设备总览：App 打开列表页唯一需要的一次请求。

    以前 App 要为每台设备 fan-out ``plans`` + ``runtime`` + ``usage-report`` +
    ``usage``，任何一个都可能把读取挂在路由器上。这里全部从 Hub 的分钟行和
    ``child_guard_device`` 缓存里算，路由器一次都不问。
    """
    if not check_read_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    router = _child_guard_router()
    payload = _child_guard_overview_payload(router)
    payload.update({"ok": True, "router": router})
    _child_guard_warm_plan_cache(router, payload)
    return jsonify(payload)


def _child_guard_warm_plan_cache(agent_router: str, overview: Dict[str, Any]) -> None:
    """让总览自己把缺的计划快照补齐。

    卡片那句「禁网中 · 2 小时 19 分钟后允许上网」要的是这台设备的计划列表，而
    Hub 过去只有在用户点开设备页时才读过它 —— 于是列表上永远有几格停在「不知道」。
    总览本来就是 20 秒一轮的纯本地读，顺手把「从没读过 / 超过 TTL 没读」的设备丢进
    队列补一次：``_child_guard_refresh_async`` 自带 30 秒节流，路由器最多每台每
    15 分钟被问一次。
    """
    store = _usage_aggregate_store()
    if store is None:
        return
    key = _child_guard_router_key(agent_router)
    now = time.time()
    for row in overview.get("devices") or []:
        uid = str(row.get("uid") or "") if isinstance(row, dict) else ""
        if not uid:
            continue
        if store.guard_plan_snapshot(key, uid) is not None and \
                now - store.guard_plans_updated_at(key, uid) < CHILD_GUARD_PLANS_TTL_SECONDS:
            continue
        _child_guard_refresh_async(agent_router, "get_plans", {"uid": uid})


@app.route("/api/router/child-guard/devices/<uid>/usage-report", methods=["GET"])
def api_child_guard_usage_report(uid: str):
    """官方版式的「上网统计」：在线时间 + 小时柱状图 + 应用时长统计。

    纯读 Hub 的 SQLite：打开页面绝不触发重新统计，也不等路由器。
    ``source`` 说明数字从哪来 —— ``hub``（v3 分钟桶）、``hub-legacy``（升级之前
    记的秒表）或 ``empty``（那一天什么都没记过，配 ``hasData`` false，App 显示
    暂无数据而不是 0 分钟）。
    """
    if not check_read_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    try:
        normalized_uid = validate_child_guard_uid(uid)
    except ChildGuardValidationError as error:
        return jsonify({"ok": False, "errorCode": "invalid_request", "error": str(error)}), 400

    from usage_aggregate import compose_device_report, default_keep_days

    usage_keep_days = default_keep_days()

    date = (request.args.get("date") or "").strip() or time.strftime("%Y-%m-%d")
    if not _CHILD_GUARD_DATE_RE.fullmatch(date):
        return jsonify({"ok": False, "errorCode": "invalid_request",
                        "error": "date must be YYYY-MM-DD"}), 400
    # The 最近N天 chart asks for a window; clamp to the retention window so one
    # request can never scan more days than we actually keep.
    try:
        days = int(request.args.get("days") or "1")
    except (TypeError, ValueError):
        days = 1
    days = max(1, min(days, max(1, usage_keep_days["minute"], usage_keep_days["hourly"])))
    router = _child_guard_router({"router": request.args.get("router")})

    # An explicit macs list is only for verification runs; the App always uses uid.
    raw_macs = (request.args.get("macs") or "").strip()
    if raw_macs:
        macs = [item.strip().lower() for item in raw_macs.replace(";", ",").split(",") if item.strip()]
    else:
        macs = _child_guard_macs_for_uid(normalized_uid)
    if not macs:
        return jsonify({"ok": False, "router": router, "errorCode": "device_not_found",
                        "error": "该设备不在管控名单中"}), 404

    # 没有 live 回调：页面读取不参与统计，等路由器只会让用户看到迟到的数字。
    payload = compose_device_report(
        _usage_aggregate_store(), macs, date,
        router=child_guard_router_alias(router) or "router", range_days=days,
    )
    payload.update({"ok": True, "uid": normalized_uid, "macs": macs, "router": router})
    return jsonify(payload)


@app.route("/api/router/child-guard/devices/<uid>/<action>", methods=["POST"])
def api_child_guard_device_action(uid: str, action: str):
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    if action not in {"pause", "resume"}:
        return jsonify({"ok": False, "errorCode": "unsupported_action", "error": "unsupported action"}), 404
    try:
        normalized_uid = validate_child_guard_uid(uid)
    except ChildGuardValidationError as error:
        return jsonify({"ok": False, "errorCode": "invalid_request", "error": str(error)}), 400
    body = request.get_json(silent=True) or {}
    operation = {"uid": normalized_uid, "router": body.get("router")}
    if action == "pause" and body.get("untilEpoch") is not None:
        operation["untilEpoch"] = max(0, to_int(body.get("untilEpoch"), 0))
    return _child_guard_execute(f"{action}_device", operation)


@app.route("/api/router/child-guard/devices/<uid>/pass", methods=["POST"])
def api_child_guard_device_pass(uid: str):
    """临时放行：走固件自己的 pause 通道（``child_guard_skip`` ipset + runat 自动撤销）。

    以前想放行只能改计划或者禁网后手动恢复。时长换算必须发生在 Hub：中继在路由器上
    算不出「今天还剩多久」，而固件对 pause 的截止时间有硬上限（明天零点），超了整条
    命令会被直接拒收。
    """
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    try:
        normalized_uid = validate_child_guard_uid(uid)
        body = request.get_json(silent=True) or {}
        until = clean_pass_until(body.get("preset"), int(time.time()))
    except ValueError as error:
        return jsonify({"ok": False, "errorCode": "invalid_request", "error": str(error)}), 400
    return _child_guard_execute("set_device_pass", {
        "uid": normalized_uid, "untilEpoch": until, "router": body.get("router")})


@app.route("/api/router/child-guard/devices/candidates", methods=["GET"])
def api_child_guard_devices_candidates():
    """All LAN devices from the DHCP lease table, with guard status, for the
    App's 'select devices to guard' page."""
    if not check_read_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    return _child_guard_execute("list_devices")


@app.route("/api/router/child-guard/devices", methods=["POST"])
def api_child_guard_devices_collection():
    """Add a device (by MAC) to child guarding."""
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    body = request.get_json(silent=True) or {}
    raw_macs = body.get("macs")
    if not isinstance(raw_macs, list) or not raw_macs:
        return jsonify({"ok": False, "errorCode": "invalid_request",
                        "error": "macs must be a non-empty list"}), 400
    macs = []
    for raw in raw_macs[:16]:
        mac = clean_saved_value(raw).lower()
        if not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", mac):
            return jsonify({"ok": False, "errorCode": "invalid_request",
                            "error": f"invalid mac: {mac}"}), 400
        if mac not in macs:
            macs.append(mac)
    with _CHILD_GUARD_MACS_CACHE_LOCK:
        _CHILD_GUARD_MACS_CACHE.clear()
    operation = {"macs": macs, "deviceName": body.get("deviceName"),
                 "deviceType": body.get("deviceType"),
                 "manufacturer": body.get("manufacturer"),
                 "router": body.get("router")}
    # LabProbeApp manages the router's native child_guard membership. Official
    # cloud synchronization is an explicit opt-in for clients that need it.
    if request.args.get("sync") == "official":
        return _child_guard_official_membership("add_device", operation)
    return _child_guard_execute("add_device", operation)


@app.route("/api/router/child-guard/devices/<uid>", methods=["DELETE"])
def api_child_guard_device_delete(uid: str):
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    try:
        normalized_uid = validate_child_guard_uid(uid)
    except ChildGuardValidationError as error:
        return jsonify({"ok": False, "errorCode": "invalid_request", "error": str(error)}), 400
    body = request.get_json(silent=True) or {}
    with _CHILD_GUARD_MACS_CACHE_LOCK:
        _CHILD_GUARD_MACS_CACHE.pop(normalized_uid, None)
    macs = body.get("macs")
    if macs is not None and (not isinstance(macs, list) or len(macs) > 16 or
            any(not re.fullmatch(r"[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}", str(mac)) for mac in macs)):
        return jsonify({"ok": False, "errorCode": "invalid_request", "error": "设备 MAC 格式不正确"}), 400
    if not macs:
        store = _usage_aggregate_store()
        cached = store.guard_device(_child_guard_router_key(_child_guard_router(body)), normalized_uid) if store else None
        macs = cached.get("macs", []) if cached else []
    operation = {"uid": normalized_uid, "macs": macs, "router": body.get("router")}
    if request.args.get("sync") == "official":
        return _child_guard_official_membership("remove_device", operation)
    return _child_guard_execute("remove_device", operation)


@app.route("/api/router/child-guard/commands", methods=["GET"])
def api_router_child_guard_commands():
    if not check_hook_token():
        return jsonify({"ok": False, "error": "bad hook token"}), 401
    router = CHILD_GUARD_COMMANDS.canonical_router(request.args.get("router") or primary_router_name())
    limit = max(1, min(20, to_int(request.args.get("limit"), 10) or 10))
    return jsonify({"ok": True, "commands": CHILD_GUARD_COMMANDS.take(router, limit),
                    "serverEpoch": int(time.time())})


@app.route("/api/router/child-guard/ack", methods=["POST"])
def api_router_child_guard_ack():
    if not check_hook_token():
        return jsonify({"ok": False, "error": "bad hook token"}), 401
    body = request.get_json(silent=True) or {}
    router = CHILD_GUARD_COMMANDS.canonical_router(
        request.args.get("router") or body.get("router") or primary_router_name())
    count = CHILD_GUARD_COMMANDS.acknowledge(router, body.get("acks", []))
    return jsonify({"ok": True, "acknowledged": count})


#: 路由器 agent 出站推进来的 RDPI 库副本。
RDPI_ROUTER_DB_FILE = DATA_DIR / "rdpi_router_db.json"
#: agent 每 5 分钟推一次，写完 Hub 也立刻刷新这份副本；超过这个时长就是中继掉了或者
#: 版本太旧 —— 卡片宁可说读不到，也不拿旧数据装作正常。
RDPI_SNAPSHOT_MAX_AGE_SECONDS = 900
#: 特征库写入只是路由器本地的一次文件操作，而命令在 5 秒一轮的状态循环里就被领走。
RDPI_WRITE_WAIT_SECONDS = 15.0
RDPI_COMMANDS = RouterCommandStore(DATA_DIR, "rdpi_commands.json", {"write_db"})


@app.route("/api/router/rdpi/ingest", methods=["POST"])
def api_router_rdpi_ingest():
    """路由器 agent 把本机 `/usr/share/ndpi/db.default.json` 推上来。

    以前是 Hub 用 paramiko **反向 SSH 进路由器**去 `cat` 这个文件，host 和端口还是
    写死的默认值。路由器一重拨，公网 IP 和 SSH 端口全变，特征库当场读不到 ——
    真机 2026-09-20 就是这样断的。agent 本来就跑在路由器上，走它自己发起的出站隧道。

    `dbText` 是文件原文：顶层除了 `apps` 还有 `version`，合并时只回写 apps 会把它丢掉。
    0.2.63 及更早的中继只推 `apps` —— 够算卡片数字，但不能拿来整库写回。
    """
    if not check_hook_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    body = request.get_json(silent=True) or {}
    db_text = str(body.get("dbText") or "")
    apps = body.get("apps")
    if db_text:
        try:
            parsed = json.loads(db_text)
        except ValueError:
            return jsonify({"ok": False, "error": "dbText is not valid JSON"}), 400
        apps = parsed.get("apps") if isinstance(parsed, dict) else None
    if not isinstance(apps, list) or not apps:
        return jsonify({"ok": False, "error": "apps must be a non-empty list"}), 400
    save_json(RDPI_ROUTER_DB_FILE, {
        "apps": apps,
        "dbText": db_text,
        "router": str(body.get("router") or ""),
        "fingerprint": to_int(body.get("fingerprint"), 0),
        "readAtEpoch": to_int(body.get("readAtEpoch"), 0),
        "receivedAt": int(time.time()),
    })
    return jsonify({"ok": True, "stored": len(apps), "verbatim": bool(db_text)}), 202


@app.route("/api/router/rdpi/commands", methods=["GET"])
def api_router_rdpi_commands():
    if not check_hook_token():
        return jsonify({"ok": False, "error": "bad hook token"}), 401
    router = RDPI_COMMANDS.canonical_router(request.args.get("router") or primary_router_name())
    limit = max(1, min(20, to_int(request.args.get("limit"), 10) or 10))
    return jsonify({"ok": True, "commands": RDPI_COMMANDS.take(router, limit),
                    "serverEpoch": int(time.time())})


@app.route("/api/router/rdpi/ack", methods=["POST"])
def api_router_rdpi_ack():
    if not check_hook_token():
        return jsonify({"ok": False, "error": "bad hook token"}), 401
    body = request.get_json(silent=True) or {}
    router = RDPI_COMMANDS.canonical_router(
        request.args.get("router") or body.get("router") or primary_router_name())
    return jsonify({"ok": True, "acknowledged": RDPI_COMMANDS.acknowledge(router, body.get("acks", []))})


def _rdpi_router_snapshot() -> Optional[Dict[str, Any]]:
    """agent 推上来的那份副本；过期或没有就回 None。"""
    record = load_json(RDPI_ROUTER_DB_FILE, None)
    if not isinstance(record, dict) or not isinstance(record.get("apps"), list):
        return None
    received = to_int(record.get("receivedAt"), 0)
    if not received or time.time() - received > RDPI_SNAPSHOT_MAX_AGE_SECONDS:
        return None
    return record


def _rdpi_remember_write(db_text: str, result: Dict[str, Any], previous: Dict[str, Any]) -> None:
    """写入成功后马上把副本换成刚写进去的内容，卡片不用等下一轮推送。

    指纹拿不到就沿用旧的那个：下次写入会被中继判成「副本过期」而拒绝，方向是安全的。
    """
    try:
        apps = (json.loads(db_text) or {}).get("apps") or []
    except ValueError:  # pragma: no cover - 写入前已经解析过一遍
        return
    now = int(time.time())
    save_json(RDPI_ROUTER_DB_FILE, {
        "apps": apps,
        "dbText": db_text,
        "router": previous.get("router") or primary_router_name(),
        "fingerprint": to_int(result.get("fingerprint"), to_int(previous.get("fingerprint"), 0)),
        "readAtEpoch": now,
        "receivedAt": now,
    })


def _rdpi_apply(mutate: Callable[[Dict[str, Any]], Tuple[Optional[Dict[str, Any]], Dict[str, Any]]]):
    """在 agent 推来的整库副本上做一遍纯合并，再把结果作为命令交回路由器落地。

    Hub 不再自己连路由器：合并在这里，写文件、逐字节回读核对和 `rdpi_reinit` 热重载
    都在中继（`labrelay/src/rdpi.rs`）。中继按指纹拒绝在旧副本上动笔。
    """
    snapshot = _rdpi_router_snapshot()
    if snapshot is None:
        return jsonify({"ok": False, "errorCode": "library_unavailable",
                        "error": "还没拿到路由器当前的特征库副本，稍后再试一次"}), 409
    db_text = str(snapshot.get("dbText") or "")
    if not db_text:
        return jsonify({"ok": False, "errorCode": "relay_too_old",
                        "error": "路由器中继没有上报特征库原文，升级到 labrelay 0.2.64 后再试"}), 409
    try:
        db = json.loads(db_text)
    except ValueError:
        return jsonify({"ok": False, "errorCode": "library_unavailable",
                        "error": "特征库副本不是合法 JSON，等下一轮同步再试"}), 409
    merged, extra = mutate(db)
    if merged is None:
        return jsonify(extra)
    # Every whole-library writer must enforce the same final safety boundary,
    # including future mutators that do not call the curated merge helper.
    from rdpi_signature_service import entry_budget_error
    budget_error = entry_budget_error(merged.get("apps") or [])
    if budget_error:
        return jsonify({"ok": False, "errorCode": "entry_budget_exceeded", "error": budget_error}), 400
    text = json.dumps(merged, ensure_ascii=False, indent=2)
    command = RDPI_COMMANDS.enqueue(primary_router_name(), "write_db", {
        "dbText": text,
        "expectedFingerprint": to_int(snapshot.get("fingerprint"), 0),
    })
    notify_agent_commands_changed()
    completed = RDPI_COMMANDS.wait(command["id"], timeout_seconds=RDPI_WRITE_WAIT_SECONDS)
    result = dict(completed.result)
    if completed.state == "done" and result.get("ok"):
        _rdpi_remember_write(text, result, snapshot)
        return jsonify({"ok": True, "message": str(result.get("message") or "已写入路由器并触发热重载"), **extra})
    if completed.state in {"timeout", "delivered", "pending"}:
        return jsonify({"ok": False, "pending": True, "commandId": command["id"], "errorCode": "router_timeout",
                        "error": "路由器还在写特征库，稍后刷新看结果"}), 409
    return jsonify({"ok": False, "errorCode": str(result.get("errorCode") or "agent_failed"),
                    "error": completed.error or str(result.get("error") or "特征库写入失败")}), 409


@app.route("/api/router/rdpi/signatures", methods=["GET"])
def api_router_rdpi_signatures_get():
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    from rdpi_signature_service import summarize_rdpi_db
    snapshot = _rdpi_router_snapshot()
    if snapshot is None:
        return jsonify({"ok": False, "errorCode": "library_unavailable",
                        "error": "还没从路由器拿到特征库副本：中继在线的话等一轮同步，否则检查中继版本"}), 409
    summary = summarize_rdpi_db({"apps": snapshot.get("apps") or []})
    summary["source"] = "agent"
    summary["readAtEpoch"] = to_int(snapshot.get("readAtEpoch"), 0)
    return jsonify(summary)


@app.route("/api/router/rdpi/signatures", methods=["POST"])
def api_router_rdpi_signatures_post():
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    body = request.get_json(silent=True)
    if not body:
        return jsonify({"ok": False, "error": "missing or invalid JSON body"}), 400
    from rdpi_signature_service import merge_signature_into_db
    try:
        return _rdpi_apply(lambda db: merge_signature_into_db(db, body))
    except Exception as error:
        return jsonify({"ok": False, "error": str(error)}), 400


@app.route("/api/router/rdpi/signatures/<target>", methods=["DELETE"])
def api_router_rdpi_signatures_delete(target: str):
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    from rdpi_signature_service import remove_signature_from_db
    try:
        return _rdpi_apply(lambda db: remove_signature_from_db(db, target))
    except Exception as error:
        return jsonify({"ok": False, "error": str(error)}), 400


@app.route("/api/router/rdpi/signatures/bundle", methods=["POST"])
def api_router_rdpi_signatures_bundle():
    """把策划过的高频应用特征（微信视频号、抖音、快手、拼多多、京东、淘宝）并进官方条目。"""
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    from rdpi_signature_service import apply_curated_extensions
    try:
        return _rdpi_apply(apply_curated_extensions)
    except Exception as error:
        return jsonify({"ok": False, "error": str(error)}), 500


@app.route("/api/router/rdpi/signatures/haokan", methods=["POST"])
def api_router_rdpi_signatures_haokan():
    """Install one reviewed HaoKan rule within the BE72 engine's entry cap."""
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    from rdpi_signature_service import merge_haokan_with_one_empty_slot
    try:
        return _rdpi_apply(merge_haokan_with_one_empty_slot)
    except ValueError as error:
        return jsonify({"ok": False, "error": str(error)}), 400


@app.route("/api/router/child-guard/ip6-audit/sync", methods=["POST"])
def api_child_guard_ip6_audit_sync():
    """路由器上的 `child_guard_ip6_block` 由中继自己重建，Hub 不再连进路由器。

    显式传 `macs` 不再单独采纳：设备写操作先落 UCI，中继再从 UCI 取全集，比按调用方
    临时给的列表补更不容易漏。
    """
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    body = request.get_json(silent=True) or {}
    return _child_guard_execute(
        "ip6_audit_sync", {"router": body.get("router")},
        enrich=lambda result, router: {
            **result,
            "syncedMacs": result.get("activeMembers") or [],
            "message": f"IPv6 降级审计已生效，共同步 {result.get('count') or 0} 台受守护设备",
        })


@app.route("/api/router/child-guard/ip6-audit/status", methods=["GET"])
def api_child_guard_ip6_audit_status():
    """`child_guard_ip6_block` 的成员 —— 路由器本地问 ipset。"""
    if not check_read_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    return _child_guard_execute("ip6_audit_status", {"router": request.args.get("router")})





def _dashboard_number(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _dashboard_epoch(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _deep_merge_dict(current: Dict[str, Any], update: Dict[str, Any]) -> Dict[str, Any]:
    result = dict(current)
    for key, value in update.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge_dict(result[key], value)
        else:
            result[key] = value
    return result


def _operator_for_dashboard_ip(ip: str) -> str:
    addr = normalize_ip(ip)
    if not ip or not addr or not addr.is_global:
        return ""
    try:
        return clean_saved_value((lookup_geo(ip) or {}).get("operator"))
    except Exception as exc:
        LOGGER.warning("router operator lookup failed ip=%s error=%s", ip, exc)
        return ""


def _cached_hub_exit_ipv4() -> str:
    """Use the public IPv4 detected by Hub/NAS, never the router's private PPPoE address."""
    state = load_json(STATE_FILE, {})
    nas = state.get("nas") if isinstance(state.get("nas"), dict) else {}
    candidates = [
        nas.get("exitIpv4"),
        nas.get("exit_ipv4"),
        get_manual_nas_ip(False),
    ]
    for candidate in candidates:
        value = strip_ip_prefix(candidate)
        if is_public_ip_text(value, ipv6=False):
            return value
    return ""


def _store_dashboard_operator(public_ip: str, operator: str) -> None:
    if not public_ip:
        return
    with ROUTER_DASHBOARD_LOCK:
        details = ROUTER_DASHBOARD_CACHE.get("details")
        if not isinstance(details, dict):
            details = {}
        wan = details.get("wan")
        if not isinstance(wan, dict):
            wan = {}
        wan["operatorCheckedIp"] = public_ip
        wan["operatorCheckedEpoch"] = time.time()
        wan["publicIpv4"] = public_ip
        wan["operatorSource"] = "hub_exit_ipv4"
        if operator:
            wan["operator"] = operator
        else:
            wan.pop("operator", None)
        details["wan"] = wan
        ROUTER_DASHBOARD_CACHE["details"] = details


def _schedule_dashboard_operator_probe() -> None:
    """Probe Hub's IPv4 exit in background, at most once every five minutes."""
    global ROUTER_OPERATOR_PROBE_LAST_AT
    now = time.time()
    if now - ROUTER_OPERATOR_PROBE_LAST_AT < 300:
        return
    if not ROUTER_OPERATOR_PROBE_LOCK.acquire(blocking=False):
        return
    ROUTER_OPERATOR_PROBE_LAST_AT = now

    def worker() -> None:
        try:
            public_ip = _cached_hub_exit_ipv4() or clean_saved_value(get_exit_ip(False))
            if not is_public_ip_text(public_ip, ipv6=False):
                return
            operator = _operator_for_dashboard_ip(public_ip)
            _store_dashboard_operator(public_ip, operator)
            public = _router_dashboard_public()
            _persist_router_dashboard_if_due(force=True)
            MQTT_PUBLISHER.publish_dashboard(public)
        except Exception as exc:
            LOGGER.warning("router operator background probe failed: %s", exc)
        finally:
            ROUTER_OPERATOR_PROBE_LOCK.release()

    threading.Thread(target=worker, name="router-operator-probe", daemon=True).start()


def _router_dashboard_public() -> Dict[str, Any]:
    with ROUTER_DASHBOARD_LOCK:
        result = json.loads(json.dumps(ROUTER_DASHBOARD_CACHE, ensure_ascii=False)) if ROUTER_DASHBOARD_CACHE else {}
        refresh_nonce = ROUTER_DASHBOARD_REFRESH_NONCE
    now = time.time()
    telemetry_at = _dashboard_epoch(result.get("telemetryEpoch"))
    details_at = _dashboard_epoch(result.get("detailsEpoch"))
    last_seen = max(telemetry_at, details_at, _dashboard_epoch(result.get("receivedEpoch")))
    result.update({
        "ok": True,
        "online": bool(last_seen and now - last_seen <= 45),
        "telemetryStale": not telemetry_at or now - telemetry_at > 8,
        "detailsStale": not details_at or now - details_at > 120,
        "refreshNonce": refresh_nonce,
        "serverTime": now_str(),
    })
    return result


def _persist_router_dashboard_if_due(force: bool = False) -> None:
    global ROUTER_DASHBOARD_LAST_PERSIST_AT
    now = time.time()
    if not force and now - ROUTER_DASHBOARD_LAST_PERSIST_AT < 60:
        return
    with ROUTER_DASHBOARD_LOCK:
        # Only low-frequency details are durable. CPU, temperatures, traffic,
        # online counts and received timestamps are rebuilt by LabRelay after restart.
        payload = {
            "router": ROUTER_DASHBOARD_CACHE.get("router", ""),
            "details": ROUTER_DASHBOARD_CACHE.get("details", {}),
            "detailsAt": ROUTER_DASHBOARD_CACHE.get("detailsAt", ""),
            "detailsEpoch": ROUTER_DASHBOARD_CACHE.get("detailsEpoch", 0),
        }
    try:
        encoded = json.dumps(payload, ensure_ascii=False, indent=2)
        if ROUTER_DASHBOARD_FILE.exists() and ROUTER_DASHBOARD_FILE.read_text(encoding="utf-8") == encoded:
            ROUTER_DASHBOARD_LAST_PERSIST_AT = now
            return
        tmp = ROUTER_DASHBOARD_FILE.with_suffix(".tmp")
        tmp.write_text(encoded, encoding="utf-8")
        tmp.replace(ROUTER_DASHBOARD_FILE)
        ROUTER_DASHBOARD_LAST_PERSIST_AT = now
    except Exception as exc:
        LOGGER.warning("router dashboard cache persist failed: %s", exc)


@app.route("/api/router/dashboard/push", methods=["POST"])
def api_router_dashboard_push():
    if not check_hook_token():
        return jsonify({"ok": False, "error": "bad agent token"}), 401
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        return jsonify({"ok": False, "error": "invalid payload"}), 400
    ddns_store = globals().get("LAB_DDNS")
    if ddns_store is not None:
        ddns_store.accept_address(payload.get("ddnsAddress"))
    now_epoch = time.time()
    router_name = clean_saved_value(payload.get("router")) or primary_router_name() or "router"
    hub_exit_ipv4 = _cached_hub_exit_ipv4()
    operator_checked_ip = ""
    operator_checked_epoch = 0.0
    cached_operator = ""
    with ROUTER_DASHBOARD_LOCK:
        cached_details = ROUTER_DASHBOARD_CACHE.get("details") if isinstance(ROUTER_DASHBOARD_CACHE.get("details"), dict) else {}
        cached_wan = cached_details.get("wan") if isinstance(cached_details.get("wan"), dict) else {}
        operator_checked_ip = clean_saved_value(cached_wan.get("operatorCheckedIp"))
        operator_checked_epoch = _dashboard_epoch(cached_wan.get("operatorCheckedEpoch"))
        cached_operator = clean_saved_value(cached_wan.get("operator"))
    resolved_operator = cached_operator
    if hub_exit_ipv4:
        needs_operator_lookup = (
            operator_checked_ip != hub_exit_ipv4
            or not cached_operator
            or time.time() - operator_checked_epoch > 21600
        )
        if needs_operator_lookup:
            resolved_operator = _operator_for_dashboard_ip(hub_exit_ipv4)
    else:
        _schedule_dashboard_operator_probe()
    agent_telemetry: Optional[Dict[str, Any]] = None
    agent_telemetry_epoch_ms = 0
    with ROUTER_DASHBOARD_LOCK:
        ROUTER_DASHBOARD_CACHE["router"] = router_name
        ROUTER_DASHBOARD_CACHE["receivedAt"] = now_str()
        ROUTER_DASHBOARD_CACHE["receivedEpoch"] = now_epoch
        telemetry = payload.get("telemetry")
        if isinstance(telemetry, dict):
            ROUTER_DASHBOARD_CACHE["telemetry"] = telemetry
            ROUTER_DASHBOARD_CACHE["telemetryAt"] = now_str()
            ROUTER_DASHBOARD_CACHE["telemetryEpoch"] = _dashboard_epoch(payload.get("telemetryEpoch")) or now_epoch
            agent_telemetry = telemetry
            agent_telemetry_epoch_ms = int(ROUTER_DASHBOARD_CACHE["telemetryEpoch"] * 1000)
        details = payload.get("details")
        if isinstance(details, dict):
            existing_details = ROUTER_DASHBOARD_CACHE.get("details") if isinstance(ROUTER_DASHBOARD_CACHE.get("details"), dict) else {}
            ROUTER_DASHBOARD_CACHE["details"] = _deep_merge_dict(existing_details, details)
            merged_details = ROUTER_DASHBOARD_CACHE.get("details") if isinstance(ROUTER_DASHBOARD_CACHE.get("details"), dict) else {}
            merged_wan = merged_details.get("wan") if isinstance(merged_details.get("wan"), dict) else {}
            if hub_exit_ipv4:
                merged_wan["operatorCheckedIp"] = hub_exit_ipv4
                merged_wan["operatorCheckedEpoch"] = time.time()
                merged_wan["publicIpv4"] = hub_exit_ipv4
                merged_wan["operatorSource"] = "hub_exit_ipv4"
            if hub_exit_ipv4:
                if resolved_operator:
                    merged_wan["operator"] = resolved_operator
                else:
                    merged_wan.pop("operator", None)
            if merged_wan:
                merged_details["wan"] = merged_wan
                ROUTER_DASHBOARD_CACHE["details"] = merged_details
            ROUTER_DASHBOARD_CACHE["detailsAt"] = now_str()
            ROUTER_DASHBOARD_CACHE["detailsEpoch"] = _dashboard_epoch(payload.get("detailsEpoch")) or now_epoch
        wireguard = payload.get("wireguard")
        if isinstance(wireguard, dict):
            # Phase 1 read-only status; old Hubs simply ignore the field and old
            # Apps keep working because it is additive.
            ROUTER_DASHBOARD_CACHE["wireguard"] = wireguard
        completed = int(_dashboard_number(payload.get("refreshNonce"), 0))
        if completed > int(_dashboard_number(ROUTER_DASHBOARD_CACHE.get("refreshCompletedNonce"), 0)):
            ROUTER_DASHBOARD_CACHE["refreshCompletedNonce"] = completed
            ROUTER_DASHBOARD_CACHE["refreshCompletedAt"] = now_str()
        public = _router_dashboard_public()
        refresh_nonce = ROUTER_DASHBOARD_REFRESH_NONCE
    with ROUTER_CREDENTIALS_LOCK:
        credentials_refresh_nonce = ROUTER_CREDENTIALS_REFRESH_NONCE
    _persist_router_dashboard_if_due()
    MQTT_PUBLISHER.publish_dashboard(public)
    if agent_telemetry is not None:
        # EG 线（BE50 那类）的 eWeb WS 采样接口和 BE72 不是一套，hub 连不上去，
        # App 就永远停在「等待首帧」。agent 的 dashboard 推送是它唯一的实时源。
        # 引擎自己会在 eWeb 采样还新鲜时让路，所以这里无条件调用即可。
        engine = globals().get("ROUTER_REALTIME")
        if engine is not None and hasattr(engine, "accept_agent_telemetry"):
            try:
                engine.accept_agent_telemetry(agent_telemetry, agent_telemetry_epoch_ms)
            except Exception as exc:
                LOGGER.warning("agent telemetry realtime feed failed: %s", exc)
    return jsonify({
        "ok": True,
        "time": now_str(),
        "refreshNonce": refresh_nonce,
        "credentialsRefreshNonce": credentials_refresh_nonce,
    })


def api_router_dashboard():
    if not check_read_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    return jsonify(_router_dashboard_public())


def api_router_dashboard_refresh():
    global ROUTER_DASHBOARD_REFRESH_NONCE
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    with ROUTER_DASHBOARD_LOCK:
        ROUTER_DASHBOARD_REFRESH_NONCE += 1
        ROUTER_DASHBOARD_CACHE["refreshNonce"] = ROUTER_DASHBOARD_REFRESH_NONCE
        ROUTER_DASHBOARD_CACHE["refreshRequestedAt"] = now_str()
        nonce = ROUTER_DASHBOARD_REFRESH_NONCE
    return jsonify({"ok": True, "refreshNonce": nonce, "message": "refresh queued", "time": now_str()})


@app.route("/api/router/dashboard/credentials/refresh", methods=["POST"])
def api_router_credentials_refresh():
    global ROUTER_CREDENTIALS_REFRESH_NONCE
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    with ROUTER_CREDENTIALS_LOCK:
        ROUTER_CREDENTIALS_REFRESH_NONCE += 1
        nonce = ROUTER_CREDENTIALS_REFRESH_NONCE
    return jsonify({"ok": True, "refreshNonce": nonce, "message": "credentials refresh queued", "time": now_str()})


@app.route("/api/router/dashboard/credentials/push", methods=["POST"])
def api_router_credentials_push():
    if not check_hook_token():
        return jsonify({"ok": False, "error": "bad agent token"}), 401
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        return jsonify({"ok": False, "error": "invalid payload"}), 400
    completed = int(_dashboard_number(payload.get("refreshNonce"), 0))
    safe = {
        "router": clean_saved_value(payload.get("router")) or primary_router_name() or "router",
        "lanMac": clean_saved_value(payload.get("lanMac")),
        "username": clean_saved_value(payload.get("username")),
        "password": clean_saved_value(payload.get("password")),
        "refreshCompletedNonce": completed,
        "receivedAt": now_str(),
        "receivedEpoch": time.time(),
    }
    with ROUTER_CREDENTIALS_LOCK:
        ROUTER_CREDENTIALS_CACHE.clear()
        ROUTER_CREDENTIALS_CACHE.update(safe)
    # Deliberately no save_json(), backup or MQTT publish here.
    return jsonify({"ok": True, "time": now_str(), "refreshNonce": ROUTER_CREDENTIALS_REFRESH_NONCE})


@app.route("/api/router/dashboard/credentials", methods=["GET"])
def api_router_credentials():
    if not check_read_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    with ROUTER_CREDENTIALS_LOCK:
        result = dict(ROUTER_CREDENTIALS_CACHE)
        requested = ROUTER_CREDENTIALS_REFRESH_NONCE
    received = _dashboard_epoch(result.get("receivedEpoch"))
    stale = not received or time.time() - received > ROUTER_CREDENTIALS_TTL_SEC
    if stale:
        result = {
            "router": result.get("router", ""),
            "lanMac": "",
            "username": "",
            "password": "",
            "refreshCompletedNonce": int(_dashboard_number(result.get("refreshCompletedNonce"), 0)),
        }
    result.update({"ok": True, "stale": stale, "refreshNonce": requested, "serverTime": now_str()})
    return jsonify(result)


@app.route("/.well-known/labprobe", methods=["GET"])
def labprobe_discovery():
    return jsonify({
        "ok": True,
        "name": hub_name(),
        "version": APP_VERSION,
        "advertiseUrl": advertise_url(),
        # The relay discovers the Hub by probing an address it already knows, so it
        # cannot learn its own channel from advertiseUrl alone (that defaults to
        # loopback). basePath lets it compose /r/<routerId> itself; it is empty for a
        # single-router Hub, which is why this changes nothing today.
        "routerId": workspace_router_id(),
        "basePath": "/r/%s" % gateway_router_id() if gateway_router_id() else "",
        "capabilities": ["snapshot", "revision", "incremental", "token_auth", "sqlite", "mqtt_revision", "router_dashboard", "router_credentials_ephemeral"],
        "mqtt": mqtt_client_config(include_secret=False),
    })


@app.route("/api/mqtt/config", methods=["GET"])
def api_mqtt_config():
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    return jsonify({"ok": True, "mqtt": mqtt_client_config(), "time": now_str()})


@app.route("/api/sync/revision", methods=["GET"])
def api_sync_revision():
    if not check_read_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    return jsonify({"ok": True, **STORE.revision_info(), "time": now_str()})


@app.route("/api/sync/snapshot", methods=["GET"])
def api_sync_snapshot():
    if not check_read_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    return jsonify(build_sync_snapshot())


@app.route("/api/sync/changes", methods=["GET"])
def api_sync_changes():
    if not check_read_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    try:
        since = int(request.args.get("since", request.args.get("revision", "0")))
        limit = int(request.args.get("limit", "500"))
    except ValueError:
        return jsonify({"ok": False, "error": "invalid revision or limit"}), 400
    result = STORE.changes_since(since, limit)
    canonical_status = None
    for change in result.get("changes", []):
        if change.get("entity") == "status" and change.get("operation") != "delete":
            if canonical_status is None:
                canonical_status = status_document()
            change["payload"] = canonical_status
    return jsonify({"ok": True, **result, "time": now_str()})


@app.route("/api/hub/reachability", methods=["GET"])
def api_hub_reachability():
    """App 每次连上 Hub 后拉一次：家里该用哪个地址连回来。值变了才落盘。"""
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    try:
        return jsonify(hub_reachability())
    except Exception as error:
        return jsonify({"ok": False, "error": str(error)}), 500


@app.route("/health", methods=["GET"])
def health():
    try:
        database = STORE.status()
        config_check = configuration_report()
        ok = bool(database.get("ok")) and bool(config_check.get("ok"))
        database.pop("path", None)
        return jsonify({
            "ok": ok,
            "name": hub_name(),
            "version": APP_VERSION,
            "architecture": platform.machine(),
            "database": database,
            "configuration": config_check,
            "mqtt": MQTT_PUBLISHER.status(),
            "time": now_str(),
        }), (200 if ok else 503)
    except Exception as exc:
        LOGGER.error("health check failed: %s", exc)
        return jsonify({"ok": False, "error": "health_check_failed", "time": now_str()}), 503


@app.route("/hook/lucky", methods=["POST", "GET"])
def hook_lucky():
    """Lucky Webhook：兼容简单钉钉文本格式。

    推荐 Lucky 请求体：
    {
      "msgtype": "text",
      "text": {"content": "Lucky：#{ipAddr}"}
    }

    其中 #{ipAddr} 已经是 Lucky 输出的公网地址+端口，Hub 不拆分，原样保存；content 冒号前缀作为 APP 显示名，例如 OpenVPN：#{ipAddr}。
    """
    if not check_hook_token():
        return jsonify({"ok": False, "error": "bad hook token"}), 401

    if request.is_json:
        payload = request.get_json(silent=True) or {}
    else:
        payload = dict(request.form) or dict(request.args)

    def clean_addr(v: Any) -> str:
        text = str(v or "").strip()
        if not text:
            return ""
        bad = ["null", "none", "-", "#{", "{STUN_", "token=", "Bearer "]
        low = text.lower()
        if any(b.lower() in low for b in bad):
            return ""
        return text

    def parse_lucky_content(text: str) -> Tuple[str, str]:
        raw = str(text or "").strip().replace("\r", " ").replace("\n", " ")
        if not raw:
            return "Lucky", ""
        # 兼容：Lucky：公网地址:端口 / Lucky:公网地址:端口
        m = re.search(r"^\s*([^:：]{1,32})\s*[:：]\s*(.+?)\s*$", raw)
        if m:
            return (m.group(1).strip() or "Lucky"), clean_addr(m.group(2))
        # 没有前缀时也接受整段，方便手动测试。
        return "Lucky", clean_addr(raw)

    # 兼容钉钉文本格式：{"msgtype":"text","text":{"content":"Lucky：#{ipAddr}"}}
    text_obj = payload.get("text") if isinstance(payload, dict) else None
    text_content = ""
    if isinstance(text_obj, dict):
        text_content = str(text_obj.get("content") or "")
    elif isinstance(payload.get("content"), str):
        text_content = str(payload.get("content") or "")

    parsed_name, parsed_addr = parse_lucky_content(text_content)

    event_type = str(payload.get("type") or "lucky_webhook")
    name = str(payload.get("name") or parsed_name or "Lucky")
    address = clean_addr(
        payload.get("address")
        or payload.get("ipAddr")
        or payload.get("newValue")
        or payload.get("value")
        or parsed_addr
    )

    # 只收到 URL token 的空 webhook 属于测试粘贴错误，不记录事件。
    if not address:
        safe_payload = {k: v for k, v in payload.items() if str(k).lower() not in ["token", "password", "secret"]}
        return jsonify({
            "ok": True,
            "ignored": True,
            "reason": "empty or invalid lucky address",
            "received": safe_payload,
            "time": now_str(),
        })

    state = load_json(STATE_FILE, {})
    state["updatedAt"] = now_str()

    # 简单稳定：#{ipAddr} 已经是完整公网地址+端口，不拆 ip / port，按 content 前缀作为服务名保存。
    service = str(payload.get("service") or name or "Lucky").strip() or "Lucky"
    item, old = upsert_vpn_address(service, address, "Lucky Webhook")
    service_key = vpn_service_key(service)

    state.setdefault("vpn", {})
    state["vpn"][service_key] = item
    # /api/status 直接返回动态列表，APP 首页不再只认 WireGuard。
    state["vpnStunAddresses"] = vpn_addresses_list(state)

    # 只有真正的 Lucky/STUN 推送才写入 luckyStun / stun 兼容字段。
    if service_key in ["lucky", "lucky_stun", "stun"] or "lucky" in service_key or "stun" in service_key:
        state["luckyStun"] = item
        state["stun"] = {"name": service, "publicAddress": address, "address": address, "source": "Lucky Webhook", "updatedAt": now_str()}

    if address != old:
        add_event({
            "type": "stun_changed",
            "title": f"{service} STUN 地址变化",
            "name": service,
            "oldValue": old,
            "newValue": address,
            "source": "lucky",
            "content": text_content,
        })

    save_json(STATE_FILE, state)
    return jsonify({
        "ok": True,
        "message": "lucky address saved",
        "name": service,
        "address": address,
        "time": now_str(),
    })

@app.route("/hook/ruijie/devices", methods=["POST"])
def hook_ruijie_devices():
    if not check_hook_token():
        return jsonify({"ok": False, "error": "bad hook token"}), 401
    raw = request.get_data(as_text=True)
    try:
        payload = json.loads(raw)
        online, total = parse_ruijie_devices(payload)
        online = update_daily_online_durations(online)
        merge_ipv6_neighbors_to_archive(parse_ipv6_neighbors(payload))
        archive = load_device_archive()
        online = [hydrate_device_with_archive(dev, archive) for dev in online]
        online = attach_hub_local_ipv6_to_nas_devices(online)
        for dev in online:
            archive_device_snapshot(dev)
    except Exception as e:
        return jsonify({"ok": False, "error": f"parse failed: {e}"}), 400

    watched = build_watched_devices(online)
    devices_state = {
        "source": "ruijie_push",
        "updatedAt": now_str(),
        "onlineDeviceCount": len(online),
        "total": total,
        "online": online,
        "watched": watched,
    }
    save_json(DEVICES_FILE, devices_state)

    state = load_json(STATE_FILE, {})
    state.setdefault("router", {})
    state["router"].update({
        "name": primary_router_name(),
        "mode": "push",
        "onlineDeviceCount": len(online),
        "total": total,
        "devicesUpdatedAt": now_str(),
    })
    state["devices"] = watched
    state["updatedAt"] = now_str()
    save_json(STATE_FILE, state)

    return jsonify({"ok": True, "message": "ruijie devices saved", "onlineDeviceCount": len(online), "watchedCount": len(watched), "time": now_str()})



@app.route("/hook/ruijie/device_event", methods=["POST"])
def hook_ruijie_device_event():
    if not check_hook_token():
        return jsonify({"ok": False, "error": "bad hook token"}), 401
    payload = request.get_json(silent=True) or {}
    if not payload:
        return jsonify({"ok": False, "error": "empty json"}), 400
    typ = str(payload.get("type") or "").strip()
    if typ not in ["device_online", "device_offline"]:
        return jsonify({"ok": False, "error": "type must be device_online/device_offline"}), 400

    event_time = str(payload.get("time") or now_str())
    snap = device_snapshot_from_payload(payload)
    name = snap.get("name") or payload.get("name") or snap.get("mac") or "未知设备"
    online = typ == "device_online"

    # 事件由锐捷 Agent 主动上报，字段优先级高于 Hub 的快照推断。
    event = {
        "type": typ,
        "source": "ruijie_agent",
        "title": f"{name} {'上线' if online else '离线'}",
        "name": name,
        "mac": snap.get("mac"),
        "time": event_time,
        "createdAt": event_time,
        "ip": snap.get("ip") if online else (snap.get("lastIp") or snap.get("ip")),
        "lastIp": snap.get("lastIp") or snap.get("ip"),
        "rssi": snap.get("rssi"),
        "band": snap.get("band"),
        "rxrate": snap.get("rxrate"),
        "ssid": snap.get("ssid"),
        "connectType": snap.get("connectType"),
        "onlineSince": snap.get("onlineSince"),
        "offlineAt": snap.get("offlineAt") or (event_time if not online else ""),
        "onlineDurationText": snap.get("onlineDurationText"),
        "oldValue": "offline" if online else "online",
        "newValue": "online" if online else "offline",
        "device": snap,
    }
    if not online and not event.get("onlineDurationText"):
        event["onlineDurationText"] = duration_between(event.get("onlineSince"), event.get("offlineAt"))

    # 简单去重：同一 MAC 同类型 10 秒内不重复保存。
    events = load_json(EVENTS_FILE, [])
    if events:
        last = events[-1]
        if norm_mac(last.get("mac")) == norm_mac(event.get("mac")) and last.get("type") == event.get("type"):
            lt = parse_time_safe(last.get("createdAt") or last.get("time"))
            nt = parse_time_safe(event_time)
            if lt and nt and abs((nt - lt).total_seconds()) <= 10:
                upsert_watched_device_from_event(snap, online, event_time)
                return jsonify({"ok": True, "dedup": True, "message": "duplicate device event ignored", "time": now_str()})

    saved = add_event(event)
    upsert_watched_device_from_event(snap, online, event_time)
    return jsonify({"ok": True, "message": "device event saved", "event": saved, "time": now_str()})


@app.route("/hook/ruijie/router", methods=["POST", "GET"])
def hook_ruijie_router():
    if not check_hook_token():
        return jsonify({"ok": False, "error": "bad hook token"}), 401

    payload: Dict[str, Any] = {}
    raw = request.get_data(as_text=True) or ""
    if request.is_json:
        payload = request.get_json(silent=True) or {}
    elif request.args:
        payload = dict(request.args)

    wan_if = payload.get("wanIf") or payload.get("interface") or "pppoe-wan"
    wan_v6 = payload.get("routerWanIpv6") or payload.get("wanIpv6") or payload.get("ipv6")
    if not wan_v6:
        wan_v6 = extract_public_ipv6(raw or json.dumps(payload, ensure_ascii=False))

    state = load_json(STATE_FILE, {})
    state.setdefault("router", {})
    old = state["router"].get("wanIpv6")
    state["router"]["wanIf"] = wan_if
    state["router"]["routerLastCheckAt"] = now_str()

    if wan_v6 and is_public_ipv6(str(wan_v6)):
        state["router"].update({
            "name": primary_router_name(),
            "wanIpv6": wan_v6,
            "exitIpv6": wan_v6,
            "routerUpdatedAt": now_str(),
            "routerStatus": "ok",
        })
        state["updatedAt"] = now_str()
        save_json(STATE_FILE, state)
        if old and old != wan_v6:
            add_event({
                "type": "router_wan_ipv6_changed",
                "title": "路由 WAN IPv6 变化",
                "name": wan_if,
                "oldValue": old,
                "newValue": wan_v6,
            })
        return jsonify({"ok": True, "message": "router status saved", "wanIpv6": wan_v6, "wanIf": wan_if, "time": now_str()})

    # 空值或非公网地址不覆盖旧值，避免 APP 首页忽隐忽现。
    state["router"]["routerStatus"] = "check_failed"
    state["router"]["routerLastError"] = "no public IPv6 found" if not wan_v6 else f"not public IPv6: {wan_v6}"
    state["updatedAt"] = now_str()
    save_json(STATE_FILE, state)
    return jsonify({"ok": True, "message": "router check failed, keep previous value", "wanIpv6": old, "wanIf": wan_if, "time": now_str(), "status": "stale"})


def _refresh_status_cache_worker(force: bool = False) -> None:
    global REFRESH_RUNNING
    with REFRESH_LOCK:
        if REFRESH_RUNNING:
            return
        REFRESH_RUNNING = True
    try:
        state = load_json(STATE_FILE, {})
        # 慢任务放后台：公网出口 curl、DDNS 解析、事件修复，不阻塞 /api/status。
        state = refresh_ddns_and_exit(state)
        state = ensure_vpn_addresses_from_events(state)
        state.setdefault("hub", {})
        state["hub"].update({"backgroundRefreshedAt": now_str()})
        state["updatedAt"] = now_str()
        save_json(STATE_FILE, state)
    except Exception as e:
        LOGGER.error("background refresh failed: %s", e)
    finally:
        with REFRESH_LOCK:
            REFRESH_RUNNING = False


def trigger_status_refresh_if_needed(state: Dict[str, Any], force: bool = False) -> None:
    hub = state.get("hub") if isinstance(state.get("hub"), dict) else {}
    nas = state.get("nas") if isinstance(state.get("nas"), dict) else {}
    last = time_to_epoch(hub.get("backgroundRefreshedAt") or state.get("updatedAt"))
    missing_nas_exit = not clean_saved_value(nas.get("exitIpv4")) or not clean_saved_value(nas.get("exitIpv6"))
    stale = force or missing_nas_exit or not last or (time.time() - last > STATUS_REFRESH_TTL_SEC)
    if stale:
        threading.Thread(target=_refresh_status_cache_worker, kwargs={"force": force or missing_nas_exit}, daemon=True).start()



# ---------------------------------------------------------------------------
# LabRelay / Port Mapping (Hub v0.8.3)
# APP manages structured rules; router agent polls commands with HOOK_TOKEN.
# No endpoint accepts arbitrary shell commands and Hub never edits firewall.
# ---------------------------------------------------------------------------

def _portmap_router_name() -> str:
    return (
        clean_saved_value(os.environ.get("PRIMARY_ROUTER_NAME"))
        or clean_saved_value(os.environ.get("PORTMAP_ROUTER_NAME"))
        or clean_saved_value(cfg_get("router.portmap_id", ""))
        or clean_saved_value(cfg_get("router.agent_name", ""))
        or clean_saved_value(cfg_get("router.name", ""))
        or resolve_agent_router("")
        or "router"
    )


def _canonical_portmap_router(value: Any = "") -> str:
    """Return the shared canonical identity for PortMap command/state traffic.

    Legacy agents use the literal ``router`` while Hub stores the configured
    primary name (for example ``BE72``).  Only those two aliases collapse; a
    genuinely different router name remains distinct.
    """
    canonical = clean_saved_value(primary_router_name()) or _portmap_router_name()
    candidate = clean_saved_value(value) or canonical or "router"
    if candidate.casefold() == "router" or (
        canonical and (
            candidate.casefold() == canonical.casefold()
            or _normalize_router_alias(candidate) == _normalize_router_alias(canonical)
        )
    ):
        return canonical or "router"
    return candidate


def _portmap_rule_id(value: Any = None) -> str:
    raw = re.sub(r"[^a-zA-Z0-9_-]+", "-", str(value or "").strip()).strip("-").lower()
    return raw[:48] or f"pm-{int(time.time())}-{secrets.token_hex(3)}"


def _normalize_ipv6_suffix(value: Any) -> str:
    text = clean_saved_value(value).lower().strip("[]")
    if not text:
        return ""
    candidate = text if "::" in text else "::" + text.lstrip(":")
    addr = ipaddress.ip_address(candidate)
    if addr.version != 6:
        raise ValueError("IPv6 后缀无效")
    iid = int(addr) & ((1 << 64) - 1)
    if iid == 0:
        raise ValueError("IPv6 后缀不能全部为 0")
    return str(ipaddress.IPv6Address(iid))


def _portmap_epoch(value: Any) -> Optional[int]:
    if value in [None, "", 0, "0"]:
        return None
    try:
        n = int(float(str(value)))
        if n > 10_000_000_000:
            n //= 1000
        return n if n > 0 else None
    except Exception:
        return None


def _portmap_time_epoch(value: Any) -> Optional[int]:
    raw = clean_saved_value(value)
    if not raw:
        return None
    try:
        local = datetime.strptime(raw, "%Y-%m-%d %H:%M:%S").replace(
            tzinfo=ZoneInfo("Asia/Shanghai")
        )
        return int(local.timestamp())
    except Exception:
        return None


def _portmap_lease_seconds(src: Dict[str, Any], old: Dict[str, Any], expires_at: Optional[int]) -> int:
    """Return the repeatable duration for a timed rule.

    leaseSeconds is persisted independently from expiresAt so an expired rule can
    be started again with its previous duration. Legacy v0.8.2 rules are migrated
    by deriving the original duration from createdAt/updatedAt when possible.
    """
    raw = src.get("leaseSeconds", old.get("leaseSeconds"))
    lease = max(0, min(7 * 86400, to_int(raw, 0)))
    if lease > 0 or expires_at is None:
        return lease

    base = _portmap_time_epoch(old.get("createdAt") or src.get("createdAt"))
    if base and expires_at > base:
        return max(60, min(7 * 86400, expires_at - base))

    updated = _portmap_time_epoch(old.get("updatedAt") or src.get("updatedAt"))
    if updated and expires_at > updated:
        return max(60, min(7 * 86400, expires_at - updated))
    return 0


def _clean_portmap_rule(payload: Dict[str, Any], existing: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    old = existing or {}
    src = {**old, **(payload or {})}
    rule_id = _portmap_rule_id(src.get("id") or old.get("id"))
    mode = clean_saved_value(src.get("mode") or "6to4").lower()
    if mode not in ["6to4", "6to6"]:
        raise ValueError("映射类型只能是 6to4 或 6to6")
    listen_port = to_int(src.get("listenPort"), 0)
    target_port = to_int(src.get("targetPort"), 0)
    if not 20000 <= listen_port <= 20020:
        raise ValueError("监听端口必须在 20000-20020")
    if not 1 <= target_port <= 65535:
        raise ValueError("目标端口无效")
    name = clean_saved_value(src.get("name"))[:64]
    if not name:
        raise ValueError("规则名称不能为空")
    service_type = clean_saved_value(src.get("serviceType"))[:24]
    transport_protocol = clean_saved_value(src.get("transportProtocol") or "TCP").upper()
    if transport_protocol not in ["TCP", "UDP"]:
        raise ValueError("传输协议只能是 TCP 或 UDP")

    target_type = clean_saved_value(src.get("targetType")).lower()
    if not target_type:
        legacy_target = clean_saved_value(src.get("targetIpv4") or src.get("targetIpv6")).strip("[]")
        try:
            target_type = "router_self" if legacy_target and ipaddress.ip_address(legacy_target).is_loopback else "manual"
        except ValueError:
            target_type = "manual"
    if target_type not in ["router_self", "device", "manual"]:
        raise ValueError("目标类型只能是路由器本机、内网设备或手动目标")
    target_mode = clean_saved_value(src.get("targetMode")).lower()
    target_ipv4 = clean_saved_value(src.get("targetIpv4"))
    target_ipv6 = clean_saved_value(src.get("targetIpv6")).strip("[]")
    target_ipv6_snapshot = clean_saved_value(src.get("targetIpv6Snapshot")).strip("[]")
    target_suffix = clean_saved_value(src.get("targetIpv6Suffix")).lower()
    target_mac = norm_mac(src.get("targetMac"))
    if target_mac and not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", target_mac):
        raise ValueError("目标 MAC 格式无效")
    if mode == "6to4":
        target_mode = "ipv4"
        if target_type == "router_self":
            target_ipv4 = "127.0.0.1"
        ip = ipaddress.ip_address(target_ipv4)
        if ip.version != 4 or not (ip.is_private or ip.is_loopback or ip.is_link_local):
            raise ValueError("6to4 目标必须是内网 IPv4")
        target_ipv6 = ""
        target_ipv6_snapshot = ""
        target_suffix = ""
    else:
        if target_type == "router_self":
            target_mode = "ipv6_full"
            target_ipv6 = "::1"
            target_ipv6_snapshot = "::1"
            target_suffix = ""
            target_mac = ""
        if target_mode not in ["ipv6_full", "ipv6_suffix"]:
            target_mode = "ipv6_suffix"
        target_ipv4 = ""
        if target_mode == "ipv6_full":
            ip = ipaddress.ip_address(target_ipv6)
            if ip.version != 6 or ip.is_link_local or ip.is_multicast or (ip.is_loopback and target_type != "router_self") or ip.is_unspecified:
                raise ValueError("目标 IPv6 无效")
            target_ipv6 = str(ip)
            target_ipv6_snapshot = target_ipv6
            target_suffix = ""
        else:
            target_suffix = _normalize_ipv6_suffix(target_suffix)
            target_ipv6 = ""
            if not target_suffix:
                raise ValueError("请输入目标 IPv6 后缀")
            if target_ipv6_snapshot:
                snapshot = ipaddress.ip_address(target_ipv6_snapshot)
                if snapshot.version != 6 or snapshot.is_link_local or snapshot.is_multicast or snapshot.is_loopback or snapshot.is_unspecified:
                    raise ValueError("目标 IPv6 快照无效")
                target_ipv6_snapshot = str(snapshot)

    max_connections = max(1, min(256, to_int(src.get("maxConnections"), 32) or 32))
    idle_timeout = max(30, min(3600, to_int(src.get("idleTimeoutSec"), 300) or 300))
    raw_expires_at = src.get("expiresAt")
    expires_at = _portmap_epoch(raw_expires_at)
    if raw_expires_at not in [None, "", 0, "0"] and expires_at is None:
        raise ValueError("expiresAt 必须是 Unix Epoch 秒、毫秒或 null")
    lease_seconds = _portmap_lease_seconds(src, old, expires_at)
    if expires_at is None:
        lease_seconds = 0
    now = now_str()
    return {
        "id": rule_id,
        "name": name,
        "enabled": bool(src.get("enabled", False)),
        "mode": mode,
        "listenPort": listen_port,
        "targetType": target_type,
        "targetMode": target_mode,
        "targetIpv4": target_ipv4,
        "targetIpv6": target_ipv6,
        "targetIpv6Snapshot": target_ipv6_snapshot,
        "targetIpv6Suffix": target_suffix,
        "targetMac": target_mac,
        "targetPort": target_port,
        "serviceType": service_type,
        "transportProtocol": transport_protocol,
        "preferCurrentPrefix": bool(src.get("preferCurrentPrefix", True)),
        "expiresAt": expires_at,
        "leaseSeconds": lease_seconds,
        "maxConnections": max_connections,
        "idleTimeoutSec": idle_timeout,
        "createdAt": old.get("createdAt") or now,
        "updatedAt": now,
    }


def _portmap_firewall_service():
    service = globals().get("PORTMAP_FIREWALL_SERVICE")
    return service if service is not None else None


def _portmap_firewall_status(rule: Dict[str, Any]) -> Dict[str, Any]:
    if not bool(rule.get("enabled")):
        return {"state": "not_required", "message": "", "owner": "labprobe-portmap"}
    service = _portmap_firewall_service()
    if service is None:
        return {"state": "unavailable", "message": "端口映射防火墙服务未加载", "owner": "labprobe-portmap"}
    return service.cached(clean_saved_value(rule.get("id")))


def _require_portmap_firewall(rule: Dict[str, Any]) -> Dict[str, Any]:
    service = _portmap_firewall_service()
    if service is None:
        # Compatibility for direct hub.py test/dev entrypoints. Production
        # hub_entry installs the ownership service before accepting requests.
        return {"state": "unavailable"}
    result = service.ensure(rule)
    if clean_saved_value(result.get("state")) != "ready":
        raise RuntimeError(clean_saved_value(result.get("message")) or "端口映射入站规则未就绪")
    return result


def _remove_portmap_firewall(rule_id: str) -> None:
    service = _portmap_firewall_service()
    if service is not None:
        service.remove(rule_id)


def _mutate_portmap(rule_id: str, operation):
    """Compensate PortMap desired/command/firewall state on mutation failure.

    This lock is local to explicit PortMap writes. Agent status, Router realtime,
    Devices realtime and WSS first-frame delivery never acquire it.
    """
    with PORTMAP_MUTATION_LOCK:
        desired_before = copy.deepcopy(load_json(PORTMAP_RULES_FILE, {"revision": 0, "rules": []}))
        commands_before = copy.deepcopy(load_json(PORTMAP_COMMANDS_FILE, {"commands": []}))
        service = _portmap_firewall_service()
        firewall_before = service.snapshot(rule_id) if service is not None else None
        try:
            return operation()
        except Exception as error:
            rollback_errors = []
            if service is not None and firewall_before is not None:
                try:
                    service.restore(rule_id, firewall_before)
                except Exception as rollback_error:
                    rollback_errors.append(f"防火墙：{rollback_error}")
            for label, path, value in (
                ("期望规则", PORTMAP_RULES_FILE, desired_before),
                ("命令队列", PORTMAP_COMMANDS_FILE, commands_before),
            ):
                try:
                    save_json(path, copy.deepcopy(value))
                except Exception as rollback_error:
                    rollback_errors.append(f"{label}：{rollback_error}")
            if rollback_errors:
                raise RuntimeError(f"{error}；端口映射回滚失败：{'；'.join(rollback_errors)}") from error
            raise


def _load_portmap_rules_document() -> tuple[Dict[str, Any], bool]:
    """Return the authoritative document and whether it was safely readable.

    A malformed or missing document must never be interpreted as an intentional
    empty desired set: status reconciliation would otherwise delete every rule
    currently running on the router.
    """
    missing = object()
    raw = load_json(PORTMAP_RULES_FILE, missing)
    if raw is missing:
        return {"version": 1, "revision": 0, "updatedAt": "", "rules": []}, False
    if isinstance(raw, dict) and isinstance(raw.get("rules"), list):
        document = dict(raw)
        document["rules"] = [x for x in raw["rules"] if isinstance(x, dict) and clean_saved_value(x.get("id"))]
        document["version"] = max(1, to_int(raw.get("version"), 1))
        document["revision"] = max(1, to_int(raw.get("revision"), 1))
        document["updatedAt"] = clean_saved_value(raw.get("updatedAt"))
        return document, True
    if isinstance(raw, list):
        return {
            "version": 1,
            "revision": 1,
            "updatedAt": "",
            "rules": [x for x in raw if isinstance(x, dict) and clean_saved_value(x.get("id"))],
        }, True
    return {"version": 1, "revision": 0, "updatedAt": "", "rules": []}, False


def _load_portmap_rules() -> List[Dict[str, Any]]:
    return _load_portmap_rules_document()[0]["rules"]


def _save_portmap_rules(rows: List[Dict[str, Any]]) -> None:
    rows = sorted(rows[-100:], key=lambda x: (to_int(x.get("listenPort"), 0), clean_saved_value(x.get("transportProtocol") or "TCP"), clean_saved_value(x.get("name"))))
    previous, _loaded = _load_portmap_rules_document()
    save_json(PORTMAP_RULES_FILE, {
        "version": 1,
        "revision": max(0, to_int(previous.get("revision"), 0)) + 1,
        "updatedAt": now_str(),
        "rules": rows,
    })


def _portmap_check_conflict(rows: List[Dict[str, Any]], rule: Dict[str, Any]) -> None:
    for item in rows:
        if (
            item.get("id") != rule.get("id")
            and to_int(item.get("listenPort"), 0) == to_int(rule.get("listenPort"), 0)
            and clean_saved_value(item.get("transportProtocol") or "TCP").upper() == clean_saved_value(rule.get("transportProtocol") or "TCP").upper()
        ):
            raise ValueError(f"{rule.get('transportProtocol')} 监听端口 {rule.get('listenPort')} 已被规则 {item.get('name')} 使用")


def _portmap_command_rule_id(action: str, payload: Dict[str, Any]) -> str:
    if action == "upsert" and isinstance(payload.get("rule"), dict):
        return clean_saved_value(payload.get("rule", {}).get("id"))
    return clean_saved_value(payload.get("id"))


def _reset_portmap_command_delivery(command: Dict[str, Any], payload: Dict[str, Any], now_epoch: int) -> None:
    command["payload"] = payload
    command["status"] = "pending"
    command["attempts"] = 0
    command["updatedAt"] = now_str()
    command["updatedEpoch"] = now_epoch
    for key in (
        "deliveredAt", "deliveredEpoch", "finishedAt", "finishedEpoch",
        "retryAt", "retryEpoch", "retryState", "timeout", "error",
        "lastError", "result",
    ):
        command.pop(key, None)


def _queue_portmap_command(
    action: str,
    payload: Dict[str, Any],
    router: Optional[str] = None,
    *,
    reactivate: bool = False,
) -> Dict[str, Any]:
    data = load_json(PORTMAP_COMMANDS_FILE, {"commands": []})
    commands = data.get("commands", []) if isinstance(data, dict) else []
    now_epoch = int(time.time())
    commands = [c for c in commands if isinstance(c, dict) and not (
        c.get("status") in ["done", "failed"] and now_epoch - to_int(c.get("finishedEpoch"), now_epoch) > 86400
    )][-500:]
    target_router = _canonical_portmap_router(router)
    rule_id = _portmap_command_rule_id(action, payload)
    for existing in reversed(commands):
        if _canonical_portmap_router(existing.get("router")) != target_router:
            continue
        if existing.get("action") == action and _portmap_command_rule_id(action, existing.get("payload") or {}) == rule_id:
            status = clean_saved_value(existing.get("status"))
            if status in {"pending", "delivered"}:
                if reactivate:
                    _reset_portmap_command_delivery(existing, payload, now_epoch)
                elif existing.get("payload") != payload:
                    existing["payload"] = payload
                    existing["updatedAt"] = now_str()
                    existing["updatedEpoch"] = now_epoch
                save_json(PORTMAP_COMMANDS_FILE, {"commands": commands})
                return existing
            if not reactivate and status in {"done", "failed"} and existing.get("payload") == payload:
                # Reconciliation must not turn a terminal delivery into an
                # endless sequence of fresh commands. A user action explicitly
                # opts into a new command lifecycle with a new id below.
                return existing
            break
    command = {
        "id": f"cmd-{int(time.time() * 1000)}-{secrets.token_hex(3)}",
        "router": target_router,
        "action": action,
        "payload": payload,
        "status": "pending",
        "attempts": 0,
        "createdAt": now_str(),
        "createdEpoch": now_epoch,
    }
    commands.append(command)
    save_json(PORTMAP_COMMANDS_FILE, {"commands": commands})
    return command


def _portmap_command_sync_states(router: str) -> Dict[str, str]:
    """Expose the newest command result for each desired rule to the APP."""
    data = load_json(PORTMAP_COMMANDS_FILE, {"commands": []})
    commands = data.get("commands", []) if isinstance(data, dict) else []
    states: Dict[str, str] = {}
    for command in reversed(commands if isinstance(commands, list) else []):
        if not isinstance(command, dict) or _canonical_portmap_router(command.get("router")) != _canonical_portmap_router(router):
            continue
        rule_id = _portmap_command_rule_id(clean_saved_value(command.get("action")), command.get("payload") or {})
        if not rule_id or rule_id in states:
            continue
        status = clean_saved_value(command.get("status"))
        if status in {"pending", "delivered"}:
            states[rule_id] = "syncing"
        elif status == "failed":
            states[rule_id] = "error"
        elif status == "done":
            states[rule_id] = "synced"
    return states


def _portmap_runtime_map(router_status: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    status = router_status.get("status") if isinstance(router_status.get("status"), dict) else router_status
    for row in status.get("rules", []) if isinstance(status, dict) else []:
        if not isinstance(row, dict):
            continue
        runtime = dict(row.get("runtime")) if isinstance(row.get("runtime"), dict) else {}
        for epoch_key in ("startedAt", "expiresAt", "lastResolvedAt"):
            normalized_epoch = _portmap_epoch(runtime.get(epoch_key))
            if normalized_epoch is not None:
                runtime[epoch_key] = normalized_epoch
        rule = row.get("rule") if isinstance(row.get("rule"), dict) else {}
        rid = clean_saved_value(runtime.get("id") or rule.get("id"))
        if rid:
            out[rid] = runtime
    return out


def _append_portmap_history(status_payload: Dict[str, Any]) -> None:
    history = load_json(PORTMAP_HISTORY_FILE, {})
    if not isinstance(history, dict):
        history = {}
    now_epoch = int(time.time())
    status = status_payload.get("status") if isinstance(status_payload.get("status"), dict) else status_payload
    changed = False
    for row in status.get("rules", []) if isinstance(status, dict) else []:
        if not isinstance(row, dict):
            continue
        runtime = row.get("runtime") if isinstance(row.get("runtime"), dict) else {}
        rid = clean_saved_value(runtime.get("id") or (row.get("rule") or {}).get("id"))
        if not rid:
            continue
        samples = history.get(rid, []) if isinstance(history.get(rid), list) else []
        if samples and now_epoch - to_int(samples[-1].get("time"), 0) < 60:
            continue
        samples.append({
            "time": now_epoch,
            "activeConnections": to_int(runtime.get("activeConnections"), 0),
            "activePeers": to_int(runtime.get("activePeers"), 0),
            "uploadBytes": to_int(runtime.get("totalUploadBytes"), 0),
            "downloadBytes": to_int(runtime.get("totalDownloadBytes"), 0),
            "uploadPackets": to_int(runtime.get("totalUploadPackets"), 0),
            "downloadPackets": to_int(runtime.get("totalDownloadPackets"), 0),
            "state": clean_saved_value(runtime.get("state")),
        })
        history[rid] = samples[-1440:]
        changed = True
    if changed:
        save_json(PORTMAP_HISTORY_FILE, history)


@app.route("/api/portmaps", methods=["GET", "POST"])
def api_portmaps():
    if request.method == "GET":
        if not check_read_token():
            return jsonify({"ok": False, "error": "未授权"}), 401
        document, rules_loaded = _load_portmap_rules_document()
        rules = document["rules"]
        router_status = load_json(PORTMAP_ROUTER_STATUS_FILE, {})
        runtime = _portmap_runtime_map(router_status)
        router = router_status.get("router", _portmap_router_name()) if isinstance(router_status, dict) else _portmap_router_name()
        sync_states = _portmap_command_sync_states(router)
        rows = []
        for rule in rules:
            firewall = _portmap_firewall_status(rule)
            rows.append({
                **rule,
                "runtime": runtime.get(rule.get("id"), {}),
                "syncState": sync_states.get(rule.get("id"), "synced"),
                "firewallState": firewall.get("state", ""),
                "firewallMessage": firewall.get("message", ""),
                "firewallOwner": firewall.get("owner", "labprobe-portmap"),
            })
        received_epoch = to_int(router_status.get("receivedEpoch"), 0) if isinstance(router_status, dict) else 0
        agent_online = bool(received_epoch and time.time() - received_epoch <= 35)
        return jsonify({
            "ok": True,
            "rules": rows,
            "rulesLoaded": rules_loaded,
            "rulesRevision": to_int(document.get("revision"), 0),
            "rulesUpdatedAt": document.get("updatedAt", ""),
            "revision": to_int(document.get("revision"), 0),
            "portRange": {"min": 20000, "max": 20020},
            "router": router,
            "agentOnline": agent_online,
            "agentLastSeenAt": router_status.get("receivedAt", "") if isinstance(router_status, dict) else "",
        })

    with PORTMAP_MUTATION_LOCK:
        return _api_portmaps_create()


def _api_portmaps_create():
    if not check_app_token():
        return jsonify({"ok": False, "error": "未授权"}), 401
    try:
        payload = request.get_json(silent=True) or {}
        rule = _clean_portmap_rule(payload)
        rows = _load_portmap_rules()
        _portmap_check_conflict(rows, rule)
        def create_operation():
            if rule["enabled"]:
                _require_portmap_firewall(rule)
            rows.append(rule)
            _save_portmap_rules(rows)
            _queue_portmap_command("upsert", {"rule": rule}, reactivate=True)

        _mutate_portmap(rule["id"], create_operation)
        state = load_json(STATE_FILE, {})
        nas_v6 = (
            clean_saved_value(state.get("nas", {}).get("exitIpv6"))
            or clean_saved_value(state.get("nas", {}).get("ipv6"))
            or clean_saved_value(state.get("router", {}).get("wanIpv6"))
            or clean_saved_value(state.get("router", {}).get("exitIpv6"))
        )
        endpoint_str = f"[{nas_v6}]:{rule['listenPort']}" if nas_v6 else f"IPv6:{rule['listenPort']}"
        add_event({"type": "portmap_created", "title": f"端口映射已创建：{rule['name']}", "name": rule["name"], "newValue": endpoint_str})
        return jsonify({"ok": True, "rule": rule}), 201
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 400


@app.route("/api/portmaps/<rule_id>", methods=["PUT", "DELETE"])
def api_portmap_item(rule_id: str):
    with PORTMAP_MUTATION_LOCK:
        return _api_portmap_item_locked(rule_id)


def _api_portmap_item_locked(rule_id: str):
    if not check_app_token():
        return jsonify({"ok": False, "error": "未授权"}), 401
    rows = _load_portmap_rules()
    old = next((x for x in rows if x.get("id") == rule_id), None)
    if not old:
        return jsonify({"ok": False, "error": "未找到端口映射规则"}), 404
    if request.method == "DELETE":
        def delete_operation():
            _remove_portmap_firewall(rule_id)
            _save_portmap_rules([x for x in rows if x.get("id") != rule_id])
            _queue_portmap_command("delete", {"id": rule_id}, reactivate=True)

        try:
            _mutate_portmap(rule_id, delete_operation)
        except Exception as error:
            return jsonify({"ok": False, "error": str(error)}), 409
        add_event({"type": "portmap_deleted", "title": f"端口映射已删除：{old.get('name')}", "name": old.get("name"), "oldValue": str(old.get("listenPort"))})
        return jsonify({"ok": True, "deleted": True, "id": rule_id})
    try:
        payload = request.get_json(silent=True) or {}
        payload["id"] = rule_id
        rule = _clean_portmap_rule(payload, old)
        _portmap_check_conflict(rows, rule)
        replacement = [rule if x.get("id") == rule_id else x for x in rows]

        def update_operation():
            if rule["enabled"]:
                _require_portmap_firewall(rule)
            else:
                _remove_portmap_firewall(rule_id)
            _save_portmap_rules(replacement)
            _queue_portmap_command("upsert", {"rule": rule}, reactivate=True)

        _mutate_portmap(rule_id, update_operation)
        return jsonify({"ok": True, "rule": rule})
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 400


@app.route("/api/portmaps/<rule_id>/<action>", methods=["POST"])
def api_portmap_action(rule_id: str, action: str):
    with PORTMAP_MUTATION_LOCK:
        return _api_portmap_action_locked(rule_id, action)


def _api_portmap_action_locked(rule_id: str, action: str):
    if not check_app_token():
        return jsonify({"ok": False, "error": "未授权"}), 401
    if action not in ["start", "stop"]:
        return jsonify({"ok": False, "error": "不支持的操作"}), 400
    rows = _load_portmap_rules()
    rule = next((x for x in rows if x.get("id") == rule_id), None)
    if not rule:
        return jsonify({"ok": False, "error": "未找到端口映射规则"}), 404
    rule = dict(rule)
    rule["enabled"] = action == "start"
    if action == "start":
        expires_at = _portmap_epoch(rule.get("expiresAt"))
        lease_seconds = max(0, to_int(rule.get("leaseSeconds"), 0))
        now_epoch = int(time.time())
        # A timed rule that has already expired starts a fresh lease using the
        # exact duration selected last time. A manually stopped rule that has
        # not expired keeps its remaining time.
        if expires_at is not None and expires_at <= now_epoch:
            if lease_seconds <= 0:
                return jsonify({"ok": False, "error": "旧规则缺少有效期时长，请编辑并重新选择有效期"}), 400
            rule["expiresAt"] = now_epoch + lease_seconds
    rule["updatedAt"] = now_str()
    replacement = [rule if x.get("id") == rule_id else x for x in rows]

    def action_operation():
        if action == "start":
            _require_portmap_firewall(rule)
        else:
            _remove_portmap_firewall(rule_id)
        _save_portmap_rules(replacement)
        _queue_portmap_command(
            "upsert" if action == "start" else "stop",
            {"rule": rule} if action == "start" else {"id": rule_id},
            reactivate=True,
        )

    try:
        _mutate_portmap(rule_id, action_operation)
    except Exception as error:
        return jsonify({"ok": False, "error": str(error)}), 409
    return jsonify({"ok": True, "rule": rule, "action": action})


@app.route("/api/portmaps/<rule_id>/history", methods=["GET"])
def api_portmap_history(rule_id: str):
    if not check_read_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    minutes = max(5, min(1440, to_int(request.args.get("minutes"), 60) or 60))
    cutoff = int(time.time()) - minutes * 60
    history = load_json(PORTMAP_HISTORY_FILE, {})
    samples = history.get(rule_id, []) if isinstance(history, dict) and isinstance(history.get(rule_id), list) else []
    return jsonify({"ok": True, "id": rule_id, "minutes": minutes, "samples": [x for x in samples if to_int(x.get("time"), 0) >= cutoff]})


@app.route("/api/router/portmaps/commands", methods=["GET"])
def api_router_portmap_commands():
    if not check_hook_token():
        return jsonify({"ok": False, "error": "bad hook token"}), 401
    router = _canonical_portmap_router(request.args.get("router"))
    limit = max(1, min(50, to_int(request.args.get("limit"), 20) or 20))
    data = load_json(PORTMAP_COMMANDS_FILE, {"commands": []})
    commands = data.get("commands", []) if isinstance(data, dict) else []
    now_epoch = int(time.time())
    selected = []
    changed = False
    for command in commands:
        if not isinstance(command, dict) or _canonical_portmap_router(command.get("router")) != router:
            continue
        attempts = to_int(command.get("attempts"), 0)
        delivery_age = now_epoch - to_int(command.get("deliveredEpoch"), 0)
        retry_due = command.get("status") == "delivered" and delivery_age >= 15 and attempts < 5
        if command.get("status") == "delivered" and delivery_age >= 15 and attempts >= 5:
            error = "delivery timeout after 5 attempts"
            command.update({
                "status": "failed",
                "finishedAt": now_str(),
                "finishedEpoch": now_epoch,
                "retryState": "exhausted",
                "timeout": True,
                "error": error,
                "result": {"ok": False, "errorCode": "delivery_timeout", "error": error},
            })
            changed = True
            continue
        if command.get("status") == "pending" or retry_due:
            command["status"] = "delivered"
            command["deliveredAt"] = now_str()
            command["deliveredEpoch"] = now_epoch
            command["attempts"] = to_int(command.get("attempts"), 0) + 1
            selected.append({k: command.get(k) for k in ["id", "action", "payload", "createdAt"]})
            changed = True
            if len(selected) >= limit:
                break
    if changed:
        save_json(PORTMAP_COMMANDS_FILE, {"commands": commands})
    return jsonify({"ok": True, "commands": selected, "time": now_str(), "serverEpoch": now_epoch})


@app.route("/api/router/portmaps/ack", methods=["POST"])
def api_router_portmap_ack():
    if not check_hook_token():
        return jsonify({"ok": False, "error": "bad hook token"}), 401
    payload = request.get_json(silent=True) or {}
    router = _canonical_portmap_router(request.args.get("router") or payload.get("router"))
    acks = payload.get("acks", []) if isinstance(payload.get("acks"), list) else []
    data = load_json(PORTMAP_COMMANDS_FILE, {"commands": []})
    commands = data.get("commands", []) if isinstance(data, dict) else []
    ack_map = {clean_saved_value(x.get("id")): x for x in acks if isinstance(x, dict)}
    changed = 0
    for command in commands:
        if not isinstance(command, dict) or _canonical_portmap_router(command.get("router")) != router:
            continue
        ack = ack_map.get(clean_saved_value(command.get("id")))
        if not ack or clean_saved_value(command.get("status")) not in {"pending", "delivered"}:
            continue
        ok = bool(ack.get("ok"))
        command["status"] = "done" if ok else "failed"
        command["result"] = ack.get("result")
        command["finishedAt"] = now_str()
        command["finishedEpoch"] = int(time.time())
        command["retryState"] = "completed" if ok else "agent_failed"
        if ok:
            command.pop("error", None)
            command.pop("timeout", None)
        else:
            result = ack.get("result") if isinstance(ack.get("result"), dict) else {}
            command["error"] = clean_saved_value(ack.get("error") or result.get("error")) or "agent reported failure"
        changed += 1
    if changed:
        save_json(PORTMAP_COMMANDS_FILE, {"commands": commands})
    return jsonify({"ok": True, "acknowledged": changed})


@app.route("/api/router/portmaps/status", methods=["POST"])
def api_router_portmap_status():
    if not check_hook_token():
        return jsonify({"ok": False, "error": "bad hook token"}), 401
    payload = request.get_json(silent=True) or {}
    router = _canonical_portmap_router(request.args.get("router"))
    record = {
        "router": router,
        "receivedAt": now_str(),
        "receivedEpoch": int(time.time()),
        "status": payload,
    }
    save_json(PORTMAP_ROUTER_STATUS_FILE, record)
    _append_portmap_history(record)

    # Reconcile Hub desired rules with router-local rules. This recovers from a
    # replaced binary/config or router reset without requiring APP to edit each rule.
    document, rules_loaded = _load_portmap_rules_document()
    desired = {clean_saved_value(x.get("id")): x for x in document["rules"] if clean_saved_value(x.get("id"))}
    local_rows = payload.get("rules", []) if isinstance(payload.get("rules"), list) else []
    local = {}
    for row in local_rows:
        if not isinstance(row, dict):
            continue
        local_rule = row.get("rule") if isinstance(row.get("rule"), dict) else {}
        rid = clean_saved_value(local_rule.get("id") or (row.get("runtime") or {}).get("id"))
        if rid:
            local[rid] = local_rule
    compare_keys = ["enabled", "mode", "listenPort", "targetType", "targetMode", "targetIpv4", "targetIpv6", "targetIpv6Suffix", "targetMac", "targetPort", "transportProtocol", "expiresAt", "leaseSeconds", "maxConnections", "idleTimeoutSec"]
    for rid, rule in desired.items():
        local_rule = local.get(rid)
        if not local_rule or any(local_rule.get(k) != rule.get(k) for k in compare_keys):
            _queue_portmap_command("upsert", {"rule": rule}, router)
    if rules_loaded:
        for rid in set(local) - set(desired):
            _queue_portmap_command("delete", {"id": rid}, router)
    else:
        LOGGER.warning("Port-map rules document unavailable; skip destructive router reconciliation")

    return jsonify({"ok": True, "receivedAt": record["receivedAt"], "serverEpoch": record["receivedEpoch"]})


@app.route("/api/status", methods=["GET"])
def api_status():
    if not check_read_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    state = status_document()
    force = request.args.get("refresh", "") in ["1", "true", "yes"]
    # v0.7.3：状态接口只返回缓存，避免外网 curl / DNS 卡住导致 APP 显示“连通但刷新不了”。
    trigger_status_refresh_if_needed(state, force=force)
    return jsonify({"ok": True, "data": state})


@app.route("/api/status/refresh", methods=["POST", "GET"])
def api_status_refresh():
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    threading.Thread(target=_refresh_status_cache_worker, kwargs={"force": True}, daemon=True).start()
    return jsonify({"ok": True, "message": "refresh started", "time": now_str()})


def build_magic_packet(mac: str) -> bytes:
    parts = bytes(int(x, 16) for x in norm_mac(mac).split(":"))
    if len(parts) != 6:
        raise ValueError("invalid mac")
    return b"\xff" * 6 + parts * 16


def send_wol(mac: str, port: int = 9) -> Dict[str, Any]:
    """Send WOL for trusted callers after they have resolved and confirmed a device."""
    normalized = norm_mac(mac)
    if not normalized:
        raise ValueError("invalid mac")
    packet = build_magic_packet(normalized)
    targets = cfg_get("wol.broadcasts", []) or ["255.255.255.255"]
    if isinstance(targets, str):
        targets = [targets]
    sent = 0
    errors: List[str] = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.settimeout(1.5)
        for host in targets:
            for target_port in [int(port), 9, 7]:
                try:
                    sock.sendto(packet, (str(host), target_port))
                    sent += 1
                except Exception as exc:
                    errors.append(f"{host}:{target_port} {exc}")
    finally:
        sock.close()
    if sent <= 0:
        raise OSError("; ".join(errors[-3:]) or "send failed")
    add_event({"type": "wol_sent", "title": "WOL 唤醒", "name": normalized, "newValue": f"sent {sent}", "mac": normalized})
    return {"ok": True, "message": f"Hub 已发送 WOL · {sent} 个广播包", "mac": normalized, "sent": sent, "time": now_str()}


@app.route("/api/wol", methods=["POST"])
def api_wol():
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    payload = request.get_json(silent=True) or {}
    mac = norm_mac(payload.get("mac"))
    if not mac:
        return jsonify({"ok": False, "error": "invalid mac"}), 400
    try:
        return jsonify(send_wol(mac, to_int(payload.get("port"), 9) or 9))
    except (ValueError, OSError) as exc:
        return jsonify({"ok": False, "error": str(exc)}), 500


@app.route("/api/devices", methods=["GET"])
def api_devices():
    if not check_read_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    devices = load_json(DEVICES_FILE, {"online": [], "watched": [], "updatedAt": None})
    view = request.args.get("view", "watched")
    archive = load_device_archive()
    online = [hydrate_device_with_archive(d, archive) for d in (devices.get("online", []) or [])]
    if view == "offline":
        items = archived_offline_devices(online, archive)
    else:
        key = view if view in ["online", "watched"] else "watched"
        items = online if key == "online" else [hydrate_device_with_archive(d, archive) for d in (devices.get(key, []) or [])]
    # v0.7.8：online / watched 都在返回前按 MAC 合并 IPv6 邻居归档，避免 Router Agent 已上报但 APP 仍显示 --。
    archive = load_device_archive()
    ipv6_neighbor_count = sum(1 for _, a in archive.items() if normalize_ipv6_list(a.get("ipv6List") or []))
    return jsonify({
        "ok": True,
        "updatedAt": devices.get("updatedAt"),
        "devices": items,
        "onlineDeviceCount": devices.get("onlineDeviceCount", 0),
        "ipv6Hydrated": True,
        "ipv6NeighborCount": ipv6_neighbor_count,
    })


def gateway_router_id() -> str:
    """The router ID assigned to this process by the multi-router gateway.

    Empty means this is a plain single-router Hub, which is the case today and must
    keep answering exactly as before.
    """
    return (os.environ.get("ROUTER_ID") or "").strip()


def workspace_router_id() -> str:
    """Which router this Hub speaks for.

    Under the gateway the worker binds to loopback and `/api/routers` is answered by
    the registry, so nothing else tells a client *who it reached*. Without this the
    App can only compare router names, which is not an identity check.
    """
    return gateway_router_id() or "default"


def _single_router_row() -> Dict[str, Any]:
    """One workspace row for a Hub that serves exactly one router.

    There is no ``site`` here: a single-router Hub has nowhere to declare it, and
    an empty string beats an invented label because the App drops blanks.
    """
    dashboard = _router_dashboard_public()
    devices = load_json(DEVICES_FILE, {})
    if not isinstance(devices, dict):
        devices = {}
    details = dashboard.get("details") if isinstance(dashboard.get("details"), dict) else {}
    ap = details.get("ap") if isinstance(details.get("ap"), dict) else {}
    identity = details.get("identity") if isinstance(details.get("identity"), dict) else {}
    online = bool(dashboard.get("online"))
    row: Dict[str, Any] = {
        "routerId": workspace_router_id(),
        "name": primary_router_name() or clean_saved_value(dashboard.get("router")) or "默认路由器",
        "site": "",
        "model": clean_saved_value(ap.get("model") or identity.get("model")),
        "platform": "reyee",
        "online": online,
        "agentOnline": online,
        "basePath": "/r/%s" % gateway_router_id() if gateway_router_id() else "",
        "updatedAt": devices.get("updatedAt") or dashboard.get("receivedAt") or "",
    }
    total = to_int(devices.get("total"), -1)
    if isinstance(devices.get("online"), list):
        # 总设备数用「在线 + 归档里最后已知的离线设备」自己算，和用户在设备列表里
        # 数出来的台数是同一个口径；存储里的 total 只在算不出来时兜底。
        #
        # 为什么不信 total：这台路由的设备文档有两个写入者几秒一轮互相覆盖，
        # 其中 labrelay_durable_snapshot 写的是 total=在线数（10），另一个干脆不写。
        # 实测接口就在 25 和 10 之间抖 —— 那个 10 看着完全合理，没人会怀疑。
        #
        # 归档必须显式用 None 兜底再判空：load_json 读失败时返回的就是它的 default，
        # 而 load_device_archive() 的 default 是 {} —— 一次 DATA_LOCK 超时会被读成
        # 「归档里 0 台离线」，总数就从 25 悄悄掉成在线数。算不出干脆弱掉不报。
        archive = load_json(DEVICE_ARCHIVE_FILE, None)
        if isinstance(archive, dict):
            online_rows = devices["online"]
            total = len(online_rows) + len(archived_offline_devices(online_rows, archive))
    online_count = to_int(devices.get("onlineDeviceCount"), -1)
    if online_count < 0 and isinstance(dashboard.get("telemetry"), dict):
        online_count = to_int(dashboard["telemetry"].get("onlineDeviceCount"), -1)
    if online_count < 0 and isinstance(devices.get("online"), list):
        online_count = len(devices["online"])
    if total >= 0:
        row["deviceCount"] = total
    if online_count >= 0:
        row["onlineDeviceCount"] = online_count
    return row


@app.route("/api/routers", methods=["GET"])
def api_routers():
    if not check_app_token():
        return jsonify({"ok": False, "error": "未授权"}), 401
    return jsonify({
        "ok": True,
        "defaultRouterId": workspace_router_id(),
        "multiRouter": bool(gateway_router_id()),
        "routers": [_single_router_row()],
    })


@app.route("/api/ipv6-neighbors", methods=["GET"])
def api_ipv6_neighbors():
    if not check_read_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    archive = load_device_archive()
    rows = []
    for mac, item in archive.items():
        ipv6_list = normalize_ipv6_list(item.get("ipv6List") or [])
        if ipv6_list:
            rows.append({
                "mac": mac,
                "ipv6List": ipv6_list,
                "ipv6UpdatedAt": item.get("ipv6UpdatedAt", ""),
                "ndpState": item.get("ndpState", ""),
                "ndpDev": item.get("ndpDev", ""),
                "name": item.get("name", ""),
                "ip": item.get("ip") or item.get("lastIp") or "",
            })
    return jsonify({"ok": True, "count": len(rows), "neighbors": rows})


@app.route("/api/events", methods=["GET"])
def api_events():
    if not check_read_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    after = int(request.args.get("after", "0"))
    events = load_json(EVENTS_FILE, [])
    return jsonify({"ok": True, "events": [e for e in events if int(e.get("id", 0)) > after and not e.get("deleted")]})


@app.route("/api/events/<int:event_id>", methods=["DELETE"])
def api_delete_event(event_id: int):
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    events = load_json(EVENTS_FILE, [])
    changed = False
    for e in events:
        if int(e.get("id", 0)) == event_id:
            e["deleted"] = True
            e["deletedAt"] = now_str()
            changed = True
            break
    save_json(EVENTS_FILE, events)
    return jsonify({"ok": True, "deleted": changed, "id": event_id})


@app.route("/api/geo", methods=["GET"])
def api_geo():
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    ip = request.args.get("ip", "").strip()
    if not ip:
        return jsonify({"ok": False, "error": "missing ip"}), 400
    return jsonify({"ok": True, "geo": lookup_geo(ip)})



def event_timestamp(e: Dict[str, Any]) -> str:
    return str(e.get("createdAt") or e.get("time") or e.get("offlineAt") or e.get("onlineSince") or "")


def note_file(day: str) -> Path:
    safe = re.sub(r"[^0-9-]", "", day or today_str()) or today_str()
    return NOTES_DIR / f"{safe}.json"


def get_daily_note(day: str) -> str:
    return str(load_json(note_file(day), {}).get("note", "") or "")


def set_daily_note(day: str, note: str) -> None:
    save_json(note_file(day), {"date": day, "note": note or "", "updatedAt": now_str()})


def pretty_duration_text(text: str) -> str:
    s = str(text or "").strip()
    if not s or s in {"-", "null", "None"}:
        return ""
    m = re.match(r"^(\d+)分(\d+)秒$", s)
    if m:
        total_min = int(m.group(1)); sec = int(m.group(2))
        h, mm = divmod(total_min, 60)
        return (f"{h}小时" if h else "") + (f"{mm}分" if mm or not h else "") + f"{sec}秒"
    m = re.match(r"^(\d+)分$", s)
    if m:
        total_min = int(m.group(1)); h, mm = divmod(total_min, 60)
        return f"{h}小时{mm}分" if h else f"{mm}分"
    return s.replace("时", "小时")


def duration_text_to_seconds(text: str) -> int:
    s = str(text or "").strip().replace("时", "小时")
    if not s or s in {"-", "null", "None"}:
        return 0
    total = 0
    m = re.search(r"(\d+)小时", s)
    if m:
        total += int(m.group(1)) * 3600
    m = re.search(r"(\d+)分", s)
    if m:
        total += int(m.group(1)) * 60
    m = re.search(r"(\d+)秒", s)
    if m:
        total += int(m.group(1))
    return total



def event_device_key(e: Dict[str, Any]) -> str:
    mac = norm_mac(e.get("mac"))
    if mac:
        return "mac:" + mac
    name = clean_saved_value(e.get("name") or str(e.get("title") or "").replace(" 上线", "").replace(" 离线", "")).lower()
    if name:
        return "name:" + name
    ip = clean_saved_value(e.get("ip") or e.get("lastIp"))
    return "ip:" + ip if ip else ""


def normalize_device_events_for_daily(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    ordered = sorted(events, key=lambda e: (time_to_epoch(event_timestamp(e)) or 0, int(e.get("id", 0))))
    state: Dict[str, str] = {}
    online_at: Dict[str, float] = {}
    last_offline: Dict[str, float] = {}
    kept: List[Dict[str, Any]] = []
    for e in ordered:
        typ = str(e.get("type", ""))
        if typ not in ["device_online", "device_offline"]:
            kept.append(e); continue
        key = event_device_key(e)
        if not key:
            kept.append(e); continue
        at = time_to_epoch(event_timestamp(e))
        prev = state.get(key)
        if typ == "device_online":
            if prev == "online":
                continue
            state[key] = "online"
            if at:
                online_at[key] = at
            kept.append(e)
            continue
        # offline
        dur_sec = duration_text_to_seconds(pretty_duration_text(str(e.get("onlineDurationText") or "")))
        if dur_sec <= 0 and online_at.get(key) and at and at >= online_at[key]:
            dur_sec = int(at - online_at[key])
            e = dict(e)
            e["onlineDurationText"] = human_duration_precise(dur_sec)
        if dur_sec <= 0:
            continue
        if prev == "offline":
            continue
        if at and key in last_offline and 0 <= at - last_offline[key] <= 300:
            continue
        state[key] = "offline"
        if at:
            last_offline[key] = at
        online_at.pop(key, None)
        kept.append(e)
    return kept

def event_beijing_day(value: Any) -> str:
    """Normalize an event timestamp to the Hub's Beijing calendar date."""
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=BEIJING_TZ)
        return parsed.astimezone(BEIJING_TZ).date().isoformat()
    except (TypeError, ValueError):
        return text[:10]


def aggregate_daily(day: str) -> Dict[str, Any]:
    events = normalize_device_events_for_daily([
        e for e in load_json(EVENTS_FILE, [])
        if not e.get("deleted") and event_beijing_day(event_timestamp(e)) == str(day)
    ])
    devices: Dict[str, Dict[str, Any]] = {}
    vpn_items: List[Dict[str, Any]] = []
    network_items: List[Dict[str, Any]] = []
    ddns_items: List[Dict[str, Any]] = []
    device_online_count = 0
    device_offline_count = 0

    for e in events:
        typ = str(e.get("type", ""))
        name = str(e.get("name") or e.get("title") or "未知")
        t = event_timestamp(e)[11:16] if len(event_timestamp(e)) >= 16 else ""
        new_value = str(e.get("newValue") or e.get("value") or e.get("address") or "").strip()
        title = str(e.get("title") or name or typ or "事件")

        if typ.startswith("device_"):
            dkey = event_device_key(e) or name
            d = devices.setdefault(dkey, {
                "name": name,
                "online": 0,
                "offline": 0,
                "onlineDurationSec": 0,
                "lastIp": "",
                "lastSignal": "",
            })
            if typ == "device_online":
                d["online"] += 1
                device_online_count += 1
            elif typ == "device_offline":
                d["offline"] += 1
                device_offline_count += 1

            ip = e.get("ip") or e.get("lastIp") or ""
            if ip:
                d["lastIp"] = ip
            rssi = str(e.get("rssi") or e.get("lastRssi") or "").strip()
            band = str(e.get("band") or e.get("lastBand") or "").strip()
            rxrate = str(e.get("rxrate") or e.get("lastRxrate") or "").strip()
            sig_parts = []
            if rssi and rssi not in ["-", "null", "None"]:
                sig_parts.append(rssi if rssi.endswith("dBm") else f"{rssi}dBm")
            if band and band not in ["-", "null", "None"]:
                sig_parts.append(band)
            if rxrate and rxrate not in ["-", "null", "None"]:
                sig_parts.append(rxrate)
            if sig_parts:
                d["lastSignal"] = " ".join(sig_parts)
            dur_text = pretty_duration_text(str(e.get("onlineDurationText") or ""))
            dur_sec = duration_text_to_seconds(dur_text)
            if dur_sec > 0:
                d["onlineDurationSec"] += dur_sec

        elif "stun" in typ or "wireguard" in typ or "vpn" in typ:
            service = str(e.get("name") or title).replace(" STUN 地址变化", "").replace("地址变化", "").strip() or "VPN/STUN"
            address = new_value
            vpn_items.append({
                "time": t,
                "name": service,
                "address": address,
                "text": f"{service} · {address}" if address else service,
            })

        elif "router" in typ or "wan" in typ or "nas" in typ or "network" in typ:
            service = str(e.get("name") or title).strip() or "网络变化"
            address = new_value or str(e.get("ip") or e.get("ipv6") or e.get("wanIpv6") or "").strip()
            network_items.append({
                "time": t,
                "name": service,
                "address": address,
                "text": f"{service} · {address}" if address else service,
            })

        elif "ddns" in typ:
            ddns_items.append({"time": t, "name": name, "text": f"{title} · {new_value}" if new_value else title})

    device_list = []
    for d in devices.values():
        duration = human_duration_precise(d.get("onlineDurationSec", 0))
        detail_parts = []
        if duration:
            detail_parts.append(f"在线 {duration}")
        if d.get("lastIp"):
            detail_parts.append(str(d["lastIp"]))
        if d.get("lastSignal"):
            detail_parts.append(str(d["lastSignal"]))
        line2 = f"上线 {d['online']} 次 · 下线 {d['offline']} 次"
        if detail_parts:
            line2 += " · " + " · ".join(detail_parts)
        device_list.append({
            "name": d["name"],
            "online": d["online"],
            "offline": d["offline"],
            "onlineDurationText": duration,
            "lastIp": d.get("lastIp", ""),
            "lastSignal": d.get("lastSignal", ""),
            "text": f"{d['name']}\n{line2}",
        })

    note = get_daily_note(day)
    try:
        from assistant.storage import AIStore
        ai_usage = AIStore(DB_PATH).usage_for_date(day)
    except Exception:
        # Daily records remain available before the optional AI tables exist.
        ai_usage = {
            "requests": 0, "prompt_tokens": 0, "completion_tokens": 0,
            "total_tokens": 0, "unknown_usage_requests": 0,
        }
    summary = {
        "deviceChanges": device_online_count + device_offline_count,
        "deviceOnline": device_online_count,
        "deviceOffline": device_offline_count,
        "vpnChanges": len(vpn_items),
        "networkChanges": len(network_items),
        "ddnsChanges": len(ddns_items),
        "noteCount": 1 if note.strip() else 0,
        "eventCount": len(events),
    }
    sections = {"devices": device_list, "vpn": vpn_items, "network": network_items, "ddns": ddns_items}
    sections = {k: v for k, v in sections.items() if v}
    return {"date": day, "summary": summary, "sections": sections, "note": note, "aiUsage": ai_usage}

def recent_dates(days: int = 7) -> List[str]:
    from datetime import timedelta
    today = datetime.now(BEIJING_TZ).date()
    return [(today - timedelta(days=i)).isoformat() for i in range(days)]



@app.route("/api/daily/note", methods=["GET", "PUT"])
def api_daily_note():
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    day = request.args.get("date", today_str())
    if request.method == "GET":
        return jsonify({"ok": True, "date": day, "note": get_daily_note(day)})
    payload = request.get_json(silent=True) or {}
    note = str(payload.get("note", ""))[:2000]
    set_daily_note(day, note)
    return jsonify({"ok": True, "date": day, "note": note, "updatedAt": now_str()})


@app.route("/api/daily/latest", methods=["GET"])
def api_daily_latest():
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    return jsonify({"ok": True, "daily": aggregate_daily(today_str())})


@app.route("/api/daily", methods=["GET"])
def api_daily_by_date():
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    day = request.args.get("date", today_str())
    return jsonify({"ok": True, "daily": aggregate_daily(day)})


@app.route("/api/daily/list", methods=["GET"])
def api_daily_list():
    if not check_app_token():
        return jsonify({"ok": False, "error": "unauthorized"}), 401
    return jsonify({"ok": True, "dates": recent_dates(7)})


def command_line() -> int:
    args = sys.argv[1:]
    if args and args[0] in {"doctor", "status"}:
        result = {
            "ok": configuration_report()["ok"],
            "version": APP_VERSION,
            "architecture": platform.machine(),
            "database": STORE.status(),
            "configuration": configuration_report(),
            "migration": MIGRATION_RESULT,
        }
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if result["ok"] else 1
    if args and args[0] == "test-hub":
        try:
            response = requests.get(advertise_url() + "/health", timeout=5)
            print(response.text)
            return 0 if response.ok else 1
        except Exception as exc:
            print(f"test-hub failed: {exc}", file=sys.stderr)
            return 1

    bind_host = os.environ.get("HUB_BIND_HOST", "0.0.0.0")
    LOGGER.info("Hub v%s starting architecture=%s listen=%s:%s", APP_VERSION, platform.machine(), bind_host, PORT)
    LOGGER.info("paths config=%s data=%s backups=%s logs=%s", CONFIG_PATH, DATA_DIR, BACKUPS_DIR, LOGS_DIR)
    LOGGER.info("database schema=%s status=%s revision=%s", STORE.status()["schemaVersion"], MIGRATION_RESULT.get("status"), STORE.status()["revision"])
    LOGGER.info("mqtt enabled=%s connected=%s public=%s", MQTT_PUBLISHER.enabled, MQTT_PUBLISHER.connected, bool(MQTT_PUBLIC_URL))
    report = configuration_report()
    for warning in report["warnings"]:
        LOGGER.warning("configuration: %s", warning)
    for error in report["errors"]:
        LOGGER.error("configuration: %s", error)
    # Flask 3 enables threaded serving by default. Keep it explicit because
    # notification SSE and slow router diagnostics require concurrent requests.
    app.run(host=bind_host, port=PORT, threaded=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(command_line())
