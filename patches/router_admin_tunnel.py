"""WSS <-> UDP bridge to the router-local WireGuard gateway.

Installed after hub.WIREGUARD_SERVICE exists. Only APP-token-authenticated
WebSocket upgrades are accepted; raw WireGuard datagrams are validated before
being forwarded, and an idle session is closed after 90 seconds.
"""
import socket
import threading
import time

from flask import jsonify, request
from flask_sock import Sock
from simple_websocket import ConnectionClosed

ADMIN_TUNNEL_PATH = "/api/wireguard/router-admin"
MAX_DATAGRAM = 2048


def valid_wireguard_datagram(message):
    if not isinstance(message, bytes) or not 32 <= len(message) <= MAX_DATAGRAM:
        return False
    kind = int.from_bytes(message[:4], "little")
    return (kind, len(message)) in ((1, 148), (2, 92), (3, 64)) or kind == 4


def install_router_admin_tunnel(hub):
    slots = threading.BoundedSemaphore(4)
    wg = hub.WIREGUARD_SERVICE
    sock = Sock(hub.app)

    @hub.app.before_request
    def verify_router_admin_tunnel():
        if request.path != ADMIN_TUNNEL_PATH:
            return None
        if not request.headers.get("Authorization", "").startswith("Bearer ") or not hub.check_app_token():
            return jsonify(ok=False, error="unauthorized"), 401
        if request.headers.get("Upgrade", "").lower() != "websocket":
            return jsonify(ok=False, error="websocket required"), 426
        with wg.lock:
            gateway = wg.document().get("server") or {}
        if not gateway.get("enabled") or not 1 <= int(gateway.get("listenPort", 0) or 0) <= 65535:
            return jsonify(ok=False, error="wireguard gateway unavailable"), 503
        return None

    @sock.route(ADMIN_TUNNEL_PATH)
    def router_admin_tunnel(ws):
        if not slots.acquire(blocking=False):
            ws.close(1013, "busy")
            return
        try:
            with wg.lock:
                gateway = wg.document().get("server") or {}
            port = int(gateway.get("listenPort", 0) or 0)
            if not gateway.get("enabled") or not 1 <= port <= 65535:
                ws.close(1013, "gateway unavailable")
                return
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                udp.connect(("127.0.0.1", port))
                udp.setblocking(False)
                last_packet = time.monotonic()
                while time.monotonic() - last_packet < 90:
                    message = ws.receive(timeout=0.025)
                    if message is not None:
                        if not valid_wireguard_datagram(message):
                            ws.close(1003, "invalid datagram")
                            return
                        udp.send(message)
                        last_packet = time.monotonic()
                    for _ in range(32):
                        try:
                            reply = udp.recv(MAX_DATAGRAM + 1)
                        except BlockingIOError:
                            break
                        if valid_wireguard_datagram(reply):
                            ws.send(reply)
                            last_packet = time.monotonic()
        except (ConnectionClosed, OSError):
            pass
        finally:
            slots.release()
