"""
apps.sampleapp
~~~~~~~~~~~~~~~~~

RESTful WebApp backend for Hybrid Chat (Tracker + P2P coordination + Channels).
"""

import json
import socket
import threading
import time
from urllib.parse import parse_qs

from daemon import StreapRous

app = StreapRous()

# Thread-safe in-memory state for tracker, channels, peer links, and messages
STATE_LOCK = threading.Lock()
SERVER_INFO = {"ip": "0.0.0.0", "port": 9000}

VALID_ACCOUNTS = {
    "admin": "password",
    "user1": "password",
    "dat": "password",
}

PEERS = {}          # username -> {"username", "ip", "port", "channel", "last_seen"}
CHANNELS = {"general": set()}
PEER_LINKS = []     # [{"source", "target_ip", "target_port", "connected_at"}]
MESSAGES = []       # [{"id", "type", "from", "to", "channel", "message", "timestamp"}]


def _json_response(data):
    """Serialize Python dict/list to UTF-8 JSON bytes."""
    return json.dumps(data, ensure_ascii=False).encode("utf-8")


def _parse_body(body):
    """Parse JSON or form-urlencoded HTTP request body into a dictionary."""
    if not body:
        return {}
    if isinstance(body, bytes):
        body = body.decode("utf-8", errors="replace")

    raw = body.strip()
    if not raw:
        return {}

    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {"data": parsed}
    except json.JSONDecodeError:
        qs = parse_qs(raw)
        return {k: v[0] if len(v) == 1 else v for k, v in qs.items()}


def _forward_to_peer(target_ip, target_port, path, payload_dict):
    """Forward a P2P HTTP POST payload to another peer node if remote."""
    try:
        target_port = int(target_port)
    except (TypeError, ValueError):
        return False

    # Avoid self-loop if target is the current server instance
    if target_ip == SERVER_INFO["ip"] and target_port == int(SERVER_INFO["port"]):
        return True

    body_bytes = json.dumps(payload_dict, ensure_ascii=False).encode("utf-8")
    raw_req = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: {target_ip}:{target_port}\r\n"
        f"Cookie: auth=true\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(body_bytes)}\r\n"
        f"Connection: close\r\n"
        f"\r\n"
    ).encode("utf-8") + body_bytes

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(2.0)
    try:
        sock.connect((target_ip, target_port))
        sock.sendall(raw_req)
        sock.recv(1024)
        return True
    except Exception as e:
        print(f"[SampleApp] P2P forward to {target_ip}:{target_port} failed: {e}")
        return False
    finally:
        sock.close()


# ==============================================================================
# Authentication & Framework Compatibility Routes
# ==============================================================================

@app.route("/login", methods=["POST"])
def login(headers="guest", body="anonymous"):
    """Authenticate user credentials and return session confirmation."""
    payload = _parse_body(body)
    username = payload.get("username", "guest")
    password = payload.get("password")

    if password is not None and username in VALID_ACCOUNTS:
        if VALID_ACCOUNTS[username] != password:
            return _json_response({
                "status": "error",
                "message": "Invalid credentials",
            })

    print(f"[SampleApp] User '{username}' logged in")
    return _json_response({
        "status": "ok",
        "username": username,
        "message": "Welcome to the RESTful TCP WebApp",
    })


@app.route("/echo", methods=["POST"])
def echo(headers="guest", body="anonymous"):
    """Echo back JSON payload for connectivity verification."""
    try:
        message = json.loads(body) if isinstance(body, str) else body
        return _json_response({"received": message})
    except Exception:
        return _json_response({"error": "Invalid JSON"})


@app.route("/hello", methods=["PUT"])
async def hello(headers, body):
    """Async route handler verification."""
    print(f"[SampleApp] ['PUT'] **ASYNC** Hello in {headers} to {body}")
    return _json_response({"id": 1, "name": "Alice", "email": "alice@example.com"})


# ==============================================================================
# Tracker & Peer Discovery Routes
# ==============================================================================

@app.route("/submit-info", methods=["POST"])
@app.route("/add-list", methods=["POST"])
def submit_info(headers="guest", body=""):
    """Register or refresh an active peer in the tracker registry."""
    payload = _parse_body(body)
    ip = payload.get("ip")
    port = payload.get("port")
    username = payload.get("username") or (f"{ip}:{port}" if ip and port else None)
    channel = payload.get("channel", "general")

    if not username or not ip or not port:
        return _json_response({
            "status": "error",
            "message": "Missing required fields: username, ip, port",
        })

    peer_record = {
        "username": str(username),
        "ip": str(ip),
        "port": int(port),
        "channel": str(channel),
        "last_seen": time.time(),
    }

    with STATE_LOCK:
        PEERS[peer_record["username"]] = peer_record
        CHANNELS.setdefault(peer_record["channel"], set()).add(peer_record["username"])

    print(f"[SampleApp] Registered peer: {peer_record}")
    return _json_response({
        "status": "ok",
        "peer": peer_record,
    })


@app.route("/get-list", methods=["GET"])
def get_list(headers="guest", body=""):
    """Return all registered peers currently tracked by the server."""
    with STATE_LOCK:
        peer_list = list(PEERS.values())

    return _json_response({
        "status": "ok",
        "count": len(peer_list),
        "peers": peer_list,
    })


# ==============================================================================
# Channel & Peer-to-Peer Messaging Routes
# ==============================================================================

@app.route("/join-channel", methods=["POST"])
def join_channel(headers="guest", body=""):
    """Add a user to a named chat channel."""
    payload = _parse_body(body)
    username = payload.get("username")
    channel = payload.get("channel", "general")

    if not username:
        return _json_response({"status": "error", "message": "Missing username"})

    with STATE_LOCK:
        CHANNELS.setdefault(channel, set()).add(username)
        if username in PEERS:
            PEERS[username]["channel"] = channel

    return _json_response({
        "status": "ok",
        "channel": channel,
        "members": sorted(list(CHANNELS[channel])),
    })


@app.route("/channels", methods=["GET"])
def list_channels(headers="guest", body=""):
    """List all active channels and their members."""
    with STATE_LOCK:
        snapshot = {ch: sorted(list(members)) for ch, members in CHANNELS.items()}

    return _json_response({
        "status": "ok",
        "channels": snapshot,
    })


@app.route("/connect-peer", methods=["POST"])
def connect_peer(headers="guest", body=""):
    """Establish a logical P2P session between local user and a target peer."""
    payload = _parse_body(body)
    source = payload.get("from", "anonymous")
    target_user = payload.get("to")
    target_ip = payload.get("ip")
    target_port = payload.get("port")

    with STATE_LOCK:
        if target_user and target_user in PEERS:
            target_ip = PEERS[target_user]["ip"]
            target_port = PEERS[target_user]["port"]

        if not target_ip or not target_port:
            return _json_response({
                "status": "error",
                "message": "Target peer not found; provide valid 'to' or 'ip'+'port'",
            })

        link = {
            "source": source,
            "target": target_user or f"{target_ip}:{target_port}",
            "target_ip": str(target_ip),
            "target_port": int(target_port),
            "connected_at": time.time(),
        }
        PEER_LINKS.append(link)

    return _json_response({
        "status": "connected",
        "link": link,
    })


@app.route("/send-peer", methods=["POST"])
def send_peer(headers="guest", body=""):
    """Send a direct message to a specific peer (local buffer + remote P2P push)."""
    payload = _parse_body(body)
    sender = payload.get("from", "anonymous")
    target_user = payload.get("to")
    target_ip = payload.get("ip")
    target_port = payload.get("port")
    text = payload.get("message", "")

    if not text:
        return _json_response({"status": "error", "message": "Empty message"})

    with STATE_LOCK:
        if target_user and target_user in PEERS:
            target_ip = PEERS[target_user]["ip"]
            target_port = PEERS[target_user]["port"]

        msg_entry = {
            "id": len(MESSAGES) + 1,
            "type": "direct",
            "from": sender,
            "to": target_user or (f"{target_ip}:{target_port}" if target_ip else "unknown"),
            "channel": None,
            "message": text,
            "timestamp": time.time(),
        }
        MESSAGES.append(msg_entry)

    delivered_remote = False
    if target_ip and target_port:
        delivered_remote = _forward_to_peer(target_ip, target_port, "/receive-peer", msg_entry)

    return _json_response({
        "status": "sent",
        "delivered_remote": delivered_remote,
        "data": msg_entry,
    })


@app.route("/broadcast-peer", methods=["POST"])
def broadcast_peer(headers="guest", body=""):
    """Broadcast a message to all peers in a channel (or all online peers)."""
    payload = _parse_body(body)
    sender = payload.get("from", "anonymous")
    channel = payload.get("channel", "general")
    text = payload.get("message", "")

    if not text:
        return _json_response({"status": "error", "message": "Empty message"})

    with STATE_LOCK:
        msg_entry = {
            "id": len(MESSAGES) + 1,
            "type": "broadcast",
            "from": sender,
            "to": None,
            "channel": channel,
            "message": text,
            "timestamp": time.time(),
        }
        MESSAGES.append(msg_entry)

        members = CHANNELS.get(channel, set())
        targets = [
            p for uname, p in PEERS.items()
            if uname != sender and (not members or uname in members)
        ]

    forwarded_count = 0
    for peer in targets:
        if _forward_to_peer(peer["ip"], peer["port"], "/receive-peer", msg_entry):
            forwarded_count += 1

    return _json_response({
        "status": "broadcasted",
        "forwarded_peers": forwarded_count,
        "data": msg_entry,
    })


@app.route("/receive-peer", methods=["POST"])
def receive_peer(headers="guest", body=""):
    """Receive an incoming P2P message pushed from another peer node."""
    payload = _parse_body(body)
    with STATE_LOCK:
        msg_entry = {
            "id": len(MESSAGES) + 1,
            "type": payload.get("type", "direct"),
            "from": payload.get("from", "remote-peer"),
            "to": payload.get("to"),
            "channel": payload.get("channel"),
            "message": payload.get("message", ""),
            "timestamp": payload.get("timestamp", time.time()),
        }
        MESSAGES.append(msg_entry)

    return _json_response({"status": "received", "id": msg_entry["id"]})


@app.route("/messages", methods=["GET"])
def get_messages(headers="guest", body=""):
    """Retrieve stored direct and channel messages for UI rendering."""
    with STATE_LOCK:
        history = list(MESSAGES[-100:])

    return _json_response({
        "status": "ok",
        "count": len(history),
        "messages": history,
    })


def create_sampleapp(ip, port):
    """Configure server address and launch the StreapRous RESTful backend."""
    SERVER_INFO["ip"] = ip
    SERVER_INFO["port"] = int(port)
    app.prepare_address(ip, port)
    app.run()