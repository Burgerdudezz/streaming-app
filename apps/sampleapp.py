import json
import re
import socket
import threading
import time
from urllib.parse import parse_qs, unquote

from daemon import StreapRous

app = StreapRous()

STATE_LOCK = threading.Lock()
SERVER_INFO = {"ip": "0.0.0.0", "port": 9000}
CLUSTER_PORTS = (9001, 9002)

VALID_ACCOUNTS = {
    "admin": "password",
    "user1": "password",
    "dat": "password",
}

PEERS = {}
CHANNELS = {"general": set()}
PEER_LINKS = []
MESSAGES = []
STREAM_STATUS = {"percent": 0, "filename": "", "size": 0}


def _json_response(data):
    return json.dumps(data, ensure_ascii=False).encode("utf-8")


def _parse_body(body):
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


def _normalize_msg(entry):
    return {
        "id": entry.get("id", len(MESSAGES) + 1),
        "type": entry.get("type", "broadcast"),
        "from": entry.get("from", "anonymous"),
        "sender": entry.get("from", "anonymous"),
        "to": entry.get("to"),
        "channel": entry.get("channel", "general"),
        "message": entry.get("message", ""),
        "text": entry.get("message", ""),
        "timestamp": entry.get("timestamp", time.time()),
    }


def _get_other_nodes():
    """Return all sibling backend/peer (ip, port) pairs excluding self."""
    self_ip = SERVER_INFO["ip"]
    self_port = int(SERVER_INFO["port"])
    nodes = set()

    for p in CLUSTER_PORTS:
        if p != self_port:
            nodes.add((self_ip, p))

    with STATE_LOCK:
        for peer in PEERS.values():
            p_ip = peer.get("ip")
            p_port = int(peer.get("port", 0))
            if p_ip and p_port and not (p_ip == self_ip and p_port == self_port):
                nodes.add((p_ip, p_port))

    return list(nodes)


def _forward_to_peer(target_ip, target_port, path, payload_dict):
    try:
        target_port = int(target_port)
    except (TypeError, ValueError):
        return False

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
    sock.settimeout(1.5)
    try:
        sock.connect((target_ip, target_port))
        sock.sendall(raw_req)
        sock.recv(1024)
        return True
    except Exception:
        return False
    finally:
        sock.close()


def _sync_to_cluster_async(path, payload_dict):
    for target_ip, target_port in _get_other_nodes():
        threading.Thread(
            target=_forward_to_peer,
            args=(target_ip, target_port, path, payload_dict),
            daemon=True,
        ).start()


# ==============================================================================
# Authentication & Framework Compatibility Routes
# ==============================================================================

@app.route("/login", methods=["POST"])
def login(headers="guest", body="anonymous"):
    raw_body = (body or "").strip()
    is_form = not raw_body.startswith("{")
    payload = _parse_body(raw_body)
    username = payload.get("username", "guest")
    password = payload.get("password")

    if password is not None and username in VALID_ACCOUNTS:
        if VALID_ACCOUNTS[username] != password:
            if is_form:
                return (
                    b"HTTP/1.1 401 Unauthorized\r\n"
                    b"Content-Type: text/html\r\n"
                    b"Content-Length: 47\r\n"
                    b"Connection: close\r\n\r\n"
                    b"<h3>401 Unauthorized - Sai tai khoan!</h3>"
                )
            return _json_response({"status": "error", "message": "Invalid credentials"})

    print(f"[SampleApp] User '{username}' logged in")
    if is_form:
        return (
            b"HTTP/1.1 302 Found\r\n"
            b"Location: /index.html\r\n"
            b"Set-Cookie: auth=true; Path=/\r\n"
            b"Content-Length: 0\r\n"
            b"Connection: close\r\n\r\n"
        )

    return _json_response({
        "status": "ok",
        "username": username,
        "message": "Welcome to the RESTful TCP WebApp",
    })


@app.route("/echo", methods=["POST"])
def echo(headers="guest", body="anonymous"):
    try:
        message = json.loads(body) if isinstance(body, str) else body
        return _json_response({"received": message})
    except Exception:
        return _json_response({"error": "Invalid JSON"})


@app.route("/hello", methods=["PUT"])
async def hello(headers, body):
    return _json_response({"id": 1, "name": "Alice", "email": "alice@example.com"})


# ==============================================================================
# Tracker & Cross-Node Peer Discovery Routes
# ==============================================================================

@app.route("/submit-info", methods=["POST"])
@app.route("/add-list", methods=["POST"])
def submit_info(headers="guest", body=""):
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
        "name": str(username),
        "ip": str(ip),
        "port": int(port),
        "channel": str(channel),
        "last_seen": time.time(),
    }

    with STATE_LOCK:
        PEERS[peer_record["username"]] = peer_record
        CHANNELS.setdefault(peer_record["channel"], set()).add(peer_record["username"])

    print(f"[SampleApp] Registered peer: {peer_record}")
    _sync_to_cluster_async("/sync-peer", peer_record)
    return _json_response({"status": "ok", "peer": peer_record})


@app.route("/sync-peer", methods=["POST"])
def sync_peer(headers="guest", body=""):
    payload = _parse_body(body)
    username = payload.get("username")
    ip = payload.get("ip")
    port = payload.get("port")
    channel = payload.get("channel", "general")

    if username and ip and port:
        peer_record = {
            "username": str(username),
            "name": str(username),
            "ip": str(ip),
            "port": int(port),
            "channel": str(channel),
            "last_seen": payload.get("last_seen", time.time()),
        }
        with STATE_LOCK:
            PEERS[username] = peer_record
            CHANNELS.setdefault(channel, set()).add(username)
        print(f"[SampleApp] Synced remote peer: {username} ({ip}:{port})")

    return _json_response({"status": "synced"})


@app.route("/get-list", methods=["GET"])
@app.route("/api/peers", methods=["GET"])
def get_list(headers="guest", body=""):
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
    with STATE_LOCK:
        snapshot = {ch: sorted(list(members)) for ch, members in CHANNELS.items()}
    return _json_response({"status": "ok", "channels": snapshot})


@app.route("/connect-peer", methods=["POST"])
def connect_peer(headers="guest", body=""):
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

    return _json_response({"status": "connected", "link": link})


@app.route("/send-peer", methods=["POST"])
def send_peer(headers="guest", body=""):
    payload = _parse_body(body)
    sender = payload.get("from") or payload.get("sender") or "anonymous"
    target_user = payload.get("to")
    target_ip = payload.get("ip")
    target_port = payload.get("port")
    text = payload.get("message") or payload.get("text") or ""

    if not text:
        return _json_response({"status": "error", "message": "Empty message"})

    with STATE_LOCK:
        if target_user and target_user in PEERS:
            target_ip = PEERS[target_user]["ip"]
            target_port = PEERS[target_user]["port"]

        msg_entry = _normalize_msg({
            "id": len(MESSAGES) + 1,
            "type": "direct",
            "from": sender,
            "to": target_user or (f"{target_ip}:{target_port}" if target_ip else "unknown"),
            "channel": None,
            "message": text,
            "timestamp": time.time(),
        })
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
@app.route("/api/chat/messages", methods=["POST"])
def broadcast_peer(headers="guest", body=""):
    payload = _parse_body(body)
    sender = payload.get("from") or payload.get("sender") or "anonymous"
    channel = payload.get("channel", "general")
    text = payload.get("message") or payload.get("text") or ""

    if not text:
        return _json_response({"status": "error", "message": "Empty message"})

    with STATE_LOCK:
        msg_entry = _normalize_msg({
            "id": len(MESSAGES) + 1,
            "type": "broadcast",
            "from": sender,
            "to": None,
            "channel": channel,
            "message": text,
            "timestamp": time.time(),
        })
        MESSAGES.append(msg_entry)

    _sync_to_cluster_async("/receive-peer", msg_entry)

    return _json_response({
        "status": "broadcasted",
        "data": msg_entry,
    })


@app.route("/receive-peer", methods=["POST"])
def receive_peer(headers="guest", body=""):
    payload = _parse_body(body)
    ts = payload.get("timestamp", time.time())
    sender = payload.get("from") or payload.get("sender") or "remote-peer"
    text = payload.get("message") or payload.get("text") or ""

    with STATE_LOCK:
        is_dup = any(
            m["from"] == sender and m["message"] == text and abs(m["timestamp"] - ts) < 0.001
            for m in MESSAGES[-20:]
        )
        if not is_dup:
            msg_entry = _normalize_msg({
                "id": len(MESSAGES) + 1,
                "type": payload.get("type", "direct"),
                "from": sender,
                "to": payload.get("to"),
                "channel": payload.get("channel"),
                "message": text,
                "timestamp": ts,
            })
            MESSAGES.append(msg_entry)

    return _json_response({"status": "received"})


@app.route("/messages", methods=["GET"])
@app.route("/api/chat/messages", methods=["GET"])
def get_messages(headers="guest", body=""):
    with STATE_LOCK:
        history = list(MESSAGES[-100:])

    return _json_response({
        "status": "ok",
        "count": len(history),
        "messages": history,
    })


# ==============================================================================
# Stream & File Upload Progress Routes (Stream Domain UI)
# ==============================================================================

@app.route("/api/stream/status", methods=["GET"])
def stream_status(headers="guest", body=""):
    with STATE_LOCK:
        snapshot = dict(STREAM_STATUS)
    return _json_response(snapshot)


@app.route("/api/upload", methods=["POST"])
def upload_file(headers=None, body=""):
    hdrs = headers or {}
    filename = unquote(hdrs.get("x-filename", ""))
    sender = unquote(hdrs.get("x-sender", "Chatter 1"))

    if not filename and isinstance(body, str):
        m = re.search(r'filename="([^"]+)"', body)
        if m:
            filename = m.group(1)
    if not filename:
        filename = "uploaded_stream_file.bin"

    size_bytes = len(body.encode("utf-8", errors="replace")) if isinstance(body, str) else len(body)

    with STATE_LOCK:
        STREAM_STATUS["percent"] = 100
        STREAM_STATUS["filename"] = filename
        STREAM_STATUS["size"] = size_bytes

        msg_entry = _normalize_msg({
            "id": len(MESSAGES) + 1,
            "type": "broadcast",
            "from": sender,
            "channel": "general",
            "message": f"[Shared file: {filename} ({size_bytes} bytes)]",
            "timestamp": time.time(),
        })
        MESSAGES.append(msg_entry)

    _sync_to_cluster_async("/sync-stream", {
        "stream_status": dict(STREAM_STATUS),
        "msg_entry": msg_entry,
    })

    return _json_response({
        "status": "ok",
        "percent": 100,
        "filename": filename,
        "size": size_bytes,
    })


@app.route("/sync-stream", methods=["POST"])
def sync_stream(headers="guest", body=""):
    payload = _parse_body(body)
    st = payload.get("stream_status")
    msg = payload.get("msg_entry")

    with STATE_LOCK:
        if isinstance(st, dict):
            STREAM_STATUS.update(st)
        if isinstance(msg, dict):
            MESSAGES.append(_normalize_msg(msg))

    return _json_response({"status": "synced"})


def create_sampleapp(ip, port):
    SERVER_INFO["ip"] = ip
    SERVER_INFO["port"] = int(port)
    app.prepare_address(ip, port)
    app.run()
