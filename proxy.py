"""
daemon.proxy
~~~~~~~~~~~~~~~~~

HTTP reverse proxy with Host-based virtual host routing and round-robin load balancing.
"""

import socket
import threading
from .response import Response

PROXY_PASS = {
    "192.168.56.114:8080": ("192.168.56.114", 9000),
    "app1.local": ("192.168.56.114", 9001),
    "app2.local": ("192.168.56.114", 9002),
}

_rr_counters = {}
_rr_lock = threading.Lock()


def _parse_target(target):
    """Normalize a backend target string or tuple into (host, port)."""
    if isinstance(target, (tuple, list)) and len(target) == 2:
        return str(target[0]), int(target[1])

    if isinstance(target, str):
        cleaned = target.strip()
        if cleaned.startswith("http://"):
            cleaned = cleaned[len("http://"):]
        cleaned = cleaned.rstrip("/")
        if ":" in cleaned:
            host, port = cleaned.rsplit(":", 1)
            return host.strip(), int(port.strip())
        return cleaned, 80

    return None, None


def _response_complete(buf):
    """Return True once full HTTP headers and Content-Length body have arrived."""
    sep_idx = buf.find(b"\r\n\r\n")
    if sep_idx == -1:
        return False

    header_block = buf[:sep_idx].decode("utf-8", errors="replace")
    content_length = None
    for line in header_block.splitlines()[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            if k.strip().lower() == "content-length":
                try:
                    content_length = int(v.strip())
                except ValueError:
                    content_length = None
                break

    if content_length is None:
        return False

    body_len = len(buf) - (sep_idx + 4)
    return body_len >= content_length


def forward_request(host, port, request):
    """Forward an HTTP request to a backend server and return its response."""
    backend = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    backend.settimeout(5.0)

    try:
        backend.connect((host, int(port)))
        payload = request.encode("utf-8") if isinstance(request, str) else request
        backend.sendall(payload)

        response = bytearray()
        while True:
            try:
                chunk = backend.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            response.extend(chunk)
            if _response_complete(response):
                break

        return bytes(response) if response else Response().build_notfound()
    except socket.error as e:
        print("[Proxy] Socket error forwarding to {}:{}: {}".format(host, port, e))
        return Response().build_notfound()
    finally:
        backend.close()


def resolve_routing_policy(hostname, routes):
    """Select target (host, port) for the incoming Host header and routing table."""
    active_routes = routes if routes else PROXY_PASS
    if not hostname or hostname not in active_routes:
        return None, None

    entry = active_routes[hostname]

    # Entry produced by start_proxy.parse_virtual_hosts -> (proxy_map, policy)
    if (
        isinstance(entry, tuple)
        and len(entry) == 2
        and isinstance(entry[1], str)
        and not entry[1].isdigit()
    ):
        proxy_map, policy = entry
        if isinstance(proxy_map, list):
            if not proxy_map:
                return None, None
            if policy == "round-robin":
                with _rr_lock:
                    idx = _rr_counters.get(hostname, 0) % len(proxy_map)
                    _rr_counters[hostname] = idx + 1
                target = proxy_map[idx]
            else:
                target = proxy_map[0]
            return _parse_target(target)
        return _parse_target(proxy_map)

    return _parse_target(entry)


def _extract_host(raw_request):
    """Extract Host header value from a raw HTTP request string."""
    header_part = raw_request.split("\r\n\r\n", 1)[0]
    for line in header_part.splitlines()[1:]:
        if ":" in line:
            key, val = line.split(":", 1)
            if key.strip().lower() == "host":
                return val.strip()
    return None


def handle_client(ip, port, conn, addr, routes):
    """Route an individual client HTTP request to its matched backend."""
    try:
        raw_bytes = conn.recv(4096)
        if not raw_bytes:
            return

        request_str = raw_bytes.decode("utf-8", errors="replace")
        hostname = _extract_host(request_str)
        print("[Proxy] {} at Host: {}".format(addr, hostname))

        resolved_host, resolved_port = resolve_routing_policy(hostname, routes)
        if resolved_host and resolved_port:
            print(
                "[Proxy] Host name {} is forwarded to {}:{}".format(
                    hostname, resolved_host, resolved_port
                )
            )
            response = forward_request(resolved_host, resolved_port, raw_bytes)
        else:
            response = Response().build_notfound()

        conn.sendall(response)
    except Exception as e:
        print("[Proxy] Error handling client {}: {}".format(addr, e))
        try:
            conn.sendall(Response().build_notfound())
        except Exception:
            pass
    finally:
        conn.close()


def run_proxy(ip, port, routes):
    """Start the proxy server and spawn a thread for each incoming connection."""
    proxy = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    proxy.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    try:
        proxy.bind((ip, port))
        proxy.listen(50)
        print("[Proxy] Listening on IP {} port {}".format(ip, port))

        while True:
            conn, addr = proxy.accept()
            client_thread = threading.Thread(
                target=handle_client,
                args=(ip, port, conn, addr, routes),
                daemon=True,
            )
            client_thread.start()
    except socket.error as e:
        print("[Proxy] Socket error: {}".format(e))
    finally:
        proxy.close()


def create_proxy(ip, port, routes):
    """Entry point for launching the proxy server."""
    run_proxy(ip, port, routes)