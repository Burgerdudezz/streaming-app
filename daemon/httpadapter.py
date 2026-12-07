"""
daemon.httpadapter
~~~~~~~~~~~~~~~~~

HTTP adapter managing client connections, Basic Auth + Cookie sessions,
RESTful route dispatching, and response delivery.
"""

import asyncio
import base64
import inspect
import json
import time
from urllib.parse import parse_qs

from .request import Request
from .response import Response
from .dictionary import CaseInsensitiveDict

from streaprous_socket.streaprous_raw_connection import (
    run_conn_recv,
    run_conn_send,
    close_connection,
)


class HttpAdapter:
    """Manages HTTP request-response lifecycle and route dispatching."""

    REQUIRE_AUTH = True
    VALID_USERS = {
        "admin": "password",
        "user1": "password",
    }
    RAW_CLOSE_DELAY = 2.0

    __attrs__ = [
        "ip",
        "port",
        "conn",
        "connaddr",
        "routes",
        "request",
        "response",
        "conn_info",
        "raw_socket",
    ]

    def __init__(self, ip, port, conn, connaddr, routes):
        self.ip = ip
        self.port = port
        self.conn = conn
        self.connaddr = connaddr
        self.routes = routes or {}
        self.request = Request()
        self.response = Response()
        self.conn_info = None
        self.raw_socket = None

    def _verify_basic_auth(self, req):
        """Verify HTTP Basic Authorization header (RFC 2617 / RFC 7235)."""
        auth_header = req.headers.get("authorization", "")
        if not auth_header.startswith("Basic "):
            return False
        try:
            encoded = auth_header.split(" ", 1)[1].strip()
            decoded = base64.b64decode(encoded).decode("utf-8")
            username, password = decoded.split(":", 1)
            return self.VALID_USERS.get(username) == password
        except Exception:
            return False

    def _verify_login_body(self, req):
        """Validate credentials from POST /login JSON or form body if provided."""
        body = (req.body or "").strip()
        if not body:
            return True

        username = None
        password = None
        try:
            payload = json.loads(body)
            if isinstance(payload, dict):
                username = payload.get("username")
                password = payload.get("password")
        except Exception:
            parsed = parse_qs(body)
            if "username" in parsed or "password" in parsed:
                username = parsed.get("username", [None])[0]
                password = parsed.get("password", [None])[0]

        if username is None and password is None:
            return True
        return self.VALID_USERS.get(username) == password

    def _check_auth(self, req, resp):
        """Check session cookie or Basic Auth; issue Set-Cookie on valid auth."""
        if not self.REQUIRE_AUTH:
            return True

        if req.cookies.get("auth") == "true":
            return True

        if self._verify_basic_auth(req):
            resp.cookies["auth"] = "true"
            return True

        return False

    def _invoke_hook_sync(self, req):
        """Execute sync or async route handler from a synchronous worker."""
        if inspect.iscoroutinefunction(req.hook):
            return asyncio.run(req.hook(req.headers, req.body))
        return req.hook(req.headers, req.body)

    def _process_request_sync(self, req, resp):
        """Enforce auth, invoke route hook or build static response."""
        if not req.method:
            return resp.build_notfound()

        if req.path == "/login" and req.method in ("POST", "PUT"):
            if not self._verify_login_body(req):
                return resp.build_unauthorized()
            resp.cookies["auth"] = "true"
        elif req.path == "/login.html" and req.method == "GET":
            pass
        elif not self._check_auth(req, resp):
            return resp.build_unauthorized()

        if req.hook:
            result = self._invoke_hook_sync(req)
            return resp.build_response(req, envelop_content=result)

        return resp.build_response(req)

    def handle_client(self, conn, addr, routes):
        """Handle standard TCP socket client connection."""
        self.conn = conn
        self.connaddr = addr
        req = self.request
        resp = self.response

        try:
            raw_data = conn.recv(4096)
            if not raw_data:
                conn.close()
                return

            msg = raw_data.decode("utf-8", errors="replace")
            req.prepare(msg, routes)
            response = self._process_request_sync(req, resp)
        except Exception as e:
            print("[HttpAdapter] Error handling client {}: {}".format(addr, e))
            response = b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n"

        conn.sendall(response)
        conn.close()

    def handle_client_raw(self, raw_socket, conn_info, routes):
        """Handle raw socket client connection via streaprous_raw_connection."""
        req = self.request
        resp = self.response

        print(
            "[HttpAdapter] Invoke handle_client_raw for {}:{}".format(
                conn_info.client_ip, conn_info.client_port
            )
        )

        raw_chunks = bytearray()
        deadline = time.time() + 3.0
        while time.time() < deadline:
            chunk = run_conn_recv(raw_socket, conn_info)
            if chunk:
                raw_chunks.extend(chunk)
                sep_idx = raw_chunks.find(b"\r\n\r\n")
                if sep_idx != -1:
                    header_text = raw_chunks[:sep_idx].decode("utf-8", errors="replace")
                    content_length = 0
                    for line in header_text.splitlines()[1:]:
                        if line.lower().startswith("content-length:"):
                            try:
                                content_length = int(line.split(":", 1)[1].strip())
                            except ValueError:
                                content_length = 0
                            break

                    body_received = len(raw_chunks) - (sep_idx + 4)
                    if body_received >= content_length:
                        break
            else:
                time.sleep(0.02)

        if not raw_chunks:
            print("[HttpAdapter] No data received or connection closed")
            return

        data = bytes(raw_chunks)

        try:
            msg = data.decode("utf-8", errors="replace")
            req.prepare(msg, routes)
            response = self._process_request_sync(req, resp)
        except Exception as e:
            print("[HttpAdapter] Error in handle_client_raw: {}".format(e))
            response = b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n"

        response = response if isinstance(response, bytes) else response.encode("utf-8")
        print("[HttpAdapter] HTTP Response ({} bytes)".format(len(response)))
        run_conn_send(raw_socket, conn_info, response)

        time.sleep(self.RAW_CLOSE_DELAY)
        close_connection(raw_socket, conn_info)

    async def handle_client_coroutine(self, reader, writer):
        """Handle incoming client connection asynchronously."""
        req = self.request
        resp = self.response
        addr = writer.get_extra_info("peername")
        print("[HttpAdapter] Invoke handle_client_coroutine connection {}".format(addr))

        raw_data = await reader.read(4096)
        if not raw_data:
            return

        msg = raw_data.decode("utf-8", errors="replace")
        req.prepare(msg, routes=self.routes)

        if req.path == "/login" and req.method in ("POST", "PUT"):
            if not self._verify_login_body(req):
                response = resp.build_unauthorized()
            else:
                resp.cookies["auth"] = "true"
                if req.hook:
                    res = (
                        await req.hook(req.headers, req.body)
                        if inspect.iscoroutinefunction(req.hook)
                        else req.hook(req.headers, req.body)
                    )
                    response = resp.build_response(req, envelop_content=res)
                else:
                    response = resp.build_response(req)
        elif not self._check_auth(req, resp):
            response = resp.build_unauthorized()
        elif req.hook:
            res = (
                await req.hook(req.headers, req.body)
                if inspect.iscoroutinefunction(req.hook)
                else req.hook(req.headers, req.body)
            )
            response = resp.build_response(req, envelop_content=res)
        else:
            response = resp.build_response(req)

        writer.write(response)
        await writer.drain()

    def extract_cookies(self, req):
        """Extract cookie key-value pairs from a Request object."""
        cookies = {}
        cookie_str = req.headers.get("cookie", "") if req.headers else ""
        if cookie_str:
            for pair in cookie_str.split(";"):
                if "=" in pair:
                    key, value = pair.strip().split("=", 1)
                    cookies[key.strip()] = value.strip()
        return cookies

    def build_response(self, req, resp):
        """Wrap raw response metadata into a Response object."""
        response = Response(req)
        response.raw = resp
        response.reason = getattr(resp, "reason", "OK")
        response.url = req.url.decode("utf-8") if isinstance(req.url, bytes) else req.url
        response.cookies = self.extract_cookies(req)
        response.connection = self
        return response

    def build_json_response(self, req, resp):
        """Wrap JSON response data into a Response object."""
        response = Response(req)
        response.raw = resp
        response.headers["Content-Type"] = "application/json"
        response.url = req.url.decode("utf-8") if isinstance(req.url, bytes) else req.url
        response.connection = self
        return response

    def add_headers(self, request):
        """Hook for subclasses to inject custom headers."""
        pass

    def build_proxy_headers(self, proxy):
        """Return Proxy-Authorization header dict for proxied requests."""
        headers = {}
        username, password = ("user1", "password")
        if username:
            raw = "{}:{}".format(username, password).encode("utf-8")
            token = base64.b64encode(raw).decode("ascii")
            headers["Proxy-Authorization"] = "Basic {}".format(token)
        return headers