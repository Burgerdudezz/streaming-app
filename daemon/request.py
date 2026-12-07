"""
daemon.request
~~~~~~~~~~~~~~~~~

Request object to parse and persist HTTP request fields (headers, body, cookies, auth).
"""

import base64
import json as json_lib
from .dictionary import CaseInsensitiveDict


class Request:
    """Mutable HTTP Request object populated from raw incoming bytes."""

    __attrs__ = [
        "method",
        "url",
        "headers",
        "body",
        "_raw_headers",
        "_raw_body",
        "reason",
        "cookies",
        "routes",
        "hook",
    ]

    def __init__(self):
        self.method = None
        self.url = None
        self.version = None
        self.headers = CaseInsensitiveDict()
        self.path = None
        self.cookies = {}
        self.body = ""
        self._raw_headers = ""
        self._raw_body = ""
        self.routes = {}
        self.hook = None
        self.auth = None

    def extract_request_line(self, request):
        """Extract HTTP method, path, and version from the request line."""
        try:
            lines = request.splitlines()
            if not lines:
                return None, None, None
            method, path, version = lines[0].split()
            self.url = path
            if "?" in path:
                path, _ = path.split("?", 1)
            if path == "/":
                path = "/index.html"
            return method, path, version
        except Exception:
            return None, None, None

    def prepare_headers(self, raw_headers):
        """Parse raw header lines into a CaseInsensitiveDict."""
        lines = raw_headers.split("\r\n")
        headers = CaseInsensitiveDict()
        for line in lines[1:]:
            if ":" in line:
                key, val = line.split(":", 1)
                headers[key.strip()] = val.strip()
        return headers

    def fetch_headers_body(self, request):
        """Split raw HTTP message into header block and body."""
        parts = request.split("\r\n\r\n", 1)
        raw_headers = parts[0]
        raw_body = parts[1] if len(parts) > 1 else ""
        return raw_headers, raw_body

    def prepare(self, request, routes=None):
        """Parse incoming HTTP request and bind matching route hook."""
        self.method, self.path, self.version = self.extract_request_line(request)
        if not self.method:
            return

        print("[Request] {} path {} version {}".format(self.method, self.path, self.version))

        self._raw_headers, self._raw_body = self.fetch_headers_body(request)
        self.headers = self.prepare_headers(self._raw_headers)
        self.body = self._raw_body

        if routes:
            self.routes = routes
            self.hook = routes.get((self.method, self.path))

        self.cookies = {}
        cookie_str = self.headers.get("cookie", "")
        if cookie_str:
            for pair in cookie_str.split(";"):
                if "=" in pair:
                    key, val = pair.strip().split("=", 1)
                    self.cookies[key.strip()] = val.strip()

    def prepare_body(self, data=None, files=None, json=None):
        """Prepare outbound request body and set Content-Length."""
        if json is not None:
            self.body = json_lib.dumps(json)
            self.headers["Content-Type"] = "application/json"
        elif data is not None:
            self.body = data
        else:
            self.body = ""
        self.prepare_content_length(self.body)

    def prepare_content_length(self, body):
        """Update Content-Length header from body byte size."""
        if body is None:
            length = 0
        elif isinstance(body, bytes):
            length = len(body)
        else:
            length = len(str(body).encode("utf-8"))
        self.headers["Content-Length"] = str(length)

    def prepare_auth(self, auth, url=""):
        """Encode Basic Auth credentials into the Authorization header."""
        self.auth = auth
        if isinstance(auth, tuple) and len(auth) == 2:
            raw = "{}:{}".format(auth[0], auth[1]).encode("utf-8")
            token = base64.b64encode(raw).decode("ascii")
            self.headers["Authorization"] = "Basic {}".format(token)

    def prepare_cookies(self, cookies):
        """Set outbound Cookie header."""
        self.headers["Cookie"] = cookies