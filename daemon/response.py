"""
daemon.response
~~~~~~~~~~~~~~~~~

Response object to construct HTTP responses for static assets, JSON APIs, and auth.
"""

import datetime
import json
import mimetypes
import os
from .dictionary import CaseInsensitiveDict

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + "/"


class Response:
    """Encapsulates HTTP response status, headers, cookies, and content."""

    __attrs__ = [
        "_content",
        "_header",
        "status_code",
        "method",
        "headers",
        "url",
        "history",
        "encoding",
        "reason",
        "cookies",
        "elapsed",
        "request",
        "body",
    ]

    def __init__(self, request=None):
        self._content = b""
        self._content_consumed = False
        self._next = None
        self.status_code = 200
        self.headers = CaseInsensitiveDict()
        self.url = None
        self.encoding = "utf-8"
        self.history = []
        self.reason = "OK"
        self.cookies = CaseInsensitiveDict()
        self.elapsed = datetime.timedelta(0)
        self.request = request

    def get_mime_type(self, path):
        """Determine MIME type from file path."""
        try:
            mime_type, _ = mimetypes.guess_type(path)
        except Exception:
            return "application/octet-stream"
        return mime_type or "application/octet-stream"

    def prepare_content_type(self, mime_type="text/html"):
        """Set Content-Type header and resolve base directory for static files."""
        if not hasattr(self, "headers") or self.headers is None:
            self.headers = CaseInsensitiveDict()

        main_type, sub_type = mime_type.split("/", 1)
        self.headers["Content-Type"] = "{}/{}".format(main_type, sub_type)

        if main_type == "text":
            if sub_type == "html":
                return BASE_DIR + "www/"
            return BASE_DIR + "static/"
        if main_type == "image":
            return BASE_DIR + "static/"
        if main_type == "application":
            if sub_type in ("javascript", "x-javascript"):
                return BASE_DIR + "static/"
            return BASE_DIR + "apps/"

        raise ValueError("Unsupported MIME type: {}".format(mime_type))

    def build_content(self, path, base_dir):
        """Read static file bytes from disk."""
        filepath = os.path.join(base_dir, path.lstrip("/"))
        print("[Response] Serving the object at location {}".format(filepath))
        try:
            with open(filepath, "rb") as f:
                content = f.read()
        except Exception as e:
            print("[Response] build_content exception: {}".format(e))
            return -1, b""
        return len(content), content

    def build_response_header(self, request):
        """Construct encoded HTTP status line and headers."""
        if not hasattr(self, "_content") or self._content is None:
            self._content = b""

        status_code = self.status_code or 200
        reason = self.reason or "OK"
        now_gmt = datetime.datetime.now(datetime.timezone.utc).strftime(
            "%a, %d %b %Y %H:%M:%S GMT"
        )

        headers = CaseInsensitiveDict({
            "Cache-Control": "no-cache",
            "Content-Type": self.headers.get("Content-Type", "text/html"),
            "Content-Length": str(len(self._content)),
            "Date": now_gmt,
            "Connection": "close",
            "Server": "Streaprous/1.0",
        })

        for key, value in self.headers.items():
            headers[key] = value

        lines = ["HTTP/1.1 {} {}".format(status_code, reason)]
        for key, value in headers.items():
            lines.append("{}: {}".format(key, value))

        for key, value in self.cookies.items():
            cookie_val = str(value)
            if "path=" not in cookie_val.lower():
                cookie_val += "; Path=/"
            lines.append("Set-Cookie: {}={}".format(key, cookie_val))

        return ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8")

    def build_notfound(self):
        """Construct a standard 404 Not Found response."""
        return (
            "HTTP/1.1 404 Not Found\r\n"
            "Accept-Ranges: bytes\r\n"
            "Content-Type: text/html\r\n"
            "Content-Length: 13\r\n"
            "Cache-Control: max-age=86000\r\n"
            "Connection: close\r\n"
            "\r\n"
            "404 Not Found"
        ).encode("utf-8")

    def build_unauthorized(self, realm="StreapRous"):
        """Construct a 401 Unauthorized response with Basic Auth challenge."""
        self.status_code = 401
        self.reason = "Unauthorized"
        self.headers["Content-Type"] = "text/plain"
        self.headers["WWW-Authenticate"] = 'Basic realm="{}"'.format(realm)
        self._content = b"401 Unauthorized"
        return self.build_response_header(self.request) + self._content

    def build_response(self, request, envelop_content=None):
        """Build full HTTP response for dynamic API payloads or static files."""
        if envelop_content is not None:
            if isinstance(envelop_content, bytes) and envelop_content.startswith(b"HTTP/1."):
                return envelop_content
            if isinstance(envelop_content, str) and envelop_content.startswith("HTTP/1."):
                return envelop_content.encode("utf-8")

            if isinstance(envelop_content, (dict, list)):
                content = json.dumps(envelop_content, ensure_ascii=False).encode("utf-8")
                content_type = "application/json"
            elif isinstance(envelop_content, bytes):
                content = envelop_content
                stripped = content.lstrip()
                content_type = (
                    "application/json"
                    if stripped.startswith((b"{", b"["))
                    else "text/plain; charset=utf-8"
                )
            else:
                content = str(envelop_content).encode("utf-8")
                stripped = content.lstrip()
                content_type = (
                    "application/json"
                    if stripped.startswith((b"{", b"["))
                    else "text/plain; charset=utf-8"
                )

            header_lines = [
                "HTTP/1.1 200 OK",
                "Cache-Control: no-cache",
                f"Content-Type: {content_type}",
                f"Content-Length: {len(content)}",
                "Connection: close",
            ]
            for k, v in getattr(self, "cookies", {}).items():
                header_lines.append(f"Set-Cookie: {k}={v}; Path=/")

            return ("\r\n".join(header_lines) + "\r\n\r\n").encode("utf-8") + content

        path = request.path
        mime_type = self.get_mime_type(path)
        print("[Response] {} path {} mime_type {}".format(request.method, path, mime_type))

        if path.endswith(".html") or mime_type == "text/html":
            base_dir = self.prepare_content_type("text/html")
        elif path.endswith(".css") or mime_type == "text/css":
            base_dir = self.prepare_content_type("text/css")
        elif path.endswith(".js") or mime_type in (
            "application/javascript",
            "text/javascript",
            "application/x-javascript",
        ):
            base_dir = self.prepare_content_type("application/javascript")
        elif mime_type.startswith("image/"):
            base_dir = self.prepare_content_type(mime_type)
        elif mime_type == "text/plain":
            base_dir = self.prepare_content_type("text/plain")
        elif mime_type == "application/json":
            base_dir = self.prepare_content_type("application/json")
        else:
            return self.build_notfound()

        content_length, content = self.build_content(path, base_dir)
        if content_length < 0:
            return self.build_notfound()

        self._content = content
        return self.build_response_header(request) + content