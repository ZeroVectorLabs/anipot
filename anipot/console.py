"""The Anipot console: a small web server that shows cases LIVE from a sensor's event log, and also collects events from many sensors.

Security: it binds to 127.0.0.1 by default. Listening on any other address REQUIRES a token (so nobody on the network can read your cases
or inject fake events). Requests are checked against DNS-rebinding, responses carry strict headers, uploads are size-capped and every
event is re-validated and size-limited before it is stored."""
import hmac
import http.server
import json
import os
import socketserver
import threading
import time
from typing import Optional
from urllib.parse import parse_qs, urlparse

from .investigation_page import render_investigation
from .sensorlog import MAX_LINE, build_live, valid_record

MAX_BODY = 1024 * 1024
LOOPBACK = ("127.0.0.1", "localhost", "::1")


class ConsoleError(Exception):
    pass


def _clip(v, n):
    return v[:n] if isinstance(v, str) else v


def sanitize_record(r: dict) -> Optional[dict]:
    """A record from the network: keep only known fields, bounded in size."""
    if not valid_record(r):
        return None
    raw = r.get("raw") if isinstance(r.get("raw"), dict) else {}
    keep = {}
    for k, v in list(raw.items())[:24]:
        if isinstance(v, (str, int, float, bool)) or v is None:
            keep[_clip(str(k), 40)] = _clip(v, 200)
    return {"ts": float(r["ts"]), "sensor": _clip(str(r.get("sensor", "sensor")), 40), "service": _clip(r["service"], 12),
            "src_ip": _clip(r["src_ip"], 45), "src_port": r.get("src_port") if isinstance(r.get("src_port"), int) else 0,
            "dst_port": r.get("dst_port") if isinstance(r.get("dst_port"), int) else 0, "action": _clip(r["action"], 160), "raw": keep}


class State:
    def __init__(self, log: str, report: Optional[dict], token: str):
        self.log, self.report, self.token = log, report, token
        self.lock = threading.Lock()
        self._key, self._val = None, ([], {})

    def snapshot(self):
        try:
            st = os.stat(self.log)
            key = (st.st_mtime_ns, st.st_size)
        except OSError:
            key = None
        with self.lock:
            if key != self._key or self._val is None:
                self._val = build_live(self.log, self.report) if key else ([], {"events": 0, "sensors": [], "addresses": 0, "last_event": None, "notes": []})
                self._key = key
            return self._val

    def limits_text(self, meta: dict) -> str:
        if not meta.get("events"):
            return "LIVE. No events yet."
        last = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(meta["last_event"])) if meta.get("last_event") else "never"
        return ("LIVE (updates every 5 seconds). %d events from %d address(es), sensors: %s. Last event %s. "
                "Verdicts are weak evidence: a low-interaction decoy sees connections, logins and probes, not typed commands." %
                (meta["events"], meta["addresses"], ", ".join(meta["sensors"]) or "none", last))

    def append(self, lines) -> int:
        n = 0
        with self.lock:
            with open(self.log, "a", encoding="utf-8") as fh:
                for ln in lines:
                    try:
                        rec = sanitize_record(json.loads(ln))
                    except ValueError:
                        continue
                    if rec:
                        fh.write(json.dumps(rec) + "\n")
                        n += 1
            self._key = None
        return n


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "anipot-console"
    state: State = None
    allowed_hosts: tuple = ()

    def log_message(self, *a):                   # no access log: URLs can carry the token
        pass

    def _send(self, code: int, body: bytes, ctype: str = "text/html; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:")
        self.end_headers()
        self.wfile.write(body)

    def _authorised(self) -> bool:
        if self.allowed_hosts and self.headers.get("Host", "") not in self.allowed_hosts:
            return False                         # DNS rebinding guard for loopback-only consoles
        tok = self.state.token
        if not tok:
            return True
        given = parse_qs(urlparse(self.path).query).get("token", [""])[0]
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            given = auth[7:]
        return hmac.compare_digest(given.encode(), tok.encode())

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/healthz":
            return self._send(200, b"ok", "text/plain")
        if not self._authorised():
            return self._send(401, b"Unauthorized. Open the console with ?token=YOUR_TOKEN", "text/plain")
        cases, meta = self.state.snapshot()
        limits = self.state.limits_text(meta)
        if path == "/cases.json":
            return self._send(200, json.dumps({"cases": cases, "limits": limits, "meta": meta}).encode(), "application/json")
        if path in ("/", "/index.html", "/investigation.html"):
            html = render_investigation(cases, "live console", {"investigation": "/" }, live=True, limits=limits)
            return self._send(200, html.encode("utf-8"))
        return self._send(404, b"Not found", "text/plain")

    def do_POST(self):
        if urlparse(self.path).path != "/api/events":
            return self._send(404, b"Not found", "text/plain")
        if not self._authorised():
            return self._send(401, b"Unauthorized", "text/plain")
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            n = -1
        if n < 0 or n > MAX_BODY:
            return self._send(413, b"Body too large (max 1 MB)", "text/plain")
        body = self.rfile.read(n).decode("utf-8", "replace")
        lines = [ln for ln in body.split("\n") if ln.strip() and len(ln) <= MAX_LINE][:2000]
        return self._send(200, json.dumps({"accepted": self.state.append(lines)}).encode(), "application/json")


class _Srv(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def make_server(log: str, host: str = "127.0.0.1", port: int = 8686, token: str = "", report: Optional[dict] = None) -> _Srv:
    if host not in LOOPBACK and not token:
        raise ConsoleError("Refusing to listen on %s without a token: anyone on that network could read your cases or inject events.\n"
                           "Add --token <long random string> (or set ANIPOT_TOKEN), or keep the default --host 127.0.0.1." % host)
    if token and len(token) < 8:
        raise ConsoleError("The token is too short (use at least 8 characters, ideally a long random string).")
    os.makedirs(os.path.dirname(os.path.abspath(log)) or ".", exist_ok=True)
    handler = type("H", (Handler,), {"state": State(log, report, token), "allowed_hosts": ()})
    srv = _Srv((host, port), handler)
    if host in LOOPBACK:
        p = srv.server_address[1]
        handler.allowed_hosts = ("127.0.0.1:%d" % p, "localhost:%d" % p, "[::1]:%d" % p)
    return srv
