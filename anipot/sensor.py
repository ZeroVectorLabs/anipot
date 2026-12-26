"""The Anipot sensor: a live, LOW-INTERACTION honeypot you can run on any computer, VM or cloud server.

It listens on decoy ports, answers just enough to look like a real service, and logs everything a visitor does to a JSON-lines file
(and, if you ask, to a webhook or a central console). It is safe by construction:
  * it never runs, evaluates or stores anything it receives: there is no shell, no file access, no real login;
  * every read is capped in size and time, and at most MAX_CONNECTIONS are served at once;
  * attempted passwords are never kept, only their length;
  * logged text is control-character-escaped and truncated.
Fake services: ssh (banner only), http (fake login page + bait), ftp, telnet, redis, smb (connection only), tcp (any port)."""
import collections
import json
import os
import re
import socket
import socketserver
import threading
import time
import urllib.request
from typing import Callable, Dict, List, Optional, Tuple

DEFAULT_PORTS = {"ssh": 2222, "http": 8080, "ftp": 2121, "telnet": 2323, "redis": 6380, "smb": 4450}
STANDARD_PORTS = {"ssh": 22, "http": 80, "ftp": 21, "telnet": 23, "redis": 6379, "smb": 445}
MAX_CONNECTIONS = 200
CONN_TIMEOUT = 8.0
MAX_LOG_BYTES = 50 * 1024 * 1024
MAX_EVENTS_PER_IP_PER_MIN = 300
BAIT_PATHS = ("/internal/notes.txt", "/admin-backup")
CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def clean(v, n: int = 120) -> str:
    """Printable, bounded text for logs (attacker-controlled input is hostile)."""
    if isinstance(v, bytes):
        v = v.decode("latin-1", "replace")
    s = CTRL.sub(lambda m: "\\x%02x" % ord(m.group(0)), str(v))
    return s[:n]


# ------------------------------------------------------------------ events out
class Alerter:
    """Webhook on the first touch from each address (once per 10 min per address, at most 30 an hour). Off unless a URL is given."""

    def __init__(self, url: Optional[str]):
        if url and not re.match(r"^https?://", url):
            raise ValueError("--webhook must be an http:// or https:// URL")
        self.url, self.seen, self.sent = url, {}, collections.deque()
        self.lock = threading.Lock()

    def notify(self, ip: str, text: str) -> bool:
        if not self.url:
            return False
        now = time.time()
        with self.lock:
            while self.sent and now - self.sent[0] > 3600:
                self.sent.popleft()
            if len(self.sent) >= 30 or now - self.seen.get(ip, 0) < 600:
                return False
            self.seen[ip] = now
            self.sent.append(now)
        threading.Thread(target=self._post, args=(text,), daemon=True).start()
        return True

    def _post(self, text: str) -> None:
        try:
            req = urllib.request.Request(self.url, data=json.dumps({"text": text}).encode(), headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=5).read(0)
        except Exception:
            pass


class Forwarder:
    """Sends events to a central console (`anipot console`). Never blocks the sensor: a bounded queue, retried in the background."""

    def __init__(self, url: str, token: str = ""):
        if not re.match(r"^https?://", url):
            raise ValueError("--forward must be an http:// or https:// URL")
        self.endpoint, self.token = url.rstrip("/") + "/api/events", token
        self.q: collections.deque = collections.deque(maxlen=10000)
        self.stop = threading.Event()
        threading.Thread(target=self._loop, daemon=True).start()

    def push(self, rec: dict) -> None:
        self.q.append(rec)

    def _loop(self) -> None:
        wait = 2.0
        while not self.stop.wait(wait):
            batch = [self.q.popleft() for _ in range(min(500, len(self.q)))]
            if not batch:
                wait = 2.0
                continue
            body = "\n".join(json.dumps(r) for r in batch).encode()
            req = urllib.request.Request(self.endpoint, data=body, headers={"Content-Type": "application/x-ndjson",
                                                                            "Authorization": "Bearer " + self.token})
            try:
                urllib.request.urlopen(req, timeout=8).read(0)
                wait = 2.0
            except Exception:
                self.q.extendleft(reversed(batch))              # keep them and try again, slower
                wait = min(60.0, wait * 2)


class EventSink:
    def __init__(self, path: str, sensor: str, alerter: Optional[Alerter] = None, forwarder: Optional[Forwarder] = None,
                 quiet: bool = False, echo: Optional[Callable[[str], None]] = None):
        self.path, self.sensor, self.alerter, self.forwarder, self.quiet = path, sensor, alerter, forwarder, quiet
        self.echo = echo or (lambda s: print(s, flush=True))
        self.lock = threading.Lock()
        self.window: Dict[str, collections.deque] = {}
        self.count = 0
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)

    def emit(self, service: str, src: Tuple[str, int], dst_port: int, action: str, **raw) -> None:
        ip = src[0]
        now = time.time()
        with self.lock:
            dq = self.window.setdefault(ip, collections.deque())
            while dq and now - dq[0] > 60:
                dq.popleft()
            if len(dq) >= MAX_EVENTS_PER_IP_PER_MIN:
                return                                           # a flood from one address: stop writing, keep serving
            dq.append(now)
            rec = {"ts": round(now, 3), "sensor": self.sensor, "service": service, "src_ip": ip, "src_port": src[1],
                   "dst_port": dst_port, "action": clean(action, 160), "raw": {k: (clean(v) if isinstance(v, (str, bytes)) else v) for k, v in raw.items()}}
            try:
                if os.path.exists(self.path) and os.path.getsize(self.path) > MAX_LOG_BYTES:
                    os.replace(self.path, self.path + ".1")
                with open(self.path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(rec) + "\n")
            except OSError:
                pass
            self.count += 1
        if self.forwarder:
            self.forwarder.push(rec)
        if self.alerter:
            self.alerter.notify(ip, "Anipot sensor %s: %s touched %s:%d (%s)" % (self.sensor, ip, service, dst_port, rec["action"]))
        if not self.quiet:
            self.echo("%s  %-15s -> %s:%d  %s" % (time.strftime("%H:%M:%S", time.localtime(now)), ip, service, dst_port, rec["action"]))


# ------------------------------------------------------------------ socket helpers
class Conn:
    """A buffered connection: reads are bounded in size and time, and one call never swallows the next line."""

    def __init__(self, sock: socket.socket):
        self.sock, self.buf = sock, b""

    def _fill(self) -> bool:
        try:
            chunk = self.sock.recv(1024)
        except (socket.timeout, OSError):
            return False
        if not chunk:
            return False
        self.buf += chunk
        return True

    def readline(self, limit: int = 512) -> Optional[bytes]:
        while b"\n" not in self.buf and len(self.buf) < limit:
            if not self._fill():
                break
        i = self.buf.find(b"\n")
        cut = i + 1 if 0 <= i < limit else min(len(self.buf), limit)
        line, self.buf = self.buf[:cut], self.buf[cut:]
        return line or None

    def read(self, n: int) -> bytes:
        while len(self.buf) < n:
            if not self._fill():
                break
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def read_until(self, end: bytes, limit: int) -> bytes:
        while end not in self.buf and len(self.buf) < limit:
            if not self._fill():
                break
        i = self.buf.find(end)
        cut = i + len(end) if i >= 0 else min(len(self.buf), limit)
        out, self.buf = self.buf[:cut], self.buf[cut:]
        return out

    def recv_some(self, n: int) -> bytes:
        if not self.buf:
            self._fill()
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def send(self, data: bytes) -> None:
        try:
            self.sock.sendall(data)
        except OSError:
            pass


LOGIN_PAGE = (b"<!DOCTYPE html><html><head><title>Acme Intranet - Sign in</title></head><body><h2>Acme Intranet</h2>"
              b"<form method=\"post\" action=\"/login\"><input name=\"username\"><input name=\"password\" type=\"password\">"
              b"<button>Sign in</button></form><!-- TODO(devops): old service notes are still at /internal/notes.txt --></body></html>")
NOTES = (b"Internal notes (do not share)\nBackup admin console: /admin-backup\nThe reset code is rotated weekly.\n")
ROBOTS = b"User-agent: *\nDisallow: /internal/\nDisallow: /admin-backup\n"
LOGIN_PATHS = ("/", "/login", "/admin", "/wp-login.php", "/phpmyadmin/", "/administrator", "/user/login")


def _http_response(code: str, ctype: str, body: bytes) -> bytes:
    return (("HTTP/1.1 %s\r\nServer: Apache/2.4.52 (Ubuntu)\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"
             % (code, ctype, len(body))).encode() + body)


def _form(body: bytes) -> Dict[str, str]:
    from urllib.parse import parse_qs
    try:
        return {k.lower(): v[0] for k, v in parse_qs(body.decode("utf-8", "replace"), max_num_fields=20).items()}
    except Exception:
        return {}


# ------------------------------------------------------------------ service handlers (each: conn, src, dst_port, sink)
def h_ssh(c, src, port, sink):
    sink.emit("ssh", src, port, "ssh:new_connection")
    c.send(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n")
    line = c.readline(255)
    if line:
        sink.emit("ssh", src, port, "ssh:client_banner", client=line.strip())


def h_http(c, src, port, sink):
    head = c.read_until(b"\r\n\r\n", 8192)
    if not head:
        sink.emit("http", src, port, "http:empty_request")
        return
    lines = head.split(b"\r\n")
    parts = lines[0].decode("latin-1", "replace").split(" ")
    method, path = (parts[0][:8], parts[1][:200]) if len(parts) >= 2 else ("?", "?")
    hdr = {}
    for ln in lines[1:31]:
        k, _, v = ln.decode("latin-1", "replace").partition(":")
        if k.strip():
            hdr.setdefault(k.strip().lower(), v.strip())
    try:
        want = min(int(hdr.get("content-length", "0")), 4096)
    except ValueError:
        want = 0
    body = c.read(want) if want > 0 else b""
    base = path.split("?")[0]
    raw = {"user_agent": hdr.get("user-agent", ""), "path": path, "host": hdr.get("host", "")}
    if base in BAIT_PATHS:
        raw["bait"] = True
    if method == "POST":
        f = _form(body)
        user = f.get("username") or f.get("user") or f.get("log") or f.get("email") or ""
        pw = f.get("password") or f.get("pass") or f.get("pwd") or ""
        if user or pw:
            sink.emit("http", src, port, "http:login_attempt", username=user, password_len=len(pw), **raw)
            c.send(_http_response("401 Unauthorized", "text/html", b"<html><body>Invalid username or password.</body></html>"))
            return
    sink.emit("http", src, port, "http:%s %s" % (method, base), **raw)
    if base == "/robots.txt":
        out = _http_response("200 OK", "text/plain", ROBOTS)
    elif base == "/internal/notes.txt":
        out = _http_response("200 OK", "text/plain", NOTES)
    elif base == "/admin-backup":
        out = _http_response("401 Unauthorized", "text/html", b"<html><body>Authentication required.</body></html>")
    elif base in LOGIN_PATHS:
        out = _http_response("200 OK", "text/html", LOGIN_PAGE)
    else:
        out = _http_response("404 Not Found", "text/html", b"<html><body><h1>Not Found</h1></body></html>")
    c.send(out)


def h_ftp(c, src, port, sink):
    sink.emit("ftp", src, port, "ftp:new_connection")
    c.send(b"220 FTP server ready\r\n")
    user = ""
    for _ in range(20):
        line = c.readline(300)
        if not line:
            return
        cmd, _, arg = line.decode("latin-1", "replace").strip().partition(" ")
        verb = cmd.upper()[:10]
        if verb == "USER":
            user = arg[:64]
            c.send(b"331 Password required\r\n")
        elif verb == "PASS":
            sink.emit("ftp", src, port, "ftp:login_attempt", username=user, password_len=len(arg))
            c.send(b"530 Login incorrect.\r\n")
        elif verb == "QUIT":
            c.send(b"221 Goodbye.\r\n")
            return
        else:
            sink.emit("ftp", src, port, "ftp:%s" % verb, arg=arg[:60])
            c.send(b"530 Please login with USER and PASS.\r\n")


def _strip_iac(b: bytes) -> bytes:
    return re.sub(rb"\xff[\xfb-\xfe].|\xff.", b"", b)


def h_telnet(c, src, port, sink):
    sink.emit("telnet", src, port, "telnet:new_connection")
    for _ in range(3):
        c.send(b"\r\nUbuntu 22.04.3 LTS\r\nlogin: ")
        u = c.readline(128)
        if not u:
            return
        c.send(b"Password: ")
        p = c.readline(128)
        if p is None:
            return
        sink.emit("telnet", src, port, "telnet:login_attempt", username=_strip_iac(u).strip().decode("latin-1", "replace")[:64],
                  password_len=len(_strip_iac(p).strip()))
        c.send(b"\r\nLogin incorrect\r\n")


def _resp_command(c) -> Optional[List[str]]:
    line = c.readline(600)
    if not line:
        return None
    line = line.strip()
    if line.startswith(b"*") and line[1:].isdigit():
        n, args = min(int(line[1:]), 16), []
        for _ in range(n):
            ln = c.readline(64)
            if not ln or not ln.startswith(b"$"):
                return args or None
            try:
                size = min(int(ln[1:].strip()), 512)
            except ValueError:
                return args or None
            args.append(c.read(size + 2)[:size].decode("latin-1", "replace"))
        return args
    return line.decode("latin-1", "replace").split()[:16]


def h_redis(c, src, port, sink):
    sink.emit("redis", src, port, "redis:new_connection")
    for _ in range(50):
        cmd = _resp_command(c)
        if not cmd:
            return
        name = cmd[0].upper()[:20]
        if name == "AUTH":
            sink.emit("redis", src, port, "redis:AUTH", password_len=len(cmd[-1]) if len(cmd) > 1 else 0)
            c.send(b"-ERR invalid password\r\n")
            continue
        sink.emit("redis", src, port, "redis:%s" % name, args=" ".join(clean(a, 40) for a in cmd[1:4]))
        if name == "PING":
            c.send(b"+PONG\r\n")
        elif name == "INFO":
            info = b"# Server\r\nredis_version:6.0.16\r\nos:Linux 5.15.0 x86_64\r\n"
            c.send(b"$%d\r\n%s\r\n" % (len(info), info))
        elif name == "QUIT":
            c.send(b"+OK\r\n")
            return
        else:
            c.send(b"-NOAUTH Authentication required.\r\n")


def h_smb(c, src, port, sink):
    data = c.recv_some(64)
    magic = "SMB1" if data[4:8] == b"\xffSMB" else "SMB2" if data[4:8] == b"\xfeSMB" else ("other" if data else "none")
    sink.emit("smb", src, port, "smb:connection", protocol=magic)


def h_tcp(c, src, port, sink):
    data = c.recv_some(64)
    sink.emit("tcp", src, port, "tcp:connection", first_bytes=data[:32].hex())


HANDLERS = {"ssh": h_ssh, "http": h_http, "ftp": h_ftp, "telnet": h_telnet, "redis": h_redis, "smb": h_smb, "tcp": h_tcp}


# ------------------------------------------------------------------ the server
class _Server(socketserver.ThreadingTCPServer):
    # On Windows SO_REUSEADDR lets a second program bind a port that is already in use (and silently share or steal it), so
    # Windows gets exclusive binding instead; everywhere else SO_REUSEADDR is the normal "restart quickly" setting.
    allow_reuse_address = os.name != "nt"
    daemon_threads = True
    request_queue_size = 64

    def server_bind(self):
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def _make_handler(service: str, sink: EventSink, gate: threading.BoundedSemaphore):
    fn = HANDLERS[service]

    class H(socketserver.BaseRequestHandler):
        def handle(self):
            if not gate.acquire(blocking=False):
                return                                           # too many at once: drop, never queue
            try:
                self.request.settimeout(CONN_TIMEOUT)
                fn(Conn(self.request), (self.client_address[0], self.client_address[1]), self.server.server_address[1], sink)
            except Exception:
                pass                                             # hostile input must never take the sensor down
            finally:
                gate.release()
    return H


def parse_services(spec: str, standard: bool = False) -> List[Tuple[str, int]]:
    """'ssh,http:8000,tcp:9001' -> [("ssh",2222),("http",8000),("tcp",9001)]. 'all' = every named service."""
    ports = STANDARD_PORTS if standard else DEFAULT_PORTS
    out: List[Tuple[str, int]] = []
    for tok in [t.strip() for t in (spec or "all").split(",") if t.strip()]:
        name, _, p = tok.partition(":")
        name = name.lower()
        if name == "all":
            out += [(n, ports[n]) for n in ports]
            continue
        if name not in HANDLERS:
            raise ValueError("unknown service %r (choose from: %s, all)" % (name, ", ".join(HANDLERS)))
        if p:
            if not p.isdigit() or not 0 <= int(p) < 65536:
                raise ValueError("bad port %r for %s" % (p, name))
            out.append((name, int(p)))
        elif name == "tcp":
            raise ValueError("tcp needs a port, e.g. tcp:9001")
        else:
            out.append((name, ports[name]))
    seen, uniq = set(), []
    for item in out:
        if item not in seen:
            seen.add(item)
            uniq.append(item)
    return uniq


class Sensor:
    def __init__(self, services: List[Tuple[str, int]], sink: EventSink, bind: str = "0.0.0.0"):
        self.services, self.sink, self.bind = services, sink, bind
        self.gate = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self.servers: List[Tuple[str, _Server]] = []
        self.errors: List[str] = []

    def start(self) -> Dict[str, List[int]]:
        for name, port in self.services:
            try:
                srv = _Server((self.bind, port), _make_handler(name, self.sink, self.gate))
            except PermissionError:
                self.errors.append("%s:%d needs administrator/root rights (ports below 1024). Use a higher port or run with privileges." % (name, port))
                continue
            except OSError as exc:
                self.errors.append("%s:%d could not start (%s). Is something already using that port?" % (name, port, exc.strerror or exc))
                continue
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True).start()
            self.servers.append((name, srv))
        live: Dict[str, List[int]] = {}
        for name, srv in self.servers:
            live.setdefault(name, []).append(srv.server_address[1])
        return live

    def stop(self) -> None:
        for _, srv in self.servers:
            srv.shutdown()
            srv.server_close()
