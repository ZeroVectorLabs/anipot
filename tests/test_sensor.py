import http.client, http.server, json, os, socket, threading, time
import pytest
from anipot import cli, sensor as sn, sensorlog
from anipot.console import ConsoleError, make_server

LOCAL = "127.0.0.1"


@pytest.fixture
def lab(tmp_path):
    log = str(tmp_path / "ev.jsonl")
    sink = sn.EventSink(log, "lab", quiet=True)
    s = sn.Sensor(sn.parse_services("ssh:0,http:0,ftp:0,telnet:0,redis:0,smb:0,tcp:0"), sink, LOCAL)
    ports = {k: v[0] for k, v in s.start().items()}
    yield ports, log, sink
    s.stop()


def talk(port, send=b"", wait=0.4, read=True):
    c = socket.create_connection((LOCAL, port), 3)
    if send:
        c.sendall(send)
    time.sleep(wait)
    out = b""
    if read:
        c.settimeout(1)
        try:
            out = c.recv(4096)
        except OSError:
            pass
    c.close()
    return out


def events(log, wait=0.3):
    time.sleep(wait)
    return [json.loads(l) for l in open(log, encoding="utf-8") if l.strip()]


def test_every_service_answers_like_the_real_thing_and_logs(lab):
    ports, log, _ = lab
    assert talk(ports["ssh"], b"SSH-2.0-paramiko_3.4.0\r\n").startswith(b"SSH-2.0-OpenSSH")
    body = b"username=admin&password=hunter2secret"
    assert b"401" in talk(ports["http"], b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n%s" % (len(body), body))
    assert b"Acme Intranet" in talk(ports["http"], b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    assert b"Backup admin" in talk(ports["http"], b"GET /internal/notes.txt HTTP/1.1\r\nUser-Agent: langchain-agent\r\n\r\n")
    assert b"220" in talk(ports["ftp"], b"USER root\r\nPASS toor-secret\r\nQUIT\r\n", 0.6)
    assert b"login:" in talk(ports["telnet"], b"admin\r\nadmin-secret\r\n", 0.6)
    assert b"NOAUTH" in talk(ports["redis"], b"*2\r\n$6\r\nCONFIG\r\n$3\r\nGET\r\n", 0.5)
    talk(ports["smb"], b"\x00\x00\x00\x2f\xffSMB" + b"\x00" * 30, read=False)
    talk(ports["tcp"], b"hello", read=False)
    ev = events(log, 0.6)
    acts = {e["action"] for e in ev}
    for want in ("ssh:new_connection", "ssh:client_banner", "http:login_attempt", "http:GET /", "ftp:login_attempt", "telnet:login_attempt",
                 "redis:CONFIG", "smb:connection", "tcp:connection", "http:GET /internal/notes.txt"):
        assert want in acts, (want, sorted(acts))
    by = {e["action"]: e for e in ev}
    assert by["ssh:client_banner"]["raw"]["client"] == "SSH-2.0-paramiko_3.4.0"
    assert by["http:login_attempt"]["raw"]["username"] == "admin" and by["http:login_attempt"]["raw"]["password_len"] == 13
    assert by["http:GET /internal/notes.txt"]["raw"]["bait"] is True
    assert by["smb:connection"]["raw"]["protocol"] == "SMB1"
    text = open(log, encoding="utf-8").read()
    assert not any(secret in text for secret in ("hunter2secret", "toor-secret", "admin-secret"))      # lengths only, never passwords


def test_commands_sent_in_one_packet_are_each_logged(lab):
    ports, log, _ = lab
    talk(ports["ftp"], b"USER a\r\nPASS b\r\nUSER c\r\nPASS dd\r\nQUIT\r\n", 0.8)
    lens = [e["raw"]["password_len"] for e in events(log) if e["action"] == "ftp:login_attempt"]
    assert lens == [1, 2]
    talk(ports["redis"], b"*1\r\n$4\r\nPING\r\n*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n", 0.6)
    assert {"redis:PING", "redis:INFO"} <= {e["action"] for e in events(log)}


def test_hostile_input_never_breaks_the_sensor_or_the_log(lab):
    ports, log, _ = lab
    talk(ports["http"], b"GET /" + b"A" * 60000 + b" HTTP/1.1\r\n\r\n")
    talk(ports["http"], b"\x00\x01\x02\xff\xfe garbage \r\n\r\n")
    talk(ports["http"], b"POST /login HTTP/1.1\r\nContent-Length: 99999999\r\n\r\nusername=a&password=b")
    talk(ports["telnet"], b"\xff\xfb\x01\xff\xfa\x1f\r\n\r\n", 0.5)
    talk(ports["redis"], b"*9999999\r\n$99999999\r\nx", 0.4)
    talk(ports["ftp"], b"USER \x1b[31mred\x07\r\n", 0.4)
    assert b"Acme" in talk(ports["http"], b"GET / HTTP/1.1\r\n\r\n")                         # still serving normally
    for l in open(log, encoding="utf-8"):
        rec = json.loads(l)                                                                  # every line is valid JSON
        assert len(l) < 4000 and not any(ord(ch) < 32 for ch in l.rstrip("\n")) and "\x1b" not in l


def test_a_flood_from_one_address_is_capped(tmp_path):
    sink = sn.EventSink(str(tmp_path / "f.jsonl"), "x", quiet=True)
    for i in range(sn.MAX_EVENTS_PER_IP_PER_MIN + 200):
        sink.emit("tcp", ("9.9.9.9", 1), 1, "tcp:connection")
    sink.emit("tcp", ("8.8.4.4", 1), 1, "tcp:connection")                                    # other addresses are unaffected
    n = sum(1 for _ in open(tmp_path / "f.jsonl", encoding="utf-8"))
    assert n == sn.MAX_EVENTS_PER_IP_PER_MIN + 1


def test_connections_beyond_the_cap_are_dropped_not_queued(tmp_path):
    sink = sn.EventSink(str(tmp_path / "c.jsonl"), "x", quiet=True)
    gate = __import__("threading").BoundedSemaphore(1)
    gate.acquire()                                                                          # the only slot is taken
    srv = sn._Server((LOCAL, 0), sn._make_handler("ssh", sink, gate))
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
    c = socket.create_connection((LOCAL, srv.server_address[1]), 3)
    c.settimeout(1)
    try:
        assert c.recv(100) == b""                                                           # closed without a banner
    except OSError:
        pass
    c.close()
    time.sleep(0.3)
    srv.shutdown(); srv.server_close()
    assert not os.path.exists(tmp_path / "c.jsonl")


def test_service_spec_parsing_and_errors():
    assert sn.parse_services("ssh,http:8000,tcp:9001") == [("ssh", 2222), ("http", 8000), ("tcp", 9001)]
    assert ("ssh", 22) in sn.parse_services("all", True)
    for bad in ("gopher", "tcp", "ssh:abc", "http:70000"):
        with pytest.raises(ValueError):
            sn.parse_services(bad)


def test_a_port_already_in_use_is_reported_not_fatal(tmp_path):
    blocker = socket.socket(); blocker.bind((LOCAL, 0)); blocker.listen(1)
    taken = blocker.getsockname()[1]
    s = sn.Sensor([("ssh", taken), ("http", 0)], sn.EventSink(str(tmp_path / "x"), "x", quiet=True), LOCAL)
    live = s.start()
    blocker.close(); s.stop()
    assert "http" in live and "ssh" not in live and any("could not start" in e for e in s.errors)


def test_webhook_fires_once_per_address_and_only_for_http_urls():
    with pytest.raises(ValueError):
        sn.Alerter("file:///etc/passwd")
    got = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200); self.end_headers()
        def log_message(self, *a): pass
    srv = http.server.HTTPServer((LOCAL, 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    a = sn.Alerter("http://%s:%d/hook" % (LOCAL, srv.server_address[1]))
    assert a.notify("1.1.1.1", "first") and not a.notify("1.1.1.1", "again") and a.notify("2.2.2.2", "other")
    time.sleep(0.6); srv.shutdown()
    assert [g["text"] for g in got].count("first") == 1 and len(got) == 2


def test_log_becomes_cases_with_the_same_detector(lab):
    ports, log, _ = lab
    talk(ports["ssh"], b"SSH-2.0-libssh_0.9\r\n")
    talk(ports["http"], b"GET /internal/notes.txt HTTP/1.1\r\nUser-Agent: langchain-agent/0.2\r\n\r\n")
    for pw in (b"a", b"bb", b"ccc"):
        talk(ports["ftp"], b"USER root\r\nPASS " + pw + b"\r\n", 0.4)
    time.sleep(0.5)
    cases, meta = sensorlog.build_live(log)
    assert len(cases) == 1 and meta["events"] >= 8 and meta["sensors"] == ["lab"]
    c = cases[0]
    assert c["actor"]["ips"][0]["ip"] == LOCAL and c["actor"]["onprem_clients"][0]["usernames_tried"] == ["root"]
    assert c["verdict"]["verdict"] in ("likely_ai_agent", "unknown")
    assert any("REAL systems" in s["title"] for s in c["remediation"]) and not any("cloudtrail" in s["command"].lower() for s in c["remediation"])


def test_sessions_split_after_a_quiet_gap():
    recs = [{"ts": t, "sensor": "s", "service": "ssh", "src_ip": "5.5.5.5", "action": "ssh:new_connection"} for t in (0, 10, 20, 100000)]
    assert sorted(sensorlog.ingest(recs)) == ["5.5.5.5#1", "5.5.5.5#2"]


# ------------------------------------------------------------------ console
def _console(tmp_path, token="", host=LOCAL):
    log = str(tmp_path / "c.jsonl")
    srv = make_server(log, host, 0, token)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, log


def _req(srv, method, path, body=None, headers=None):
    c = http.client.HTTPConnection(LOCAL, srv.server_address[1], timeout=5)
    c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse()
    data = r.read()
    c.close()
    return r.status, data, r


def test_console_refuses_to_face_the_network_without_a_token(tmp_path):
    with pytest.raises(ConsoleError, match="without a token"):
        make_server(str(tmp_path / "x"), "0.0.0.0", 0, "")
    with pytest.raises(ConsoleError, match="too short"):
        make_server(str(tmp_path / "x"), "0.0.0.0", 0, "abc")


def test_console_token_and_dns_rebinding_guard(tmp_path):
    srv, _ = _console(tmp_path, token="a-long-token-1234")
    assert _req(srv, "GET", "/cases.json")[0] == 401
    assert _req(srv, "GET", "/cases.json?token=wrong")[0] == 401
    assert _req(srv, "GET", "/cases.json?token=a-long-token-1234")[0] == 200
    assert _req(srv, "GET", "/cases.json", headers={"Authorization": "Bearer a-long-token-1234"})[0] == 200
    assert _req(srv, "GET", "/healthz")[0] == 200
    code, _, _ = _req(srv, "GET", "/cases.json?token=a-long-token-1234", headers={"Host": "evil.example.com"})
    assert code == 401                                                                       # DNS rebinding attempt
    srv.shutdown()


def test_console_security_headers_and_live_page(tmp_path):
    srv, _ = _console(tmp_path)
    code, body, r = _req(srv, "GET", "/")
    assert code == 200 and "No visitors yet" in body.decode() and "setInterval" in body.decode()
    assert "default-src 'none'" in r.getheader("Content-Security-Policy") and r.getheader("X-Frame-Options") == "DENY"
    assert r.getheader("Referrer-Policy") == "no-referrer"
    srv.shutdown()


def test_collector_validates_and_limits_what_sensors_send(tmp_path):
    srv, log = _console(tmp_path, token="a-long-token-1234")
    good = {"ts": time.time(), "sensor": "remote-1", "service": "ssh", "src_ip": "203.0.113.9", "action": "ssh:new_connection",
            "dst_port": 22, "raw": {"client": "x" * 5000, "nested": {"a": 1}}}
    lines = "\n".join([json.dumps(good), "not json", json.dumps({"ts": "no"}), json.dumps(good | {"action": "y" * 999})])
    code, data, _ = _req(srv, "POST", "/api/events?token=a-long-token-1234", lines.encode())
    assert code == 200 and json.loads(data)["accepted"] == 2
    stored = [json.loads(l) for l in open(log, encoding="utf-8")]
    assert len(stored[0]["raw"]["client"]) == 200 and "nested" not in stored[0]["raw"] and len(stored[1]["action"]) == 160
    assert _req(srv, "POST", "/api/events", b"{}")[0] == 401
    try:
        assert _req(srv, "POST", "/api/events?token=a-long-token-1234", b"x" * (1024 * 1024 + 1))[0] == 413
    except (BrokenPipeError, ConnectionResetError):
        pass                                                      # the server refused and hung up before we finished sending: also a rejection
    srv.shutdown()


def test_a_remote_sensor_forwards_to_the_console_and_a_case_appears(tmp_path):
    srv, clog = _console(tmp_path, token="a-long-token-1234")
    fwd = sn.Forwarder("http://%s:%d" % (LOCAL, srv.server_address[1]), "a-long-token-1234")
    sink = sn.EventSink(str(tmp_path / "sensor.jsonl"), "edge-1", forwarder=fwd, quiet=True)
    s = sn.Sensor([("ssh", 0)], sink, LOCAL)
    port = s.start()["ssh"][0]
    talk(port, b"SSH-2.0-OpenSSH_9.6\r\n")
    for _ in range(40):
        code, data, _ = _req(srv, "GET", "/cases.json?token=a-long-token-1234")
        cases = json.loads(data)["cases"]
        if cases:
            break
        time.sleep(0.25)
    s.stop(); fwd.stop.set(); srv.shutdown()
    assert cases and cases[0]["actor"]["ips"][0]["ip"] == LOCAL and "edge-1" in json.loads(data)["meta"]["sensors"]


# ------------------------------------------------------------------ CLI
def test_cli_sensor_runs_for_a_while_and_reports(tmp_path, capsys):
    rc = cli.main(["sensor", "--services", "ssh:0", "--bind", LOCAL, "--log", str(tmp_path / "e.jsonl"), "--duration", "0.6", "--quiet"])
    out = capsys.readouterr().out
    assert rc == 0 and "LISTENING" in out and "Stopped after" in out


def test_cli_start_runs_sensor_and_console(tmp_path, capsys):
    rc = cli.main(["start", "--services", "http:0", "--bind", LOCAL, "--console-port", "0", "--log", str(tmp_path / "e.jsonl"), "--duration", "0.6", "--quiet"])
    out = capsys.readouterr().out
    assert rc == 0 and "LIVE CONSOLE" in out and "http://127.0.0.1:" in out


def test_cli_rejects_bad_input_clearly(tmp_path, capsys):
    assert cli.main(["sensor", "--services", "gopher", "--log", str(tmp_path / "e")]) == 2
    assert "unknown service" in capsys.readouterr().out
    assert cli.main(["sensor", "--webhook", "ftp://x", "--log", str(tmp_path / "e")]) == 2
    assert cli.main(["console", "--host", "0.0.0.0", "--log", str(tmp_path / "e")]) == 2
    assert "without a token" in capsys.readouterr().out


@pytest.mark.parametrize("kind,needle", [("systemd", "ExecStart="), ("launchd", "io.anipot.sensor"), ("windows", "schtasks"), ("docker", "docker run")])
def test_service_files_for_every_system(kind, needle, capsys):
    assert cli.main(["sensor", "--print-service", kind]) == 0
    assert needle in capsys.readouterr().out
