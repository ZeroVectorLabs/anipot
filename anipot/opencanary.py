"""OpenCanary ingester: on-prem decoy logs -> Anipot Events grouped into attacker sessions.

OpenCanary writes one JSON object per line ({"node_id", "src_host", "dst_port", "logtype",
"logdata": {...}, "utc_time" | "local_time", ...}); syslog-wrapped lines ("... opencanaryd: {json}")
and gzip files are accepted too. Read-only: only reads files you give it. Never raises.

Field layout is read defensively (several fallbacks) because it varies a little between
OpenCanary versions; confirm against your version if events look empty.

Privacy: attempted PASSWORDS are never stored, only their length. Credential-stuffing logs may
contain other people's real passwords.

Honest limits (also printed by the CLI): OpenCanary is LOW-interaction. It sees logins, probes
and simple requests, not typed commands, so AI-agent verdicts here are weak and short sessions
come back "unknown". It has no session id, so sessions are grouped by source IP and split after
a quiet gap; NAT or a shared scanner can merge different actors.
"""
from __future__ import annotations

import gzip
import json
import os
import re
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional

from .models import Event

MAX_BYTES = 200 * 1024 * 1024
GAP_SECONDS = 30 * 60
NOISE = {0, 1000, 1001, 1002, 1003, 1004, 1005, 1006}      # boot / debug / ping / config
ONPREM_KINDS = ("host_honeypot", "service_canary")
LIMITS_NOTE = ("OpenCanary is low-interaction (logins, probes, simple requests, no typed commands) and has no "
               "session id: sessions are grouped by source IP. Treat AI-agent verdicts from it as weak evidence.")

# logtype -> action name (best effort from OpenCanary's logger; unknown types become opencanary:<n>)
ACTIONS = {2000: "ftp:login_attempt", 3000: "http:GET", 3001: "http:POST_login", 4000: "ssh:new_connection",
           4001: "ssh:version_sent", 4002: "ssh:login_attempt", 5000: "smb:file_open", 5001: "port:syn",
           6001: "telnet:login_attempt", 7001: "httpproxy:login_attempt", 8001: "mysql:login_attempt",
           9001: "mssql:login_attempt", 9002: "mssql:login_attempt", 10001: "tftp:request",
           11001: "ntp:monlist", 12001: "vnc:auth", 13001: "snmp:command", 14001: "rdp:connection",
           15001: "sip:request", 17001: "redis:command"}


def _read(path: str) -> str:
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rb") as fh:
        data = fh.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("file too large")
    return data.decode("utf-8", errors="replace")


def load_records(path: str) -> List[dict]:
    """All OpenCanary records under a file or folder. Never raises."""
    files: List[str] = []
    if os.path.isdir(path):
        for root, _, names in os.walk(path):
            files += [os.path.join(root, n) for n in sorted(names)
                      if n.endswith((".log", ".json", ".jsonl", ".ndjson", ".gz", ".txt"))]
    elif os.path.isfile(path):
        files = [path]
    out: List[dict] = []
    for f in files:
        try:
            text = _read(f)
        except Exception:
            continue
        for line in text.splitlines():
            i, j = line.find("{"), line.rfind("}")      # tolerates a syslog prefix
            if i < 0 or j <= i:
                continue
            try:
                rec = json.loads(line[i:j + 1])
            except ValueError:
                continue
            if isinstance(rec, dict) and "logtype" in rec:
                out.append(rec)
    return out


_TIME = re.compile(r"^\s*(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?")


def _ts(rec: dict) -> Optional[float]:
    """Unix time from utc_time (preferred) or local_time. Naive times are taken as UTC, so when only
    local_time exists the clock may be off by your UTC offset. Any fractional-second length is fine."""
    for key in ("utc_time", "local_time_adjusted", "local_time"):
        m = _TIME.match(str(rec.get(key) or ""))
        if not m:
            continue
        y, mo, d, h, mi, s = (int(x) for x in m.groups()[:6])
        micro = int((m.group(7) or "0").ljust(6, "0")[:6])
        try:
            return datetime(y, mo, d, h, mi, s, micro, tzinfo=timezone.utc).timestamp()
        except ValueError:
            continue
    return None


def _s(v, n=200) -> str:
    return str(v)[:n] if v is not None else ""


def to_event(rec: dict) -> Optional[Event]:
    try:
        lt = int(rec.get("logtype"))
    except (TypeError, ValueError):
        return None
    ts = _ts(rec)
    if lt in NOISE or ts is None:
        return None
    data = rec.get("logdata") if isinstance(rec.get("logdata"), dict) else {}
    action = ACTIONS.get(lt, "opencanary:%d" % lt)
    path = data.get("PATH") or data.get("path")
    if lt in (3000, 3001) and path:
        action = "%s %s" % (action, _s(path))            # http:GET /wp-login.php
    raw = {"logtype": lt, "port": rec.get("dst_port")}
    for key, name in (("USERNAME", "username"), ("USERAGENT", "user_agent"), ("REMOTEVERSION", "client"),
                      ("FILENAME", "filename"), ("PATH", "path"), ("DOMAIN", "domain")):
        if data.get(key) not in (None, ""):
            raw[name] = _s(data[key])
    if data.get("PASSWORD") is not None:
        raw["password_len"] = len(str(data["PASSWORD"]))         # never the password itself
    return Event(ts=ts, session=_s(rec.get("src_host")) or "unknown", action=_s(action),
                 target=_s(rec.get("node_id")), source_ip=_s(rec.get("src_host")), raw=raw)


def ingest(records: Iterable[dict], decoy_names: Optional[List[str]] = None,
           gap_seconds: float = GAP_SECONDS) -> Dict[str, List[Event]]:
    """Group events into sessions by source IP, split after `gap_seconds` of silence.
    If decoy_names is given, only events from those nodes are kept. Returns {session_key: [Event]}."""
    keep = set(decoy_names) if decoy_names else None
    by_ip: Dict[str, List[Event]] = {}
    for rec in records:
        ev = to_event(rec)
        if ev and (keep is None or ev.target in keep):
            by_ip.setdefault(ev.source_ip or ev.session, []).append(ev)
    sessions: Dict[str, List[Event]] = {}
    for ip, evs in sorted(by_ip.items()):
        evs.sort(key=lambda e: e.ts)
        chunks: List[List[Event]] = [[evs[0]]]
        for e in evs[1:]:
            if e.ts - chunks[-1][-1].ts > gap_seconds:
                chunks.append([])
            chunks[-1].append(e)
        for n, chunk in enumerate(chunks, 1):
            key = ip if len(chunks) == 1 else "%s#%d" % (ip, n)
            for e in chunk:
                e.session = key
            sessions[key] = chunk
    return sessions


def decoy_names_from_report(report_path: str) -> List[str]:
    """On-prem decoy node names from the report.json that `anipot scan` wrote."""
    try:
        with open(report_path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return []
    names = set()
    for part in (data.get("combined"), data.get("onprem"), data):
        for s in (part or {}).get("decoys", []) if isinstance(part, dict) else []:
            if isinstance(s, dict) and s.get("kind") in ONPREM_KINDS and s.get("name"):
                names.add(s["name"])
    return sorted(names)
