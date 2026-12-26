"""On-prem / standalone network parser: nmap XML and CSV inventory -> Graph. Stdlib only.

Read-only: only reads files it is given, never scans or touches the network (discovery lives in discover.py).
Lateral-movement model: host A reaches host B when they share a subnet (an empty subnet means one
flat network) and B exposes a lateral service. Jump hosts / bastions (and domain controllers'
admin tooling is NOT assumed) additionally bridge across subnets.
"""
from __future__ import annotations

import csv
import io
import os
import re
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional, Set

from anipot.models import Asset, Graph

LATERAL_PORTS = {22, 445, 3389, 5985, 5986}
DB_PORTS = {1433, 1521, 3306, 5432, 27017, 6379}
DB_NAMES = ("postgres", "mysql", "mssql", "ms-sql", "oracle", "mongodb", "redis", "mariadb")
NAME_PORT = {"ssh": 22, "telnet": 23, "ftp": 21, "smb": 445, "microsoft-ds": 445, "rdp": 3389,
             "ms-wbt-server": 3389, "winrm": 5985, "http": 80, "https": 443, "postgres": 5432,
             "postgresql": 5432, "mysql": 3306, "mssql": 1433, "ms-sql-s": 1433, "ldap": 389,
             "kerberos": 88, "kerberos-sec": 88, "oracle": 1521, "mongodb": 27017, "redis": 6379}
MAX_BYTES = 20 * 1024 * 1024


def _read(path: str) -> str:
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return ""
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except Exception:
        return ""


def _slug(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "-", s.strip())


def _subnet24(ip: str) -> str:
    m = re.match(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$", ip or "")
    return "%s.%s.%s.0/24" % m.groups() if m else ""


def _valid_ip(ip: str) -> bool:
    m = re.match(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$", ip or "")
    return bool(m) and all(int(x) <= 255 for x in m.groups())


class _Rec:
    def __init__(self, key: str):
        self.key = key
        self.hostname = ""
        self.ip = ""
        self.os = ""
        self.role = ""
        self.subnet = ""
        self.tags: Set[str] = set()
        self.ports: Set[int] = set()
        self.svc_names: Set[str] = set()
        self.smb1 = False


def _parse_services(text: str, rec: _Rec) -> None:
    for tok in re.split(r"[;|]", text or ""):
        tok = tok.strip()
        if not tok:
            continue
        port_s, _, name = tok.partition("/")
        name = name.strip().lower()
        if port_s.strip().isdigit() and 0 < int(port_s) < 65536:
            rec.ports.add(int(port_s))
        elif port_s.strip().lower() in NAME_PORT and not name:
            name = port_s.strip().lower()
            rec.ports.add(NAME_PORT[name])
        else:
            continue
        if name:
            rec.svc_names.add(name)
            if name in ("smb1", "smbv1"):
                rec.smb1 = True
                rec.ports.add(445)


def _merge(recs: Dict[str, _Rec], key: str, ip: str) -> _Rec:
    # merge by ip when known, so nmap + csv for the same machine combine
    for r in recs.values():
        if ip and r.ip == ip:
            return r
    return recs.setdefault(key, _Rec(key))


def _load_csv(path: str, recs: Dict[str, _Rec]) -> None:
    text = _read(path)
    if not text:
        return
    try:
        reader = csv.DictReader(io.StringIO(text))
        rows = list(reader)
    except Exception:
        return
    for row in rows:
        try:
            row = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items() if k}
            host, ip = row.get("hostname", ""), row.get("ip", "")
            if ip and not _valid_ip(ip):
                continue
            if not host and not ip:
                continue
            r = _merge(recs, host or ip, ip)
            r.hostname = r.hostname or host
            r.ip = r.ip or ip
            r.os = r.os or row.get("os", "")
            r.role = r.role or row.get("role", "").lower()
            r.subnet = r.subnet or row.get("subnet", "")
            r.tags |= {t.strip().lower() for t in re.split(r"[;|,]", row.get("tags", "")) if t.strip()}
            _parse_services(row.get("services", ""), r)
        except Exception:
            continue


def _load_nmap(path: str, recs: Dict[str, _Rec]) -> None:
    text = _read(path)
    if not text or "<nmaprun" not in text or "<!ENTITY" in text:
        return
    text = re.sub(r"<!DOCTYPE[^>]*>", "", text)
    try:
        root = ET.fromstring(text)
    except Exception:
        return
    for h in root.iter("host"):
        try:
            st = h.find("status")
            if st is not None and st.get("state") not in (None, "up"):
                continue
            ip = ""
            for a in h.findall("address"):
                if a.get("addrtype") == "ipv4":
                    ip = a.get("addr", "")
            name = ""
            for hn in h.findall("hostnames/hostname"):
                name = hn.get("name", "")
                break
            if not ip or not _valid_ip(ip):
                continue
            r = _merge(recs, name or ip, ip)
            r.hostname = r.hostname or name
            r.ip = r.ip or ip
            for p in h.findall("ports/port"):
                state = p.find("state")
                if state is None or state.get("state") != "open":
                    continue
                if not (p.get("portid") or "").isdigit():
                    continue
                r.ports.add(int(p.get("portid")))
                sv = p.find("service")
                if sv is not None and sv.get("name"):
                    r.svc_names.add(sv.get("name").lower())
                    if sv.get("product") and "smbv1" in sv.get("product", "").lower():
                        r.smb1 = True
            for osm in h.findall("os/osmatch"):
                r.os = r.os or osm.get("name", "")
                break
            for sc in h.iter("script"):
                out = (sc.get("output") or "")
                if "NT LM 0.12" in out or "SMBv1" in out:
                    r.smb1 = True
        except Exception:
            continue


def _role_flags(r: _Rec) -> Dict[str, bool]:
    blob = " ".join([r.hostname, r.role, r.os] + sorted(r.tags)).lower()
    f = {}
    if re.search(r"domain.?controller|\bdc\d*\b|(^|[-_.])dc\d*([-_.]|$)|jump|bastion|\bpam\b", blob) \
            or {"ldap", "kerberos", "kerberos-sec"} <= r.svc_names:
        f["_admin"] = True
    if re.search(r"file.?server|\bnas\b|(^|[-_.])fs\d*([-_.]|$)|pii|customer", blob):
        f["_pii"] = True
    if re.search(r"database|\bdb\b|(^|[-_.])db\d*([-_.]|$)|sql", blob) or (r.ports & DB_PORTS):
        f["_db"] = True
    return f


def _is_jump(r: _Rec) -> bool:
    return bool(re.search(r"jump|bastion", " ".join([r.hostname, r.role] + sorted(r.tags)).lower()))


def parse_network(path: str) -> Graph:
    g = Graph()
    g.add_asset(Asset("internet", "pseudo", "internet"))
    recs: Dict[str, _Rec] = {}
    files: List[str] = []
    try:
        if os.path.isdir(path):
            for root, _d, names in os.walk(path):
                files += [os.path.join(root, n) for n in sorted(names)]
            files.sort()
        elif os.path.isfile(path):
            files = [path]
    except Exception:
        files = []
    for f in files:
        low = f.lower()
        try:
            if low.endswith(".csv"):
                _load_csv(f, recs)
            elif low.endswith(".xml"):
                _load_nmap(f, recs)
        except Exception:
            continue

    hosts = []
    for key in sorted(recs):
        r = recs[key]
        name = r.hostname or r.ip
        hid = "host." + _slug(name)
        subnet = r.subnet or _subnet24(r.ip)
        attrs = {"ip": r.ip, "os": r.os, "role": r.role, "ports": sorted(r.ports),
                 "subnet": subnet, "hostname": r.hostname or name,
                 "services": sorted(r.svc_names)}
        attrs.update(_role_flags(r))
        if _is_jump(r):
            attrs["_jump"] = True
        if r.tags & {"dmz", "internet", "foothold"}:
            attrs["_internet_ports"] = sorted(r.ports)
        weak = []
        if 23 in r.ports or "telnet" in r.svc_names:
            weak.append("telnet")
        if 21 in r.ports or "ftp" in r.svc_names:
            weak.append("ftp")
        if r.smb1 or "smb1" in r.tags:
            weak.append("smb1")
        if any("default-cred" in t or "default_cred" in t for t in r.tags):
            weak.append("default-credentials")
        if weak:
            attrs["_weak_services"] = weak
        g.add_asset(Asset(hid, "host", _slug(name), attrs=attrs, tags={t: "true" for t in sorted(r.tags)},
                          source_file=os.path.basename(path)))
        hosts.append((hid, r, attrs))

    lateral = LATERAL_PORTS | DB_PORTS
    for hid, r, attrs in hosts:
        if "_internet_ports" in attrs:
            g.add_edge("internet", hid, "reaches",
                       "assumed attacker foothold (breach starts here)" if "foothold" in g.assets[hid].tags else "internet-facing host")
    for sid, sr, sa in hosts:
        for did, dr, da in hosts:
            if sid == did or not (set(da["ports"]) & lateral):
                continue
            same = (sa["subnet"] == da["subnet"])      # empty == empty -> flat network
            if same or _is_jump(sr):
                svc = sorted(set(da["ports"]) & lateral)
                g.add_edge(sid, did, "reaches",
                           "lateral via port %s%s" % (",".join(str(p) for p in svc),
                                                      "" if same else " (jump host bridge)"))
    return g
