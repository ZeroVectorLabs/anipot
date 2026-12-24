"""Render on-prem decoy specs as OpenCanary-style JSON configs, and validate them.

Output is text for human review. Nothing is deployed. No real credentials are ever emitted.
"""
from __future__ import annotations

import json
import re
from typing import Dict, List, Tuple

from anipot.models import DecoySpec, Graph

NOTE = "REVIEW BEFORE DEPLOY. Run on an isolated VLAN. Never reuse real credentials."
ONPREM_KINDS = ("host_honeypot", "service_canary")
_SERVICES = ("ssh", "ftp", "smb", "http", "rdp", "mysql", "mssql", "telnet")
_PORTS = {"ssh": 22, "ftp": 21, "smb": 445, "http": 80, "rdp": 3389, "mysql": 3306,
          "mssql": 1433, "telnet": 23}
_SECRET_RES = [re.compile(r"AKIA[0-9A-Z]{16}"), re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
               re.compile(r"(?i)(password|passwd|secret|token)\"?\s*[:=]\s*\"(?!REDACTED|CHANGEME)[^\"]{6,}\""),
               re.compile(r"\b[0-9a-f]{40}\b"), re.compile(r"ghp_[A-Za-z0-9]{20,}")]


def _config(spec: DecoySpec, graph: Graph, idx: int) -> Dict:
    wanted = [s for s in (spec.params.get("services") or []) if s in _SERVICES] or ["ssh"]
    cfg: Dict = {
        "device.node_id": spec.name,
        "_kind": spec.kind,
        "_near_asset": spec.near_asset,
        "_subnet": spec.params.get("subnet", ""),
        "_rationale": spec.rationale,
        "ip.ignorelist": [],
        "logtype.ignorelist": [],
    }
    for svc in _SERVICES:
        on = svc in wanted
        cfg["%s.enabled" % svc] = on
        cfg["%s.port" % svc] = _PORTS[svc]
    cfg["ssh.version"] = "SSH-2.0-OpenSSH_7.4p1 Debian-10+deb9u7"
    cfg["ftp.banner"] = "FTP server ready"
    cfg["http.banner"] = "Apache/2.4.29 (Ubuntu)"
    cfg["http.skin"] = "nasLogin"
    cfg["smb.share_name"] = "archive"
    cfg["logger"] = {
        "class": "PyLogger",
        "kwargs": {"formatters": {"plain": {"format": "%(message)s"}},
                   "handlers": {"file": {"class": "logging.FileHandler",
                                         "filename": "/var/tmp/opencanary-%s.log" % spec.name}}},
    }
    return cfg


def render_onprem(specs: List[DecoySpec], graph: Graph) -> str:
    decoys = []
    for i, s in enumerate(specs or []):
        if s.kind in ONPREM_KINDS:
            decoys.append(_config(s, graph, i))
    doc = {"_note": NOTE, "decoys": decoys}
    return json.dumps(doc, indent=2, sort_keys=False) + "\n"


def validate_onprem(text: str) -> Tuple[bool, str]:
    try:
        doc = json.loads(text)
    except Exception as e:
        return False, "invalid JSON: %s" % e
    if not isinstance(doc, dict) or "REVIEW BEFORE DEPLOY" not in str(doc.get("_note", "")):
        return False, "missing _note review header"
    decoys = doc.get("decoys")
    if not isinstance(decoys, list):
        return False, "decoys must be a list"
    for pat in _SECRET_RES:
        if pat.search(text):
            return False, "real-looking secret found (%s)" % pat.pattern[:30]
    for d in decoys:
        if not isinstance(d, dict) or not d.get("device.node_id"):
            return False, "decoy missing device.node_id"
        if not any(v is True for k, v in d.items() if k.endswith(".enabled")):
            return False, "decoy %s has no enabled service" % d.get("device.node_id")
        lg = d.get("logger")
        if not isinstance(lg, dict) or not lg.get("kwargs", {}).get("handlers"):
            return False, "decoy %s has no logger" % d.get("device.node_id")
    return True, "ok (%d decoys)" % len(decoys)
