"""CloudTrail ingester: real AWS audit logs -> Anipot Events grouped into attacker sessions.

Read-only: it only reads log files you point it at (no AWS calls). Accepts CloudTrail JSON
({"Records": [...]}), .json.gz, NDJSON/JSONL, and EventBridge-wrapped events ({"detail": {...}}),
from a file or a folder. Malformed input is skipped, never fatal.

Logic: find which identities (access key, else principal ARN) touched a decoy, then return ALL
of those identities' events, because what the attacker did BEFORE hitting the decoy is exactly
what the AI-agent detector needs (enumeration pattern, timing, retries).

Caveat: CloudTrail eventTime has 1-second resolution and logs arrive minutes late, so the timing
signals are coarser than on a live honeypot. Treat verdicts from CloudTrail as weaker evidence.
"""
from __future__ import annotations

import gzip
import json
import os
from calendar import timegm
from datetime import datetime
from typing import Dict, Iterable, List, Optional, Tuple

from .models import Event

MAX_BYTES = 200 * 1024 * 1024      # per file, after decompression (gzip-bomb guard)
MAX_PARAMS = 2000                  # chars of requestParameters kept per event
RESOLUTION_NOTE = ("CloudTrail eventTime has 1-second resolution and arrives with delay; "
                   "timing-based signals are coarser than on a live honeypot.")


# ------------------------------------------------------------------ loading
def _read_text(path: str) -> str:
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rb") as fh:
        data = fh.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("file too large")
    return data.decode("utf-8", errors="replace")


def _records_from_obj(obj) -> List[dict]:
    if isinstance(obj, list):
        return [r for item in obj for r in _records_from_obj(item)]
    if not isinstance(obj, dict):
        return []
    if isinstance(obj.get("Records"), list):
        return [r for r in obj["Records"] if isinstance(r, dict)]
    if isinstance(obj.get("detail"), dict) and "eventName" in obj["detail"]:   # EventBridge
        return [obj["detail"]]
    if "eventName" in obj and "eventTime" in obj:
        return [obj]
    return []


def load_records(path: str) -> List[dict]:
    """All CloudTrail records under a file or folder. Never raises."""
    files: List[str] = []
    if os.path.isdir(path):
        for root, _, names in os.walk(path):
            files += [os.path.join(root, n) for n in sorted(names)
                      if n.endswith((".json", ".json.gz", ".ndjson", ".jsonl", ".gz"))]
    elif os.path.isfile(path):
        files = [path]
    out: List[dict] = []
    for f in files:
        try:
            text = _read_text(f)
        except Exception:
            continue
        try:
            out += _records_from_obj(json.loads(text))
            continue
        except ValueError:
            pass
        for line in text.splitlines():                    # NDJSON
            line = line.strip()
            if line:
                try:
                    out += _records_from_obj(json.loads(line))
                except ValueError:
                    continue
    seen, uniq = set(), []                                # dedupe on eventID
    for r in out:
        eid = r.get("eventID")
        if eid and eid in seen:
            continue
        if eid:
            seen.add(eid)
        uniq.append(r)
    return uniq


# ------------------------------------------------------------------ mapping
def _ts(s) -> Optional[float]:
    try:
        return float(timegm(datetime.strptime(str(s), "%Y-%m-%dT%H:%M:%SZ").timetuple()))
    except ValueError:
        return None


def session_key(r: dict) -> str:
    ui = r.get("userIdentity") or {}
    return str(ui.get("accessKeyId") or r.get("accessKeyId") or ui.get("arn") or ui.get("principalId") or "")


def _actor_text(r: dict) -> str:
    ui = r.get("userIdentity") or {}
    issuer = (ui.get("sessionContext") or {}).get("sessionIssuer") or {}
    return " ".join(str(x) for x in (ui.get("userName"), ui.get("arn"), issuer.get("userName"),
                                     issuer.get("arn")) if x)


def _object_text(r: dict) -> str:
    return json.dumps(r.get("requestParameters") or {}, default=str) + " " + \
        json.dumps(r.get("resources") or [], default=str)


def _matched(r: dict, decoys: Iterable[str]) -> str:
    """Which decoy this record touches. The OBJECT acted on wins over the ACTOR, so an attacker
    using a decoy key still shows which decoy resource they went after."""
    for text in (_object_text(r), _actor_text(r)):
        for d in decoys:
            if d and d in text:
                return d
    return ""


def to_event(r: dict, target: str = "") -> Optional[Event]:
    ts = _ts(r.get("eventTime"))
    if ts is None or not r.get("eventName"):
        return None
    ui = r.get("userIdentity") or {}
    params = json.dumps(r.get("requestParameters") or {}, default=str)
    raw = {"user_agent": str(r.get("userAgent") or ""), "arn": str(ui.get("arn") or ""),
           "region": str(r.get("awsRegion") or ""), "event_id": str(r.get("eventID") or ""),
           "params": params[:MAX_PARAMS]}
    if r.get("errorCode"):
        raw["error"] = str(r["errorCode"])
    return Event(ts=ts, session=session_key(r) or "unknown",
                 action="%s:%s" % (str(r.get("eventSource") or "unknown").split(".")[0], r["eventName"]),
                 target=target, source_ip=str(r.get("sourceIPAddress") or ""), raw=raw)


# ------------------------------------------------------------------ public API
def ingest(records: List[dict], decoy_names: List[str]) -> Dict[str, List[Event]]:
    """Group records into attacker sessions: every identity that touched a decoy, with ALL its
    events in time order. Returns {session_key: [Event, ...]}."""
    hits: Dict[str, bool] = {}
    for r in records:
        if (r.get("userIdentity") or {}).get("type") == "AWSService":
            continue                                       # AWS acting for itself is noise
        if _matched(r, decoy_names):
            key = session_key(r)
            if key:
                hits[key] = True
    sessions: Dict[str, List[Event]] = {}
    for r in records:
        key = session_key(r)
        if key in hits:
            ev = to_event(r, _matched(r, decoy_names))
            if ev:
                sessions.setdefault(key, []).append(ev)
    for evs in sessions.values():
        evs.sort(key=lambda e: e.ts)
    return sessions


CLOUD_KINDS = ("iam_user_canary", "iam_role_bait", "s3_bucket_bait", "secret_bait")


def decoy_names_from_report_dict(data: dict) -> List[str]:
    """Same as decoy_names_from_report, for a report already loaded as a dict."""
    names = set()
    for part in (data.get("cloud"), data.get("combined"), data):
        if isinstance(part, dict):
            for s in part.get("decoys") or []:
                if isinstance(s, dict) and s.get("name") and s.get("kind", "iam_user_canary") in CLOUD_KINDS:
                    names.add(s["name"])
    return sorted(names)


def decoy_names_from_report(report_path: str) -> List[str]:
    """Cloud decoy names from the report.json that `anipot scan` wrote (cloud-only, combined or
    separate layouts; on-prem decoys are ignored)."""
    try:
        with open(report_path, encoding="utf-8") as fh:
            return decoy_names_from_report_dict(json.load(fh))
    except (OSError, ValueError):
        return []
