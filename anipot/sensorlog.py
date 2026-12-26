"""Sensor event log (JSON lines) -> sessions -> cases. Same detector, timeline and case files as the log ingesters."""
import json
import os
from typing import Dict, Iterable, List, Optional, Tuple

from .models import Event

GAP_SECONDS = 30 * 60
MAX_LINE = 20000
MAX_EVENTS = 200000


def valid_record(r) -> bool:
    return (isinstance(r, dict) and isinstance(r.get("ts"), (int, float)) and isinstance(r.get("src_ip"), str)
            and isinstance(r.get("action"), str) and isinstance(r.get("service"), str))


def to_event(r: dict) -> Event:
    raw = dict(r.get("raw") or {}) if isinstance(r.get("raw"), dict) else {}
    raw["port"] = r.get("dst_port")
    raw["sensor"] = r.get("sensor", "")
    return Event(ts=float(r["ts"]), session=r["src_ip"], action=str(r["action"])[:160],
                 target="%s:%s" % (str(r.get("sensor", "sensor"))[:40], str(r["service"])[:12]),
                 source_ip=str(r["src_ip"])[:45], raw=raw)


def load_records(path: str) -> List[dict]:
    """Newest MAX_EVENTS valid records; malformed lines are skipped, never fatal."""
    out: List[dict] = []
    for p in (path + ".1", path):
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if len(line) > MAX_LINE:
                        continue
                    try:
                        r = json.loads(line)
                    except ValueError:
                        continue
                    if valid_record(r):
                        out.append(r)
        except OSError:
            continue
    return out[-MAX_EVENTS:]


def ingest(records: Iterable[dict], gap_seconds: float = GAP_SECONDS) -> Dict[str, List[Event]]:
    by_ip: Dict[str, List[Event]] = {}
    for r in records:
        e = to_event(r)
        by_ip.setdefault(e.source_ip, []).append(e)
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


def build_live(path: str, report: Optional[dict] = None, gap_seconds: float = GAP_SECONDS) -> Tuple[List[dict], dict]:
    """(cases, meta) from the event log as it is right now."""
    from .investigate import build_cases
    from .timeline import build_timeline
    recs = load_records(path)
    sessions = ingest(recs, gap_seconds)
    tl = build_timeline({}, sessions, report) if sessions else {"chains": [], "notes": []}
    cases = build_cases({}, sessions, tl, report)
    meta = {"events": len(recs), "sensors": sorted({str(r.get("sensor", "")) for r in recs})[:20],
            "addresses": len({r["src_ip"] for r in recs}), "last_event": max((r["ts"] for r in recs), default=None),
            "notes": tl.get("notes", [])}
    return cases, meta
