"""Unified attacker timeline: CloudTrail + OpenCanary sessions merged into one story.

Sessions from the two sources are only LINKED on evidence, and every link says why:
  same_ip       (high)    the same source IP appears in both sources.
  canary_plant  (medium)  a cloud session used a boundary-canary key that `anipot scan` said to plant
                          on host H, AND an on-prem session touched a decoy on/next to H on the attack
                          path shortly before. It shows the likely route, not proof of identity.
Sessions with no evidence stay separate ("unlinked"); nothing is merged on timing alone.

Stage / technique labels are HEURISTIC guesses from the action name, not forensic findings.
Read-only; stdlib only.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from .models import Event

WINDOW_HOURS = 24
ONPREM_KINDS = ("host_honeypot", "service_canary")


@dataclass
class Link:
    kind: str                 # "same_ip" | "canary_plant"
    confidence: str           # "high" | "medium"
    cloud_session: str
    onprem_session: str
    evidence: str


def classify(source: str, action: str) -> Tuple[str, str]:
    """(stage, technique) from an action name. Heuristic."""
    a = action.lower()
    if source == "cloud":
        if a == "sts:getcalleridentity" or a.startswith("iam:list") or a.startswith("iam:get"):
            return "discovery", "T1087.004 Cloud Account Discovery"
        if ":list" in a or ":describe" in a:
            return "discovery", "T1580 Cloud Infrastructure Discovery"
        if a.startswith("sts:assumerole"):
            return "privilege-escalation", "T1078.004 Valid Accounts: Cloud Accounts"
        if a == "s3:getobject":
            return "collection", "T1530 Data from Cloud Storage"
        if a.startswith("secretsmanager:getsecret"):
            return "credential-access", "T1555.006 Cloud Secrets Management Stores"
        return "other", ""
    if a.endswith("login_attempt") or a == "http:post_login":
        return "credential-access", "T1110 Brute Force"
    if a in ("ssh:new_connection", "ssh:version_sent", "port:syn") or a.startswith("http:get"):
        return "discovery", "T1046 Network Service Discovery"
    if a.startswith(("redis:auth", "ftp:user")) or a.endswith(":auth"):
        return "credential-access", "T1110 Brute Force"
    if a.endswith((":new_connection", ":client_banner", ":connection", ":empty_request")) or a.startswith("redis:"):
        return "discovery", "T1046 Network Service Discovery"
    if a == "smb:file_open":
        return "collection", "T1039 Data from Network Shared Drive"
    if a == "rdp:connection":
        return "lateral-movement", "T1021.001 Remote Desktop Protocol"
    return "other", ""


def _decoy_index(report: Optional[dict]) -> Dict[str, dict]:
    out: Dict[str, dict] = {}
    if not isinstance(report, dict):
        return out
    for part in (report.get("combined"), report.get("cloud"), report.get("onprem"), report):
        if isinstance(part, dict):
            for s in part.get("decoys") or []:
                if isinstance(s, dict) and s.get("name"):
                    out.setdefault(s["name"], s)
    return out


def _adjacent(report: Optional[dict], node: str) -> Set[str]:
    """`node` plus its neighbours on any attack path in the report."""
    near = {node}
    rep = report or {}
    paths = rep.get("paths") or (rep.get("combined") or {}).get("paths") or \
        (rep.get("cloud") or {}).get("paths") or (rep.get("onprem") or {}).get("paths") or []
    for p in paths:
        nodes = p.get("nodes") if isinstance(p, dict) else None
        if nodes and node in nodes:
            i = nodes.index(node)
            near.update(nodes[max(0, i - 1):i + 2])
    near.discard("internet")
    return near


def find_links(cloud: Dict[str, List[Event]], onprem: Dict[str, List[Event]],
               report: Optional[dict] = None, window_hours: float = WINDOW_HOURS) -> List[Link]:
    links: List[Link] = []
    decoys = _decoy_index(report)
    for ck, cev in cloud.items():
        cips = {e.source_ip for e in cev if e.source_ip}
        planted = {}                                           # decoy name -> host it was planted on
        for e in cev:
            spec = decoys.get(e.target) or {}
            host = (spec.get("params") or {}).get("plant_on")
            if host:
                planted[e.target] = host
        for ok, oev in onprem.items():
            shared = sorted(cips & {e.source_ip for e in oev if e.source_ip})
            if shared:
                links.append(Link("same_ip", "high", ck, ok, "same source IP in both sources: %s" % ", ".join(shared)))
                continue
            c_start = min(e.ts for e in cev)
            for name, host in planted.items():
                near = _adjacent(report, host)
                hits = sorted({e.target for e in oev if (decoys.get(e.target) or {}).get("near_asset") in near})
                before = [e for e in oev if 0 <= c_start - e.ts <= window_hours * 3600]
                if hits and before and any((decoys.get(e.target) or {}).get("near_asset") in near for e in before):
                    gap = c_start - max(e.ts for e in before)
                    links.append(Link("canary_plant", "medium", ck, ok,
                                      "cloud session used canary key %s (planted on %s); on-prem session touched "
                                      "decoy(s) %s next to it on the attack path, %.0f min before"
                                      % (name, host, ", ".join(hits), gap / 60)))
                    break
    return links


def build_timeline(cloud: Dict[str, List[Event]], onprem: Dict[str, List[Event]],
                   report: Optional[dict] = None, window_hours: float = WINDOW_HOURS) -> dict:
    from .agent_detect import score_session
    links = find_links(cloud, onprem, report, window_hours)
    decoys = _decoy_index(report)
    nodes = [("cloud", k) for k in cloud] + [("onprem", k) for k in onprem]
    parent = {n: n for n in nodes}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    for l in links:
        parent[find(("cloud", l.cloud_session))] = find(("onprem", l.onprem_session))
    groups: Dict[tuple, list] = {}
    for n in nodes:
        groups.setdefault(find(n), []).append(n)

    chains = []
    for members in groups.values():
        entries, verdicts = [], {}
        for src, key in members:
            evs = (cloud if src == "cloud" else onprem)[key]
            verdicts["%s:%s" % (src, key)] = _slim(score_session(evs))
            for e in evs:
                stage, tech = classify(src, e.action)
                spec = decoys.get(e.target) or {}
                entries.append({"ts": e.ts, "source": src, "session": key, "action": e.action,
                                "target": e.target, "source_ip": e.source_ip, "stage": stage,
                                "technique": tech, "near_asset": spec.get("near_asset", ""),
                                "boundary_canary": bool((spec.get("params") or {}).get("boundary"))})
        entries.sort(key=lambda x: x["ts"])
        sess_set = set(members)
        clinks = [asdict(l) for l in links if ("cloud", l.cloud_session) in sess_set]
        crossings = [{"ts": b["ts"], "from": a["source"], "to": b["source"]}
                     for a, b in zip(entries, entries[1:]) if a["source"] != b["source"]]
        chain = {"sessions": ["%s:%s" % m for m in sorted(members)], "start": entries[0]["ts"],
                 "end": entries[-1]["ts"], "links": clinks, "entries": entries, "verdicts": verdicts,
                 "boundary_crossings": crossings,
                 "sources": sorted({m[0] for m in members})}
        if any(l["confidence"] == "high" for l in clinks) and len(members) > 1:
            merged = sorted([e for src, key in members for e in (cloud if src == "cloud" else onprem)[key]],
                            key=lambda e: e.ts)
            chain["chain_verdict"] = _slim(score_session(merged))
        chains.append(chain)
    chains.sort(key=lambda c: (-len(c["sources"]), c["start"]))
    return {"chains": chains,
            "notes": ["Links are evidence-based and listed per chain; sessions without evidence stay separate.",
                      "Stage/technique labels are heuristic guesses from action names.",
                      "CloudTrail times have 1-second resolution and OpenCanary is low-interaction, so "
                      "AI-agent verdicts here are weak evidence."]}


def _slim(v: dict) -> dict:
    return {"verdict": v.get("verdict"), "confidence": v.get("confidence"),
            "signals": [s.get("name") for s in v.get("signals", []) if s.get("weight", 0) > 0][:6]}


def summarize(tl: dict) -> str:
    lines = []
    for i, c in enumerate(tl["chains"], 1):
        kind = "+".join(c["sources"])
        lines.append("Chain %d [%s]: %d events, %d session(s)" % (i, kind, len(c["entries"]), len(c["sessions"])))
        for l in c["links"]:
            lines.append("  link (%s, %s): %s" % (l["kind"], l["confidence"], l["evidence"]))
        for x in c["boundary_crossings"]:
            lines.append("  crosses %s -> %s" % (x["from"], x["to"]))
        cv = c.get("chain_verdict")
        if cv:
            lines.append("  chain verdict: %s (%.2f)" % (cv["verdict"], cv["confidence"] or 0))
    return "\n".join(lines)
