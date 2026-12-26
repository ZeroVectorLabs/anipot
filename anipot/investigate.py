"""Investigation: one CASE FILE per attacker chain, built from the sessions the ingesters found.

A case gathers everything the logs say about who touched a decoy (source IPs, access keys, ARNs, user agents,
SSH client versions, usernames tried, regions, errors), what they touched, what they could reach next, and a
REMEDIATION CHECKLIST. Anipot never runs any remediation: the checklist is advice for a human, and every value
copied into a suggested command is validated first (attacker-controlled text must never reach a shell)."""
import re
from collections import Counter, OrderedDict
from typing import Dict, List, Optional

from .models import Event

ACCESS_KEY_RE = re.compile(r"^(AKIA|ASIA)[A-Z0-9]{12,28}$")
IP_RE = re.compile(r"^[0-9A-Fa-f:.]{3,45}$")
USER_RE = re.compile(r"^[A-Za-z0-9+=,.@_-]{1,64}$")
MAX_ENTRIES = 500
MAX_VALUES = 12
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def safe_key(v: str) -> Optional[str]:
    return v if isinstance(v, str) and ACCESS_KEY_RE.match(v) else None


def safe_ip(v: str) -> Optional[str]:
    if not isinstance(v, str) or not IP_RE.match(v):
        return None
    return v if (v.count(".") == 3 or ":" in v) else None


def safe_user(v: str) -> Optional[str]:
    return v if isinstance(v, str) and USER_RE.match(v) else None


def _uniq(seq, limit=MAX_VALUES):
    out = list(OrderedDict.fromkeys(x for x in seq if x))
    return out[:limit]


def _section(report: Optional[dict]) -> dict:
    """decoys/paths from a combined, cloud-only, on-prem-only or flat report, merged."""
    out = {"decoys": {}, "paths": []}
    if not isinstance(report, dict):
        return out
    for part in (report.get("combined"), report.get("cloud"), report.get("onprem"), report):
        if isinstance(part, dict):
            for d in part.get("decoys") or []:
                if isinstance(d, dict) and d.get("name"):
                    out["decoys"].setdefault(d["name"], d)
            if not out["paths"]:
                out["paths"] = [p for p in (part.get("paths") or []) if isinstance(p, dict)]
    return out


def _profile_ips(tagged: List[tuple]) -> List[dict]:
    """tagged = [("cloud"|"onprem", Event), ...]"""
    rows: Dict[str, dict] = {}
    for src, e in tagged:
        if not e.source_ip:
            continue
        r = rows.setdefault(e.source_ip, {"ip": e.source_ip, "first": e.ts, "last": e.ts, "events": 0, "sources": set()})
        r["first"], r["last"] = min(r["first"], e.ts), max(r["last"], e.ts)
        r["events"] += 1
        r["sources"].add(src)
    return sorted(({**r, "sources": sorted(r["sources"])} for r in rows.values()), key=lambda r: r["first"])


def _cloud_identities(cloud: Dict[str, List[Event]], keys: List[str]) -> List[dict]:
    out = []
    for k in keys:
        evs = cloud.get(k) or []
        errors = Counter(e.raw.get("error") for e in evs if e.raw.get("error"))
        out.append({"access_key": k, "arns": _uniq(e.raw.get("arn") for e in evs),
                    "user_agents": _uniq(e.raw.get("user_agent") for e in evs),
                    "regions": _uniq(e.raw.get("region") for e in evs),
                    "ips": _uniq(e.source_ip for e in evs),
                    "errors": dict(errors), "events": len(evs),
                    "actions": dict(Counter(e.action for e in evs).most_common(MAX_VALUES))})
    return out


def _onprem_clients(onprem: Dict[str, List[Event]], keys: List[str]) -> List[dict]:
    out = []
    for k in keys:
        evs = onprem.get(k) or []
        out.append({"ip": k, "events": len(evs),
                    "clients": _uniq(e.raw.get("client") for e in evs),
                    "user_agents": _uniq(e.raw.get("user_agent") for e in evs),
                    "usernames_tried": _uniq(e.raw.get("username") for e in evs),
                    "password_lengths": sorted({e.raw["password_len"] for e in evs if "password_len" in e.raw})[:MAX_VALUES],
                    "ports": sorted({e.raw["port"] for e in evs if e.raw.get("port") is not None})[:MAX_VALUES],
                    "decoys": _uniq(e.target for e in evs),
                    "actions": dict(Counter(e.action for e in evs).most_common(MAX_VALUES))})
    return out


def _downstream(paths: List[dict], near: List[str]) -> List[str]:
    """Assets that come AFTER the touched spot on any attack path: where the attacker could go next."""
    out = []
    for p in paths:
        nodes = p.get("nodes") or []
        for n in near:
            if n in nodes:
                out += nodes[nodes.index(n) + 1:]
    return _uniq(out, 20)


def _severity(chain: dict, boundary_hit: bool) -> str:
    if boundary_hit:
        return "critical"
    if len(chain["sources"]) > 1 or chain.get("boundary_crossings"):
        return "high"
    verdict = (chain.get("chain_verdict") or next(iter(chain["verdicts"].values()), {})).get("verdict")
    return "medium" if verdict in ("likely_ai_agent", "likely_script") else "low"


def remediation(case: dict) -> List[dict]:
    """Ordered checklist. `command` is only set when every value in it passed validation; `manual` means a human decides."""
    steps: List[dict] = []
    add = lambda phase, title, why, command="", manual=False: steps.append(
        {"phase": phase, "title": title, "why": why, "command": command, "manual": manual, "done": False})
    ips = [safe_ip(r["ip"]) for r in case["actor"]["ips"]]
    add("Preserve", "Export and hash the raw logs for this case",
        "Evidence first: logs rotate and attackers delete. Keep the original CloudTrail/OpenCanary files untouched.",
        "shasum -a 256 <exported-log-files>", manual=True)

    planted = [t for t in case["touched"] if t["boundary"] and t["near_asset"]]
    for t in planted:
        host = t["near_asset"]
        add("Contain", "Isolate %s and treat it as compromised" % host,
            "The fake key planted on it was used, so someone read that host's credentials. Take it off the network "
            "(quarantine security group / VLAN) before you wipe it, so you can still image the disk.", manual=True)
        add("Contain", "Rotate the REAL credentials that host holds",
            "Whatever lived next to the fake key (cloud role, API tokens, SSH keys) must be treated as stolen.", manual=True)

    for ident in case["actor"]["cloud_identities"]:
        k = safe_key(ident["access_key"])
        users = [u.rsplit("/", 1)[-1] for u in ident["arns"] if ":user/" in u]
        user = safe_user(users[0]) if users else None
        decoy_actor = any(d["decoy"] in " ".join(ident["arns"]) for d in case["touched"])
        if decoy_actor:
            add("Contain", "The key used belongs to a DECOY identity: nothing to revoke",
                "Decoy credentials carry no permissions; the point is WHERE it was found (see the host steps above).", manual=True)
        elif k and user:
            add("Contain", "Disable access key %s (user %s), after confirming it is not a real person" % (k, user),
                "This identity touched a decoy that nobody legitimate should touch. If it is a real employee, talk to them first.",
                "aws iam update-access-key --access-key-id %s --user-name %s --status Inactive" % (k, user))
        elif k:
            add("Contain", "Disable access key %s" % k,
                "It touched a decoy. Find its owning user first (the ARN is not an IAM user, e.g. a role session).",
                "aws iam list-access-keys   # find the owner, then update-access-key --status Inactive", manual=True)

    for ip in _uniq(i for i in ips if i):
        add("Contain", "Consider blocking %s at the perimeter" % ip,
            "Only a stopgap: attackers rotate IPs, and a NAT or VPN address may be shared with innocent users. Check who owns it first.",
            manual=True)

    for ident in case["actor"]["cloud_identities"]:
        k = safe_key(ident["access_key"])
        if k:
            add("Hunt", "Find everything else this key did (all of CloudTrail, not just decoys)",
                "The decoys only show where they TRIPPED. This shows where else they have been.",
                "SELECT eventtime, eventsource, eventname, sourceipaddress, useragent FROM cloudtrail_logs "
                "WHERE useridentity.accesskeyid = '%s' ORDER BY eventtime" % k)
    for ip in _uniq(i for i in ips if i):
        if "cloud" in case["sources"]:
            add("Hunt", "Search all logs for %s" % ip, "Look for earlier recon or successful logins from the same address before this case started.",
                "SELECT eventtime, eventname, useridentity.arn FROM cloudtrail_logs WHERE sourceipaddress = '%s' ORDER BY eventtime" % ip)
        else:
            add("Hunt", "Search your REAL systems' logs for %s (firewall, VPN, web server, SSH/auth logs)" % ip,
                "Whoever touched a decoy has probably touched real machines too, and those are the ones that matter. "
                "Look for earlier connections and any successful login from this address.", manual=True)
            add("Hunt", "Find out whose address %s is" % ip,
                "A colleague, your own scanner or a pen-test would look the same. Check your asset list and any security-testing schedule before reacting.", manual=True)

    if case["exposure"]["downstream"]:
        add("Hunt", "Check the assets they could reach next: " + ", ".join(case["exposure"]["downstream"][:6]),
            "These sit after the touched spot on a known attack path. Look for unusual logins, role assumptions or data reads there.", manual=True)
    add("Recover", "Fix the weak spot that let them in, then re-run `anipot scan`",
        "Use the attack path in the dashboard: break one hop (remove the public port, narrow the role, move the credential out of the host).", manual=True)
    return steps


def build_cases(cloud: Dict[str, List[Event]], onprem: Dict[str, List[Event]], tl: dict,
                report: Optional[dict] = None) -> List[dict]:
    sec = _section(report)
    cases = []
    for n, chain in enumerate(tl.get("chains", []), 1):
        entries = chain["entries"]
        cloud_keys = [s.split(":", 1)[1] for s in chain["sessions"] if s.startswith("cloud:")]
        onprem_keys = [s.split(":", 1)[1] for s in chain["sessions"] if s.startswith("onprem:")]
        tagged = [("cloud", e) for k in cloud_keys for e in cloud.get(k, [])] + \
                 [("onprem", e) for k in onprem_keys for e in onprem.get(k, [])]
        touched: Dict[str, dict] = {}
        for en in entries:
            t = touched.setdefault(en["target"], {"decoy": en["target"], "count": 0, "first": en["ts"], "last": en["ts"],
                                                  "near_asset": en.get("near_asset", ""), "boundary": False,
                                                  "kind": (sec["decoys"].get(en["target"]) or {}).get("kind", "")})
            t["count"] += 1
            t["last"] = max(t["last"], en["ts"])
            t["boundary"] = t["boundary"] or bool(en.get("boundary_canary"))
        touched_rows = sorted(touched.values(), key=lambda r: r["first"])
        near = _uniq(t["near_asset"] for t in touched_rows)
        boundary_hit = any(t["boundary"] for t in touched_rows)
        verdict = chain.get("chain_verdict") or (next(iter(chain["verdicts"].values()), {}))
        case = {"id": "CASE-%d" % n, "severity": _severity(chain, boundary_hit),
                "first_seen": chain["start"], "last_seen": chain["end"], "duration_s": round(chain["end"] - chain["start"]),
                "sources": chain["sources"], "sessions": chain["sessions"], "links": chain["links"],
                "verdict": verdict, "verdicts": chain["verdicts"], "crossings": chain.get("boundary_crossings", []),
                "actor": {"ips": _profile_ips(tagged), "cloud_identities": _cloud_identities(cloud, cloud_keys),
                          "onprem_clients": _onprem_clients(onprem, onprem_keys)},
                "touched": touched_rows,
                "exposure": {"near_assets": near, "downstream": _downstream(sec["paths"], near)},
                "stages": _uniq(en["stage"] for en in entries), "techniques": _uniq(en["technique"] for en in entries),
                "entries": entries[:MAX_ENTRIES], "entries_truncated": max(0, len(entries) - MAX_ENTRIES)}
        case["title"] = "%s touched %d decoy%s%s" % (
            "On-prem + cloud actor" if len(case["sources"]) > 1 else ("Cloud actor" if "cloud" in case["sources"] else "On-prem actor"),
            len(touched_rows), "" if len(touched_rows) == 1 else "s",
            " (a planted credential was used)" if boundary_hit else "")
        case["remediation"] = remediation(case)
        cases.append(case)
    cases.sort(key=lambda c: (SEV_ORDER.get(c["severity"], 9), c["first_seen"]))
    return cases
