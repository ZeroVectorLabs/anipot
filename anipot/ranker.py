"""Anipot ranker: findings, attack paths and decoy placement. Stdlib only, deterministic."""
from __future__ import annotations
import re
from collections import Counter
from typing import Dict, List, Optional, Set, Tuple

from anipot.models import Asset, AttackPath, DecoySpec, Finding, Graph

ENTRY = "internet"
MAX_NODES = 8          # depth cap (nodes per path)
TOP_PATHS = 10
WALK_KINDS = ("reaches", "assumes", "can_read")
DB_TYPES = ("aws_db_instance", "aws_rds_cluster", "aws_dynamodb_table")


def _is_role(a: Asset) -> bool:
    return a.type == "aws_iam_role"


def _is_bucket(a: Asset) -> bool:
    return a.type == "aws_s3_bucket"


def _is_db(a: Asset) -> bool:
    return a.type in DB_TYPES


def _is_host(a: Asset) -> bool:
    return a.type == "host"


def _wild(note: str) -> bool:
    return "wildcard" in (note or "").lower()


def _jewel_value(a: Optional[Asset]) -> float:
    """Crown-jewel value of an asset, 0 if it is not one."""
    if a is None:
        return 0.0
    if _is_host(a):
        if a.attrs.get("_admin"):
            return 9.0 if a.attrs.get("_jump") else 10.0
        if a.attrs.get("_pii"):
            return 8.0
        if a.attrs.get("_db"):
            return 7.0
        return 0.0
    if _is_role(a) and a.attrs.get("_admin"):
        return 10.0
    if _is_bucket(a):
        if a.attrs.get("_pii"):
            return 8.0
        if a.attrs.get("_public"):
            return 4.0
        return 0.0          # private non-pii bucket is not a crown jewel
    if _is_db(a):
        return 7.0
    return 0.0


def _label(a: Asset) -> str:
    return a.id


# ---------------------------------------------------------------- findings
def _findings(graph: Graph) -> List[Finding]:
    out: List[Finding] = []
    for a in graph.assets.values():
        at = a.attrs
        if _is_bucket(a) and at.get("_public"):
            sev = "critical" if at.get("_pii") else "high"
            out.append(Finding("F-S3-PUBLIC", a.id, sev, "Public S3 bucket",
                               "Bucket %s is publicly readable." % a.id))
        if _is_db(a):
            if at.get("_public"):
                out.append(Finding("F-DB-PUBLIC", a.id, "critical", "Publicly accessible database",
                                   "%s is reachable from the internet." % a.id))
            if at.get("_unencrypted"):
                out.append(Finding("F-DB-UNENCRYPTED", a.id, "medium", "Unencrypted database",
                                   "%s has storage encryption disabled." % a.id))
        if a.type == "aws_instance" and 22 in (at.get("_internet_ports") or []):
            out.append(Finding("F-SSH-OPEN", a.id, "high", "SSH open to the internet",
                               "Port 22 on %s accepts connections from 0.0.0.0/0." % a.id))
        if _is_role(a) and at.get("_admin"):
            out.append(Finding("F-IAM-ADMIN", a.id, "high", "Admin IAM role",
                               "%s has AdministratorAccess or equivalent." % a.id))
    for e in graph.edges:
        if e.kind == "can_read" and _wild(e.note):
            out.append(Finding("F-S3-WILDCARD", e.src, "high", "Wildcard S3 read",
                               "%s can read every bucket (Resource \"*\")." % e.src))
    # role chain to an admin role
    for a in sorted(graph.assets.values(), key=lambda x: x.id):
        if _is_role(a) and not a.attrs.get("_admin"):
            chain = _chain_to_admin(graph, a.id)
            if chain:
                out.append(Finding("F-IAM-CHAIN", a.id, "high", "Role chain to admin",
                                   "%s can escalate to admin via %s." % (a.id, " -> ".join(chain))))
    out.extend(_host_findings(graph))
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    out.sort(key=lambda f: (sev_rank.get(f.severity, 9), f.id, f.asset_id))
    return out


def _chain_to_admin(graph: Graph, start: str) -> Optional[List[str]]:
    seen = {start}
    queue: List[List[str]] = [[start]]
    while queue:
        p = queue.pop(0)
        for e in graph.out(p[-1]):
            if e.kind != "assumes" or e.dst in seen:
                continue
            seen.add(e.dst)
            dst = graph.assets.get(e.dst)
            if dst is None:
                continue
            if dst.attrs.get("_admin"):
                return p + [e.dst]
            queue.append(p + [e.dst])
    return None


# ------------------------------------------------------------ attack paths
def _paths(graph: Graph) -> List[AttackPath]:
    found: List[Tuple[float, List[str]]] = []
    budget = [300000]       # expansion cap so dense on-prem networks cannot blow up

    def dfs(path: List[str], bonus: float) -> None:
        node = path[-1]
        a = graph.assets.get(node)
        val = _jewel_value(a)
        if val and len(path) > 1:
            hops = len(path) - 1
            found.append((val - 0.5 * hops + bonus, list(path)))
            if a is not None and _is_host(a) and not a.attrs.get("_jump"):
                return          # on-prem: a path ends at the first crown-jewel host
        budget[0] -= 1
        if budget[0] < 0:
            return
        if len(path) >= MAX_NODES:
            return
        for e in sorted(graph.out(node), key=lambda x: (x.dst, x.kind)):
            if e.kind not in WALK_KINDS or e.dst in path:
                continue
            path.append(e.dst)
            # unverified network assumptions (inferred VPN links) rank slightly below confirmed hops
            dfs(path, bonus + (1.0 if e.kind == "can_read" and _wild(e.note) else 0.0)
                - (0.5 if "hybrid link" in (e.note or "") else 0.0))
            path.pop()

    dfs([ENTRY], 0.0)
    found.sort(key=lambda t: (-t[0], len(t[1]), t[1]))
    out = []
    for score, nodes in found[:TOP_PATHS]:
        out.append(AttackPath(nodes, round(score, 2), _why(graph, nodes)))
    return out


def _why(graph: Graph, nodes: List[str]) -> str:
    end = graph.assets[nodes[-1]]
    if _is_host(end):
        if end.attrs.get("_admin"):
            goal = "domain/admin control of host"
        elif end.attrs.get("_pii"):
            goal = "a host holding customer PII"
        else:
            goal = "your database host"
    elif _is_role(end):
        goal = "full administrator access"
    elif _is_bucket(end):
        goal = "customer PII data" if end.attrs.get("_pii") else "a publicly exposed bucket"
    else:
        goal = "your database"
    if len(nodes) > 1:
        first = nodes[1]
        ports = (graph.assets[first].attrs.get("_internet_ports") if first in graph.assets else None)
        entry = "%s (internet ports %s)" % (first, ",".join(str(p) for p in ports)) if ports else first
    else:
        entry = nodes[0]
    return "An attacker can enter through %s and, in %d steps, reach %s at %s." % (
        entry, len(nodes) - 1, goal, nodes[-1])


def analyze(graph: Graph) -> Tuple[List[Finding], List[AttackPath]]:
    return _findings(graph), _paths(graph)


# ------------------------------------------------------------------ naming
def _infer_prefix(graph: Graph) -> str:
    names: List[str] = []
    for a in graph.assets.values():
        for k in ("name", "bucket", "identifier"):
            v = a.attrs.get(k)
            if isinstance(v, str):
                names.append(v)
        if a.tags.get("Name"):
            names.append(a.tags["Name"])
        if isinstance(a.attrs.get("tags"), dict) and isinstance(a.attrs["tags"].get("Name"), str):
            names.append(a.attrs["tags"]["Name"])
    for width in (2, 1):
        c: Counter = Counter()
        for n in names:
            toks = [t for t in re.split(r"[-_.]", n.lower()) if t]
            if len(toks) > width:
                c["-".join(toks[:width])] += 1
        if c:
            best = sorted(c.items(), key=lambda kv: (-kv[1], kv[0]))[0]
            if best[1] >= 2 or width == 1:
                return best[0]
    return "corp"


_SUFFIXES = {
    "iam_role_bait": ["backup-admin-role", "ops-admin-role", "audit-readonly-role", "legacy-deploy-role"],
    "s3_bucket_bait": ["db-backups-archive", "finance-exports", "customer-data-old", "internal-reports"],
    "iam_user_canary": ["svc-deploy-user", "svc-ci-user", "svc-monitor-user"],
    "secret_bait": ["db-master-credentials", "api-keys-prod", "rds-readonly-credentials"],
}


def _kind_for(a: Asset) -> str:
    if _is_role(a):
        return "iam_role_bait"
    if _is_bucket(a):
        return "s3_bucket_bait"
    if _is_db(a):
        return "secret_bait"
    return "iam_user_canary"


def plan_decoys(graph: Graph, paths: List[AttackPath], budget: int = 5) -> List[DecoySpec]:
    prefix = _infer_prefix(graph)
    used: set = set()
    taken_names: Set[str] = set()
    kind_count: Counter = Counter()
    specs: List[DecoySpec] = []

    def candidates(nodes: List[str]) -> List[Tuple[str, str]]:
        c: List[Tuple[str, str]] = []
        if len(nodes) >= 3:
            c.append((nodes[-2], "just before the crown jewel"))
        if len(nodes) >= 4:
            c.append((nodes[2], "right after the first foothold"))
        if len(nodes) >= 2:
            c.append((nodes[1], "at the first compute foothold"))
        last = graph.assets.get(nodes[-1])
        if last is not None and not _is_role(last):
            c.append((nodes[-1], "beside the crown jewel"))
        return [(n, w) for n, w in c if n != ENTRY and n in graph.assets]

    # Boundary canaries first: a host that holds real cloud credentials is the best place for a
    # fake AWS key. Any use of it in CloudTrail proves that host was looted.
    for idx, p in enumerate(paths):
        for u, v in zip(p.nodes, p.nodes[1:]):
            ua, va = graph.assets.get(u), graph.assets.get(v)
            if (len(specs) < budget and ua is not None and va is not None and _is_host(ua)
                    and _is_role(va) and ("boundary", u) not in used):
                name = ""
                for i in range(20):
                    cand = "%s-%s" % (prefix, "svc-automation-user" if i == 0 else "svc-automation-user-%d" % (i + 1))
                    if cand not in taken_names and not _name_exists(graph, cand):
                        name = cand
                        break
                if name:
                    used.add(("boundary", u))
                    taken_names.add(name)
                    specs.append(DecoySpec(
                        kind="iam_user_canary", name=name, near_asset=u, path_index=idx,
                        rationale="Boundary canary: plant this fake AWS key on %s, which holds real credentials "
                                  "for %s. Any use of it means that host was compromised." % (u, v),
                        params={"prefix": prefix, "plant_on": u, "boundary": True}))

    progress = True
    while len(specs) < budget and progress:
        progress = False
        for idx, p in enumerate(paths):
            if len(specs) >= budget:
                break
            for node, where in candidates(p.nodes):
                if node in used:
                    continue
                a = graph.assets[node]
                if _is_host(a):
                    hs = _host_spec(graph, p, idx, node, where, taken_names)
                    taken_names.add(hs.name)
                    used.add(node)
                    specs.append(hs)
                    progress = True
                    break
                kind = _kind_for(a)
                pool = _SUFFIXES[kind]
                name = ""
                for i in range(len(pool) * 2):
                    suffix = pool[(kind_count[kind] + i) % len(pool)]
                    name = "%s-%s" % (prefix, suffix)
                    if i >= len(pool):
                        name = "%s-%d" % (name, i - len(pool) + 2)
                    if name not in taken_names and not _name_exists(graph, name):
                        break
                kind_count[kind] += 1
                taken_names.add(name)
                used.add(node)
                specs.append(DecoySpec(
                    kind=kind, name=name, near_asset=node, path_index=idx,
                    rationale="Placed %s on path %d (%s): any touch is a high-signal alert."
                              % (where, idx, " -> ".join(p.nodes)),
                    params={"prefix": prefix}))
                progress = True
                break
    return specs


def _name_exists(graph: Graph, name: str) -> bool:
    for a in graph.assets.values():
        if name in (a.name, a.attrs.get("name"), a.attrs.get("bucket"), a.attrs.get("identifier")):
            return True
    return False


# ------------------------------------------------------------- on-prem hosts
_RISKY_INTERNET = {23: ("F-EXPOSED-TELNET", "critical", "Telnet exposed to the internet"),
                   21: ("F-EXPOSED-FTP", "high", "FTP exposed to the internet"),
                   3389: ("F-EXPOSED-RDP", "critical", "RDP exposed to the internet"),
                   445: ("F-EXPOSED-SMB", "critical", "SMB exposed to the internet")}


def _host_findings(graph: Graph) -> List[Finding]:
    out: List[Finding] = []
    hosts = [a for a in graph.assets.values() if _is_host(a)]
    for a in hosts:
        for port in (a.attrs.get("_internet_ports") or []):
            if port in _RISKY_INTERNET:
                fid, sev, title = _RISKY_INTERNET[port]
                out.append(Finding(fid, a.id, sev, title,
                                   "Port %d on %s is reachable from the internet." % (port, a.id)))
        for w in (a.attrs.get("_weak_services") or []):
            out.append(Finding("F-WEAK-SERVICE", a.id, "high" if w != "ftp" else "medium",
                               "Weak service: %s" % w, "%s runs a weak service (%s)." % (a.id, w)))
    # flat network with a path to a crown jewel
    reachable = {ENTRY}
    queue = [ENTRY]
    while queue:
        n = queue.pop()
        for e in graph.out(n):
            if e.kind == "reaches" and e.dst not in reachable:
                reachable.add(e.dst)
                queue.append(e.dst)
    for a in hosts:
        if not _jewel_value(a) or a.id not in reachable:
            continue
        peers = [h for h in hosts if h.id != a.id and h.attrs.get("subnet") == a.attrs.get("subnet")]
        inbound = [e for e in graph.edges if e.dst == a.id and e.kind == "reaches"
                   and e.src in {h.id for h in peers}]
        if len(peers) >= 2 and inbound:
            out.append(Finding("F-FLAT-NET", a.id, "high", "Flat network path to crown jewel",
                               "%s shares a flat subnet with %d hosts that can reach it, and is "
                               "reachable from the internet." % (a.id, len(inbound))))
    return out


def _host_prefix(graph: Graph) -> str:
    c: Counter = Counter()
    for a in graph.assets.values():
        if _is_host(a):
            toks = [t for t in re.split(r"[-_.]", str(a.attrs.get("hostname") or a.name).lower()) if t]
            if len(toks) > 1 and not toks[0].isdigit():
                c[toks[0]] += 1
    if c:
        best = sorted(c.items(), key=lambda kv: (-kv[1], kv[0]))[0]
        if best[1] >= 2:
            return best[0]
    return "corp"


def _host_spec(graph: Graph, p: AttackPath, idx: int, node: str, where: str,
               taken: Set[str]) -> DecoySpec:
    a = graph.assets[node]
    penult = len(p.nodes) >= 3 and node == p.nodes[-2]
    kind = "host_honeypot" if penult else "service_canary"
    target = graph.assets.get(p.nodes[-1])
    if target is not None and target.attrs.get("_pii"):
        stem, services = "fs", ["smb", "ftp"]
    elif target is not None and target.attrs.get("_db"):
        stem, services = "db", ["mysql", "ssh"]
    else:
        stem, services = "app", ["rdp", "smb", "ssh"]
    if kind == "service_canary":
        stem = "svc" if stem == "app" else stem
        services = ["ftp"] if "ftp" in services else ["ssh"]
    prefix = _host_prefix(graph)
    nums = [int(m.group(1)) for h in graph.assets.values() if _is_host(h)
            for m in [re.search(r"%s-?%s(\d+)" % (re.escape(prefix), re.escape(stem)),
                                str(h.attrs.get("hostname") or h.name).lower())] if m]
    n = max(nums) + 1 if nums else 90
    name = "%s-%s%02d" % (prefix, stem, n)
    while name in taken or _name_exists(graph, name) or any(
            str(h.attrs.get("hostname") or h.name).lower() == name for h in graph.assets.values()):
        n += 1
        name = "%s-%s%02d" % (prefix, stem, n)
    params = {"prefix": prefix, "services": services, "subnet": a.attrs.get("subnet", ""),
              "profile_os": a.attrs.get("os", ""), "profile_of": node}
    return DecoySpec(
        kind=kind, name=name, near_asset=node, path_index=idx,
        rationale="Placed %s on path %d (%s): any touch is a high-signal alert."
                  % (where, idx, " -> ".join(p.nodes)),
        params=params)
