"""Combined cloud + on-prem graph: attack paths that cross the boundary.

Neither scan alone can see "internet -> DMZ web server -> jump host -> CI server holding AWS
credentials -> admin IAM role". This module merges the two graphs and adds the cross-boundary
edges, from three sources, ordered from most to least certain:

  1. EXPLICIT   links.json next to your inputs: {"links":[{"from":..,"to":..,"kind":"reaches","note":..}]}
  2. CREDENTIAL host tag  aws-role=<iam role name>  ->  host --assumes--> that role
                (a host that holds cloud credentials: CI runner, backup server, ...)
  3. NETWORK    Terraform VPN / Direct Connect resources imply the two sides can talk; edges are
                added between on-prem hosts inside the routed CIDRs (or jump hosts) and cloud
                compute/databases, both directions.

Every inferred edge carries note="inferred: ..." and is listed in the returned notes, so you can
see (and veto with infer=False) each assumption. Read-only; stdlib only; never raises.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
from typing import Dict, Iterable, List, Optional, Tuple

from .models import Asset, Graph

HYBRID_TYPES = ("aws_vpn_connection", "aws_vpn_gateway", "aws_customer_gateway",
                "aws_dx_gateway", "aws_dx_connection", "aws_ec2_transit_gateway_vpn_attachment")
CLOUD_TARGETS = ("aws_instance", "aws_db_instance", "aws_rds_cluster")
MAX_INFERRED = 200


def merge(cloud: Graph, onprem: Graph) -> Graph:
    """Union of two graphs. The shared pseudo asset 'internet' is kept once."""
    g = Graph()
    for src in (cloud, onprem):
        for a in src.assets.values():
            g.assets.setdefault(a.id, a)
    seen = set()
    for src in (cloud, onprem):
        for e in src.edges:
            key = (e.src, e.dst, e.kind)
            if key not in seen:
                seen.add(key)
                g.add_edge(e.src, e.dst, e.kind, e.note)
    return g


def load_links(folder: str) -> List[dict]:
    """links.json in the scanned folder, if present. Bad files are ignored."""
    path = os.path.join(folder, "links.json") if os.path.isdir(folder) else ""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return []
    links = data.get("links") if isinstance(data, dict) else data
    return [l for l in links or [] if isinstance(l, dict)]


def _find(g: Graph, ref: str) -> Optional[str]:
    """Resolve an id, a hostname, or a cloud name/identifier/bucket to an asset id."""
    ref = str(ref or "").strip()
    if ref in g.assets:
        return ref
    low = ref.lower()
    for cand in ("host." + low, "host." + low.replace("_", "-")):
        for aid in g.assets:
            if aid.lower() == cand:
                return aid
    for a in g.assets.values():
        names = [a.name, a.attrs.get("name"), a.attrs.get("bucket"), a.attrs.get("identifier"),
                 a.attrs.get("hostname")]
        if any(isinstance(n, str) and n.lower() == low for n in names):
            return a.id
    return None


def _is_host(a: Asset) -> bool:
    return a.type == "host"


def _cidrs(g: Graph) -> List[str]:
    out = []
    for a in g.assets.values():
        if a.type in ("aws_vpn_connection_route", "aws_route"):
            c = a.attrs.get("destination_cidr_block")
            if isinstance(c, str) and c and "${" not in c:
                out.append(c)
    return out


_SG_REF = re.compile(r'(?:module\.[\w\-]+(?:\[[^\]]*\])?\.)*aws_security_group\.[\w\-]+(?:\[[^\]]*\])?')


def _sg_networks(g: Graph, node: Asset):
    """CIDRs allowed in by the node's security groups, or None when they cannot be determined
    (unknown groups are never assumed to block anything: we then add the edge, flagged)."""
    text = " ".join(str(node.attrs.get(k)) for k in ("vpc_security_group_ids", "security_groups"))
    sgs = [g.assets[m.group(0)] for m in _SG_REF.finditer(text) if m.group(0) in g.assets]
    if not sgs:
        return None
    nets = []
    for sg in sgs:
        for rule in _as_list(sg.attrs.get("ingress")):
            rule = rule[0] if isinstance(rule, list) and len(rule) == 1 else rule
            if not isinstance(rule, dict):
                continue
            cidrs = _flat(rule.get("cidr_blocks")) + _flat(rule.get("cidr_ipv4"))
            for cidr in cidrs:
                try:
                    nets.append(ipaddress.ip_network(str(cidr), strict=False))
                except ValueError:
                    continue
    return nets


def _as_list(v):
    return v if isinstance(v, list) else ([] if v is None else [v])


def _flat(v) -> list:
    out = []
    for x in _as_list(v):
        out += _flat(x) if isinstance(x, list) else [x]
    return out


def _host_ip(h: Asset):
    try:
        return ipaddress.ip_address(str(h.attrs.get("ip") or ""))
    except ValueError:
        return None


def combine(cloud: Graph, onprem: Graph, links: Optional[List[dict]] = None,
            infer: bool = True) -> Tuple[Graph, List[str]]:
    """Merged graph plus human-readable notes about every cross-boundary edge that was added."""
    g = merge(cloud, onprem)
    notes: List[str] = []

    for l in links or []:                                     # 1. explicit
        s, d = _find(g, l.get("from")), _find(g, l.get("to"))
        kind = l.get("kind") if l.get("kind") in ("reaches", "assumes", "can_read") else "reaches"
        if s and d:
            g.add_edge(s, d, kind, "explicit link: %s" % (l.get("note") or "links.json"))
            notes.append("explicit: %s --%s--> %s" % (s, kind, d))
        else:
            notes.append("links.json: could not resolve %r -> %r (skipped)" % (l.get("from"), l.get("to")))

    if not infer:
        return g, notes

    for a in list(g.assets.values()):                         # 2. credential pivots
        if not _is_host(a):
            continue
        for tag in a.tags:
            m = re.match(r"^aws-role[=:](.+)$", tag.strip().lower())
            if m:
                role = next((r.id for r in g.assets.values() if r.type == "aws_iam_role" and
                             str(r.attrs.get("name") or r.name).lower() == m.group(1)), None)
                if role:
                    g.add_edge(a.id, role, "assumes", "inferred: host tagged aws-role=%s holds its credentials"
                               % m.group(1))
                    notes.append("inferred credential pivot: %s --assumes--> %s" % (a.id, role))
                else:
                    notes.append("host %s is tagged aws-role=%s but no such role exists in the Terraform"
                                 % (a.id, m.group(1)))

    hybrid = [a for a in g.assets.values() if a.type in HYBRID_TYPES]   # 3. network
    if hybrid:
        nets = []
        for c in _cidrs(g):
            try:
                nets.append(ipaddress.ip_network(c, strict=False))
            except ValueError:
                continue
        on_hosts = []
        for h in g.assets.values():
            if not _is_host(h):
                continue
            in_route = False
            try:
                ip = ipaddress.ip_address(str(h.attrs.get("ip") or ""))
                in_route = any(ip in n for n in nets)
            except ValueError:
                pass
            if in_route or h.attrs.get("_jump") or "vpn" in h.tags:
                on_hosts.append(h)
        cloud_nodes = [a for a in g.assets.values() if a.type in CLOUD_TARGETS]
        label = hybrid[0].id
        added = 0
        blocked = 0
        for c_ in cloud_nodes:
            allow = _sg_networks(g, c_)
            for h in on_hosts:
                ip = _host_ip(h)
                for s, d in ((h.id, c_.id), (c_.id, h.id)):
                    if added >= MAX_INFERRED:
                        break
                    inbound = (s == h.id)          # on-prem -> cloud must pass the node's security groups
                    if inbound and allow is not None and (ip is None or not any(ip in n for n in allow)):
                        blocked += 1
                        continue
                    why = "inferred: hybrid link via %s%s" % (
                        label, "" if (not inbound or allow is not None) else " (security groups unknown)")
                    g.add_edge(s, d, "reaches", why)
                    added += 1
        if blocked:
            notes.append("hybrid network: %d on-prem -> cloud edge(s) NOT added because the node's security "
                         "groups do not allow that host's IP" % blocked)
        if added:
            how = "routed CIDRs %s" % ", ".join(map(str, nets)) if nets else "jump/VPN-tagged hosts only (no routes in Terraform)"
            notes.append("inferred hybrid network: %d edges between %d on-prem host(s) and %d cloud node(s) via %s; scope = %s%s"
                         % (added, len(on_hosts), len(cloud_nodes), label, how,
                            " (capped)" if added >= MAX_INFERRED else ""))
    return g, notes
