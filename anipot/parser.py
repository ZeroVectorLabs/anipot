"""Terraform folder -> Graph. Lenient by design: never raises on bad input.

Handles python-hcl2 quirks: string values keep their quotes ('"x"'), references arrive as
"${aws_x.y.arn}", blocks may be wrapped in lists, and jsonencode(...) policies come back as
raw text which we re-parse leniently with hcl2 itself (falling back to JSON).
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional

import hcl2

from .models import Asset, Graph
from .tfexpand import Resource, expand_dir, referenced_module_dirs

REF_RE = re.compile(r"\b((?:module\.[A-Za-z0-9_\-]+(?:\[[^\]]*\])?\.)*)(aws_[a-z0-9_]+)\.([A-Za-z0-9_\-]+)(\[[^\]]*\])?(?:\.(?:arn|name|id|bucket))?")
BAD_CIDR = ("0.0.0.0/0", "::/0")


# ---------------------------------------------------------------- value helpers
def clean(v: Any) -> Any:
    """Strip hcl2's wrapping quotes and ${...} around strings, recursively."""
    if isinstance(v, str):
        s = v.strip()
        if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
            s = s[1:-1]
        m = re.fullmatch(r"\$\{(.*)\}", s, re.S)
        return m.group(1) if m else s
    if isinstance(v, list):
        return [clean(x) for x in v]
    if isinstance(v, dict):
        return {clean(k): clean(x) for k, x in v.items() if k != "__is_block__"}
    return v


def scalar(v: Any) -> Any:
    """Unwrap single-element lists (hcl2 sometimes wraps scalars)."""
    while isinstance(v, list) and len(v) == 1:
        v = v[0]
    return v


def truthy(v: Any) -> bool:
    v = scalar(v)
    return v is True or (isinstance(v, str) and v.strip().lower() == "true")


def falsy(v: Any) -> bool:
    v = scalar(v)
    return v is False or (isinstance(v, str) and v.strip().lower() == "false")


def as_list(v: Any) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def ci_get(d: dict, key: str, default=None):
    """Case-insensitive dict lookup (IAM JSON uses Action/Resource, but be lenient)."""
    for k, val in d.items():
        if str(k).lower() == key.lower():
            return val
    return default


# ---------------------------------------------------------------- policy parsing
def _balanced(text: str, start: int) -> Optional[str]:
    """Return text inside the parentheses opening at text[start], ignoring quoted parens."""
    depth, in_str, i = 0, False, start
    while i < len(text):
        c = text[i]
        if in_str:
            if c == "\\":
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return text[start + 1:i]
        i += 1
    return None


def parse_policy(v: Any) -> List[dict]:
    """Return a list of IAM statement dicts from a policy value; [] if unparseable."""
    try:
        doc = None
        v = scalar(v)
        if isinstance(v, dict):
            doc = v
        elif isinstance(v, str):
            s = v.strip()
            if s.startswith("jsonencode("):
                inner = _balanced(s, s.index("("))
                if inner is not None:
                    parsed = hcl2.loads("x = " + inner)
                    doc = clean(scalar(parsed.get("x")))
            else:  # heredoc / plain JSON string
                a, b = s.find("{"), s.rfind("}")
                if a != -1 and b > a:
                    doc = json.loads(s[a:b + 1])
        doc = scalar(doc)
        if not isinstance(doc, dict):
            return []
        stmts = [scalar(x) for x in as_list(ci_get(doc, "Statement"))]
        return [clean(s) for s in stmts if isinstance(s, dict)]
    except Exception:
        return []


# ---------------------------------------------------------------- the parser
class _Parser:
    def __init__(self) -> None:
        self.g = Graph()
        self.name_index: Dict[str, str] = {}   # literal name/bucket/identifier -> asset id
        self.seen_edges = set()
        self.base_index: Dict[str, List[str]] = {}   # 'type.name' -> instance ids
        self.collisions = 0                          # same resource id seen twice (different folders)

    # -- reference resolution
    def resolve(self, value: Any) -> List[str]:
        """Find asset ids mentioned in a value (terraform refs, arns, or literal names)."""
        out: List[str] = []
        for item in as_list(clean(value)):
            if isinstance(item, (list, dict)):
                for sub in (item.values() if isinstance(item, dict) else item):
                    out += self.resolve(sub)
                continue
            if not isinstance(item, str):
                continue
            found = False
            for m in REF_RE.finditer(item):
                base = "%s%s.%s" % (m.group(1) or "", m.group(2), m.group(3))
                aid = base + (m.group(4) or "")
                if aid in self.g.assets:
                    hits = [aid]
                else:                      # ref to a count/for_each resource: all its instances
                    hits = self.base_index.get(base, [])
                if hits:
                    out += hits
                    found = True
            if found:
                continue
            # literal: "arn:aws:iam::1:role/name", "arn:aws:s3:::bucket/*", or plain name
            cand = item.split(":::")[-1].split("/")
            for c in (cand[-1], cand[0], item):
                if c in self.name_index:
                    out.append(self.name_index[c])
                    break
        return list(dict.fromkeys(out))

    def edge(self, src: str, dst: str, kind: str, note: str = "") -> None:
        key = (src, dst, kind)
        if key not in self.seen_edges and src != dst:
            self.seen_edges.add(key)
            self.g.add_edge(src, dst, kind, note)

    # -- loading
    def add_resource(self, r: Resource) -> None:
        attrs = clean(r.attrs) if isinstance(r.attrs, dict) else {}
        tags = attrs.get("tags") if isinstance(attrs.get("tags"), dict) else {}
        tags = {str(k): str(scalar(v)) for k, v in tags.items()}
        a = Asset(id=r.id, type=r.rtype, name=r.rname, attrs=attrs, tags=tags, source_file=r.source_file)
        if r.id in self.g.assets:
            self.collisions += 1
        self.g.add_asset(a)
        self.base_index.setdefault("%s%s.%s" % (r.prefix, r.rtype, r.rname), []).append(a.id)
        for key in ("name", "bucket", "identifier"):
            lit = scalar(attrs.get(key))
            if isinstance(lit, str) and lit and "${" not in lit:
                self.name_index.setdefault(lit, a.id)

    # -- helpers over assets
    def of_type(self, *types: str) -> List[Asset]:
        return [a for a in self.g.assets.values() if a.type in types]

    def buckets(self) -> List[Asset]:
        return self.of_type("aws_s3_bucket")

    # -- semantics
    def apply_statements(self, role_id: str, stmts: List[dict]) -> None:
        """Turn a role's allow-statements into admin flag / assumes / can_read edges."""
        role = self.g.assets[role_id]
        for st in stmts:
            if str(ci_get(st, "Effect", "Allow")).lower() != "allow":
                continue
            actions = [str(x).lower() for x in as_list(ci_get(st, "Action"))]
            res = as_list(ci_get(st, "Resource"))
            wild = any(str(scalar(r)) == "*" for r in res)
            if "*" in actions and wild:
                role.attrs["_admin"] = True
            if any(a in ("sts:assumerole", "sts:*", "*") for a in actions):
                for tgt in self.resolve(res):
                    if self.g.assets[tgt].type == "aws_iam_role":
                        self.edge(role_id, tgt, "assumes")
            if any(a in ("s3:getobject", "s3:listbucket", "s3:*", "s3:get*", "s3:list*") for a in actions):
                if wild:
                    for b in self.buckets():
                        self.edge(role_id, b.id, "can_read", "wildcard")
                else:
                    for tgt in self.resolve(res):
                        if self.g.assets[tgt].type == "aws_s3_bucket":
                            self.edge(role_id, tgt, "can_read")

    def apply_managed(self, role_id: str, arn: str) -> None:
        """Handle AWS-managed policy arns attached to a role."""
        if "AdministratorAccess" in arn:
            self.g.assets[role_id].attrs["_admin"] = True
        elif re.search(r"AmazonS3(ReadOnly|Full)Access", arn):
            for b in self.buckets():
                self.edge(role_id, b.id, "can_read", "wildcard")

    def build(self) -> None:
        g = self.g
        g.add_asset(Asset(id="internet", type="internet", name="internet"))

        # Roles: trust policy (who may assume me) and inline policies.
        for role in self.of_type("aws_iam_role"):
            for st in parse_policy(role.attrs.get("assume_role_policy")):
                if str(ci_get(st, "Effect", "Allow")).lower() != "allow":
                    continue
                principal = scalar(ci_get(st, "Principal", {}))
                if isinstance(principal, dict):
                    for src in self.resolve(ci_get(principal, "AWS", [])):
                        if g.assets[src].type == "aws_iam_role":
                            self.edge(src, role.id, "assumes")
            for pol in as_list(role.attrs.get("inline_policy")):
                if isinstance(pol, dict):
                    self.apply_statements(role.id, parse_policy(pol.get("policy")))

        # aws_iam_role_policy (inline) and attachments (managed / customer-managed).
        for p in self.of_type("aws_iam_role_policy"):
            for role_id in self.resolve(p.attrs.get("role")):
                self.apply_statements(role_id, parse_policy(p.attrs.get("policy")))
        for att in self.of_type("aws_iam_role_policy_attachment"):
            arn = str(scalar(att.attrs.get("policy_arn")) or "")
            for role_id in self.resolve(att.attrs.get("role")):
                self.apply_managed(role_id, arn)
                for pol_id in self.resolve(arn):  # customer-managed aws_iam_policy
                    pol = g.assets[pol_id]
                    if pol.type == "aws_iam_policy":
                        self.apply_statements(role_id, parse_policy(pol.attrs.get("policy")))

        # Security groups open to the world -> ports.
        open_ports: Dict[str, set] = {}
        def note_rule(sg_id: str, rule: dict) -> None:
            cidrs = [str(c) for c in as_list(scalar(rule.get("cidr_blocks"))) + as_list(rule.get("ipv6_cidr_blocks"))]
            cidrs += [str(c) for c in as_list(rule.get("cidr_ipv4")) + as_list(rule.get("cidr_ipv6"))]
            if not any(c in BAD_CIDR for c in cidrs):
                return
            try:
                if str(scalar(rule.get("protocol"))) == "-1":
                    ports = {0, 65535}
                else:
                    ports = {int(scalar(rule.get("from_port"))), int(scalar(rule.get("to_port")))}
            except (TypeError, ValueError):
                ports = set()
            open_ports.setdefault(sg_id, set()).update(ports)
        for sg in self.of_type("aws_security_group"):
            for rule in as_list(sg.attrs.get("ingress")):
                if isinstance(scalar(rule), dict):
                    note_rule(sg.id, scalar(rule))
        for r in self.of_type("aws_security_group_rule", "aws_vpc_security_group_ingress_rule"):
            if r.type.endswith("ingress_rule") or str(scalar(r.attrs.get("type"))) == "ingress":
                for sg_id in self.resolve(r.attrs.get("security_group_id")):
                    note_rule(sg_id, r.attrs)

        # Instances: SG exposure + instance profile -> role (profile collapsed).
        for inst in self.of_type("aws_instance"):
            ports: set = set()
            exposed = False
            for key in ("vpc_security_group_ids", "security_groups"):
                for sg_id in self.resolve(inst.attrs.get(key)):
                    if sg_id in open_ports:
                        exposed = True
                        ports |= open_ports[sg_id]
            if exposed:
                self.edge("internet", inst.id, "reaches")
                inst.attrs["_internet_ports"] = sorted(ports)
            for prof_id in self.resolve(inst.attrs.get("iam_instance_profile")):
                prof = g.assets[prof_id]
                if prof.type == "aws_iam_instance_profile":
                    for role_id in self.resolve(prof.attrs.get("role")):
                        self.edge(inst.id, role_id, "assumes")
                elif prof.type == "aws_iam_role":
                    self.edge(inst.id, prof_id, "assumes")

        # Buckets: public ACL, PII hints.
        for pub in self.of_type("aws_s3_bucket_acl"):
            if str(scalar(pub.attrs.get("acl"))) in ("public-read", "public-read-write"):
                for b in self.resolve(pub.attrs.get("bucket")):
                    g.assets[b].attrs["_public"] = True
        for b in self.buckets():
            if str(scalar(b.attrs.get("acl"))) in ("public-read", "public-read-write"):
                b.attrs["_public"] = True
            text = " ".join(list(b.tags.keys()) + list(b.tags.values())).lower()
            name = ("%s %s" % (b.name, scalar(b.attrs.get("bucket")) or "")).lower()
            if "pii" in text or "customer data" in text or "customer_data" in text or "customer" in name:
                b.attrs["_pii"] = True

        # Databases.
        for db in self.of_type("aws_db_instance", "aws_rds_cluster"):
            if truthy(db.attrs.get("publicly_accessible")):
                db.attrs["_public"] = True
            if falsy(db.attrs.get("storage_encrypted")):
                db.attrs["_unencrypted"] = True


def parse_folder_with_warnings(path: str):
    """Parse a Terraform folder (variables, locals, count/for_each, local modules expanded).
    Returns (Graph, warnings). Never raises on bad input."""
    p = _Parser()
    warnings: List[str] = []
    try:
        dirs = []
        for root, subdirs, files in os.walk(path):
            subdirs[:] = sorted(d for d in subdirs if d not in (".terraform", ".git"))
            if any(f.endswith(".tf") for f in files):
                dirs.append(os.path.normpath(root))
        referenced = set()
        for d in dirs:
            referenced |= referenced_module_dirs(d)
        roots = [d for d in dirs if d not in referenced] or dirs     # module dirs are not roots
        for d in roots:
            resources, _ = expand_dir(d, path, warnings=warnings)
            for r in resources:
                p.add_resource(r)
        if len(roots) > 1:
            warnings.append(
                "%d separate Terraform folders were merged into ONE environment%s. Resources with the same name "
                "overwrite each other and cross-folder attack paths are not real. Scan one environment per run "
                "(point Anipot at that folder only)."
                % (len(roots), " (%d same-named resources collided)" % p.collisions if p.collisions else ""))
        p.build()
    except Exception as exc:                      # lenient by design
        warnings.append("parse error: %s" % exc)
        if "internet" not in p.g.assets:
            p.g.add_asset(Asset(id="internet", type="internet", name="internet"))
    return p.g, warnings


def parse_folder(path: str) -> Graph:
    """Parse every *.tf under `path` into a Graph. Never raises on bad input."""
    return parse_folder_with_warnings(path)[0]
