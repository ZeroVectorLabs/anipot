"""Shared data contract for Anipot. All modules import from here; do not change field names
without telling the integrator."""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class Asset:
    id: str                    # unique, e.g. "aws_iam_role.deploy"
    type: str                  # terraform resource type, e.g. "aws_iam_role"
    name: str                  # terraform resource name, e.g. "deploy"
    attrs: Dict = field(default_factory=dict)   # raw attributes from the .tf file
    tags: Dict[str, str] = field(default_factory=dict)
    source_file: str = ""


@dataclass
class Edge:
    src: str                   # Asset.id
    dst: str                   # Asset.id
    kind: str                  # "assumes" | "can_read" | "can_write" | "attached_to" | "reaches" | "references"
    note: str = ""


@dataclass
class Graph:
    assets: Dict[str, Asset] = field(default_factory=dict)
    edges: List[Edge] = field(default_factory=list)

    def add_asset(self, a: Asset) -> None:
        self.assets[a.id] = a

    def add_edge(self, src: str, dst: str, kind: str, note: str = "") -> None:
        self.edges.append(Edge(src, dst, kind, note))

    def out(self, asset_id: str) -> List[Edge]:
        return [e for e in self.edges if e.src == asset_id]


@dataclass
class Finding:
    id: str                    # e.g. "F-S3-PUBLIC"
    asset_id: str
    severity: str              # "low" | "medium" | "high" | "critical"
    title: str
    detail: str = ""


@dataclass
class AttackPath:
    nodes: List[str]           # ordered Asset ids, entry -> crown jewel
    score: float               # higher = more dangerous
    why: str = ""              # human readable explanation


@dataclass
class DecoySpec:
    kind: str                  # "iam_user_canary" | "s3_bucket_bait" | "iam_role_bait" | "secret_bait"
    name: str                  # name matched to the environment's naming style
    near_asset: str            # Asset.id this decoy sits next to (on the attack path)
    path_index: int            # index of the AttackPath it protects
    rationale: str = ""
    params: Dict = field(default_factory=dict)


@dataclass
class Event:
    """One observed interaction with a decoy (from CloudTrail or a honeypot)."""
    ts: float                  # unix seconds
    session: str               # attacker session or access key id
    action: str                # e.g. "sts:GetCallerIdentity", "s3:GetObject", or a shell command
    target: str                # decoy name touched
    source_ip: str = ""
    raw: Dict = field(default_factory=dict)
