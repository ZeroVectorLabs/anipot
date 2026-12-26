import json
import os

from anipot.onprem import parse_network
from anipot.onprem_decoys import render_onprem, validate_onprem
from anipot.ranker import analyze, plan_decoys

FIX = os.path.join(os.path.dirname(__file__), "..", "fixtures", "onprem")


def test_parse_csv():
    g = parse_network(os.path.join(FIX, "inventory.csv"))
    assert "internet" in g.assets
    hosts = [a for a in g.assets.values() if a.type == "host"]
    assert len(hosts) == 8          # bad rows skipped
    web = g.assets["host.acme-web01"]
    assert web.attrs["_internet_ports"] == [22, 80, 443]
    assert g.assets["host.acme-dc01"].attrs["_admin"]
    assert g.assets["host.acme-fs01"].attrs["_pii"]
    assert g.assets["host.acme-db01"].attrs["_db"]
    assert "smb1" in g.assets["host.acme-fs01"].attrs["_weak_services"]
    assert "telnet" in g.assets["host.acme-print01"].attrs["_weak_services"]
    assert any(e.src == "internet" and e.dst == web.id for e in g.edges)


def test_parse_nmap_and_merge():
    g = parse_network(os.path.join(FIX, "nmap.xml"))
    assert set(a for a in g.assets if a != "internet") == {
        "host.acme-web01", "host.acme-fs01", "host.acme-dc01"}
    assert "smb1" in g.assets["host.acme-fs01"].attrs["_weak_services"]
    both = parse_network(FIX)
    assert len([a for a in both.assets.values() if a.type == "host"]) == 8


def test_malformed_input(tmp_path):
    (tmp_path / "bad.xml").write_text("<nmaprun><host><oops", encoding="utf-8")
    (tmp_path / "ent.xml").write_text('<!DOCTYPE x [<!ENTITY a "b">]><nmaprun/>', encoding="utf-8")
    (tmp_path / "bad.csv").write_text("\x00\x01garbage\nno,header", encoding="utf-8")
    for p in (str(tmp_path), str(tmp_path / "missing"), str(tmp_path / "bad.xml")):
        g = parse_network(p)
        assert list(g.assets) == ["internet"]


def test_top_path_and_findings():
    g = parse_network(FIX)
    findings, paths = analyze(g)
    assert paths[0].nodes == ["internet", "host.acme-web01", "host.acme-jump01", "host.acme-dc01"]
    ids = {f.id for f in findings}
    assert {"F-WEAK-SERVICE", "F-FLAT-NET"} <= ids


def test_decoys_and_render():
    g = parse_network(FIX)
    _, paths = analyze(g)
    specs = plan_decoys(g, paths, budget=4)
    assert 0 < len(specs) <= 4
    assert all(s.near_asset != "internet" for s in specs)
    kinds = {s.kind for s in specs}
    assert kinds <= {"host_honeypot", "service_canary"} and "host_honeypot" in kinds
    assert all(s.name.startswith("acme-") for s in specs)
    text = render_onprem(specs, g)
    ok, msg = validate_onprem(text)
    assert ok, msg
    assert json.loads(text)["_note"].startswith("REVIEW BEFORE DEPLOY")


def test_validate_rejects():
    assert not validate_onprem("not json")[0]
    bad = json.dumps({"_note": "REVIEW BEFORE DEPLOY", "decoys": [{"device.node_id": "x"}]})
    assert not validate_onprem(bad)[0]
    leak = json.dumps({"_note": "REVIEW BEFORE DEPLOY", "decoys": [
        {"device.node_id": "x", "ssh.enabled": True, "k": "AKIAABCDEFGHIJKLMNOP",
         "logger": {"kwargs": {"handlers": {"f": {}}}}}]})
    assert not validate_onprem(leak)[0]
