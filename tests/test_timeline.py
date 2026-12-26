import json, os
from anipot.models import Event
from anipot.timeline import build_timeline, classify, find_links, summarize
from anipot.timeline_html import render_timeline_html
from anipot import cli, cloudtrail, opencanary

FX = os.path.join(os.path.dirname(__file__), "..", "fixtures", "timeline")

REPORT = {"paths": [{"nodes": ["internet", "host.web", "host.ci", "aws_iam_role.deploy"], "score": 8, "why": ""}],
          "combined": {"decoys": [
              {"kind": "iam_user_canary", "name": "canary-user", "near_asset": "host.ci",
               "params": {"plant_on": "host.ci", "boundary": True}},
              {"kind": "host_honeypot", "name": "app92", "near_asset": "host.ci", "params": {}},
              {"kind": "host_honeypot", "name": "app91", "near_asset": "host.web", "params": {}}]}}


def ev(ts, ip, action="ssh:new_connection", target="app92", session="s"):
    return Event(ts=ts, session=session, action=action, target=target, source_ip=ip, raw={})


def test_same_ip_links_high_and_crossing_is_recorded():
    onp = {"1.1.1.1": [ev(100 + i, "1.1.1.1") for i in range(3)]}
    cld = {"K1": [ev(700 + i, "1.1.1.1", "sts:GetCallerIdentity", "canary-user", "K1") for i in range(3)]}
    tl = build_timeline(cld, onp, REPORT)
    assert len(tl["chains"]) == 1
    c = tl["chains"][0]
    assert c["links"][0]["kind"] == "same_ip" and c["links"][0]["confidence"] == "high"
    assert c["boundary_crossings"] == [{"ts": 700, "from": "onprem", "to": "cloud"}]
    assert [e["source"] for e in c["entries"]] == ["onprem"] * 3 + ["cloud"] * 3
    assert "chain_verdict" in c and c["chain_verdict"]["confidence"] <= 0.9
    assert any(e["boundary_canary"] for e in c["entries"])


def test_canary_plant_link_is_medium_and_needs_path_adjacency():
    cld = {"K9": [ev(5000 + i, "9.9.9.9", "sts:GetCallerIdentity", "canary-user", "K9") for i in range(2)]}
    near = {"1.1.1.1": [ev(4000, "1.1.1.1", target="app92")]}      # decoy next to host.ci shortly before
    links = find_links(cld, near, REPORT)
    assert [(l.kind, l.confidence) for l in links] == [("canary_plant", "medium")]
    assert "host.ci" in links[0].evidence and "app92" in links[0].evidence
    # an on-prem decoy that is NOT adjacent to the planted host gives no link
    far = {"2.2.2.2": [ev(4000, "2.2.2.2", target="unknown-decoy")]}
    assert find_links(cld, far, REPORT) == []
    # too long before the cloud session -> no link
    old = {"1.1.1.1": [ev(5000 - 3 * 86400, "1.1.1.1", target="app92")]}
    assert find_links(cld, old, REPORT) == []


def test_no_evidence_means_separate_chains_never_merged_on_timing():
    onp = {"1.1.1.1": [ev(100, "1.1.1.1", target="unrelated-decoy")]}
    cld = {"K": [ev(101, "5.5.5.5", "s3:GetObject", "canary-user", "K")]}   # 1 second apart, different IP
    tl = build_timeline(cld, onp, REPORT)
    assert len(tl["chains"]) == 2 and all(len(c["sources"]) == 1 for c in tl["chains"])


def test_classify_labels_are_heuristic_and_safe_for_unknowns():
    assert classify("onprem", "ssh:login_attempt")[0] == "credential-access"
    assert classify("cloud", "sts:AssumeRole")[0] == "privilege-escalation"
    assert classify("cloud", "weird:Thing") == ("other", "")


def test_html_escapes_hostile_text():
    onp = {"1.1.1.1": [ev(100, "1.1.1.1", action="</script><img src=x onerror=alert(1)>", target="app92")]}
    html = render_timeline_html(build_timeline({}, onp, REPORT))
    assert "</script><img" not in html and "<img src=x" not in html
    assert "textContent" in html and "innerHTML" not in html
    assert "http://" not in html and "https://" not in html


def test_fixture_end_to_end_through_the_real_ingesters_and_cli(tmp_path, capsys):
    cloud = cloudtrail.ingest(cloudtrail.load_records(os.path.join(FX, "cloudtrail.json")),
                              ["acme-prod-svc-automation-user"])
    onp = opencanary.ingest(opencanary.load_records(os.path.join(FX, "opencanary.log")))
    tl = build_timeline(cloud, onp, REPORT)
    assert len(tl["chains"]) == 1 and tl["chains"][0]["links"][0]["kind"] == "same_ip"
    assert "crosses onprem -> cloud" in summarize(tl)
    rp = tmp_path / "report.json"
    rp.write_text(json.dumps({**REPORT, "combined": {"decoys": REPORT["combined"]["decoys"] + [
        {"kind": "iam_user_canary", "name": "acme-prod-svc-automation-user", "near_asset": "host.ci",
         "params": {"plant_on": "host.ci", "boundary": True}}]}}), encoding="utf-8")
    rc = cli.main(["timeline", "--cloudtrail", os.path.join(FX, "cloudtrail.json"),
                   "--opencanary", os.path.join(FX, "opencanary.log"), "--report", str(rp), "--out", str(tmp_path / "o")])
    out = capsys.readouterr().out
    assert rc == 0 and "1 chain(s)" in out and (tmp_path / "o" / "timeline.html").exists()
    assert cli.main(["timeline", "--cloudtrail", FX, "--out", str(tmp_path / "x")]) == 2   # needs decoy names
