import json, os, re
from anipot import cli, cloudtrail, opencanary
from anipot.investigate import build_cases, remediation, safe_key, safe_ip, safe_user
from anipot.investigation_page import render_investigation
from anipot.models import Event
from anipot.timeline import build_timeline

FX = os.path.join(os.path.dirname(__file__), "..", "fixtures")


def _case(tmp_path):
    out = str(tmp_path)
    cli.main(["scan", os.path.join(FX, "hybrid"), "--out", out])
    rep = json.load(open(os.path.join(out, "report.json"), encoding="utf-8"))
    c = cloudtrail.ingest(cloudtrail.load_records(os.path.join(FX, "timeline", "cloudtrail.json")), cloudtrail.decoy_names_from_report_dict(rep))
    o = opencanary.ingest(opencanary.load_records(os.path.join(FX, "timeline", "opencanary.log")))
    return c, o, rep, build_cases(c, o, build_timeline(c, o, rep), rep)


def test_case_file_has_who_what_next_and_is_critical_for_a_planted_key(tmp_path):
    *_, cases = _case(tmp_path)
    assert len(cases) == 1
    k = cases[0]
    assert k["severity"] == "critical" and k["sources"] == ["cloud", "onprem"]
    a = k["actor"]
    assert a["ips"][0]["ip"] == "203.0.113.50" and a["ips"][0]["sources"] == ["cloud", "onprem"]
    assert a["cloud_identities"][0]["access_key"] == "AKIAIOSFODNN7EXAMPLE" and a["cloud_identities"][0]["errors"]
    assert a["onprem_clients"][0]["usernames_tried"] and a["onprem_clients"][0]["clients"]
    assert any(t["boundary"] and t["near_asset"] == "host.acme-ci01" for t in k["touched"])
    assert k["exposure"]["downstream"]
    json.dumps(k)                                              # JSON-safe


def test_passwords_never_appear_only_lengths(tmp_path):
    *_, cases = _case(tmp_path)
    text = json.dumps(cases)
    assert "password_lengths" in text and '"PASSWORD"' not in text


def test_remediation_for_planted_key_isolates_the_host_and_does_not_revoke_the_decoy(tmp_path):
    *_, cases = _case(tmp_path)
    titles = " | ".join(s["title"] for s in cases[0]["remediation"])
    assert "Isolate host.acme-ci01" in titles and "Rotate the REAL credentials" in titles
    assert "DECOY identity" in titles and "update-access-key" not in json.dumps(cases[0]["remediation"])


def test_values_are_validated_before_entering_a_command():
    assert safe_key("AKIAIOSFODNN7EXAMPLE") and not safe_key("AKIA'; rm -rf /; '")
    assert safe_ip("203.0.113.50") and safe_ip("2001:db8::1") and not safe_ip("1.2.3.4; reboot") and not safe_ip("$(id)")
    assert safe_user("alice") and not safe_user("a b") and not safe_user("x;y")


def test_hostile_identity_never_reaches_a_command():
    ev = Event(ts=1.0, session="AKIA`id`XXXXXXXXXXXX", action="iam:ListUsers", target="x", source_ip="1.2.3.4; rm -rf /",
               raw={"arn": "arn:aws:iam::1:user/a;b", "user_agent": "x"})
    case = {"actor": {"ips": [{"ip": ev.source_ip}], "cloud_identities": [{"access_key": ev.session, "arns": [ev.raw["arn"]]}]},
            "touched": [], "exposure": {"downstream": []}}
    cmds = " ".join(s["command"] for s in remediation(case))
    assert "rm -rf" not in cmds and "`" not in cmds and ";" not in cmds.replace("; then", "")


def test_real_user_key_gets_a_disable_command():
    case = {"actor": {"ips": [], "cloud_identities": [{"access_key": "AKIAIOSFODNN7EXAMPLE", "arns": ["arn:aws:iam::1:user/alice"]}]},
            "touched": [{"decoy": "acme-bucket", "boundary": False, "near_asset": ""}], "exposure": {"downstream": []}}
    cmds = [s["command"] for s in remediation(case)]
    assert any("update-access-key --access-key-id AKIAIOSFODNN7EXAMPLE --user-name alice --status Inactive" in c for c in cmds)


def test_page_escapes_hostile_text_and_loads_nothing():
    case = {"id": "CASE-1", "severity": "high", "title": "</script><img src=x onerror=alert(1)>", "first_seen": 1.0, "last_seen": 2.0,
            "duration_s": 1, "sources": ["cloud"], "sessions": [], "links": [], "verdict": {}, "verdicts": {}, "crossings": [],
            "actor": {"ips": [], "cloud_identities": [], "onprem_clients": []}, "touched": [], "exposure": {"near_assets": [], "downstream": []},
            "stages": [], "techniques": [], "entries": [], "entries_truncated": 0, "remediation": []}
    html = render_investigation([case])
    assert "</script><img" not in html and "innerHTML" not in html
    assert not re.search(r"<script[^>]+src=|<link[^>]+href=|@import|fetch\(", html)


def test_cli_investigate_writes_page_and_json_and_scan_does_not_clobber_it(tmp_path, capsys):
    out = str(tmp_path)
    cli.main(["scan", os.path.join(FX, "hybrid"), "--out", out])
    assert "No decoy was touched" in open(os.path.join(out, "investigation.html"), encoding="utf-8").read()       # placeholder before any logs
    rep = os.path.join(out, "report.json")
    assert cli.main(["investigate", "--cloudtrail", os.path.join(FX, "timeline", "cloudtrail.json"),
                     "--opencanary", os.path.join(FX, "timeline", "opencanary.log"), "--report", rep, "--out", out]) == 0
    assert "CASE-1" in open(os.path.join(out, "investigation.html"), encoding="utf-8").read()
    assert json.load(open(os.path.join(out, "cases.json"), encoding="utf-8"))[0]["id"] == "CASE-1"
    cli.main(["scan", os.path.join(FX, "hybrid"), "--out", out])                                   # re-scan keeps the real one
    assert "CASE-1" in open(os.path.join(out, "investigation.html"), encoding="utf-8").read()
    assert 'href="dashboard.html"' in open(os.path.join(out, "investigation.html"), encoding="utf-8").read()


def test_no_hits_means_no_cases_and_a_friendly_message(tmp_path, capsys):
    assert cli.main(["investigate", "--opencanary", os.path.join(FX, "opencanary", "opencanary.log"), "--decoy", "nonexistent", "--out", str(tmp_path)]) == 0
    assert json.load(open(os.path.join(tmp_path, "cases.json"), encoding="utf-8")) == []
    assert "nothing to investigate" in capsys.readouterr().out
