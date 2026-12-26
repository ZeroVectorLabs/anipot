import gzip, json, os
from anipot.opencanary import load_records, ingest, to_event, decoy_names_from_report
from anipot import cli

LOG = os.path.join(os.path.dirname(__file__), "..", "fixtures", "opencanary", "opencanary.log")
OURS = ["acme-app90", "acme-app91", "acme-app92"]


def test_loads_records_and_skips_garbage():
    recs = load_records(LOG)
    assert len(recs) == 15 and all("logtype" in r for r in recs)    # the junk line is skipped
    assert load_records(LOG + ".missing") == []


def test_noise_and_foreign_nodes_are_dropped():
    sessions = ingest(load_records(LOG), OURS)
    all_events = [e for evs in sessions.values() for e in evs]
    assert all(e.target in OURS for e in all_events)                  # someone-elses-canary excluded
    assert all(e.raw["logtype"] != 1000 for e in all_events)          # boot noise excluded
    assert "192.0.2.9" not in sessions


def test_agent_like_session_is_one_session_with_all_its_events():
    sessions = ingest(load_records(LOG), OURS)
    evs = sessions["203.0.113.77"]
    assert len(evs) == 9 and evs == sorted(evs, key=lambda e: e.ts)
    assert {e.target for e in evs} == {"acme-app90", "acme-app91"}   # touched two decoys
    assert "http:GET /admin" in {e.action for e in evs}
    assert evs[1].raw["client"] == "SSH-2.0-paramiko_3.4.0"


def test_passwords_are_never_stored():
    blob = json.dumps([e.__dict__ for evs in ingest(load_records(LOG), OURS).values() for e in evs])
    for secret in ("admin123", "toor", "Spring2026!", "letmein"):
        assert secret not in blob
    ev = to_event({"logtype": 4002, "utc_time": "2026-12-20 03:14:00", "node_id": "n", "src_host": "1.2.3.4",
                   "logdata": {"USERNAME": "u", "PASSWORD": "hunter2"}})
    assert ev.raw["password_len"] == 7 and ev.raw["username"] == "u"


def test_same_ip_after_a_quiet_gap_becomes_a_second_session():
    sessions = ingest(load_records(LOG), OURS, gap_seconds=30 * 60)
    assert "198.51.100.23#1" in sessions and "198.51.100.23#2" in sessions
    assert len(sessions["198.51.100.23#1"]) == 3 and len(sessions["198.51.100.23#2"]) == 1
    assert "198.51.100.23" not in sessions


def test_no_decoy_filter_keeps_every_node_and_formats_vary(tmp_path):
    rec = {"logtype": 4002, "utc_time": "2026-12-20T03:14:00Z", "node_id": "n1", "src_host": "9.9.9.9",
           "logdata": {"USERNAME": "a", "PASSWORD": "b"}}
    (tmp_path / "a.log").write_text("Dec 20 03:14:00 host opencanaryd: " + json.dumps(rec) + "\n", encoding="utf-8")  # syslog prefix
    with gzip.open(tmp_path / "b.log.gz", "wt", encoding="utf-8") as fh:
        fh.write(json.dumps({**rec, "src_host": "8.8.8.8", "utc_time": "2026-12-20 03:15:00.5"}) + "\n")
    (tmp_path / "c.log").write_text(json.dumps({"logtype": 4002, "node_id": "n", "src_host": "7.7.7.7"}) + "\n", encoding="utf-8")  # no time
    sessions = ingest(load_records(str(tmp_path)))
    assert set(sessions) == {"9.9.9.9", "8.8.8.8"}


def test_decoy_names_come_from_report_kinds(tmp_path):
    rp = tmp_path / "report.json"
    rp.write_text(json.dumps({"combined": {"decoys": [{"kind": "host_honeypot", "name": "h1"},
                                                      {"kind": "iam_user_canary", "name": "cloud-one"}]},
                              "decoys": [{"kind": "service_canary", "name": "s1"}]}), encoding="utf-8")
    assert decoy_names_from_report(str(rp)) == ["h1", "s1"]
    assert decoy_names_from_report(str(tmp_path / "nope")) == []


def test_cli_end_to_end_and_detector_stays_honest(tmp_path, capsys):
    rc = cli.main(["ingest-canary", LOG, "--decoy", "acme-app90", "--decoy", "acme-app91", "--out", str(tmp_path)])
    out = capsys.readouterr().out
    assert rc == 0 and "low-interaction" in out and "203.0.113.77" in out
    assert (tmp_path / "session_1.json").exists() and (tmp_path / "replay_1.html").exists()
    assert "likely_ai_agent (1.00)" not in out                  # never claims certainty
    # the CloudTrail path still works after the shared-emitter refactor
    ct = os.path.join(os.path.dirname(LOG), "..", "cloudtrail")
    assert cli.main(["ingest", ct, "--decoy", "acme-prod-svc-deploy-user", "--out", str(tmp_path / "ct")]) == 0
