import gzip, json, os
from anipot.cloudtrail import load_records, ingest, to_event, decoy_names_from_report

SAMPLE = os.path.join(os.path.dirname(__file__), "..", "fixtures", "cloudtrail", "sample.json")
DECOYS = ["acme-prod-svc-deploy-user", "acme-prod-finance-exports", "acme-prod-backup-admin-role"]


def test_sample_yields_only_the_decoy_touching_session():
    sessions = ingest(load_records(SAMPLE), DECOYS)
    assert list(sessions) == ["AKIAIOSFODNN7EXAMPLE"]          # alice's normal work is excluded
    evs = sessions["AKIAIOSFODNN7EXAMPLE"]
    assert len(evs) == 9 and evs == sorted(evs, key=lambda e: e.ts)
    assert {e.target for e in evs} >= {"acme-prod-finance-exports", "acme-prod-backup-admin-role"}
    assert evs[0].action == "sts:GetCallerIdentity" and evs[1].raw["error"] == "AccessDenied"


def test_includes_pre_hit_enumeration_not_just_decoy_hits():
    evs = ingest(load_records(SAMPLE), DECOYS)["AKIAIOSFODNN7EXAMPLE"]
    # ListUsers etc. come BEFORE any decoy resource was named; they must still be in the session
    assert evs[1].action == "iam:ListUsers" and evs[1].target == "acme-prod-svc-deploy-user"
    assert evs[4].target == "acme-prod-svc-deploy-user"          # object named = the decoy user itself


def test_detector_runs_on_ingested_session():
    from anipot.agent_detect import score_session
    v = score_session(ingest(load_records(SAMPLE), DECOYS)["AKIAIOSFODNN7EXAMPLE"])
    assert v["verdict"] in ("likely_ai_agent", "likely_script", "likely_human", "unknown")
    assert v["confidence"] <= 0.9


def test_formats_and_bad_input(tmp_path):
    rec = {"eventTime": "2026-12-20T03:14:00Z", "eventName": "GetObject", "eventSource": "s3.amazonaws.com",
           "eventID": "a", "userIdentity": {"accessKeyId": "K1", "userName": "decoy-u"},
           "requestParameters": {"bucketName": "decoy-b"}}
    (tmp_path / "a.ndjson").write_text(json.dumps(rec) + "\nnot json\n" + json.dumps({**rec, "eventID": "b"}) + "\n", encoding="utf-8")
    with gzip.open(tmp_path / "b.json.gz", "wt", encoding="utf-8") as fh:
        json.dump({"Records": [{**rec, "eventID": "c"}, {**rec, "eventID": "c"}]}, fh)   # duplicate id
    (tmp_path / "c.json").write_text(json.dumps({"detail": {**rec, "eventID": "d"}}), encoding="utf-8")     # EventBridge
    (tmp_path / "bad.json").write_text("{{{", encoding="utf-8")
    recs = load_records(str(tmp_path))
    assert sorted(r["eventID"] for r in recs) == ["a", "b", "c", "d"]
    assert load_records(str(tmp_path / "missing")) == []
    assert to_event({"eventName": "X", "eventTime": "garbage"}) is None


def test_awsservice_noise_and_report_names(tmp_path):
    noisy = [{"eventTime": "2026-12-20T03:14:00Z", "eventName": "Decrypt", "eventSource": "kms.amazonaws.com",
              "userIdentity": {"type": "AWSService", "invokedBy": "s3.amazonaws.com", "arn": "x"},
              "requestParameters": {"bucketName": "decoy-b"}}]
    assert ingest(noisy, ["decoy-b"]) == {}
    rp = tmp_path / "report.json"
    rp.write_text(json.dumps({"cloud": {"decoys": [{"name": "n1"}, {"name": "n2"}]}}), encoding="utf-8")
    assert decoy_names_from_report(str(rp)) == ["n1", "n2"]
    assert decoy_names_from_report(str(tmp_path / "nope.json")) == []
