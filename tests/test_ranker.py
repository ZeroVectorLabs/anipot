from anipot.models import Asset, Graph
from anipot.ranker import analyze, plan_decoys


def lab():
    g = Graph()
    g.add_asset(Asset("internet", "pseudo", "internet"))
    g.add_asset(Asset("aws_instance.web", "aws_instance", "web",
                      attrs={"_internet_ports": [22, 443]}, tags={"Name": "acme-prod-web-01"}))
    g.add_asset(Asset("aws_iam_role.web", "aws_iam_role", "web", attrs={"name": "acme-prod-web-role"}))
    g.add_asset(Asset("aws_iam_role.deploy", "aws_iam_role", "deploy",
                      attrs={"name": "acme-prod-deploy-role", "_admin": True}))
    g.add_asset(Asset("aws_s3_bucket.customer_data", "aws_s3_bucket", "customer_data",
                      attrs={"bucket": "acme-prod-customer-data", "_pii": True}))
    g.add_asset(Asset("aws_s3_bucket.backups", "aws_s3_bucket", "backups",
                      attrs={"bucket": "acme-prod-backups", "_public": True}))
    g.add_edge("internet", "aws_instance.web", "reaches")
    g.add_edge("aws_instance.web", "aws_iam_role.web", "assumes")
    g.add_edge("aws_iam_role.web", "aws_iam_role.deploy", "assumes")
    g.add_edge("aws_iam_role.web", "aws_s3_bucket.customer_data", "can_read", "wildcard")
    g.add_edge("aws_iam_role.web", "aws_s3_bucket.backups", "can_read", "wildcard")
    return g


def test_admin_chain_is_top_path():
    findings, paths = analyze(lab())
    assert paths[0].nodes == ["internet", "aws_instance.web", "aws_iam_role.web", "aws_iam_role.deploy"]
    assert paths == sorted(paths, key=lambda p: -p.score)
    assert paths[0].why
    ids = {f.id for f in findings}
    assert {"F-S3-PUBLIC", "F-SSH-OPEN", "F-IAM-ADMIN", "F-S3-WILDCARD", "F-IAM-CHAIN"} <= ids


def test_decoy_placement():
    g = lab()
    _, paths = analyze(g)
    specs = plan_decoys(g, paths, budget=3)
    assert 0 < len(specs) <= 3
    near = [s.near_asset for s in specs]
    assert len(set(near)) == len(near)
    assert "internet" not in near
    assert near != ["aws_instance.web"]
    assert "aws_iam_role.web" in near          # node just before the admin role
    for s in specs:
        assert s.name.startswith("acme-prod-")
        assert s.rationale and 0 <= s.path_index < len(paths)
    assert plan_decoys(g, paths, budget=3) == specs   # deterministic
    assert len(plan_decoys(g, paths, budget=1)) == 1
