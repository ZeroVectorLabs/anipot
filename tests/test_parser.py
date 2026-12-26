import os

from anipot.parser import parse_folder

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB = os.path.join(ROOT, "fixtures", "lab")


def has(g, src, dst, kind):
    return any(e.src == src and e.dst == dst and e.kind == kind for e in g.edges)


def test_lab_edges_and_flags():
    g = parse_folder(LAB)
    assert "internet" in g.assets
    assert has(g, "internet", "aws_instance.web", "reaches")
    assert g.assets["aws_instance.web"].attrs["_internet_ports"] == [22, 443]
    assert has(g, "aws_instance.web", "aws_iam_role.web", "assumes")
    assert has(g, "aws_iam_role.web", "aws_iam_role.deploy", "assumes")
    assert g.assets["aws_iam_role.deploy"].attrs.get("_admin") is True
    assert not g.assets["aws_iam_role.web"].attrs.get("_admin")
    for b in ("aws_s3_bucket.customer_data", "aws_s3_bucket.backups"):
        assert has(g, "aws_iam_role.web", b, "can_read")
    assert any(e.note == "wildcard" for e in g.out("aws_iam_role.web"))
    assert g.assets["aws_s3_bucket.backups"].attrs["_public"] is True
    assert g.assets["aws_s3_bucket.customer_data"].attrs["_pii"] is True
    db = g.assets["aws_db_instance.main"]
    assert db.attrs["_public"] is True and db.attrs["_unencrypted"] is True
    assert g.assets["aws_instance.web"].tags["Env"] == "prod"
    assert g.assets["aws_iam_user.ci"].source_file == "main.tf"


def test_empty_folder(tmp_path):
    g = parse_folder(str(tmp_path))
    assert list(g.assets) == ["internet"] and g.edges == []


def test_malformed_tf_skipped(tmp_path):
    (tmp_path / "bad.tf").write_text('resource "aws_s3_bucket" "x" { bucket = \n }}}{{', encoding="utf-8")
    (tmp_path / "good.tf").write_text('resource "aws_s3_bucket" "ok" { acl = "public-read" }', encoding="utf-8")
    g = parse_folder(str(tmp_path))
    assert g.assets["aws_s3_bucket.ok"].attrs["_public"] is True


def test_missing_folder():
    assert "internet" in parse_folder("/nonexistent/path/xyz").assets
