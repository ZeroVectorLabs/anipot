import os
from anipot.parser import parse_folder, parse_folder_with_warnings
from anipot.ranker import analyze
from anipot.tfexpand import Ctx, UNRES, ev_str, eval_expr

REAL = os.path.join(os.path.dirname(__file__), "..", "fixtures", "real")


def ctx(**kw):
    return Ctx(variables=kw)


def test_interpolation_and_types():
    c = ctx(env="prod", n=3, on=True)
    assert ev_str('"acme-${var.env}-x"', c) == "acme-prod-x"
    assert ev_str("${var.n}", c) == 3                     # whole-expression keeps its type
    assert eval_expr('var.on ? "a" : "b"', c) == "a"
    assert eval_expr('var.env == "prod"', c) is True
    assert eval_expr("var.n + 1", c) == 4
    assert eval_expr('length(["a","b"])', c) == 2


def test_unresolved_is_left_as_text_not_guessed():
    c = ctx(env="prod")
    assert eval_expr("data.aws_ami.x.id", c) is UNRES
    assert ev_str('"${aws_iam_role.r.arn}"', c) == "${aws_iam_role.r.arn}"
    assert eval_expr("var.missing", c) is UNRES


def test_real_fixture_expands_variables_count_foreach_modules():
    g, warnings = parse_folder_with_warnings(REAL)
    ids = set(g.assets)
    # tfvars override (env=prod) -> count=1 resources exist
    assert "aws_db_instance.main[0]" in ids
    assert "aws_iam_role_policy_attachment.deploy_admin[0]" in ids
    # for_each over a tfvars list
    assert 'aws_s3_bucket.data["backups"]' in ids and 'aws_s3_bucket.data["customer-data"]' in ids
    # module resources are prefixed; count=2 instances
    assert "module.web.aws_instance.web[0]" in ids and "module.web.aws_instance.web[1]" in ids
    # module dir must NOT also be parsed as a second root
    assert "aws_instance.web" not in ids
    # remote module reported, not guessed
    assert any("terraform-aws-modules/vpc/aws" in w for w in warnings)


def test_real_fixture_semantics_cross_module():
    g = parse_folder(REAL)
    assert g.assets["aws_iam_role.deploy"].attrs.get("_admin")            # count + tfvars
    assert g.assets['aws_s3_bucket.data["backups"]'].attrs.get("_public")  # conditional on each.key
    assert g.assets['aws_s3_bucket.data["customer-data"]'].attrs.get("_pii")
    assert g.assets["aws_db_instance.main[0]"].attrs.get("_public")
    edges = {(e.src, e.dst, e.kind) for e in g.edges}
    web_role = "module.web.aws_iam_role.web"
    assert ("internet", "module.web.aws_instance.web[0]", "reaches") in edges   # var-driven cidr
    assert ("module.web.aws_instance.web[0]", web_role, "assumes") in edges
    assert (web_role, "aws_iam_role.deploy", "assumes") in edges   # module input + root ref
    _, paths = analyze(g)
    assert paths[0].nodes[-1] == "aws_iam_role.deploy"


def test_default_var_changes_outcome(tmp_path):
    (tmp_path / "main.tf").write_text(
        'variable "db" { default = false }\n'
        'resource "aws_db_instance" "d" {\n  count = var.db ? 1 : 0\n  publicly_accessible = true\n}\n', encoding="utf-8")
    assert not any(a.type == "aws_db_instance" for a in parse_folder(str(tmp_path)).assets.values())
    (tmp_path / "terraform.tfvars").write_text("db = true\n", encoding="utf-8")
    assert "aws_db_instance.d[0]" in parse_folder(str(tmp_path)).assets


def test_module_cycle_and_missing_dir_do_not_crash(tmp_path):
    (tmp_path / "main.tf").write_text(
        'module "a" { source = "./nope" }\n'
        'module "self" { source = "." }\n'
        'resource "aws_s3_bucket" "b" { bucket = "x" }\n', encoding="utf-8")
    g, warnings = parse_folder_with_warnings(str(tmp_path))
    assert "aws_s3_bucket.b" in g.assets and warnings


def test_warns_when_unrelated_folders_are_merged(tmp_path):
    for n in ("envA", "envB"):
        (tmp_path / n).mkdir()
        (tmp_path / n / "main.tf").write_text('resource "aws_s3_bucket" "b" { bucket = "x" }\n', encoding="utf-8")
    g, warnings = parse_folder_with_warnings(str(tmp_path))
    assert any("2 separate Terraform folders" in w and "collided" in w for w in warnings)
    _, ok = parse_folder_with_warnings(str(tmp_path / "envA"))
    assert not any("separate Terraform folders" in w for w in ok)       # one environment: no warning
