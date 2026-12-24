from anipot.decoys import render, validate
from anipot.models import DecoySpec, Graph

SPECS = [
    DecoySpec("iam_user_canary", "svc-deploy-backup", "aws_iam_role.deploy", 0, "near deploy role"),
    DecoySpec("iam_role_bait", "svc-deploy-admin", "aws_iam_role.deploy", 0),
    DecoySpec("s3_bucket_bait", "corp-prod-backups-archive", "aws_s3_bucket.data", 0),
    DecoySpec("secret_bait", "prod/db/master", "aws_db_instance.main", 0),
]


def test_render_validates():
    tf = render(SPECS, Graph())
    ok, msg = validate(tf)
    assert ok, msg
    assert "REVIEW BEFORE APPLY" in tf and "isolated" in tf
    assert "GetCallerIdentity" in tf and "encrypted remote backend".lower() in tf.lower()
    assert "aws_cloudtrail" in tf and "aws_cloudwatch_event_rule" in tf and "aws_sns_topic" in tf
    for n in ("svc-deploy-backup", "corp-prod-backups-archive"):
        assert n in tf
    # marker kept out of names
    import re
    assert not re.search(r'(name|bucket)\s*=\s*"[^"]*(anipot|decoy)', tf, re.I)


def test_each_kind_alone():
    for s in SPECS:
        ok, msg = validate(render([s], Graph()))
        assert ok, (s.kind, msg)


def test_validate_rejects_bad():
    base = render(SPECS, Graph())
    admin = base + '''
resource "aws_iam_user_policy_attachment" "x" {
  user       = "u"
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
'''
    assert not validate(admin)[0]
    key = base + '\nlocals {\n  k = "AKIAABCDEFGHIJKLMNOP"\n}\n'
    assert not validate(key)[0]
    star = base + '''
data "aws_iam_policy_document" "bad" {
  statement {
    effect    = "Allow"
    actions   = ["*"]
    resources = ["*"]
  }
}
'''
    assert not validate(star)[0]
    notag = 'resource "aws_iam_user" "u" {\n  name = "x"\n}\n'
    assert not validate(notag)[0]
    assert not validate("resource {{{")[0]


def test_namer_fallback_and_use():
    def boom(spec, graph=None):
        raise RuntimeError("llm down")
    tf = render(SPECS[:1], Graph(), namer=boom)
    assert "svc-deploy-backup" in tf
    for junk in (None, 42, "", "not ok name!", "my-decoy-user"):
        tf = render(SPECS[:1], Graph(), namer=lambda s, g=None, j=junk: j)
        assert "svc-deploy-backup" in tf
    tf = render(SPECS[:1], Graph(), namer=lambda s, g=None: "ops-sync-user")
    assert "ops-sync-user" in tf and validate(tf)[0]
