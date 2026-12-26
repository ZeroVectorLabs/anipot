import json, os, re
from anipot.assets_page import asset_rows, render_assets, category
from anipot.combine import combine
from anipot.onprem import parse_network
from anipot.parser import parse_folder
from anipot.ranker import analyze, plan_decoys
from anipot.models import Asset
from anipot import cli

HY = os.path.join(os.path.dirname(__file__), "..", "fixtures", "hybrid")


def _rows():
    g, _ = combine(parse_folder(HY), parse_network(HY))
    f, p = analyze(g)
    return g, {r["id"]: r for r in asset_rows(g, f, p, plan_decoys(g, p, budget=5))}


def test_rows_describe_every_asset_but_not_the_internet_and_are_json_safe():
    g, rows = _rows()
    assert "internet" not in rows and len(rows) == len(g.assets) - 1
    json.dumps(list(rows.values()))


def test_admin_role_row_has_flag_finding_connections():
    _, rows = _rows()
    r = rows["aws_iam_role.deploy"]
    assert "admin" in r["flags"] and r["risk"] == "high" and r["category"] == "Identity"
    assert any(l["dir"] == "in" and l["other"] == "host.acme-ci01" for l in r["links"])   # the credential pivot
    assert r["paths"] >= 1 and any("Admin" in f["title"] for f in r["findings"])


def test_ci_host_row_shows_where_the_fake_key_is_planted():
    _, rows = _rows()
    ci = rows["host.acme-ci01"]
    assert any(d["plant_on"] for d in ci["decoys"]) and ci["category"] == "Compute"
    web = rows["host.acme-web01"]
    assert any(f.startswith("internet-facing") for f in web["flags"])


def test_rows_are_sorted_risky_first():
    g, _ = _rows()
    f, p = analyze(g)
    rows = asset_rows(g, f, p, [])
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4}
    risks = [order[r["risk"]] for r in rows]
    assert risks == sorted(risks)


def test_categories():
    assert category(Asset("a", "aws_s3_bucket", "a")) == "Storage"
    assert category(Asset("a", "aws_security_group", "a")) == "Network"
    assert category(Asset("a", "host", "a", attrs={"_db": True})) == "Database"
    assert category(Asset("a", "something_else", "a")) == "Other"


def test_page_escapes_hostile_names_and_loads_nothing():
    row = {"id": "</script><img src=x onerror=alert(1)>", "type": "t", "name": "n", "category": "Other", "source": "",
           "flags": ["<b>x</b>"], "tags": [], "risk": "none", "paths": 0, "findings": [], "links": [], "decoys": []}
    html = render_assets({"assets": [row]})
    assert "</script><img" not in html and "<img src=x" not in html and "innerHTML" not in html
    assert not re.search(r"<script[^>]+src=|<link[^>]+href=|@import|fetch\(", html)


def test_cli_scan_writes_linked_dashboard_and_assets(tmp_path, capsys):
    assert cli.main(["scan", HY, "--out", str(tmp_path)]) == 0
    dash, assets = (tmp_path / "dashboard.html").read_text(encoding="utf-8"), (tmp_path / "assets.html").read_text(encoding="utf-8")
    assert 'href="assets.html"' in dash and 'href="dashboard.html"' in assets
    report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert report["assets"] and report["stats"]["assets"] == len(report["assets"])
    # rebuilding from a report keeps both pages
    out = tmp_path / "again" / "d.html"
    out.parent.mkdir()
    assert cli.main(["dashboard", str(tmp_path / "report.json"), "--out", str(out)]) == 0
    assert (out.parent / "assets.html").exists()
