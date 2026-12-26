import json, os, shutil
from anipot.combine import combine, merge, load_links
from anipot.models import Asset, Graph
from anipot.parser import parse_folder
from anipot.onprem import parse_network
from anipot.ranker import analyze, plan_decoys
from anipot import cli

HY = os.path.join(os.path.dirname(__file__), "..", "fixtures", "hybrid")


def _graphs():
    return parse_folder(HY), parse_network(HY)


def test_merge_keeps_one_internet_and_both_worlds():
    c, o = _graphs()
    g = merge(c, o)
    assert sum(1 for a in g.assets if a == "internet") == 1
    assert "host.acme-web01" in g.assets and "aws_iam_role.deploy" in g.assets


def test_separate_scans_miss_what_the_combined_graph_finds():
    c, o = _graphs()
    assert analyze(c)[1] == []                                    # cloud side is not internet-facing
    assert all(p.nodes[-1] != "aws_iam_role.deploy" for p in analyze(o)[1])
    g, notes = combine(c, o)
    paths = analyze(g)[1]
    cross = [p for p in paths if p.nodes[-1] == "aws_iam_role.deploy"]
    assert cross and "host.acme-ci01" in cross[0].nodes           # via the CI host holding the role's creds
    assert any("credential pivot" in n for n in notes)


def test_infer_false_removes_every_assumption():
    c, o = _graphs()
    g, notes = combine(c, o, infer=False)
    assert notes == []
    assert not any(e.note.startswith("inferred") for e in g.edges)
    assert all(p.nodes[-1] != "aws_iam_role.deploy" for p in analyze(g)[1])


def test_every_inferred_edge_is_labelled():
    c, o = _graphs()
    g, _ = combine(c, o)
    new = [e for e in g.edges if (e.src.startswith("host.")) != (e.dst.startswith("host.")) and e.src != "internet"]
    assert new and all(e.note.startswith("inferred") for e in new)


def test_security_groups_gate_on_prem_to_cloud_edges(tmp_path):
    for f in os.listdir(HY):
        shutil.copy(os.path.join(HY, f), tmp_path / f)
    tf = (tmp_path / "main.tf").read_text(encoding="utf-8").replace('["10.0.0.0/16"]\n  }\n}\n\nresource "aws_instance"',
                                                   '["10.0.3.0/24"]\n  }\n}\n\nresource "aws_instance"', 1)
    (tmp_path / "main.tf").write_text(tf, encoding="utf-8")
    g, notes = combine(parse_folder(str(tmp_path)), parse_network(str(tmp_path)))
    into_app = {e.src for e in g.edges if e.dst == "aws_instance.app" and "hybrid" in e.note}
    assert into_app == {"host.acme-ci01"}                         # only 10.0.3.40 is allowed in
    assert any("NOT added" in n for n in notes)


def test_boundary_canary_is_planned_with_plant_location():
    c, o = _graphs()
    g, _ = combine(c, o)
    specs = plan_decoys(g, analyze(g)[1], budget=5)
    b = [s for s in specs if s.params.get("boundary")]
    assert b and b[0].kind == "iam_user_canary" and b[0].params["plant_on"] == "host.acme-ci01"
    assert len({s.name for s in specs}) == len(specs)


def test_explicit_links_and_unresolved_links(tmp_path):
    g = Graph()
    g.add_asset(Asset("host.a", "host", "a"))
    g.add_asset(Asset("aws_instance.x", "aws_instance", "x", attrs={"name": "x"}))
    g2, notes = combine(g, Graph(), links=[{"from": "a", "to": "x", "kind": "reaches", "note": "VPN"},
                                           {"from": "ghost", "to": "x"}], infer=False)
    assert any(e.src == "host.a" and e.dst == "aws_instance.x" and "explicit" in e.note for e in g2.edges)
    assert any("could not resolve" in n for n in notes)
    (tmp_path / "links.json").write_text(json.dumps({"links": [{"from": "a", "to": "b"}]}), encoding="utf-8")
    assert load_links(str(tmp_path)) == [{"from": "a", "to": "b"}]
    assert load_links(str(tmp_path / "none")) == []


def test_cli_combined_end_to_end(tmp_path, capsys):
    rc = cli.main(["scan", HY, "--out", str(tmp_path)])
    out = capsys.readouterr().out
    assert rc == 0 and "cross the cloud/on-prem boundary" in out
    assert (tmp_path / "decoys.tf").exists() and (tmp_path / "decoys_onprem.json").exists()
    assert "PLANT THIS KEY ON: host.acme-ci01" in (tmp_path / "decoys.tf").read_text(encoding="utf-8")
    rc = cli.main(["scan", HY, "--separate", "--out", str(tmp_path / "s")])
    assert "cross the cloud/on-prem boundary" not in capsys.readouterr().out
