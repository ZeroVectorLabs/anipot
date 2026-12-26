import json, os
from anipot import cli

ROOT = os.path.join(os.path.dirname(__file__), "..")


def test_demo_builds_every_page_from_bundled_data(tmp_path, capsys):
    out = str(tmp_path / "d")
    assert cli.main(["demo", "--out", out]) == 0
    for f in ("dashboard.html", "assets.html", "investigation.html", "replay.html", "decoys.tf", "cases.json", "timeline/timeline.html"):
        assert os.path.exists(os.path.join(out, f)), f
    text = capsys.readouterr().out
    assert "AI CHECK" in text and "made-up data" in text and "none are run" in text
    case = json.load(open(os.path.join(out, "cases.json"), encoding="utf-8"))[0]
    assert case["severity"] == "critical" and "CASE-1" in open(os.path.join(out, "investigation.html"), encoding="utf-8").read()


def _same(a, b):
    for root, _, files in os.walk(a):
        for f in files:
            pa = os.path.join(root, f)
            pb = os.path.join(b, os.path.relpath(pa, a))
            assert open(pa, "rb").read() == open(pb, "rb").read(), pb


def test_bundled_demo_data_matches_the_fixtures():
    for name in ("hybrid", "timeline"):
        _same(os.path.join(ROOT, "fixtures", name), os.path.join(ROOT, "anipot", "demo_data", name))
    assert open(os.path.join(ROOT, "fixtures", "sample_session.json"), encoding="utf-8").read() == open(os.path.join(ROOT, "anipot", "demo_data", "sample_session.json"), encoding="utf-8").read()


def test_no_arguments_shows_the_guide_in_english_and_hebrew(capsys):
    assert cli.main([]) == 0
    out = capsys.readouterr().out
    assert "anipot demo" in out and "TRY IT" in out and "\u05d0\u05e0\u05d9\u05e4\u05d5\u05d8" in out


def test_pyproject_exposes_the_command_and_ships_demo_data():
    text = open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8").read()
    assert 'anipot = "anipot.cli:main"' in text and "demo_data" in text and "python-hcl2" in text
