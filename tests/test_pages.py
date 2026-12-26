import os, re, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import build_pages

EXPECTED = {"index.html", "start.html", "how-it-works.html", "limits.html", "timeline.html", "replay.html", "dashboard.html",
            "dashboard-hybrid.html", "dashboard-lab.html", "dashboard-real.html", "dashboard-onprem.html",
            "investigation.html", "assets-hybrid.html", "assets-lab.html", "assets-real.html", "assets-onprem.html", ".nojekyll"}


def test_site_builds_every_page(tmp_path):
    files = build_pages.build(str(tmp_path))
    assert EXPECTED <= set(files)
    for f in EXPECTED - {".nojekyll"}:
        html = (tmp_path / f).read_text(encoding="utf-8")
        assert html.startswith("<!DOCTYPE html>") and len(html) > 1500, f


def test_pages_load_nothing_from_the_network(tmp_path):
    build_pages.build(str(tmp_path))
    for f in os.listdir(tmp_path):
        if not f.endswith(".html"):
            continue
        html = (tmp_path / f).read_text(encoding="utf-8")
        assert not re.search(r"<script[^>]+src=|<link[^>]+href=|<img[^>]+src=|@import|url\(|fetch\(|XMLHttpRequest", html), f
        hrefs = re.findall(r'href="(https?://[^"]+)"', html)
        assert set(hrefs) <= {"https://github.com/ZeroVectorLabs/anipot"}, (f, hrefs)


def test_every_scenario_dashboard_has_real_content_and_links_back(tmp_path):
    build_pages.build(str(tmp_path))
    for slug, *_ in build_pages.SCENARIOS:
        html = (tmp_path / ("dashboard-%s.html" % slug)).read_text(encoding="utf-8")
        assert "Assets scanned" in html and 'href="index.html"' in html          # tab back to the demo index
        assert 'href="assets-%s.html"' % slug in html                            # tab to the Assets page
        assets = (tmp_path / ("assets-%s.html" % slug)).read_text(encoding="utf-8")
        assert 'href="dashboard-%s.html"' % slug in assets and '"assets": [{' in assets
    index = (tmp_path / "index.html").read_text(encoding="utf-8")
    for slug, *_ in build_pages.SCENARIOS:
        assert "dashboard-%s.html" % slug in index


def test_limits_page_keeps_the_honest_caveats(tmp_path):
    build_pages.build(str(tmp_path))
    text = (tmp_path / "limits.html").read_text(encoding="utf-8")
    for must in ("never deploys", "capped at 90%", "calibrated", "synthetic"):
        assert must in text
