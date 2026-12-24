"""Rebuild the static demo site in docs/ (GitHub Pages) from the SYNTHETIC fixtures.
Run from the project root:  .venv/bin/python scripts/build_pages.py
Everything is generated offline; the pages make no external requests."""
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from anipot import cli, cloudtrail, opencanary                       # noqa: E402
from anipot.agent_detect import score_session                        # noqa: E402
from anipot.dashboard import render_dashboard                        # noqa: E402
from anipot.models import AttackPath, Event                          # noqa: E402
from anipot.replay import render_html                                # noqa: E402
from anipot.timeline import build_timeline                           # noqa: E402
from anipot.timeline_html import render_timeline_html                # noqa: E402

DOCS = os.path.join(ROOT, "docs")
FX = os.path.join(ROOT, "fixtures")

INDEX = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Anipot - AI-assisted deception planning</title><style>
body{margin:0;min-height:100vh;color:#f1eefc;font:16px/1.55 "Avenir Next",-apple-system,Segoe UI,Roboto,sans-serif;padding:40px 20px;
background:radial-gradient(1200px 700px at 8% 0,#6a2cf0 0,transparent 60%),radial-gradient(900px 700px at 100% 100%,#3a1a8f 0,transparent 55%),#1a0b4a}
main{max-width:860px;margin:auto;background:#0b0818;border-radius:36px;padding:44px;box-shadow:0 30px 80px #0008}
h1{font-size:40px;margin:0 0 6px}p{color:#cfc9ea}.tag{color:#8f88b5}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:14px;margin:26px 0}
a.c{display:block;background:#1a1340;border-radius:22px;padding:20px;color:#f1eefc;text-decoration:none;border:1px solid #2f2766}
a.c:hover{border-color:#7b4cff}a.c b{display:block;font-size:18px;margin-bottom:4px}a.c span{color:#8f88b5;font-size:13px}
.note{background:#1f1a1f;border-radius:18px;padding:14px 18px;font-size:14px;color:#cfc9ea}
code{background:#1a1340;padding:2px 7px;border-radius:8px}</style></head><body><main>
<h1>Anipot</h1><div class="tag">Scan your environment. Find the weak spots. Plant decoys where attackers will actually walk.</div>
<p>Anipot reads Terraform and on-prem network inventories, works out attack paths (including ones that cross from the data center into the cloud),
plans honeypot decoys on those paths, and turns decoy hits from CloudTrail and OpenCanary logs into a single attacker timeline with a cautious
"likely AI agent" signal. It never deploys anything and never contacts your systems.</p>
<div class="grid">
<a class="c" href="dashboard.html"><b>Scan dashboard</b><span>Hybrid lab: findings, exposure score, top attack paths, planned decoys</span></a>
<a class="c" href="timeline.html"><b>Attacker timeline</b><span>One chain linked across on-prem and cloud, with the evidence for the link</span></a>
<a class="c" href="replay.html"><b>Session replay</b><span>Step-by-step replay of one session with the AI-agent signal evidence</span></a></div>
<div class="note"><b>Demo data is synthetic.</b> Everything on these pages was generated from the lab fixtures in the repository, not from real systems or real attackers.
AI-agent verdicts are weak, probabilistic evidence and are capped at 90% confidence. Regenerate with <code>python scripts/build_pages.py</code>.</div>
</main></body></html>
"""


def main():
    os.makedirs(DOCS, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        scan_out = os.path.join(tmp, "scan")
        cli.main(["scan", os.path.join(FX, "hybrid"), "--out", scan_out])
        report = json.load(open(os.path.join(scan_out, "report.json")))
    with open(os.path.join(DOCS, "dashboard.html"), "w") as fh:
        fh.write(render_dashboard(report, "hybrid lab"))

    cloud = cloudtrail.ingest(cloudtrail.load_records(os.path.join(FX, "timeline", "cloudtrail.json")),
                              cloudtrail.decoy_names_from_report_obj(report) if hasattr(
                                  cloudtrail, "decoy_names_from_report_obj") else ["acme-prod-svc-automation-user"])
    onprem = opencanary.ingest(opencanary.load_records(os.path.join(FX, "timeline", "opencanary.log")))
    tl = build_timeline(cloud, onprem, report)
    with open(os.path.join(DOCS, "timeline.html"), "w") as fh:
        fh.write(render_timeline_html(tl))

    events = [Event(**e) for e in json.load(open(os.path.join(FX, "sample_session.json")))]
    paths = [AttackPath(**p) for p in report.get("paths", [])]
    with open(os.path.join(DOCS, "replay.html"), "w") as fh:
        fh.write(render_html(events, paths, score_session(events)))
    with open(os.path.join(DOCS, "index.html"), "w") as fh:
        fh.write(INDEX)
    open(os.path.join(DOCS, ".nojekyll"), "w").close()
    print("docs/ rebuilt:", ", ".join(sorted(os.listdir(DOCS))))


if __name__ == "__main__":
    main()
