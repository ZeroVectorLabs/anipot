"""Rebuild the static demo site (GitHub Pages) from the SYNTHETIC fixtures.

    .venv/bin/python scripts/build_pages.py [--out docs]

Everything is generated offline; the pages make no external requests. Nothing here reads
real scan output: only the lab fixtures in fixtures/."""
import argparse
import contextlib
import io
import json
import os
import re
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from anipot import cli, cloudtrail, opencanary                       # noqa: E402
from anipot.agent_detect import score_session                        # noqa: E402
from anipot.assets_page import render_assets                         # noqa: E402
from anipot.dashboard import render_dashboard                        # noqa: E402
from anipot.investigate import build_cases                           # noqa: E402
from anipot.investigation_page import render_investigation          # noqa: E402
from anipot.models import AttackPath, Event                          # noqa: E402
from anipot.replay import render_html                                # noqa: E402
from anipot.timeline import build_timeline                           # noqa: E402
from anipot.timeline_html import render_timeline_html                # noqa: E402

FX = os.path.join(ROOT, "fixtures")

SCENARIOS = [  # (slug, fixture folder, title, blurb)
    ("hybrid", "hybrid", "Hybrid: data center + cloud",
     "The cloud side is not internet-facing. The only way in is through the data center, so neither scan alone finds the path."),
    ("lab", "lab", "Cloud: one weak AWS account",
     "A single Terraform file with an exposed server, an admin role chain, a public bucket and a public database."),
    ("real", "real", "Cloud: real-world Terraform",
     "Variables, tfvars, count, for_each and a local module. Shows the expansion layer on code that is not a flat file."),
    ("onprem", "onprem", "On-prem: flat network",
     "An nmap/CSV inventory with a DMZ web server, a jump host, a file server with PII and a domain controller."),
]

CSS = """body{margin:0;min-height:100vh;color:#f1eefc;font:16px/1.6 "Avenir Next",-apple-system,Segoe UI,Roboto,sans-serif;padding:40px 20px;
background:radial-gradient(1200px 700px at 8% 0,#6a2cf0 0,transparent 60%),radial-gradient(900px 700px at 100% 100%,#3a1a8f 0,transparent 55%),#1a0b4a}
main{max-width:900px;margin:auto;background:#0b0818;border-radius:36px;padding:44px;box-shadow:0 30px 80px #0008}
h1{font-size:40px;margin:0 0 6px}h2{font-size:22px;margin:30px 0 8px}p,li{color:#cfc9ea}.tag{color:#8f88b5}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:14px;margin:22px 0}
a.c{display:block;background:#1a1340;border-radius:22px;padding:20px;color:#f1eefc;text-decoration:none;border:1px solid #2f2766}
a.c:hover{border-color:#7b4cff}a.c b{display:block;font-size:18px;margin-bottom:4px}a.c span{color:#8f88b5;font-size:13px}
.note{background:#1f1a1f;border-radius:18px;padding:14px 18px;font-size:14px;color:#cfc9ea;margin:18px 0}
code{background:#1a1340;padding:2px 7px;border-radius:8px}
pre{background:#0b0818;border:1px solid #2f2766;border-radius:14px;padding:12px 16px;overflow:auto}pre code{background:none;padding:0}a{color:#9a78ff}
.flow{display:flex;flex-wrap:wrap;gap:8px;align-items:stretch;margin:14px 0}
.step{flex:1 1 150px;background:#1a1340;border:1px solid #2f2766;border-radius:18px;padding:14px}.step b{display:block;margin-bottom:4px}
.step span{font-size:13px;color:#8f88b5}.arrow{align-self:center;color:#7b4cff;font-size:22px}
table{width:100%;border-collapse:collapse;font-size:14px}td,th{padding:8px 10px;border-bottom:1px solid #2f2766;text-align:left;vertical-align:top}th{color:#8f88b5;font-weight:600}
"""

BACK = ('<a href="index.html" style="display:inline-block;margin:0 0 14px 4px;background:#1a1340;color:#f1eefc;'
        'border:1px solid #2f2766;border-radius:99px;padding:6px 14px;font:13px -apple-system,Segoe UI,sans-serif;'
        'text-decoration:none">&larr; Anipot demo</a>')


def page(title: str, body: str) -> str:
    return ('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>%s</title><style>%s</style></head><body>%s<main>%s</main></body></html>' % (title, CSS, BACK, body))


def with_back(html: str) -> str:
    """Insert the back link right after <body> of a generated page."""
    return re.sub(r"<body>", "<body>" + BACK, html, count=1)


def index() -> str:
    cards = "".join('<a class="c" href="dashboard-%s.html"><b>%s</b><span>%s</span></a>' % (s, t, b)
                    for s, _, t, b in SCENARIOS)
    return page("Anipot - AI-assisted deception planning", """
<h1>Anipot</h1><div class="tag">Scan your environment. Find the weak spots. Plant decoys where attackers will actually walk.</div>
<p>Anipot reads Terraform and on-prem network inventories, works out attack paths (including ones that cross from the data center
into the cloud), plans honeypot decoys on those paths, and turns decoy hits from CloudTrail and OpenCanary logs into one attacker
timeline with a cautious &ldquo;likely AI agent&rdquo; signal. The planner never deploys anything and only reads files; the separate live sensor (<code>anipot start</code>) listens on ports with fake services; the one opt-in exception is <code>anipot discover</code>, which probes a network only after you confirm you own it.</p>
<div class="grid"><a class="c" href="start.html" style="border-color:#7b4cff"><b>Start here (EN + עברית)</b><span>What it is, a one-command POC, and how to use it on your own environment</span></a></div>
<h2>Scan results (four lab environments)</h2><div class="grid">%s</div>
<h2>When a decoy is touched</h2><div class="grid">
<a class="c" href="timeline.html"><b>Attacker timeline</b><span>One chain linked across on-prem and cloud, with the evidence for the link</span></a>
<a class="c" href="investigation.html"><b>Investigation</b><span>A case file per attacker: IPs, keys, clients, what they touched, and a remediation checklist</span></a>
<a class="c" href="replay.html"><b>Session replay</b><span>Step-by-step replay of one session with the AI-agent signal evidence</span></a></div>
<h2>Learn more</h2><div class="grid">
<a class="c" href="how-it-works.html"><b>How it works</b><span>The pipeline, the inputs, the safety model</span></a>
<a class="c" href="limits.html"><b>What it does not do</b><span>Honest limits, including how weak the AI-agent signal is</span></a></div>
<div class="note"><b>Demo data is synthetic.</b> Everything on these pages was generated from the lab fixtures in the repository, not from real
systems or real attackers. Regenerate with <code>python scripts/build_pages.py</code>.</div>""" % cards)


def start_page() -> str:
    return page("Start here - Anipot", """
<h1>Start here</h1><div class="tag">Five minutes, no setup, no real data.</div>
<h2>The live honeypot</h2>
<p>One command starts a honeypot on a computer, VM or cloud server, with a live console that builds a <b>case file</b> on whoever touches it. No Terraform, no cloud account.</p>
<pre><code>~/anipot-env/bin/anipot start --open</code></pre>
<p>On Windows: <code>&amp; $HOME\\anipot-env\\Scripts\\anipot start --open</code>. To run it at boot, <code>anipot sensor --print-service systemd</code> (or <code>launchd</code>, <code>windows</code>, <code>docker</code>) prints the steps. It serves fake services only: no shell, nothing a visitor sends is run, passwords are never stored. So far it has been tested on macOS only; Linux, Windows and Docker are untested.</p>
<h2>The planner</h2>
<p>Anipot reads your Terraform and network inventory, shows you <b>where an attacker could get in and how far they could go</b>,
and plans <b>decoys</b> (fake keys, fake servers) on those paths. When someone touches a decoy, you get a <b>case file</b> about them and a checklist of what to fix.
It only reads and writes files. It never deploys anything.</p>
<h2>Try it (POC)</h2>
<p><b>macOS / Linux</b> (Terminal). Works even if <code>pip</code> is &ldquo;not found&rdquo;:</p>
<pre><code>python3 -m venv ~/anipot-env
~/anipot-env/bin/pip install git+https://github.com/ZeroVectorLabs/anipot
~/anipot-env/bin/anipot demo --open</code></pre>
<p><b>Windows</b> (PowerShell; needs Python and Git):</p>
<pre><code>py -m venv $HOME\\anipot-env
&amp; $HOME\\anipot-env\\Scripts\\pip install git+https://github.com/ZeroVectorLabs/anipot
&amp; $HOME\\anipot-env\\Scripts\\anipot demo --open</code></pre>
<p>That builds a full example from made-up data: the weak spots, the planned decoys, a pretend attacker getting caught, and the case file.</p>
<h2>Use it on your own environment</h2>
<div class="flow"><div class="step"><b>1 Scan</b><span><code>anipot scan my-folder</code><br>Terraform files and/or an nmap or CSV inventory. One environment per run.</span></div><div class="arrow">&rarr;</div>
<div class="step"><b>2 Review</b><span>Open dashboard.html and assets.html. Read decoys.tf before deploying anything yourself.</span></div><div class="arrow">&rarr;</div>
<div class="step"><b>3 When caught</b><span><code>anipot investigate --report out/report.json --cloudtrail logs --opencanary logs</code></span></div></div>
<h2>What to look at</h2>
<div class="grid"><a class="c" href="dashboard-hybrid.html"><b>Dashboard</b><span>Weak spots and attack paths</span></a>
<a class="c" href="assets-hybrid.html"><b>Assets</b><span>Every asset and its decoy</span></a>
<a class="c" href="investigation.html"><b>Investigation</b><span>Case file + remediation checklist</span></a></div>
<div class="note"><b>The AI-agent signal is weak evidence, never proof.</b> On a synthetic test set it never accused a human or a script of being an AI agent, and it says &ldquo;unknown&rdquo; when a fast, tidy human or an agent pretending to be human looks the same. It has not been tested on real attackers.</div>
<div dir="rtl" lang="he" style="margin-top:34px;border-top:1px solid #2f2766;padding-top:10px">
<h1>התחלה כאן</h1><div class="tag">חמש דקות, בלי התקנה מיוחדת, בלי נתונים אמיתיים.</div>
<h2>מה זה</h2>
<p>אניפוט קורא את קבצי ה-Terraform והרשת שלך, ומראה <b>איפה תוקף יכול להכנס ולאאן הוא יכול להגיע</b>, ומתכנן <b>פיתיונות</b> (מפתחות ושרתים מזויפים) על המסלולים האלה.
כשמישהו נוגע בפיתיון מקבלים <b>תיק חקירה</b> עליו ורשימת מה לתקן. הכלי רק קורא וכותב קבצים, ולא מפעיל שום דבר.</p>
<h2>לנסות (POC)</h2>
<pre dir="ltr"><code># macOS / Linux
python3 -m venv ~/anipot-env
~/anipot-env/bin/pip install git+https://github.com/ZeroVectorLabs/anipot
~/anipot-env/bin/anipot demo --open

# Windows (PowerShell)
py -m venv $HOME\\anipot-env
&amp; $HOME\\anipot-env\\Scripts\\pip install git+https://github.com/ZeroVectorLabs/anipot
&amp; $HOME\\anipot-env\\Scripts\\anipot demo --open</code></pre>
<p>זה בונה דוגמה שלמה מנתונים מזויפים: הנקודות החלשות, הפיתיונות המתוכננים, תוקף דמיוני שנתפס, ותיק החקירה.</p>
<h2>לשימוש על הסביבה שלך</h2>
<p dir="ltr" style="text-align:right"><code>anipot scan my-folder</code> &larr; סורק (סביבה אחת בכל הרצה)<br><code>anipot investigate --report out/report.json --cloudtrail logs --opencanary logs</code> &larr; כשנתפס מישהו</p>
<div class="note"><b>זיהוי ה-AI הוא ראיה חלשה בלבד, ולא הוכחה.</b> במבחן סינתטי הוא לא האשים אף פעם אדם או סקריפט כסוכן AI, והוא אומר "לא ידוע" כשאין דרך להבחין. הוא לא נבדק על תוקפים אמיתיים.</div></div>""")


def how_it_works() -> str:
    return page("How Anipot works", """
<h1>How it works</h1><div class="tag">Read-only from input to output. A human deploys.</div>
<div class="flow"><div class="step"><b>1 Parse</b><span>Terraform (variables, count, for_each, local modules) and nmap/CSV inventories become a graph</span></div><div class="arrow">&rarr;</div>
<div class="step"><b>2 Combine</b><span>Cloud and on-prem graphs merge; cross-boundary links are labelled</span></div><div class="arrow">&rarr;</div>
<div class="step"><b>3 Analyse</b><span>Findings and ranked attack paths to crown jewels</span></div><div class="arrow">&rarr;</div>
<div class="step"><b>4 Plan decoys</b><span>Next to path nodes; boundary canaries on hosts holding cloud keys</span></div><div class="arrow">&rarr;</div>
<div class="step"><b>5 Watch</b><span>CloudTrail + OpenCanary hits become a linked timeline and a verdict</span></div></div>
<h2>Cross-boundary links</h2>
<p>A path such as <code>internet &rarr; DMZ web &rarr; jump host &rarr; CI server &rarr; admin IAM role</code> only exists when both worlds are in one graph.
Links come from an optional <code>links.json</code>, from hosts tagged <code>aws-role=&lt;role&gt;</code>, and from VPN or Direct Connect resources
(gated by security groups). Every inferred link is labelled and printed for review, and <code>--no-infer-links</code> removes them all.</p>
<h2>Boundary canaries</h2>
<p>A host that really holds cloud credentials gets a fake AWS key to plant on it. If that key ever shows up in CloudTrail, that host was looted.</p>
<h2>The timeline</h2>
<p>Sessions from CloudTrail and OpenCanary are linked only on evidence: the same source IP, or a boundary-canary key plus a nearby on-prem decoy hit.
Sessions without evidence stay separate; nothing is merged because two events were close in time.</p>
<h2>Safety model</h2><ul>
<li>It reads files you give it and writes files for you to review. It never runs <code>terraform apply</code> and never calls AWS. The one exception is <code>anipot discover</code>: it reads this computer&rsquo;s hardware and open ports, and probes other machines only with <code>--network</code> plus <code>--i-own-this-network</code>, private ranges only, at most 1024 addresses, plain TCP connects, no logins and no exploits.</li>
<li>The investigation page&rsquo;s remediation checklist is advice only. Anipot runs none of it, and every value copied into a suggested command is validated first.</li>
<li>Decoys carry no real permissions, no real secrets and no real ARNs. Deploy them in an isolated account or VLAN.</li>
<li>Event text from logs is treated as hostile. The pages never insert it as markup.</li>
<li>Attempted passwords in OpenCanary logs are never stored, only their length.</li></ul>
<div class="note">Source and commands: <a href="https://github.com/ZeroVectorLabs/anipot">github.com/ZeroVectorLabs/anipot</a></div>""")


def limits() -> str:
    rows = [("Deployment", "Anipot never deploys. The generated Terraform has not been run through terraform validate/plan or applied to a real AWS account; it only passes Anipot's own safety checks."),
            ("AI-agent verdict", "About 20 weak signals combined; confidence capped at 90%. A human can be fast and an agent can be slow or made to look human. The weights are hand-set and have not been calibrated on real attacker data. Fewer than 5 events returns 'unknown'."),
            ("Log sources", "CloudTrail has 1-second timestamps and arrives late. OpenCanary is low-interaction (logins and probes, no typed commands) and has no session id, so sessions are grouped by source IP."),
            ("Cross-source links", "The strong link is the same source IP. Attackers behind VPNs or proxies change IP between stages; then only the weaker boundary-canary rule applies."),
            ("Clouds and formats", "AWS only. Terraform dynamic blocks, data sources and remote modules are not expanded. No Kubernetes. Reads log files; there is no live stream."),
            ("Reachability", "On-prem firewall rules are not modelled, so cloud-to-on-prem reachability through a VPN is assumed. It is labelled as inferred."),
            ("Scores and labels", "The dashboard exposure score and the MITRE technique labels are heuristics, not standard metrics or forensic findings."),
            ("Tested on", "Small synthetic labs only, never real infrastructure or real attackers.")]
    body = "".join("<tr><th>%s</th><td>%s</td></tr>" % (a, b) for a, b in rows)
    return page("What Anipot does not do", '<h1>What it does not do</h1><div class="tag">Read this before relying on it.</div>'
                '<table>%s</table><div class="note">Anipot is a defensive tool: use it only on environments you own or are authorized to assess.</div>' % body)


def build(out: str) -> list:
    os.makedirs(out, exist_ok=True)
    write = lambda name, html: open(os.path.join(out, name), "w", encoding="utf-8").write(html)
    reports = {}
    for slug, folder, title, _ in SCENARIOS:
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            cli.main(["scan", os.path.join(FX, folder), "--out", tmp])
            reports[slug] = json.load(open(os.path.join(tmp, "report.json"), encoding="utf-8"))
        nav = {"demo": "index.html", "dashboard": "dashboard-%s.html" % slug, "assets": "assets-%s.html" % slug}
        if slug == "hybrid":                      # the only lab that has demo attacker logs
            nav["investigation"] = "investigation.html"
        write("dashboard-%s.html" % slug, render_dashboard(reports[slug], title, nav))
        write("assets-%s.html" % slug, render_assets(reports[slug], title, nav))
    nav = {"demo": "index.html", "dashboard": "dashboard.html", "assets": "assets-hybrid.html", "investigation": "investigation.html"}
    write("dashboard.html", render_dashboard(reports["hybrid"], "Hybrid lab", nav))     # keep the old URL working

    report = reports["hybrid"]
    cloud = cloudtrail.ingest(cloudtrail.load_records(os.path.join(FX, "timeline", "cloudtrail.json")),
                              cloudtrail.decoy_names_from_report_dict(report))
    onprem = opencanary.ingest(opencanary.load_records(os.path.join(FX, "timeline", "opencanary.log")))
    tl = build_timeline(cloud, onprem, report)
    write("timeline.html", with_back(render_timeline_html(tl)))
    inav = {"demo": "index.html", "dashboard": "dashboard-hybrid.html", "assets": "assets-hybrid.html", "investigation": "investigation.html"}
    write("investigation.html", render_investigation(build_cases(cloud, onprem, tl, report), "Hybrid lab", inav, tl["notes"]))

    events = [Event(**e) for e in json.load(open(os.path.join(FX, "sample_session.json"), encoding="utf-8"))]
    paths = [AttackPath(**p) for p in report.get("paths", [])]
    write("replay.html", with_back(render_html(events, paths, score_session(events))))
    write("index.html", index())
    write("start.html", start_page())
    write("how-it-works.html", how_it_works())
    write("limits.html", limits())
    open(os.path.join(out, ".nojekyll"), "w", encoding="utf-8").close()
    return sorted(os.listdir(out))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(ROOT, "docs"))
    print("built:", ", ".join(build(ap.parse_args().out)))
