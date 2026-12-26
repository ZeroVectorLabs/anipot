# Anipot

**A honeypot you can run, with an investigation area for whoever touches it.**
`anipot start` puts fake SSH, web, FTP, telnet, Redis and file-share services on a computer, VM or cloud server, logs what a visitor does,
and builds a case file on each one live: what they touched, a cautious "likely AI agent" signal, and a remediation checklist.
It does not need Terraform, AWS or any setup. A separate planner (`anipot scan`) reads your Terraform and network inventory and suggests
where to place decoys.

> **Status: working prototype.** Everything has been tested on small synthetic lab environments only, never on real
> infrastructure, real attackers or a live AWS account. Read [What it does not do](#what-it-does-not-do) before relying on it.

**Safety model:** the *planner* (`scan`, `investigate`, `timeline`, `demo`) is read-only: it reads files you give it and writes files for you to review. It never runs
`terraform apply`, never calls AWS, and never deploys a decoy. Deploying is a human step. There are two exceptions. `anipot sensor` / `anipot start` run the live honeypot, which
**listens on ports and accepts connections from other machines** (fake services only, see [Run it live](#run-it-live)). And the opt-in
`anipot discover` ([below](#discover-your-own-computer-and-network)), which you must confirm before it touches any other machine.

## Run it live

```bash
anipot start --open
```

That starts a sensor and its live console on this computer. Visitors appear in the console as cases, each with a timeline, the
"likely AI agent" signal and a remediation checklist. By default the sensor uses high ports (ssh 2222, http 8080, ftp 2121, telnet 2323,
redis 6380, smb 4450) so it needs no administrator rights; `--standard-ports` uses the real ones (22, 80, 21, 23, 6379, 445).

| You want | Command |
|---|---|
| Try it on this computer | `anipot start --open` |
| A sensor on a server or cloud VM | `anipot sensor --standard-ports --log /var/lib/anipot/events.jsonl` |
| Run it at boot | `anipot sensor --print-service systemd` (or `launchd`, `windows`, `docker`) and follow the printed steps |
| One console for many sensors | console: `anipot console --host 0.0.0.0 --token <long random>`; each sensor: `anipot sensor --forward http://<console>:8686 --token <same>` |
| Be told on the first touch | `anipot sensor --webhook <Slack-style webhook URL>` |
| In a container | `docker build -t anipot .`, then the `docker run` line in the Dockerfile |

**What the sensor does.** It answers just enough to look real (an OpenSSH banner, a fake intranet login page with a bait file, FTP and telnet
logins that always fail, a Redis that wants authentication) and records each connection, login attempt (username and password *length* only),
path and command. It never executes, evaluates or stores anything it receives, serves nothing from your disk, and drops connections beyond a cap.
The console listens on this computer only unless you give it a token, and refuses to face the network without one.

**What has and has not been tested.**
- The test suite (130 tests) passes on macOS. It attacks the running sensor and console with real sockets, including malformed and oversized input.
- I also ran the sensor on this Mac and hit it with real `curl`, `ssh` and `nc`; the case file appeared in the console as expected.
- **Not yet verified:** Linux and Windows (the CI workflow will be the first run there), the Docker image (never built, no Docker daemon was available), the boot-time service files, and any real attacker or internet exposure.
- These are low-interaction decoys: they see probes, logins and commands, but a visitor never gets a shell, so the AI-agent verdict has less to go on than on a high-interaction trap. Expose the sensor to the internet only on purpose.

## Plan where to put decoys (scan, discover, demo)

Works on **macOS, Linux and Windows** (Python 3.9+ and Git). Use a virtual environment: it works even when `pip` is not on your PATH.

**macOS / Linux** (Terminal):

```bash
python3 -m venv ~/anipot-env
~/anipot-env/bin/pip install git+https://github.com/ZeroVectorLabs/anipot
~/anipot-env/bin/anipot demo --open
```

**Windows** (PowerShell):

```powershell
py -m venv $HOME\anipot-env
& $HOME\anipot-env\Scripts\pip install git+https://github.com/ZeroVectorLabs/anipot
& $HOME\anipot-env\Scripts\anipot demo --open
```

`anipot demo` builds the dashboard, assets, decoys, a caught attacker's case file and the AI check from made-up data; nothing is scanned.
Run `anipot` with no arguments to see where to start (English + Hebrew). Then `anipot scan <your-folder>` and `anipot discover`.
Prefer plain `anipot` instead of the long path? `pipx install git+https://github.com/ZeroVectorLabs/anipot` does that.

From a clone, for development:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m pytest -q                       # 101 tests

# 1. Scan the hybrid lab (Terraform + on-prem inventory) -> findings, attack paths, decoys, dashboard
.venv/bin/python -m anipot scan fixtures/hybrid --out out

# 2. Turn decoy hits into an attacker timeline (CloudTrail + OpenCanary logs)
.venv/bin/python -m anipot timeline \
  --cloudtrail fixtures/timeline/cloudtrail.json \
  --opencanary fixtures/timeline/opencanary.log \
  --report out/report.json --out out/timeline
```

Open `out/dashboard.html`, `out/assets.html` and `out/timeline/timeline.html` in a browser. Both are single self-contained files that make no
network requests. A static demo of both is in [`docs/`](docs/index.html) (see [GitHub Pages](#github-pages-demo)).

## Discover your own computer and network

Do not want to write an inventory by hand? `anipot discover` builds one, then scans it and tells you where to put honeypots:

```bash
anipot discover                                          # this computer only (read-only): hardware, open ports, what is exposed
anipot discover --network auto --i-own-this-network      # also find other devices on your own network and recommend decoys
anipot discover --network 192.168.1.0/24 --i-own-this-network --entry 192.168.1.1   # name the host that really faces the internet
```

- **Hardware:** OS, CPUs, memory, disk, network addresses and the services this computer offers to the network (`hardware.json`).
- **Network:** plain TCP connects to about 30 common ports on the range you name, then a reverse-DNS lookup of hosts that answered. No logins, no
  payloads, no exploits. It cannot see hosts that filter every probed port, and it cannot tell a PC from a printer except by its open ports.
- **Guard rails:** probing needs `--network` **and** `--i-own-this-network`; only private ranges (10.x, 172.16-31.x, 192.168.x) are accepted; at most 1024 addresses.
  Only scan networks you own or are authorized to test.
- **Result:** `inventory.csv` (the same format `anipot scan` reads), the dashboard and assets pages, `decoys_onprem.json`, and a printed
  "where to put honeypots" list with the reason for each.
- **Assumption to know about:** nothing says which host faces the internet, so this computer is treated as the place a breach starts
  ("assume breach"). Name the real internet-facing hosts with `--entry`.

## How it works

```
 Terraform folder ──► tfexpand + parser ──┐
                                          ├─► combined graph ──► findings + attack paths ──► decoy plan
 nmap XML / CSV inventory ──► onprem ─────┘        (links.json,                                   │
                                                   credential + VPN inference)        ┌────────────┴───────────┐
                                                                                 decoys.tf            decoys_onprem.json
                                                                              (AWS, for review)     (OpenCanary config)
 CloudTrail logs ──┐
                   ├─► sessions that touched a decoy ──► AI-agent score ──► replay / unified timeline
 OpenCanary logs ──┘
```

1. **Parse.** Terraform with variables (defaults, `*.tfvars`), locals, `count`, `for_each` and local modules is expanded.
   Anything it cannot evaluate stays as text; it is never guessed. On-prem input is nmap XML and/or a CSV inventory.
2. **Combine.** Cloud and on-prem graphs are merged. Cross-boundary links come from an optional `links.json`, from hosts
   tagged `aws-role=<role>` (they hold that role's credentials), and from VPN/Direct Connect resources (gated by security
   groups). Every inferred link is labelled and printed so you can review it; `--no-infer-links` turns them off.
3. **Analyse.** Findings (public buckets and databases, admin roles, exposed risky services, flat networks, role chains)
   and ranked attack paths from the internet to crown jewels (admin roles, PII buckets, databases, domain controllers).
4. **Plan decoys.** Decoys go *next to* path nodes, not at the entry point, named in your environment's style. A host that
   holds real cloud credentials gets a **boundary canary**: a fake AWS key to plant on it. Any use of that key proves the host was looted.
5. **Ingest and correlate.** Decoy hits in CloudTrail and OpenCanary logs become sessions. Sessions are linked across
   sources only on evidence (same source IP; or a boundary-canary key plus a nearby on-prem decoy hit), and the evidence is shown.

## Commands

| Command | What it does |
|---|---|
| `anipot scan <folder> [--out DIR] [--budget N] [--separate] [--no-infer-links] [--mode auto\|terraform\|onprem]` | Findings, attack paths, decoys, `report.json`, `dashboard.html`, `assets.html`. Cloud and on-prem are merged automatically when both are present. |
| `anipot investigate [--cloudtrail P] [--opencanary P] --report report.json [--out DIR]` | One **case file per attacker** (`investigation.html`, `cases.json`): source IPs, access keys, ARNs, clients, usernames tried, what they touched, where they could go next, timeline, and a remediation checklist. The checklist is advice only; Anipot runs none of it. |
| `anipot dashboard <report.json> [--out FILE]` | Rebuild the dashboard and Assets pages from a report. |
| `anipot ingest <cloudtrail> --report R` | CloudTrail logs to decoy-touching sessions, verdicts and replays. |
| `anipot ingest-canary <logs> --report R [--gap-minutes N]` | OpenCanary logs to sessions, verdicts and replays. |
| `anipot timeline --cloudtrail L --opencanary L --report R` | One evidence-linked timeline across both sources. |
| `anipot replay <session.json> [--report R]` | Replay a single session with the detector's evidence. |

Run `python -m anipot <command> -h` for every option. Run from the project root with `python -m anipot`.

## Inputs

- **Terraform (AWS):** a folder of `.tf` files. Local `./` modules are followed; remote modules are skipped with a warning.
- **On-prem:** nmap XML (`nmap -oX`) and/or a CSV with the header `hostname,ip,os,role,services,subnet,tags`. Tags the
  analysis understands include `dmz`, `internet`, `pii`, `smb1`, `default-cred`, `vpn` and `aws-role=<role name>`.
- **Links (optional):** `links.json` in the scanned folder: `{"links":[{"from":"acme-jump01","to":"aws_instance.app","kind":"reaches","note":"VPN"}]}`.
- **Logs:** CloudTrail (`.json`, `.json.gz`, NDJSON, EventBridge-wrapped) and OpenCanary JSON lines (also `.gz` and syslog-prefixed lines).

Try the other fixtures: `fixtures/lab` (single weak AWS account), `fixtures/real` (variables, `count`, `for_each`, modules),
`fixtures/onprem` (a flat network with a domain controller).

## About the "likely AI agent" signal

The detector combines about 20 weak signals (response timing, following planted bait, enumeration patterns, retry behaviour,
client fingerprints) into a score. **It is evidence, not proof:**

- Confidence is capped at 90% and every verdict lists which signals fired and which could not be checked.
- Sessions with fewer than 5 events return `unknown`.
- A human can be fast and an agent can be slow or scripted to look human. The weights are hand-set guesses that have **not**
  been calibrated on real attacker data. Treat the score as a prompt to look closer.
- **A verdict of "likely AI agent" needs at least one agent-only sign** (a named agent framework in the client, comments or
  prose inside commands, parallel tool calls, output-capping habits like `head -n 40`, following bait, instant reuse of
  discovered values, a fast corrected retry). Speed, tidy typing and "enumerates in order" are shared with skilled humans and
  only ever give `unknown`. A human verdict needs a sign that is not about pacing, because an agent can be told to sleep.
- `anipot eval-detector` scores it on a labeled, **synthetic** set (seeded, written from my own assumptions). Result: it never
  called a human or a script an AI agent (0% across 4 seeds), caught agents with agent-only signs (100%), and returns `unknown`
  for agents that look like a person, plain API agents with no client name, and fast skilled humans (about half of all AI
  sessions end up `unknown`). That checks the detector against my assumptions, **not** against real attackers.
- Signals degrade on weaker sources: CloudTrail timestamps have 1-second resolution, and OpenCanary is low-interaction (no typed commands).

## What it does not do

- **It does not deploy anything.** Review `decoys.tf` and `decoys_onprem.json`, and deploy them into an isolated account or VLAN yourself.
- **The generated Terraform has not been run through `terraform validate`/`plan` or applied to a real AWS account.** It passes
  Anipot's own safety checks (no admin grants, no wildcard permissions, no real-looking keys, every decoy tagged), nothing more.
- **AWS only** for cloud. No Azure or GCP yet.
- **Not covered:** Terraform `dynamic` blocks, `data` sources and remote modules; on-prem firewall rules (cloud-to-on-prem
  reachability is therefore assumed); live log streaming (it reads files); Kubernetes.
- **Placement is a heuristic**, not an optimal solution to the game-theoretic placement problem in the research literature.
- **MITRE technique labels** in the timeline are guesses from action names, not forensic findings.
- **The exposure score** on the dashboard is a simple heuristic (severity-weighted findings plus attack paths), not a standard metric.
- The OpenCanary log field names were checked against public examples only. Confirm them against your OpenCanary version.

## Handling decoys and logs safely

- Deploy decoys in an **isolated account/VLAN**, never next to production credentials. A decoy that can be broken into must not become a pivot.
- Terraform state holds the canary key's secret in plaintext. Use an encrypted remote backend and restrict access to it.
- Scan results and logs describe your weak spots. `report.json` and the HTML pages can be sensitive; do not publish real ones.
  (`.gitignore` excludes the usual output folders.)
- Attempted passwords in OpenCanary logs are never stored, only their length. Event text from logs is treated as hostile: the HTML pages never insert it as markup.

## GitHub Pages demo

`docs/` is a static demo built from the **synthetic** fixtures (no real data): a dashboard per lab environment, the attacker
timeline, a session replay, and "how it works" and "what it does not do" pages. Rebuild it with:

```bash
.venv/bin/python scripts/build_pages.py
```

To publish: repository Settings, then Pages, then deploy from the `main` branch and the `/docs` folder. Pages sites are
publicly reachable even when the repository is private on some plans, so only publish demo data.

## Project layout

```
anipot/
  parser.py tfexpand.py     Terraform -> graph (variables, locals, count/for_each, local modules)
  onprem.py                 nmap XML / CSV -> graph
  combine.py                merge cloud + on-prem, cross-boundary links
  ranker.py                 findings, attack paths, decoy placement
  decoys.py onprem_decoys.py   Terraform and OpenCanary-config renderers + validators
  cloudtrail.py opencanary.py  log ingesters
  agent_detect.py           multi-signal AI-agent score
  timeline.py investigate.py               evidence-linked cross-source timeline
  dashboard.py assets_page.py investigation_page.py ui.py replay.py timeline_html.py   self-contained HTML pages
  cli.py models.py
fixtures/                   synthetic lab environments and logs
tests/                      pytest suite
docs/                       static demo site (GitHub Pages), built by scripts/build_pages.py
.github/workflows/          CI: runs the tests on Python 3.9 and 3.12
DESIGN.md                   original MVP design notes
```

## License

[MIT](LICENSE). Anipot is a defensive tool: use it only on environments you own or are authorized to assess.
