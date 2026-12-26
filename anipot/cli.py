"""Anipot CLI.  scan: folder -> findings, paths, decoy Terraform.  replay: session -> HTML report.
The planner is read-only: nothing is ever deployed; output goes to files for human review. `sensor` and `start` run a live honeypot that listens on ports."""
import argparse, json, os, sys, threading, time
from dataclasses import asdict

from .parser import parse_folder_with_warnings
from .ranker import analyze, plan_decoys
from .decoys import render, validate
from .assets_page import asset_rows, render_assets


def _has_tf(folder):
    for root, dirs, files in os.walk(folder):
        dirs[:] = [d for d in dirs if d not in (".terraform", ".git")]
        if any(f.endswith(".tf") for f in files):
            return True
    return False


def _has_onprem(path):
    if os.path.isfile(path):
        return path.lower().endswith((".csv", ".xml"))
    return any(f.lower().endswith((".csv", ".xml")) for _, _, fs in os.walk(path) for f in fs)


def _report(label, graph, findings, paths, specs):
    print(f"[{label}] {len(graph.assets)} assets: {len(findings)} findings, {len(paths)} attack paths.")
    for f in findings[:5]:
        print(f"  [{f.severity}] {f.title}  ({f.asset_id})")
    if paths:
        print("  Top attack path:", " -> ".join(paths[0].nodes), "\n    ", paths[0].why)


CLOUD_KINDS = ("iam_user_canary", "iam_role_bait", "s3_bucket_bait", "secret_bait")


def _scan_combined(args):
    """One graph for cloud + on-prem, so attack paths can cross the boundary."""
    from .onprem import parse_network
    from .onprem_decoys import render_onprem, validate_onprem
    from .combine import combine, load_links
    cloud, warnings = parse_folder_with_warnings(args.folder)
    onprem = parse_network(args.folder)
    graph, notes = combine(cloud, onprem, load_links(args.folder), infer=not args.no_infer_links)
    findings, paths = analyze(graph)
    specs = plan_decoys(graph, paths, budget=args.budget)
    cloud_specs = [s for s in specs if s.kind in CLOUD_KINDS]
    onprem_specs = [s for s in specs if s.kind not in CLOUD_KINDS]
    tf = render(cloud_specs, graph)
    ok_tf, msg_tf = validate(tf)
    js = render_onprem(onprem_specs, graph)
    ok_js, msg_js = validate_onprem(js)
    with open(os.path.join(args.out, "decoys.tf"), "w", encoding="utf-8") as fh:
        fh.write(tf)
    with open(os.path.join(args.out, "decoys_onprem.json"), "w", encoding="utf-8") as fh:
        fh.write(js)
    crossing = [p for p in paths if any(
        (graph.assets[a].type == "host") != (graph.assets[b].type == "host")
        for a, b in zip(p.nodes[1:], p.nodes[2:]))]
    with open(os.path.join(args.out, "report.json"), "w", encoding="utf-8") as fh:
        json.dump({"combined": {"findings": [asdict(f) for f in findings], "paths": [asdict(p) for p in paths],
                                "decoys": [asdict(s) for s in specs], "link_notes": notes, "warnings": warnings},
                   "cloud": {"decoys": [asdict(s) for s in cloud_specs]},
                   "stats": {"assets": max(0, len(graph.assets) - 1), "mode": "cloud + on-prem"},
                   "assets": asset_rows(graph, findings, paths, specs),
                   "paths": [asdict(p) for p in paths]}, fh, indent=2)
    _write_dashboard(args.out)
    _report("combined cloud + on-prem", graph, findings, paths, specs)
    print(f"  {len(crossing)} of {len(paths)} paths cross the cloud/on-prem boundary.")
    for p_ in crossing[:3]:
        print("   ", " -> ".join(p_.nodes))
    if notes:
        print("  Cross-boundary links (review these assumptions):")
        for n in notes:
            print("   -", n)
    for w in warnings:
        print("  note:", w)
    print(f"  {len(cloud_specs)} cloud decoys -> {args.out}/decoys.tf (validation: {'OK' if ok_tf else 'FAILED'}: {msg_tf})")
    print(f"  {len(onprem_specs)} on-prem decoys -> {args.out}/decoys_onprem.json (validation: {'OK' if ok_js else 'FAILED'}: {msg_js})")
    print("Review the files before deploying anything in an isolated environment. Anipot never deploys.")
    return 0 if (ok_tf and ok_js) else 1


def _write_pages(report, out_dir, dash="dashboard.html", assets="assets.html", title=""):
    """Dashboard + Assets pages next to each other, linked by the top-bar tabs."""
    from .dashboard import render_dashboard
    nav = {"dashboard": dash, "assets": assets, "investigation": "investigation.html"}
    inv = os.path.join(out_dir, "investigation.html")
    if not os.path.exists(inv):       # never overwrite a real investigation with the empty placeholder
        from .investigation_page import render_investigation
        with open(inv, "w", encoding="utf-8") as fh:
            fh.write(render_investigation([], title, nav))
    with open(os.path.join(out_dir, dash), "w", encoding="utf-8") as fh:
        fh.write(render_dashboard(report, title, nav))
    with open(os.path.join(out_dir, assets), "w", encoding="utf-8") as fh:
        fh.write(render_assets(report, title, nav))


def _write_dashboard(out_dir):
    """dashboard.html and assets.html next to report.json, in the same folder."""
    with open(os.path.join(out_dir, "report.json"), encoding="utf-8") as fh:
        report = json.load(fh)
    _write_pages(report, out_dir)
    print(f"  dashboard -> {out_dir}/dashboard.html   assets -> {out_dir}/assets.html")


GUIDE = """Anipot: find the weak spots in your environment, plant decoys on the attack paths, and investigate who touches them.
The planner reads files and writes files and never deploys anything. `sensor`/`start` listen for connections (fake services only). The only planner command that touches other machines is `anipot discover --network ... --i-own-this-network`, which you must confirm.

  0. RUN IT LIVE  anipot start --open               a working honeypot on THIS computer + a live console of everyone who touches it
                                                    (works on any machine: laptop, server, cloud VM, Raspberry Pi; no Terraform or cloud needed)
  1. TRY IT       anipot demo                       builds a full example (no setup, uses made-up data) and shows you where to look
  2. SCAN YOURS   anipot scan <your-folder>         a folder of Terraform (.tf) and/or a network inventory (nmap XML or CSV)
                                                    -> dashboard.html, assets.html, decoys.tf, decoys_onprem.json
  2b. DISCOVER    anipot discover                   inventories THIS computer (read-only). Add  --network auto --i-own-this-network
                                                    to find other devices on your own network and get decoy recommendations
  3. WHEN CAUGHT  anipot investigate --report <out>/report.json --cloudtrail <logs> --opencanary <logs>
                                                    -> investigation.html: a case file per attacker + a remediation checklist

Scan ONE environment per run. More: anipot <command> -h   |   https://github.com/ZeroVectorLabs/anipot

אניפוט: סורק את הסביבה שלך, מוצא נקודות תקיפות, מציב פיתיונות על מסלולי התקיפה, ואחרי תפיסה מעניק תיק חקירה על התוקף.
הכלי רק קורא וכותב קבצים. הוא לא מפעיל דבר ולא נוגע במערכות שלך.
  1. לנסות     anipot demo                בונה דוגמה שלמה על נתונים מזויפים, בלי התקנה
  2. לסרוק      anipot scan <תיקייה>      תיקייה של קבצי Terraform ו/או רשימת מחשבים ברשת (סריקת nmap או CSV)
  3. כשאוחזים מישהו anipot investigate ...    תיק חקירה לכל תוקף + רשימת תיקון (המלצות בלבד)
"""


def cmd_demo(args):
    """Build a complete example from the bundled, made-up lab so a new user sees every page in one command."""
    import contextlib
    import io
    import webbrowser
    here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "demo_data")
    out = os.path.abspath(args.out)
    os.makedirs(out, exist_ok=True)
    with contextlib.redirect_stdout(io.StringIO()):
        main(["scan", os.path.join(here, "hybrid"), "--out", out])
        main(["investigate", "--cloudtrail", os.path.join(here, "timeline", "cloudtrail.json"),
              "--opencanary", os.path.join(here, "timeline", "opencanary.log"),
              "--report", os.path.join(out, "report.json"), "--out", out])
        main(["timeline", "--cloudtrail", os.path.join(here, "timeline", "cloudtrail.json"),
              "--opencanary", os.path.join(here, "timeline", "opencanary.log"),
              "--report", os.path.join(out, "report.json"), "--out", os.path.join(out, "timeline")])
        main(["replay", os.path.join(here, "sample_session.json"), "--report", os.path.join(out, "report.json"),
              "--out", os.path.join(out, "replay.html")])
    rep = json.load(open(os.path.join(out, "report.json"), encoding="utf-8"))
    sec = rep.get("combined") or rep.get("cloud") or rep
    cases = json.load(open(os.path.join(out, "cases.json"), encoding="utf-8"))
    print("Demo built in %s (made-up data, nothing was scanned or sent anywhere)\n" % out)
    print("WHAT HAPPENED, in order:")
    if sec.get("paths"):
        print("  1. SCAN      found %d attack paths. Worst: %s" % (len(sec["paths"]), " -> ".join(sec["paths"][0]["nodes"])))
    print("  2. DECOYS    planned %d decoys on those paths (files only; nothing deployed)" % len(sec.get("decoys", [])))
    for c in cases[:1]:
        v = c["verdict"]
        print("  3. CAUGHT    a made-up attacker touched %d decoys: %s" % (len(c["touched"]), c["title"]))
        print("  4. CASE FILE %s [%s]: IPs %s, keys %s" % (c["id"], c["severity"].upper(),
              ", ".join(r["ip"] for r in c["actor"]["ips"]), ", ".join(i["access_key"] for i in c["actor"]["cloud_identities"]) or "none"))
        print("  5. AI CHECK  %s (%s%% confidence, weak evidence; signals: %s)" % (
              (v.get("verdict") or "unknown").replace("_", " "), int(round((v.get("confidence") or 0) * 100)), ", ".join(v.get("signals") or []) or "none"))
        print("  6. FIX LIST  %d remediation steps, suggestions only, none are run\n" % len(c["remediation"]))
    print("OPEN THESE:")
    for name, what in (("dashboard.html", "1. START HERE: the weak spots and attack paths it found"),
                       ("assets.html", "2. every asset, why it is risky, and which decoy sits next to it"),
                       ("decoys.tf", "3. the decoys it plans (a file for you to review; Anipot never deploys it)"),
                       ("investigation.html", "4. what you get when a decoy is touched: a case file and a remediation checklist"),
                       ("timeline/timeline.html", "5. the attacker's moves across the data center and the cloud"),
                       ("replay.html", "6. a step-by-step replay of one session")):
        print("  %-26s %s" % (name, what))
    print("\nNext: anipot scan <your-folder>   (one environment per run)")
    if args.open:
        webbrowser.open(__import__("pathlib").Path(out, "dashboard.html").as_uri())
    return 0


def cmd_discover(args):
    """Inventory this computer and (opt-in) probe a network you own, then scan the result and say where to put decoys."""
    from . import discover as d
    os.makedirs(args.out, exist_ok=True)
    local = d.local_inventory()
    d.write_hardware(local, os.path.join(args.out, "hardware.json"))
    mem = ("%s GB RAM" % local["memory_gb"]) if local.get("memory_gb") else "RAM unknown"
    print("THIS COMPUTER: %s | %s | %s CPUs, %s | address %s" % (local["hostname"], local["os"], local["cpu_count"], mem, local["primary_ip"] or "unknown"))
    exposed = [r for r in local["listening"] if r["exposed"]]
    print("  %d service(s) open to the network, %d only on this computer" % (len(exposed), len(local["listening"]) - len(exposed)))
    for note in d.local_exposure(local):
        print("  - " + note)
    hosts = []
    if args.network:
        try:
            net = d.check_target(args.network, args.i_own_this_network, local["primary_ip"])
        except d.DiscoverError as exc:
            print(str(exc))
            return 2
        ports = DISCOVER_PORTS(args)
        print("\nProbing %s (%d addresses, %d common ports, plain TCP connects only; no logins, no exploits)..." %
              (net, net.num_addresses, len(ports)))
        hosts = d.scan_network(net, ports, timeout=args.timeout)
        known = {h["ip"] for h in hosts}
        quiet = [ip for ip in d.parse_arp(d.arp_table(), net) if ip not in known and ip != local["primary_ip"]]
        hosts += [{"ip": ip, "ports": [], "hostname": ""} for ip in quiet]
        print("Found %d host(s) answering on a probed port, plus %d more this computer has recently talked to (from its ARP cache) "
              "that answer on none of the probed ports, like phones, TVs and IoT devices." % (len(hosts) - len(quiet), len(quiet)))
    else:
        print("\nOnly this computer was inventoried. To find other devices on your network add:  --network auto --i-own-this-network")
    rows = d.build_inventory(hosts, local, args.entry)
    d.write_inventory(rows, os.path.join(args.out, "inventory.csv"))
    print("-> %s/inventory.csv (%d host(s)) and hardware.json" % (args.out, len(rows)))
    if args.no_scan:
        return 0
    if len(rows) < 2:
        print("Need at least 2 hosts to find attack paths between them, so no decoy recommendations yet.")
        return 0
    import contextlib
    import io
    with contextlib.redirect_stdout(io.StringIO()):
        rc = main(["scan", args.out, "--out", args.out, "--mode", "onprem"])
    if rc not in (0, None):
        print("Scan failed.")
        return rc
    rep = json.load(open(os.path.join(args.out, "report.json"), encoding="utf-8"))
    sec = rep.get("onprem") or rep.get("combined") or rep
    print("\nWHERE TO PUT HONEYPOTS (recommendations; nothing is deployed):")
    decoys = list(sec.get("decoys", []))
    if not decoys:
        from .onprem import parse_network
        from .onprem_decoys import render_onprem, validate_onprem
        specs = d.tripwire_specs(rows)
        text = render_onprem(specs, parse_network(args.out))
        ok, msg = validate_onprem(text)
        if ok:
            with open(os.path.join(args.out, "decoys_onprem.json"), "w", encoding="utf-8") as fh:
                fh.write(text)
            decoys = [{"name": sp.name, "near_asset": sp.near_asset, "rationale": sp.rationale} for sp in specs]
            print("  No attack path to a valuable host was found, so these are generic early-warning tripwires (config validated: %s)." % msg)
            print("  Run them on a spare, isolated device (e.g. a Raspberry Pi with OpenCanary) on the same network.")
    for dcy in decoys:
        print("  - %s next to %s" % (dcy["name"], dcy["near_asset"]))
        print("      %s" % dcy.get("rationale", ""))
    if sec.get("paths"):
        print("\nBiggest path: " + " -> ".join(sec["paths"][0]["nodes"]))
    print("\nOpen %s/dashboard.html and assets.html; decoy config: %s/decoys_onprem.json" % (args.out, args.out))
    print("Note: nothing says which hosts face the internet, so this computer is treated as where a breach starts. "
          "Use --entry <ip> to name the real internet-facing hosts.")
    return 0


def DISCOVER_PORTS(args):
    from .discover import DEFAULT_PORTS
    if not args.ports:
        return DEFAULT_PORTS
    try:
        ports = sorted({int(x) for x in args.ports.split(",") if x.strip()})
    except ValueError:
        ports = []
    return [p for p in ports if 0 < p < 65536][:100] or DEFAULT_PORTS


def _service_file(kind: str, args) -> str:
    import shutil
    exe = shutil.which("anipot") or "anipot"
    cmd = "sensor --standard-ports --quiet --log %s" % ("C:\\ProgramData\\anipot\\events.jsonl" if kind == "windows" else "/var/lib/anipot/events.jsonl")
    if args.forward:
        cmd += " --forward %s" % args.forward
    if kind == "systemd":
        return ("# /etc/systemd/system/anipot-sensor.service   then:  systemctl daemon-reload && systemctl enable --now anipot-sensor\n"
                "[Unit]\nDescription=Anipot honeypot sensor\nAfter=network.target\n\n[Service]\nExecStart=%s %s\nRestart=always\n"
                "StateDirectory=anipot\nEnvironment=ANIPOT_TOKEN=put-your-token-here\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n"
                "NoNewPrivileges=true\nProtectSystem=strict\nProtectHome=true\nPrivateTmp=true\nReadWritePaths=/var/lib/anipot\n\n"
                "[Install]\nWantedBy=multi-user.target\n" % (exe, cmd))
    if kind == "launchd":
        parts = "".join("    <string>%s</string>\n" % x for x in [exe] + cmd.split())
        return ("<!-- /Library/LaunchDaemons/io.anipot.sensor.plist   then:  sudo launchctl load /Library/LaunchDaemons/io.anipot.sensor.plist -->\n"
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\n  <key>Label</key><string>io.anipot.sensor</string>\n"
                "  <key>ProgramArguments</key><array>\n%s  </array>\n  <key>RunAtLoad</key><true/>\n  <key>KeepAlive</key><true/>\n</dict></plist>\n" % parts)
    if kind == "windows":
        return ("REM Run in an Administrator command prompt. Creates a task that starts the sensor at boot.\n"
                "mkdir C:\\ProgramData\\anipot\n"
                "schtasks /Create /TN AnipotSensor /SC ONSTART /RU SYSTEM /RL HIGHEST /TR \"\\\"%s\\\" %s\"\n"
                "REM Remove later with:  schtasks /Delete /TN AnipotSensor /F\n" % (exe, cmd))
    return ("docker build -t anipot .\n"
            "docker run -d --name anipot-sensor --restart unless-stopped -p 22:2222 -p 80:8080 -p 21:2121 -p 23:2323 -p 6379:6380 -p 445:4450 \\\n"
            "  -v anipot-data:/data -e ANIPOT_TOKEN=put-a-long-random-token-here anipot\n")


def _token(args) -> str:
    return getattr(args, "token", None) or os.environ.get("ANIPOT_TOKEN", "")


def _run_sensor(args, extra_stop=None):
    """Start the sensor; returns (sensor, sink) or an exit code."""
    import socket
    from . import sensor as sn
    try:
        services = sn.parse_services(args.services, args.standard_ports)
        alerter = sn.Alerter(args.webhook) if args.webhook else None
        fwd = sn.Forwarder(args.forward, _token(args)) if args.forward else None
    except ValueError as exc:
        print(str(exc))
        return 2
    name = args.name or "sensor-" + socket.gethostname().split(".")[0]
    sink = sn.EventSink(args.log, name, alerter, fwd, quiet=args.quiet)
    sensor = sn.Sensor(services, sink, args.bind)
    live = sensor.start()
    for e in sensor.errors:
        print("WARNING:", e)
    if not live:
        print("No service could start, so nothing is listening.")
        return 1
    print("Sensor %s is LISTENING on %s: %s" % (name, args.bind, ", ".join("%s:%d" % (n, p) for n, ps in live.items() for p in ps)))
    print("Events go to %s%s%s" % (args.log, " and the webhook" if alerter else "", " and %s" % args.forward if fwd else ""))
    if args.bind in ("0.0.0.0", "::"):
        print("It accepts connections from the whole network. These are fake services with no shell, but only run it where you intend to attract visitors.")
    return sensor, sink


def cmd_sensor(args):
    """Run a live honeypot sensor on this computer, VM or server."""
    if args.print_service:
        print(_service_file(args.print_service, args))
        return 0
    res = _run_sensor(args)
    if isinstance(res, int):
        return res
    sensor, sink = res
    print("Press Ctrl+C to stop.\n")
    try:
        deadline = time.time() + args.duration if args.duration else None
        while deadline is None or time.time() < deadline:
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    sensor.stop()
    print("\nStopped after %d events." % sink.count)
    return 0


def cmd_console(args):
    """Serve the live case console (and collect events from remote sensors)."""
    from .console import ConsoleError, make_server
    report = None
    if args.report:
        try:
            report = json.load(open(args.report, encoding="utf-8"))
        except (OSError, ValueError):
            print("Could not read --report; continuing without it.")
    try:
        srv = make_server(args.log, args.host, args.port, _token(args), report)
    except ConsoleError as exc:
        print(str(exc))
        return 2
    except OSError as exc:
        print("Could not start the console on %s:%d (%s)." % (args.host, args.port, exc.strerror or exc))
        return 1
    tok = _token(args)
    url = "http://%s:%d/%s" % (args.host if args.host != "0.0.0.0" else "<this-computer-address>", srv.server_address[1], "?token=" + tok if tok else "")
    print("Console running: %s\nSensors can send events to: http://%s:%d  (use --forward and --token)\nCtrl+C to stop." % (url, args.host, srv.server_address[1]))
    try:
        if args.duration:
            threading.Timer(args.duration, srv.shutdown).start()
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    srv.server_close()
    return 0


def cmd_start(args):
    """The simplest working system: a sensor AND its live console, on this computer, in one command."""
    from .console import ConsoleError, make_server
    res = _run_sensor(args)
    if isinstance(res, int):
        return res
    sensor, sink = res
    try:
        srv = make_server(args.log, args.console_host, args.console_port, _token(args), None)
    except (ConsoleError, OSError) as exc:
        print("Console could not start: %s" % exc)
        sensor.stop()
        return 1
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    tok = _token(args)
    url = "http://%s:%d/%s" % ("127.0.0.1" if args.console_host in ("127.0.0.1", "0.0.0.0") else args.console_host, srv.server_address[1], "?token=" + tok if tok else "")
    print("\nLIVE CONSOLE%s: %s\nVisitors appear there within seconds. Ctrl+C to stop.\n" % (" (this computer only)" if args.console_host == "127.0.0.1" else "", url))
    if args.open:
        import webbrowser
        webbrowser.open(url)
    try:
        deadline = time.time() + args.duration if args.duration else None
        while deadline is None or time.time() < deadline:
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    srv.shutdown()
    sensor.stop()
    print("\nStopped after %d events." % sink.count)
    return 0


def _sensor_args(sp, with_service_file=True):
    sp.add_argument("--services", default="all", help="comma list: ssh,http,ftp,telnet,redis,smb or name:port (tcp needs a port). Default: all")
    sp.add_argument("--standard-ports", action="store_true", help="use 22/80/21/23/6379/445 instead of high ports (needs administrator/root)")
    sp.add_argument("--bind", default="0.0.0.0", help="address to listen on (default: every interface)")
    sp.add_argument("--name", help="sensor name shown in cases (default: sensor-<hostname>)")
    sp.add_argument("--log", default="anipot-events.jsonl", help="event log file (JSON lines)")
    sp.add_argument("--webhook", help="http(s) URL that gets a Slack-style JSON message on the first touch from each address")
    sp.add_argument("--forward", help="URL of a console to send events to, e.g. http://10.0.0.5:8686")
    sp.add_argument("--token", help="shared secret for --forward (or set ANIPOT_TOKEN)")
    sp.add_argument("--quiet", action="store_true", help="do not print each event")
    sp.add_argument("--duration", type=float, help="stop after this many seconds (default: run until Ctrl+C)")


def cmd_eval_detector(args):
    """Score the AI-agent detector on a labeled, seeded SYNTHETIC set and print what it gets right and wrong."""
    from .evalset import evaluate
    r = evaluate(args.per_scenario, args.seed)
    print("%-15s %-7s %7s   verdicts" % ("scenario", "truth", "correct"))
    for s in r["scenarios"]:
        print("%-15s %-7s %6.0f%%   %s" % (s["scenario"], s["truth"], s["correct"] * 100,
                                          ", ".join("%s %d%%" % (k.replace("likely_", ""), v * 100) for k, v in s["verdicts"].items())))
    print("\nAI sessions called AI agent:        %.0f%%" % (r["ai_recall"] * 100))
    print("Human/script sessions called AI agent: %.1f%%" % (r["false_ai_rate_on_non_ai"] * 100))
    print("\nThese sessions are SYNTHETIC, written from my assumptions about humans, scripts and agents. This checks "
          "the detector against those assumptions; it is not accuracy on real attackers.")
    return 0


def cmd_dashboard(args):
    try:
        report = json.load(open(args.report, encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print("Could not read report:", exc)
        return 2
    out_dir = os.path.dirname(os.path.abspath(args.out))
    _write_pages(report, out_dir, dash=os.path.basename(args.out))
    print("dashboard ->", args.out, "  assets -> assets.html" if report.get("assets") else "  (no asset list in this report; re-run scan)")
    return 0


def cmd_scan(args):
    """Cloud (Terraform) and/or on-prem (nmap XML / CSV inventory) -> findings, paths, decoys."""
    mode = args.mode
    do_tf = mode in ("auto", "terraform") and os.path.isdir(args.folder) and _has_tf(args.folder)
    do_onprem = mode in ("auto", "onprem") and _has_onprem(args.folder)
    if not do_tf and not do_onprem:
        print("Nothing to scan: no .tf files, nmap XML or CSV inventory found in", args.folder)
        return 2
    os.makedirs(args.out, exist_ok=True)
    ok_all, report = True, {}
    node_counts, labels, all_assets = [], [], []

    if do_tf and do_onprem and not args.separate:
        return _scan_combined(args)

    if do_tf:
        graph, warnings = parse_folder_with_warnings(args.folder)
        findings, paths = analyze(graph)
        specs = plan_decoys(graph, paths, budget=args.budget)
        tf = render(specs, graph)
        ok, msg = validate(tf)
        ok_all &= ok
        with open(os.path.join(args.out, "decoys.tf"), "w", encoding="utf-8") as fh:
            fh.write(tf)
        report["cloud"] = {"findings": [asdict(f) for f in findings], "paths": [asdict(p) for p in paths],
                           "decoys": [asdict(s) for s in specs], "warnings": warnings}
        _report("cloud/terraform", graph, findings, paths, specs)
        node_counts.append(len(graph.assets)); labels.append("cloud")
        all_assets += asset_rows(graph, findings, paths, specs)
        for w in warnings:
            print("  note:", w)
        print(f"  {len(specs)} decoys -> {args.out}/decoys.tf (validation: {'OK' if ok else 'FAILED'}: {msg})")

    if do_onprem:
        from .onprem import parse_network
        from .onprem_decoys import render_onprem, validate_onprem
        graph = parse_network(args.folder)
        findings, paths = analyze(graph)
        specs = plan_decoys(graph, paths, budget=args.budget)
        text = render_onprem(specs, graph)
        ok, msg = validate_onprem(text)
        ok_all &= ok
        with open(os.path.join(args.out, "decoys_onprem.json"), "w", encoding="utf-8") as fh:
            fh.write(text)
        report["onprem"] = {"findings": [asdict(f) for f in findings], "paths": [asdict(p) for p in paths],
                            "decoys": [asdict(s) for s in specs]}
        _report("on-prem", graph, findings, paths, specs)
        node_counts.append(len(graph.assets)); labels.append("on-prem")
        all_assets += asset_rows(graph, findings, paths, specs)
        print(f"  {len(specs)} decoys -> {args.out}/decoys_onprem.json (validation: {'OK' if ok else 'FAILED'}: {msg})")

    report["stats"] = {"assets": sum(max(0, n - 1) for n in node_counts), "mode": " + ".join(labels)}
    report["assets"] = all_assets
    # replay expects a flat list of paths; merge both worlds
    report["paths"] = [p for part in ("cloud", "onprem") for p in report.get(part, {}).get("paths", [])]
    with open(os.path.join(args.out, "report.json"), "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    _write_dashboard(args.out)
    print("Review the files before deploying anything in an isolated environment. Anipot never deploys.")
    return 0 if ok_all else 1


def cmd_replay(args):
    from .agent_detect import score_session
    from .replay import render_html
    from .models import Event, AttackPath
    raw = json.load(open(args.session, encoding="utf-8"))
    events = [Event(**e) for e in raw]
    verdict = score_session(events)
    paths = []
    if args.report:
        data = json.load(open(args.report, encoding="utf-8"))
        paths = [AttackPath(**p) for p in data.get("paths", [])]
    html = render_html(events, paths, verdict)
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(html)
    print(f"Verdict: {verdict['verdict']} (confidence {verdict['confidence']:.2f}) -> {args.out}")
    return 0


def _emit_sessions(sessions, paths, args):
    """Verdict + session JSON + replay HTML per session (shared by every ingester)."""
    from .agent_detect import score_session
    from .replay import render_html
    os.makedirs(args.out, exist_ok=True)
    for i, (key, evs) in enumerate(list(sessions.items())[:args.max_sessions], 1):
        verdict = score_session(evs)
        with open(os.path.join(args.out, f"session_{i}.json"), "w", encoding="utf-8") as fh:
            json.dump([asdict(e) for e in evs], fh, indent=1)
        with open(os.path.join(args.out, f"replay_{i}.html"), "w", encoding="utf-8") as fh:
            fh.write(render_html(evs, paths, verdict))
        ips = sorted({e.source_ip for e in evs if e.source_ip})
        hit = sorted({e.target for e in evs if e.target})
        print(f"  #{i} {key}: {len(evs)} events from {', '.join(ips)}; decoys touched: {', '.join(hit)}")
        print(f"     verdict: {verdict['verdict']} ({verdict['confidence']:.2f})  -> {args.out}/replay_{i}.html")


def cmd_ingest(args):
    """CloudTrail logs -> attacker sessions that touched a decoy -> verdict + replay per session."""
    from .agent_detect import score_session
    from .replay import render_html
    from .models import AttackPath
    from .cloudtrail import load_records, ingest, decoy_names_from_report, RESOLUTION_NOTE
    names = list(args.decoy or []) + (decoy_names_from_report(args.report) if args.report else [])
    if not names:
        print("No decoy names: pass --report <report.json from `anipot scan`> and/or --decoy NAME.")
        return 2
    records = load_records(args.logs)
    sessions = ingest(records, sorted(set(names)))
    print(f"Read {len(records)} CloudTrail records; {len(sessions)} session(s) touched a decoy.")
    if not sessions:
        return 0
    paths = []
    if args.report:
        try:
            paths = [AttackPath(**p) for p in json.load(open(args.report, encoding="utf-8")).get("paths", [])]
        except (OSError, ValueError, TypeError):
            paths = []
    _emit_sessions(sessions, paths, args)
    print("Note:", RESOLUTION_NOTE)
    return 0


def cmd_ingest_canary(args):
    """OpenCanary logs -> on-prem decoy sessions -> verdict + replay per session."""
    from .models import AttackPath
    from .opencanary import load_records, ingest, decoy_names_from_report, LIMITS_NOTE
    names = list(args.decoy or []) + (decoy_names_from_report(args.report) if args.report else [])
    records = load_records(args.logs)
    sessions = ingest(records, sorted(set(names)) or None, gap_seconds=args.gap_minutes * 60)
    scope = f"decoy node(s) {', '.join(sorted(set(names)))}" if names else "ALL nodes (no --report/--decoy given)"
    print(f"Read {len(records)} OpenCanary records; {len(sessions)} session(s) on {scope}.")
    if not sessions:
        return 0
    paths = []
    if args.report:
        try:
            paths = [AttackPath(**p) for p in json.load(open(args.report, encoding="utf-8")).get("paths", [])]
        except (OSError, ValueError, TypeError):
            paths = []
    _emit_sessions(sessions, paths, args)
    print("Note:", LIMITS_NOTE)
    return 0


def _load_sessions(args):
    """Shared by `timeline` and `investigate`: CloudTrail + OpenCanary logs -> (cloud, onprem, report) or an int exit code."""
    from . import cloudtrail, opencanary
    report = None
    if args.report:
        try:
            report = json.load(open(args.report, encoding="utf-8"))
        except (OSError, ValueError):
            print("Could not read --report; continuing without decoy/path context.")
    c_names = list(args.decoy or []) + (cloudtrail.decoy_names_from_report(args.report) if args.report else [])
    o_names = list(args.decoy or []) + (opencanary.decoy_names_from_report(args.report) if args.report else [])
    cloud = {}
    if args.cloudtrail:
        if not c_names:
            print("CloudTrail needs decoy names: pass --report and/or --decoy.")
            return 2
        cloud = cloudtrail.ingest(cloudtrail.load_records(args.cloudtrail), sorted(set(c_names)))
    onprem = {}
    if args.opencanary:
        onprem = opencanary.ingest(opencanary.load_records(args.opencanary), sorted(set(o_names)) or None,
                                   gap_seconds=args.gap_minutes * 60)
    return cloud, onprem, report


def cmd_timeline(args):
    """CloudTrail + OpenCanary -> one evidence-linked attacker timeline (JSON + HTML)."""
    from .timeline import build_timeline, summarize
    from .timeline_html import render_timeline_html
    loaded = _load_sessions(args)
    if isinstance(loaded, int):
        return loaded
    cloud, onprem, report = loaded
    if not cloud and not onprem:
        print("No decoy-touching sessions found. Give --cloudtrail and/or --opencanary logs.")
        return 0
    tl = build_timeline(cloud, onprem, report, window_hours=args.window_hours)
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "timeline.json"), "w", encoding="utf-8") as fh:
        json.dump(tl, fh, indent=1)
    with open(os.path.join(args.out, "timeline.html"), "w", encoding="utf-8") as fh:
        fh.write(render_timeline_html(tl))
    print(f"{len(cloud)} cloud + {len(onprem)} on-prem session(s) -> {len(tl['chains'])} chain(s)")
    print(summarize(tl))
    print(f"-> {args.out}/timeline.html and timeline.json")
    for n in tl["notes"]:
        print("Note:", n)
    return 0


def _investigation_nav(out_dir):
    nav = {"investigation": "investigation.html"}
    for key in ("dashboard", "assets"):
        if os.path.exists(os.path.join(out_dir, key + ".html")):
            nav[key] = key + ".html"
    return nav


def cmd_investigate(args):
    """Decoy hits -> one case file per attacker (who, what, when, what next) with a remediation checklist."""
    from .investigate import build_cases
    from .investigation_page import render_investigation
    from .timeline import build_timeline
    loaded = _load_sessions(args)
    if isinstance(loaded, int):
        return loaded
    cloud, onprem, report = loaded
    tl = build_timeline(cloud, onprem, report, window_hours=args.window_hours) if (cloud or onprem) else {"chains": [], "notes": []}
    cases = build_cases(cloud, onprem, tl, report)
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "cases.json"), "w", encoding="utf-8") as fh:
        json.dump(cases, fh, indent=1)
    with open(os.path.join(args.out, "investigation.html"), "w", encoding="utf-8") as fh:
        fh.write(render_investigation(cases, "", _investigation_nav(args.out), tl.get("notes")))
    if not cases:
        print("No decoy-touching sessions found: nothing to investigate. Give --cloudtrail and/or --opencanary logs.")
    for c in cases:
        print("%s [%s] %s" % (c["id"], c["severity"].upper(), c["title"]))
        a = c["actor"]
        print("   source IPs: %s" % (", ".join(r["ip"] for r in a["ips"]) or "unknown"))
        print("   cloud identities: %s" % (", ".join(i["access_key"] for i in a["cloud_identities"]) or "none"))
        print("   touched: %s" % ", ".join(t["decoy"] for t in c["touched"]))
        print("   %d remediation steps (suggestions only, none are run)" % len(c["remediation"]))
    print(f"-> {args.out}/investigation.html and cases.json")
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="anipot")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan"); s.add_argument("folder"); s.add_argument("--out", default="anipot_out")
    s.add_argument("--budget", type=int, default=5)
    s.add_argument("--mode", choices=["auto", "terraform", "onprem"], default="auto")
    s.add_argument("--separate", action="store_true", help="scan cloud and on-prem independently (no cross-boundary paths)")
    s.add_argument("--no-infer-links", action="store_true", help="only use links.json, add no inferred cross-boundary edges")
    s.set_defaults(fn=cmd_scan)
    r = sub.add_parser("replay"); r.add_argument("session"); r.add_argument("--report")
    r.add_argument("--out", default="replay.html"); r.set_defaults(fn=cmd_replay)
    g = sub.add_parser("ingest", help="CloudTrail logs -> decoy-touching sessions -> verdict + replay")
    g.add_argument("logs", help="CloudTrail file or folder (.json, .json.gz, .ndjson)")
    g.add_argument("--report", help="report.json from `anipot scan` (supplies decoy names and paths)")
    g.add_argument("--decoy", action="append", help="decoy name to watch for (repeatable)")
    g.add_argument("--out", default="anipot_sessions"); g.add_argument("--max-sessions", type=int, default=20)
    g.set_defaults(fn=cmd_ingest)
    c = sub.add_parser("ingest-canary", help="OpenCanary logs -> on-prem decoy sessions -> verdict + replay")
    c.add_argument("logs", help="OpenCanary log file or folder (.log, .json, .jsonl, .gz)")
    c.add_argument("--report", help="report.json from `anipot scan` (limits to your decoy nodes, supplies paths)")
    c.add_argument("--decoy", action="append", help="decoy node name to keep (repeatable)")
    c.add_argument("--gap-minutes", type=float, default=30, help="quiet gap that splits one IP into two sessions")
    c.add_argument("--out", default="anipot_sessions"); c.add_argument("--max-sessions", type=int, default=20)
    c.set_defaults(fn=cmd_ingest_canary)
    t = sub.add_parser("timeline", help="CloudTrail + OpenCanary -> one evidence-linked attacker timeline")
    t.add_argument("--cloudtrail", help="CloudTrail file or folder")
    t.add_argument("--opencanary", help="OpenCanary log file or folder")
    t.add_argument("--report", help="report.json from `anipot scan` (decoy names, paths, boundary canaries)")
    t.add_argument("--decoy", action="append", help="decoy name to keep (repeatable)")
    t.add_argument("--gap-minutes", type=float, default=30); t.add_argument("--window-hours", type=float, default=24)
    t.add_argument("--out", default="anipot_timeline"); t.set_defaults(fn=cmd_timeline)
    i = sub.add_parser("investigate", help="decoy hits -> case file per attacker + remediation checklist (suggestions only)")
    i.add_argument("--cloudtrail", help="CloudTrail file or folder")
    i.add_argument("--opencanary", help="OpenCanary log file or folder")
    i.add_argument("--report", help="report.json from `anipot scan` (decoy names, paths, boundary canaries)")
    i.add_argument("--decoy", action="append", help="decoy name to keep (repeatable)")
    i.add_argument("--gap-minutes", type=float, default=30); i.add_argument("--window-hours", type=float, default=24)
    i.add_argument("--out", default="anipot_investigation"); i.set_defaults(fn=cmd_investigate)
    sn = sub.add_parser("sensor", help="run a LIVE honeypot sensor here (fake ssh/http/ftp/telnet/redis/smb); logs every visitor")
    _sensor_args(sn)
    sn.add_argument("--print-service", choices=["systemd", "launchd", "windows", "docker"], help="print a file/commands to run the sensor at boot, then exit")
    sn.set_defaults(fn=cmd_sensor)
    cs = sub.add_parser("console", help="serve the live case console and collect events from sensors")
    cs.add_argument("--log", default="anipot-events.jsonl"); cs.add_argument("--host", default="127.0.0.1"); cs.add_argument("--port", type=int, default=8686)
    cs.add_argument("--token", help="required if --host is not 127.0.0.1 (or set ANIPOT_TOKEN)"); cs.add_argument("--report", help="report.json from `anipot scan` for extra context")
    cs.add_argument("--duration", type=float, help="stop after this many seconds"); cs.set_defaults(fn=cmd_console)
    st = sub.add_parser("start", help="THE SIMPLE WAY: run a live sensor plus its console on this computer")
    _sensor_args(st)
    st.add_argument("--console-host", default="127.0.0.1", help="address for the console (0.0.0.0 needs a token)")
    st.add_argument("--console-port", type=int, default=8686); st.add_argument("--open", action="store_true", help="open the console in your browser")
    st.set_defaults(fn=cmd_start)
    dm = sub.add_parser("demo", help="build a full example on made-up data, no setup needed")
    dm.add_argument("--out", default="anipot-demo"); dm.add_argument("--open", action="store_true", help="open the dashboard in your browser")
    dm.set_defaults(fn=cmd_demo)
    dv = sub.add_parser("discover", help="inventory this computer and (opt-in) a network you own, then recommend where to put decoys")
    dv.add_argument("--out", default="anipot-discover")
    dv.add_argument("--network", help="range to probe, e.g. 192.168.1.0/24, or 'auto' for this computer's /24 (private ranges only, max 1024 addresses)")
    dv.add_argument("--i-own-this-network", action="store_true", help="REQUIRED to probe: you own or are authorized to test this network")
    dv.add_argument("--entry", action="append", help="IP of a host that really faces the internet (repeatable); otherwise this computer is the assumed foothold")
    dv.add_argument("--ports", help="comma-separated TCP ports to try instead of the default list")
    dv.add_argument("--timeout", type=float, default=0.5, help="seconds per connection attempt")
    dv.add_argument("--no-scan", action="store_true", help="only write inventory.csv and hardware.json")
    dv.set_defaults(fn=cmd_discover)
    e = sub.add_parser("eval-detector", help="score the AI-agent detector on a labeled synthetic set")
    e.add_argument("--per-scenario", type=int, default=100); e.add_argument("--seed", type=int, default=7); e.set_defaults(fn=cmd_eval_detector)
    d = sub.add_parser("dashboard", help="report.json -> dashboard.html")
    d.add_argument("report"); d.add_argument("--out", default="dashboard.html"); d.set_defaults(fn=cmd_dashboard)
    for stream in (sys.stdout, sys.stderr):      # a legacy Windows console cannot show every character: show "?" instead of crashing
        try:
            stream.reconfigure(errors="replace", line_buffering=True)
        except (AttributeError, ValueError):
            pass
    if not (argv if argv is not None else sys.argv[1:]):
        print(GUIDE)                  # no arguments: show where to start instead of an argparse error
        return 0
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
