"""Anipot CLI.  scan: folder -> findings, paths, decoy Terraform.  replay: session -> HTML report.
Read-only: nothing is ever deployed; output goes to files for human review."""
import argparse, json, os, sys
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
    with open(os.path.join(args.out, "decoys.tf"), "w") as fh:
        fh.write(tf)
    with open(os.path.join(args.out, "decoys_onprem.json"), "w") as fh:
        fh.write(js)
    crossing = [p for p in paths if any(
        (graph.assets[a].type == "host") != (graph.assets[b].type == "host")
        for a, b in zip(p.nodes[1:], p.nodes[2:]))]
    with open(os.path.join(args.out, "report.json"), "w") as fh:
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
        with open(inv, "w") as fh:
            fh.write(render_investigation([], title, nav))
    with open(os.path.join(out_dir, dash), "w") as fh:
        fh.write(render_dashboard(report, title, nav))
    with open(os.path.join(out_dir, assets), "w") as fh:
        fh.write(render_assets(report, title, nav))


def _write_dashboard(out_dir):
    """dashboard.html and assets.html next to report.json, in the same folder."""
    with open(os.path.join(out_dir, "report.json")) as fh:
        report = json.load(fh)
    _write_pages(report, out_dir)
    print(f"  dashboard -> {out_dir}/dashboard.html   assets -> {out_dir}/assets.html")


def cmd_dashboard(args):
    try:
        report = json.load(open(args.report))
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
        with open(os.path.join(args.out, "decoys.tf"), "w") as fh:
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
        with open(os.path.join(args.out, "decoys_onprem.json"), "w") as fh:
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
    with open(os.path.join(args.out, "report.json"), "w") as fh:
        json.dump(report, fh, indent=2)
    _write_dashboard(args.out)
    print("Review the files before deploying anything in an isolated environment. Anipot never deploys.")
    return 0 if ok_all else 1


def cmd_replay(args):
    from .agent_detect import score_session
    from .replay import render_html
    from .models import Event, AttackPath
    raw = json.load(open(args.session))
    events = [Event(**e) for e in raw]
    verdict = score_session(events)
    paths = []
    if args.report:
        data = json.load(open(args.report))
        paths = [AttackPath(**p) for p in data.get("paths", [])]
    html = render_html(events, paths, verdict)
    with open(args.out, "w") as fh:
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
        with open(os.path.join(args.out, f"session_{i}.json"), "w") as fh:
            json.dump([asdict(e) for e in evs], fh, indent=1)
        with open(os.path.join(args.out, f"replay_{i}.html"), "w") as fh:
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
            paths = [AttackPath(**p) for p in json.load(open(args.report)).get("paths", [])]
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
            paths = [AttackPath(**p) for p in json.load(open(args.report)).get("paths", [])]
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
            report = json.load(open(args.report))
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
    with open(os.path.join(args.out, "timeline.json"), "w") as fh:
        json.dump(tl, fh, indent=1)
    with open(os.path.join(args.out, "timeline.html"), "w") as fh:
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
    with open(os.path.join(args.out, "cases.json"), "w") as fh:
        json.dump(cases, fh, indent=1)
    with open(os.path.join(args.out, "investigation.html"), "w") as fh:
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
    d = sub.add_parser("dashboard", help="report.json -> dashboard.html")
    d.add_argument("report"); d.add_argument("--out", default="dashboard.html"); d.set_defaults(fn=cmd_dashboard)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
