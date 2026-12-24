"""Assets: one row per scanned asset (what it is, why it is risky, how it connects, which decoy sits by it),
plus a self-contained HTML page. All text is embedded as escaped JSON and inserted with textContent only."""
import json
from typing import Dict, List

from .ui import BASE_CSS, topbar

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4}
CATS = ("Compute", "Identity", "Storage", "Database", "Network", "Other")


def category(a) -> str:
    t = a.type
    if t == "host":
        return "Database" if a.attrs.get("_db") else "Compute"
    if t in ("aws_instance", "aws_launch_template", "aws_ecs_service", "aws_lambda_function"):
        return "Compute"
    if t.startswith("aws_iam_"):
        return "Identity"
    if t.startswith("aws_s3_"):
        return "Storage"
    if t in ("aws_db_instance", "aws_rds_cluster", "aws_dynamodb_table"):
        return "Database"
    if t.startswith(("aws_security_group", "aws_vpc", "aws_vpn", "aws_customer_gateway", "aws_dx_", "aws_route", "aws_subnet")):
        return "Network"
    return "Other"


def _flags(a) -> List[str]:
    at, out = a.attrs, []
    if at.get("_admin"):
        out.append("admin")
    if at.get("_public"):
        out.append("public")
    if at.get("_pii"):
        out.append("PII")
    if at.get("_unencrypted"):
        out.append("unencrypted")
    if at.get("_db") and a.type == "host":
        out.append("database host")
    if at.get("_jump"):
        out.append("jump host")
    ports = at.get("_internet_ports")
    if ports:
        out.append("internet-facing :" + ",".join(str(p) for p in ports))
    for w in at.get("_weak_services") or []:
        out.append("weak: %s" % w)
    return out


def asset_rows(graph, findings, paths, specs) -> List[Dict]:
    """Plain-dict rows (JSON-safe) for every asset except the 'internet' pseudo asset."""
    rows = []
    for a in graph.assets.values():
        if a.id == "internet":
            continue
        f = [x for x in findings if x.asset_id == a.id]
        sev = min((x.severity for x in f), key=lambda s: SEV_ORDER.get(s, 9), default="none")
        links = []
        for e in graph.edges:
            if e.src == a.id:
                links.append({"dir": "out", "kind": e.kind, "other": e.dst, "note": e.note})
            elif e.dst == a.id:
                links.append({"dir": "in", "kind": e.kind, "other": e.src, "note": e.note})
        near = [{"name": s.name, "kind": s.kind, "plant_on": bool(s.params.get("plant_on") == a.id)}
                for s in specs if s.near_asset == a.id or s.params.get("plant_on") == a.id]
        rows.append({"id": a.id, "type": a.type, "name": a.name, "category": category(a),
                     "source": a.source_file or ("on-prem" if a.type == "host" else ""),
                     "flags": _flags(a), "tags": sorted(a.tags.keys()) if isinstance(a.tags, dict) else [],
                     "risk": sev, "paths": sum(1 for p in paths if a.id in p.nodes),
                     "findings": [{"severity": x.severity, "title": x.title} for x in f],
                     "links": links[:40], "decoys": near})
    rows.sort(key=lambda r: (SEV_ORDER.get(r["risk"], 9), -r["paths"], r["id"]))
    return rows


def _embed(obj) -> str:
    return (json.dumps(obj).replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


PAGE = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Anipot assets</title><style>__BASE__
.wrap{background:linear-gradient(160deg,#150f33,#241554 70%,#2a1a6a);border-radius:26px;padding:22px;margin-top:12px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-bottom:16px}
.stat{background:var(--card);border-radius:18px;padding:14px 16px;cursor:pointer;border:1px solid transparent}
.stat:hover{border-color:var(--line)}.stat.on{border-color:var(--acc)}.stat b{display:block;font-size:26px;font-weight:600}.stat span{color:var(--mut);font-size:12px}
.tools{display:flex;gap:14px;align-items:center;flex-wrap:wrap;margin:0 0 14px;color:var(--mut);font-size:13px}
.tools label{display:flex;gap:6px;align-items:center;cursor:pointer}
.list{display:grid;gap:10px}
.row{background:#1f1a3f;border-radius:18px;padding:14px 16px;cursor:pointer;border:1px solid transparent}
.row:hover{border-color:var(--line)}.row.open{border-color:var(--acc)}
.top{display:flex;gap:12px;align-items:center}.nm{font-weight:600;overflow-wrap:anywhere;flex:1;min-width:0}
.meta{color:var(--mut);font-size:12px;margin:2px 0 0 24px;overflow-wrap:anywhere}.chips{margin:8px 0 0 24px}
.side{color:var(--mut);font-size:12px;text-align:right;white-space:nowrap}.side b{color:var(--tx)}
.det{display:none;margin:12px 0 0 24px;border-top:1px solid var(--line);padding-top:12px}.row.open .det{display:block}
.det h3{font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:var(--mut);margin:12px 0 6px;font-weight:600}
.det div{color:var(--sub);font-size:13px;overflow-wrap:anywhere;margin:2px 0}
.dd{color:var(--mut)}
@media(max-width:720px){.side{display:none}.meta,.chips,.det{margin-left:0}}
</style></head><body><div class="frame">
__TOPBAR__
<div class="wrap"><h2>Assets <small id="count"></small></h2>
<div class="stats" id="stats"></div>
<div class="tools"><label><input type="checkbox" id="risky"> Only assets with findings or decoys</label><span id="hint">Click a row for connections, findings and decoys.</span></div>
<div class="list" id="list"></div></div></div>
<script>
const D = __DATA__;
const $ = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x !== undefined) e.textContent = x; return e; };
const COL = {critical:'var(--crit)', high:'var(--high)', medium:'var(--med)', low:'var(--low)', none:'#3a3470'};
let cat = 'All';
function stats() {
  const el = document.getElementById('stats'); el.replaceChildren();
  const cats = ['All'].concat(D.categories.filter(c => D.assets.some(a => a.category === c)));
  cats.forEach(c => { const n = c === 'All' ? D.assets.length : D.assets.filter(a => a.category === c).length;
    const s = $('div', 'stat' + (c === cat ? ' on' : '')); s.appendChild($('b', '', String(n))); s.appendChild($('span', '', c));
    s.addEventListener('click', () => { cat = c; stats(); list(); }); el.appendChild(s); });
}
function list() {
  const q = document.getElementById('q').value.toLowerCase(), risky = document.getElementById('risky').checked;
  const A = D.assets.filter(a => (cat === 'All' || a.category === cat) && (!risky || a.findings.length || a.decoys.length) &&
    (!q || JSON.stringify([a.id, a.type, a.flags, a.tags, a.source]).toLowerCase().includes(q)));
  document.getElementById('count').textContent = A.length + ' of ' + D.assets.length;
  const el = document.getElementById('list'); el.replaceChildren();
  if (!A.length) el.appendChild($('div', 'empty', 'No assets match.'));
  A.forEach(a => {
    const r = $('div', 'row'), t = $('div', 'top');
    const d = $('span', 'dot'); d.style.background = COL[a.risk]; d.title = a.risk === 'none' ? 'no findings' : a.risk; t.appendChild(d);
    t.appendChild($('div', 'nm', a.id));
    const s = $('div', 'side'); s.appendChild(document.createTextNode('on ')); s.appendChild($('b', '', String(a.paths))); s.appendChild(document.createTextNode(' path' + (a.paths === 1 ? '' : 's') + (a.decoys.length ? '  |  decoy' : ''))); t.appendChild(s);
    r.appendChild(t);
    r.appendChild($('div', 'meta', a.type + (a.source ? '  -  ' + a.source : '')));
    if (a.flags.length) { const c = $('div', 'chips'); a.flags.forEach(f => c.appendChild($('span', 'chip', f))); r.appendChild(c); }
    const det = $('div', 'det');
    const sect = (h, items, fmt) => { if (!items.length) return; det.appendChild($('h3', '', h)); items.forEach(i => det.appendChild($('div', '', fmt(i)))); };
    sect('Findings', a.findings, f => f.severity + ': ' + f.title);
    sect('Decoys', a.decoys, x => (x.plant_on ? 'plant fake key: ' : 'next to this asset: ') + x.name + ' (' + x.kind + ')');
    sect('Connections', a.links, l => (l.dir === 'out' ? '-> ' : '<- ') + l.kind + ' ' + l.other + (l.note ? '  [' + l.note + ']' : ''));
    if (a.tags.length) { det.appendChild($('h3', '', 'Tags')); det.appendChild($('div', '', a.tags.join(', '))); }
    if (!det.childNodes.length) det.appendChild($('div', 'dd', 'No findings, decoys or connections recorded.'));
    r.appendChild(det);
    r.addEventListener('click', () => r.classList.toggle('open')); el.appendChild(r);
  });
}
document.getElementById('q').addEventListener('input', list); document.getElementById('risky').addEventListener('change', list);
if (!D.assets.length) document.getElementById('hint').textContent = 'This report has no asset list. Re-run `anipot scan` to include it.';
stats(); list();
</script></body></html>
"""


def render_assets(report: dict, title: str = "", nav: dict = None) -> str:
    nav = nav or {"dashboard": "dashboard.html", "assets": "assets.html"}
    title = title or (report.get("stats") or {}).get("mode") or "scan"
    data = {"assets": report.get("assets") or [], "categories": list(CATS)}
    return (PAGE.replace("__BASE__", BASE_CSS)
            .replace("__TOPBAR__", topbar("assets", nav, title, "Filter assets by name, type, flag or tag..."))
            .replace("__DATA__", _embed(data)))
