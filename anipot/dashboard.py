"""Dashboard page for an `anipot scan` report.json: one self-contained HTML file, no external requests.
Report text can contain names from your own files, so everything is embedded as escaped JSON and
inserted with textContent only."""
import json
from typing import Dict, List

from .ui import BASE_CSS, topbar

SEV_W = {"critical": 22, "high": 12, "medium": 5, "low": 2}


def _pick(report: dict) -> dict:
    """The analysis section of a report in any layout (combined, cloud, on-prem, or both separate)."""
    if isinstance(report.get("combined"), dict):
        return report["combined"]
    parts = [report[k] for k in ("cloud", "onprem") if isinstance(report.get(k), dict)]
    if not parts:
        return report
    out = {"findings": [], "paths": [], "decoys": [], "link_notes": [], "warnings": []}
    for p in parts:
        for k in out:
            out[k] += p.get(k) or []
    out["paths"].sort(key=lambda p: -p.get("score", 0))
    return out


def exposure_score(findings: List[dict], paths: List[dict]) -> int:
    """0-100 heuristic: severity-weighted findings plus attack paths. NOT a standard metric."""
    s = sum(SEV_W.get(str(f.get("severity")), 0) for f in findings)
    s += 3 * min(len(paths), 10)
    return max(0, min(100, int(s)))


def label(score: int) -> str:
    return "Low" if score <= 25 else "Moderate" if score <= 50 else "High" if score <= 75 else "Critical"


def build_data(report: dict, title: str = "") -> Dict:
    a = _pick(report)
    findings, paths = a.get("findings") or [], a.get("paths") or []
    stats = report.get("stats") or {}
    score = exposure_score(findings, paths)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return {"title": title or stats.get("mode") or "scan",
            "assets": stats.get("assets"), "score": score, "label": label(score),
            "findings": sorted(findings, key=lambda f: order.get(str(f.get("severity")), 9)),
            "paths": paths[:10], "decoys": a.get("decoys") or [],
            "notes": (a.get("link_notes") or []) + (a.get("warnings") or [])}


def _embed(obj) -> str:
    return (json.dumps(obj).replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


PAGE = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Anipot dashboard</title><style>__BASE__
.grid{display:grid;grid-template-columns:minmax(0,2fr) minmax(0,1fr);gap:12px;margin-top:12px}
.left{background:linear-gradient(160deg,#150f33,#241554 70%,#2a1a6a);border-radius:26px;padding:22px}
.right{background:#161316;border-radius:26px;padding:22px;max-height:860px;overflow:auto}
.two{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px}
.card{border-radius:20px;background:var(--card);padding:18px;min-height:210px;position:relative;overflow:hidden}
.spheres{background:linear-gradient(150deg,#3c1fb0,#5b32e0 55%,#2a1480)}
.spheres i{position:absolute;border-radius:50%;background:radial-gradient(circle at 30% 30%,#9a78ff,#5a34d8 60%,#3b1fa8)}
.big{position:absolute;inset:0;display:grid;place-items:center;text-align:center;text-shadow:0 2px 20px #0006}
.big b{display:block;font-size:56px;font-weight:600;line-height:1}.big small{display:block;font-size:13px;color:#d9ceff;margin-top:8px}
.gauge{display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center}
.gauge svg{width:min(210px,100%)}.gnum{font-size:32px;font-weight:600;margin-top:-52px;line-height:1}.gnum small{font-size:16px}
.tag{display:inline-block;margin-top:10px;background:var(--acc2);border-radius:99px;padding:6px 20px;font-size:15px}
.fine{color:var(--mut);font-size:12px;margin-top:12px;max-width:34ch}
.chart{background:var(--card);border-radius:20px;padding:12px;position:relative;margin-top:2px}.chart svg{display:block;width:100%;height:auto}
.tip{position:absolute;pointer-events:none;background:#241a52;border-radius:12px;padding:8px 12px;font-size:12px;max-width:300px;box-shadow:0 8px 24px #0007;display:none;overflow-wrap:anywhere}
.tip b{display:block;font-size:18px}
.item{background:#211d21;border-radius:18px;padding:14px 16px;margin:0 0 10px}
.row{display:flex;gap:10px;align-items:flex-start}
.ico{width:24px;height:24px;border-radius:50%;display:grid;place-items:center;font-size:12px;font-weight:700;flex:none;margin-top:1px}
.name{font-weight:600;overflow-wrap:anywhere;flex:1;min-width:0}.when{color:var(--mut);font-size:12px;white-space:nowrap;padding-top:3px}
.sub{color:var(--sub);font-size:13px;margin:6px 0 0 34px;overflow-wrap:anywhere}.sub.m{color:var(--mut);font-size:12px}
.gap{height:22px}
@media(max-width:1000px){.grid{grid-template-columns:1fr}.right{max-height:none}}
</style></head><body><div class="frame">
__TOPBAR__
<div class="grid"><div class="left">
 <div class="two">
  <div><h2>Assets scanned</h2><div class="card spheres" id="spheres"><div class="big"><div><b id="assets"></b><small>excluding the internet</small></div></div></div></div>
  <div><h2>Exposure score</h2><div class="card gauge"><svg viewBox="0 0 200 110"><path d="M20 100 A80 80 0 0 1 180 100" fill="none" stroke="#2a2260" stroke-width="16" stroke-linecap="round"/><path id="arc" d="M20 100 A80 80 0 0 1 180 100" fill="none" stroke="#7b4cff" stroke-width="16" stroke-linecap="round" pathLength="100" stroke-dasharray="0 100"/></svg>
  <div class="gnum"><span id="score"></span><small>%</small></div><div><span class="tag" id="lab"></span></div>
  <div class="fine">Heuristic: severity-weighted findings plus attack paths. Lower is better. Not a standard metric.</div></div></div>
 </div>
 <div class="gap"></div>
 <h2>Top attack paths <small>higher = more dangerous</small></h2><div class="chart" id="chart"><div class="tip" id="tip"></div></div>
</div>
<div class="right"><h2>Findings <small id="fc"></small></h2><div id="finds"></div><div class="sec" id="dh">Decoys planned</div><div id="decs"></div><div id="notes"></div></div></div></div>
<script>
const D = __DATA__;
const $ = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x !== undefined) e.textContent = x; return e; };
const COL = {critical:'var(--crit)', high:'var(--high)', medium:'var(--med)', low:'var(--low)'};
document.getElementById('assets').textContent = D.assets == null ? '-' : D.assets;
document.getElementById('score').textContent = D.score; document.getElementById('lab').textContent = D.label;
document.getElementById('arc').setAttribute('stroke-dasharray', D.score + ' 100');
const sp = document.getElementById('spheres');
[[150,-40,-40,null,null],[70,null,-20,-20,null],[110,null,-30,null,-30],[40,60,null,null,50]].forEach(a => { const i = document.createElement('i'); i.style.width = i.style.height = a[0] + 'px'; if (a[1] !== null) i.style.top = a[1] + 'px'; if (a[2] !== null) i.style.left = a[2] + 'px'; if (a[3] !== null) i.style.bottom = a[3] + 'px'; if (a[4] !== null) i.style.right = a[4] + 'px'; sp.appendChild(i); });
function chart() {
  const box = document.getElementById('chart'), W = 860, H = 260, P = {l: 36, r: 18, t: 16, b: 36};
  const ps = D.paths, NS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(NS, 'svg'); svg.setAttribute('viewBox', '0 0 ' + W + ' ' + H);
  const mk = (n, at) => { const e = document.createElementNS(NS, n); for (const k in at) e.setAttribute(k, at[k]); return e; };
  if (!ps.length) { const t = mk('text', {x: W / 2, y: H / 2, 'text-anchor': 'middle', fill: '#8f88b5', 'font-size': 18}); t.textContent = 'No attack paths found.'; svg.appendChild(t); box.appendChild(svg); return; }
  const max = Math.max(10, Math.ceil(Math.max.apply(null, ps.map(p => p.score)) / 5) * 5);
  const X = i => P.l + (ps.length === 1 ? (W - P.l - P.r) / 2 : i * (W - P.l - P.r) / (ps.length - 1)), Y = v => H - P.b - v / max * (H - P.t - P.b);
  for (let v = 0; v <= max; v += max / 5) { svg.appendChild(mk('line', {x1: P.l, x2: W - P.r, y1: Y(v), y2: Y(v), stroke: '#2f2766'})); const t = mk('text', {x: P.l - 8, y: Y(v) + 5, 'text-anchor': 'end', fill: '#8f88b5', 'font-size': 15}); t.textContent = Math.round(v); svg.appendChild(t); }
  const pts = ps.map((p, i) => X(i) + ',' + Y(p.score)).join(' ');
  svg.appendChild(mk('polygon', {points: X(0) + ',' + Y(0) + ' ' + pts + ' ' + X(ps.length - 1) + ',' + Y(0), fill: '#5b3ad8', 'fill-opacity': .35}));
  svg.appendChild(mk('polyline', {points: pts, fill: 'none', stroke: '#7b4cff', 'stroke-width': 3, 'stroke-linejoin': 'round'}));
  const tip = document.getElementById('tip');
  ps.forEach((p, i) => {
    if (ps.length <= 6 || i % 2 === 0) { const t = mk('text', {x: X(i), y: H - 10, 'text-anchor': 'middle', fill: '#8f88b5', 'font-size': 15}); t.textContent = '#' + (i + 1); svg.appendChild(t); }
    const c = mk('circle', {cx: X(i), cy: Y(p.score), r: 7, fill: '#7b4cff', stroke: '#fff', 'stroke-width': 2, style: 'cursor:pointer'});
    c.addEventListener('mouseenter', () => { tip.replaceChildren(); tip.appendChild($('div', '', 'Path #' + (i + 1) + ' score')); tip.appendChild($('b', '', String(p.score))); tip.appendChild($('div', '', p.nodes.join(' > '))); tip.style.display = 'block'; const s = svg.getBoundingClientRect(); tip.style.left = Math.max(0, Math.min(s.width - 300, X(i) * s.width / W - 120)) + 'px'; tip.style.top = Math.max(0, Y(p.score) * s.height / H - 120) + 'px'; });
    c.addEventListener('mouseleave', () => { tip.style.display = 'none'; });
    svg.appendChild(c);
  });
  box.appendChild(svg);
}
function lists() {
  const q = document.getElementById('q').value.toLowerCase();
  const hit = o => !q || JSON.stringify(o).toLowerCase().includes(q);
  const F = D.findings.filter(hit), C = D.decoys.filter(hit);
  document.getElementById('fc').textContent = F.length;
  const fl = document.getElementById('finds'); fl.replaceChildren();
  if (!F.length) fl.appendChild($('div', 'empty', 'No findings.'));
  F.forEach(f => { const it = $('div', 'item'), r = $('div', 'row'); const d = $('div', 'ico', '!'); d.style.background = COL[f.severity] || 'var(--mut)'; r.appendChild(d); r.appendChild($('div', 'name', f.title)); r.appendChild($('div', 'when', f.severity)); it.appendChild(r); it.appendChild($('div', 'sub', f.asset_id)); if (f.detail) it.appendChild($('div', 'sub m', f.detail)); fl.appendChild(it); });
  document.getElementById('dh').textContent = 'Decoys planned (' + C.length + ')';
  const dl = document.getElementById('decs'); dl.replaceChildren();
  if (!C.length) dl.appendChild($('div', 'empty', 'No decoys planned.'));
  C.forEach(c => { const it = $('div', 'item'), r = $('div', 'row'); const d = $('div', 'ico', 'D'); d.style.background = 'var(--acc2)'; r.appendChild(d); r.appendChild($('div', 'name', c.name)); r.appendChild($('div', 'when', c.kind.replace(/_/g, ' '))); it.appendChild(r); it.appendChild($('div', 'sub', 'next to ' + c.near_asset)); if (c.params && c.params.plant_on) it.appendChild($('div', 'sub m', 'plant the fake key on ' + c.params.plant_on)); dl.appendChild(it); });
}
chart(); lists(); document.getElementById('q').addEventListener('input', lists);
const nt = document.getElementById('notes'); if (D.notes.length) { nt.appendChild($('div', 'sec', 'Review these assumptions')); D.notes.forEach(n => nt.appendChild($('div', 'sub m', n))); nt.querySelectorAll('.sub').forEach(e => e.style.marginLeft = '0'); }
</script></body></html>
"""


def render_dashboard(report: dict, title: str = "", nav: dict = None) -> str:
    nav = nav or {"dashboard": "dashboard.html", "assets": "assets.html"}
    data = build_data(report, title)
    return (PAGE.replace("__BASE__", BASE_CSS)
            .replace("__TOPBAR__", topbar("dashboard", nav, data["title"], "Filter findings and decoys..."))
            .replace("__DATA__", _embed(data)))
