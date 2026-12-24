"""Dashboard page for an `anipot scan` report.json: one self-contained HTML file, no external requests.
Report text can contain names from your own files, so everything is embedded as escaped JSON and
inserted with textContent only."""
import json
from typing import Dict, List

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
<title>Anipot dashboard</title>
<style>
:root{--ink:#0b0818;--panel:#120d28;--card:#1a1340;--card2:#1f1a1f;--acc:#7b4cff;--acc2:#6c3df0;--tx:#f1eefc;--mut:#8f88b5;--crit:#d6336c;--high:#e8892b;--med:#e6c229;--low:#5aa9e6}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;color:var(--tx);font:14px/1.45 "Avenir Next",-apple-system,Segoe UI,Roboto,sans-serif;padding:34px;
 background:radial-gradient(1200px 700px at 8% 0,#6a2cf0 0,transparent 60%),radial-gradient(900px 700px at 100% 100%,#3a1a8f 0,transparent 55%),#1a0b4a}
.frame{max-width:1280px;margin:auto;background:var(--ink);border-radius:36px;padding:16px;box-shadow:0 30px 80px #0008}
.bar{display:flex;gap:14px;align-items:center;background:#15112b;border-radius:26px;padding:10px}
.logo{width:42px;height:42px;border-radius:14px;background:#0b0818;display:grid;place-items:center;font-weight:800;color:#fff}
.search{flex:1;background:#1d1838;border-radius:16px;border:0;color:var(--tx);padding:13px 18px;font:inherit;outline:none}
.search::placeholder{color:var(--mut)}
.pill{display:flex;gap:10px;align-items:center;background:#1d1838;border-radius:18px;padding:6px 14px 6px 6px;white-space:nowrap;min-width:0;max-width:42%}
.pill span{overflow:hidden;text-overflow:ellipsis}.search{min-width:0}
.av{width:38px;height:38px;border-radius:12px;background:var(--acc2);display:grid;place-items:center;font-weight:700}
.grid{display:grid;grid-template-columns:2fr 1fr;gap:14px;margin-top:14px}
.left{background:linear-gradient(160deg,#150f33,#241554 70%,#2a1a6a);border-radius:30px;padding:26px}
.right{background:#161316;border-radius:30px;padding:26px;max-height:880px;overflow:auto}
h2{font-size:21px;font-weight:600;margin:0 0 16px;letter-spacing:.01em}h2 small{color:var(--mut);font-size:13px;margin-left:6px}
.two{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.card{border-radius:22px;background:var(--card);padding:20px;min-height:300px;position:relative;overflow:hidden}
.spheres{background:linear-gradient(150deg,#3c1fb0,#5b32e0 55%,#2a1480)}
.spheres i{position:absolute;border-radius:50%;background:radial-gradient(circle at 30% 30%,#9a78ff,#5a34d8 60%,#3b1fa8)}
.big{position:absolute;inset:0;display:grid;place-items:center;font-size:54px;font-weight:600;text-shadow:0 2px 20px #0006}
.big small{display:block;font-size:13px;text-align:center;color:#d9ceff;margin-top:-4px}
.gauge{display:grid;place-items:center;text-align:center}
.gauge svg{width:230px;margin-top:14px}.gnum{font-size:34px;font-weight:600;margin-top:-62px}
.tag{display:inline-block;margin-top:10px;background:var(--acc2);border-radius:99px;padding:7px 22px;font-size:16px}
.fine{color:var(--mut);font-size:12px;margin-top:14px}
.chartcard{margin-top:26px}.chart{background:#1a1340;border-radius:22px;padding:14px;position:relative}
.tip{position:absolute;pointer-events:none;background:#241a52;border-radius:12px;padding:8px 14px;font-size:12px;max-width:340px;box-shadow:0 8px 24px #0007;display:none}
.tip b{display:block;font-size:18px}
.item{background:#211d21;border-radius:22px;padding:16px 18px;margin:0 0 14px}
.row{display:flex;gap:10px;align-items:center;justify-content:space-between}
.dot{width:26px;height:26px;border-radius:50%;display:grid;place-items:center;font-size:13px;font-weight:700;flex:none}
.name{font-weight:600;word-break:break-all;flex:1}.when{color:var(--mut);font-size:12px;white-space:nowrap}
.sub{color:#cfc9ea;font-size:13px;margin-top:8px;word-break:break-word}.sub.m{color:var(--mut);font-size:12px}
.sec{color:var(--mut);font-size:12px;letter-spacing:.08em;text-transform:uppercase;margin:6px 0 12px}
.empty{color:var(--mut)}
@media(max-width:960px){.grid,.two{grid-template-columns:1fr}body{padding:12px}}
</style></head><body><div class="frame">
<div class="bar"><div class="logo">A</div><input id="q" class="search" placeholder="Filter findings and decoys..." autocomplete="off">
<div class="pill"><div class="av">AP</div><span id="who"></span></div></div>
<div class="grid"><div class="left">
 <div class="two"><div><h2>Assets scanned</h2><div class="card spheres" id="spheres"><div class="big"><div><span id="assets"></span><small>excluding the internet</small></div></div></div></div>
 <div><h2>Exposure score</h2><div class="card gauge"><svg viewBox="0 0 200 110"><path d="M20 100 A80 80 0 0 1 180 100" fill="none" stroke="#2a2260" stroke-width="16" stroke-linecap="round"/><path id="arc" d="M20 100 A80 80 0 0 1 180 100" fill="none" stroke="#7b4cff" stroke-width="16" stroke-linecap="round" pathLength="100" stroke-dasharray="0 100"/></svg>
 <div class="gnum"><span id="score"></span><small>%</small></div><div><span class="tag" id="lab"></span></div>
 <div class="fine">Heuristic: severity-weighted findings plus attack paths. Lower is better. Not a standard metric.</div></div></div></div>
 <div class="chartcard"><h2>Top attack paths <small>higher = more dangerous</small></h2><div class="chart" id="chart"><div class="tip" id="tip"></div></div></div>
</div><div class="right"><h2>Findings <small id="fc"></small></h2><div id="finds"></div><div class="sec" id="dh">Decoys planned</div><div id="decs"></div><div id="notes"></div></div></div></div>
<script>
const D = __DATA__;
const $ = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x !== undefined) e.textContent = x; return e; };
const COL = {critical:'var(--crit)', high:'var(--high)', medium:'var(--med)', low:'var(--low)'};
document.getElementById('who').textContent = D.title;
document.getElementById('assets').textContent = D.assets == null ? '-' : D.assets;
document.getElementById('score').textContent = D.score; document.getElementById('lab').textContent = D.label;
document.getElementById('arc').setAttribute('stroke-dasharray', D.score + ' 100');
[[8,6,150,'-30px','-30px'],[0,0,90,'auto','auto']].forEach(()=>{});
const sp = document.getElementById('spheres');
[[150,-40,-40,null,null],[70,null,-20,-20,null],[110,null,-30,null,-30],[40,60,null,null,50]].forEach(a => { const i = document.createElement('i'); i.style.width = i.style.height = a[0] + 'px'; if (a[1] !== null) i.style.top = a[1] + 'px'; if (a[2] !== null) i.style.left = a[2] + 'px'; if (a[3] !== null) i.style.bottom = a[3] + 'px'; if (a[4] !== null) i.style.right = a[4] + 'px'; sp.appendChild(i); });
function chart() {
  const box = document.getElementById('chart'), W = 860, H = 280, P = {l: 40, r: 20, t: 20, b: 40};
  const ps = D.paths; const NS = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(NS, 'svg'); svg.setAttribute('viewBox', '0 0 ' + W + ' ' + H); svg.style.width = '100%';
  const mk = (n, at) => { const e = document.createElementNS(NS, n); for (const k in at) e.setAttribute(k, at[k]); return e; };
  if (!ps.length) { const t = mk('text', {x: W / 2, y: H / 2, 'text-anchor': 'middle', fill: '#8f88b5'}); t.textContent = 'No attack paths found.'; svg.appendChild(t); box.appendChild(svg); return; }
  const max = Math.max(10, Math.ceil(Math.max.apply(null, ps.map(p => p.score)) / 5) * 5);
  const X = i => P.l + (ps.length === 1 ? (W - P.l - P.r) / 2 : i * (W - P.l - P.r) / (ps.length - 1)), Y = v => H - P.b - v / max * (H - P.t - P.b);
  for (let v = 0; v <= max; v += max / 5) { svg.appendChild(mk('line', {x1: P.l, x2: W - P.r, y1: Y(v), y2: Y(v), stroke: '#2f2766'})); const t = mk('text', {x: 10, y: Y(v) + 4, fill: '#8f88b5', 'font-size': 12}); t.textContent = Math.round(v); svg.appendChild(t); }
  const pts = ps.map((p, i) => X(i) + ',' + Y(p.score)).join(' ');
  svg.appendChild(mk('polygon', {points: X(0) + ',' + Y(0) + ' ' + pts + ' ' + X(ps.length - 1) + ',' + Y(0), fill: '#5b3ad8', 'fill-opacity': .35}));
  svg.appendChild(mk('polyline', {points: pts, fill: 'none', stroke: '#7b4cff', 'stroke-width': 3, 'stroke-linejoin': 'round'}));
  const tip = document.getElementById('tip');
  ps.forEach((p, i) => {
    const t = mk('text', {x: X(i), y: H - 14, 'text-anchor': 'middle', fill: '#8f88b5', 'font-size': 12}); t.textContent = 'Path ' + (i + 1); svg.appendChild(t);
    const c = mk('circle', {cx: X(i), cy: Y(p.score), r: 7, fill: '#7b4cff', stroke: '#fff', 'stroke-width': 2, style: 'cursor:pointer'});
    c.addEventListener('mouseenter', () => { tip.replaceChildren(); tip.appendChild($('div', '', 'Score')); tip.appendChild($('b', '', String(p.score))); tip.appendChild($('div', '', p.nodes.join(' > '))); tip.style.display = 'block'; const r = box.getBoundingClientRect(), s = svg.getBoundingClientRect(); tip.style.left = Math.min(s.width - 300, Math.max(0, X(i) * s.width / W - 90)) + 'px'; tip.style.top = Math.max(0, Y(p.score) * s.height / H - 110) + 'px'; });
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
  F.forEach(f => { const it = $('div', 'item'), r = $('div', 'row'); const d = $('div', 'dot', '!'); d.style.background = COL[f.severity] || 'var(--mut)'; r.appendChild(d); r.appendChild($('div', 'name', f.title)); r.appendChild($('div', 'when', f.severity)); it.appendChild(r); it.appendChild($('div', 'sub', f.asset_id)); if (f.detail) it.appendChild($('div', 'sub m', f.detail)); fl.appendChild(it); });
  const dl = document.getElementById('decs'); dl.replaceChildren();
  if (!C.length) dl.appendChild($('div', 'empty', 'No decoys planned.'));
  C.forEach(c => { const it = $('div', 'item'), r = $('div', 'row'); const d = $('div', 'dot', 'D'); d.style.background = 'var(--acc2)'; r.appendChild(d); r.appendChild($('div', 'name', c.name)); r.appendChild($('div', 'when', c.kind)); it.appendChild(r); it.appendChild($('div', 'sub', 'next to ' + c.near_asset)); if (c.params && c.params.plant_on) it.appendChild($('div', 'sub m', 'plant the key on ' + c.params.plant_on)); dl.appendChild(it); });
}
chart(); lists(); document.getElementById('q').addEventListener('input', lists);
const nt = document.getElementById('notes'); if (D.notes.length) { nt.appendChild($('div', 'sec', 'Review these assumptions')); D.notes.forEach(n => nt.appendChild($('div', 'sub m', n))); }
</script></body></html>
"""


def render_dashboard(report: dict, title: str = "") -> str:
    return PAGE.replace("__DATA__", _embed(build_data(report, title)))
