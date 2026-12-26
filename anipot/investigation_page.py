"""Investigation page: case list + case file with who/what/when, timeline and a remediation checklist.
Everything attacker-controlled is embedded as escaped JSON and inserted with textContent only."""
import json

from .ui import BASE_CSS, topbar

SAMPLE_NOTE = "Anipot never runs any of these steps. Commands are suggestions: read them, check them, then run them yourself."


def _embed(obj) -> str:
    return (json.dumps(obj).replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


PAGE = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Anipot investigation</title><style>__BASE__
.wrap{display:grid;grid-template-columns:300px minmax(0,1fr);gap:12px;margin-top:12px}
.cases{background:#161316;border-radius:26px;padding:16px;align-self:start}
.case{background:#211d21;border-radius:18px;padding:12px 14px;margin:0 0 10px;cursor:pointer;border:1px solid transparent}
.case:hover{border-color:var(--line)}.case.on{border-color:var(--acc)}
.case b{display:flex;gap:8px;align-items:center}.case small{display:block;color:var(--mut);margin-top:4px;overflow-wrap:anywhere}
.file{background:linear-gradient(160deg,#150f33,#241554 70%,#2a1a6a);border-radius:26px;padding:22px;min-width:0}
.head{display:flex;gap:12px;align-items:flex-start;flex-wrap:wrap;margin-bottom:6px}.head h2{margin:0;flex:1;min-width:220px}
.sev{padding:4px 12px;border-radius:99px;font-size:12px;font-weight:700;letter-spacing:.05em;text-transform:uppercase}
button{font:inherit;color:var(--tx);background:var(--acc2);border:0;border-radius:12px;padding:8px 14px;cursor:pointer}
button.ghost{background:#2a2160}button:hover{filter:brightness(1.15)}
.kv{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;margin:14px 0}
.kv div{background:var(--card);border-radius:16px;padding:12px 14px}.kv span{display:block;color:var(--mut);font-size:12px}.kv b{font-size:18px;font-weight:600;overflow-wrap:anywhere}
.box{background:var(--card);border-radius:18px;padding:14px 16px;margin:0 0 10px}.box h4{margin:0 0 8px;font-size:15px;overflow-wrap:anywhere}
.box div{color:var(--sub);font-size:13px;margin:3px 0;overflow-wrap:anywhere}.box .l{color:var(--mut)}
.tl{border-left:2px solid var(--line);margin-left:6px}.te{padding:6px 0 6px 14px;position:relative;font-size:13px;overflow-wrap:anywhere}
.te:before{content:"";position:absolute;left:-6px;top:12px;width:10px;height:10px;border-radius:50%;background:var(--acc)}
.te.cloud:before{background:#4cc3e6}.te.boundary:before{background:var(--crit)}.te small{color:var(--mut);display:block}
.step{display:flex;gap:12px;background:#1f1a3f;border-radius:16px;padding:12px 14px;margin:0 0 8px}.step input{margin-top:4px;flex:none}
.step.done{opacity:.5}.step.done .t{text-decoration:line-through}
.ph{font-size:11px;letter-spacing:.08em;text-transform:uppercase;font-weight:700;padding:2px 8px;border-radius:99px;background:#2a2160;margin-right:8px}
.t{font-weight:600;overflow-wrap:anywhere}.why{color:var(--sub);font-size:13px;margin:4px 0}
pre{background:#0b0818;border-radius:12px;padding:10px 12px;margin:8px 0 0;overflow:auto;font-size:12px;color:#d9ceff;white-space:pre-wrap;overflow-wrap:anywhere}
.warn{background:#1f1a1f;border-radius:14px;padding:10px 14px;font-size:13px;color:var(--sub);margin:12px 0}
@media(max-width:900px){.wrap{grid-template-columns:1fr}}
</style></head><body><div class="frame">
__TOPBAR__
<div class="wrap"><div class="cases"><h2>Cases <small id="n"></small></h2><div id="list"></div></div>
<div class="file" id="file"></div></div></div>
<script>
const D = __DATA__;
const $ = (t, c, x) => { const e = document.createElement(t); if (c) e.className = c; if (x !== undefined) e.textContent = x; return e; };
const SEV = {critical:'var(--crit)', high:'var(--high)', medium:'var(--med)', low:'var(--low)'};
const when = ts => new Date(ts * 1000).toISOString().replace('T', ' ').replace('.000Z', ' UTC');
const dur = s => s < 90 ? s + ' s' : s < 5400 ? Math.round(s / 60) + ' min' : (s / 3600).toFixed(1) + ' h';
let cur = 0;
function pill(sev) { const s = $('span', 'sev', sev); s.style.background = SEV[sev]; s.style.color = '#10091f'; return s; }
function list() {
  const q = document.getElementById('q').value.toLowerCase(), el = document.getElementById('list'); el.replaceChildren();
  const C = D.cases.map((c, i) => [c, i]).filter(p => !q || JSON.stringify(p[0]).toLowerCase().includes(q));
  document.getElementById('n').textContent = C.length + ' of ' + D.cases.length;
  if (!C.length) el.appendChild($('div', 'empty', D.cases.length ? 'No case matches.' : D.empty));
  C.forEach(p => { const c = p[0], d = $('div', 'case' + (p[1] === cur ? ' on' : '')); const b = $('b'); b.appendChild(pill(c.severity)); b.appendChild(document.createTextNode(c.id)); d.appendChild(b);
    d.appendChild($('small', '', c.title)); d.appendChild($('small', '', when(c.first_seen))); d.addEventListener('click', () => { cur = p[1]; list(); file(); }); el.appendChild(d); });
}
function box(parent, title, lines) { const b = $('div', 'box'); b.appendChild($('h4', '', title)); lines.forEach(l => { if (l) b.appendChild($('div', l[0] === '~' ? 'l' : '', l[0] === '~' ? l.slice(1) : l)); }); parent.appendChild(b); }
function file() {
  const f = document.getElementById('file'); f.replaceChildren();
  const c = D.cases[cur]; if (!c) { f.appendChild($('div', 'empty', 'Select a case.')); return; }
  const h = $('div', 'head'); h.appendChild(pill(c.severity)); h.appendChild($('h2', '', c.id + ': ' + c.title));
  const dl = $('button', 'ghost', 'Download case file (JSON)'); dl.addEventListener('click', () => { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([JSON.stringify(c, null, 1)], {type: 'application/json'})); a.download = c.id + '.json'; a.click(); }); h.appendChild(dl); f.appendChild(h);
  const kv = $('div', 'kv'); [['First seen', when(c.first_seen)], ['Last seen', when(c.last_seen)], ['Active for', dur(c.duration_s)], ['Seen in', c.sources.join(' + ')],
    ['AI-agent signal', (c.verdict.verdict || 'unknown').replace(/_/g, ' ') + (c.verdict.confidence != null ? ' (' + Math.round(c.verdict.confidence * 100) + '%)' : '')]].forEach(p => { const d = $('div'); d.appendChild($('span', '', p[0])); d.appendChild($('b', '', p[1])); kv.appendChild(d); }); f.appendChild(kv);
  f.appendChild($('div', 'warn', D.limits)); 

  f.appendChild($('div', 'sec', 'Who: everything the logs show about them'));
  c.actor.ips.forEach(r => box(f, 'Source address ' + r.ip, ['~Seen from ' + when(r.first) + ' to ' + when(r.last), r.events + ' events, in: ' + r.sources.join(' + ')]));
  c.actor.cloud_identities.forEach(r => box(f, 'Cloud identity ' + r.access_key, ['~' + r.events + ' events', 'ARN: ' + (r.arns.join(', ') || 'unknown'), 'Client: ' + (r.user_agents.join(' | ') || 'unknown'), 'Regions: ' + (r.regions.join(', ') || 'unknown'),
    Object.keys(r.errors).length ? 'Errors: ' + Object.keys(r.errors).map(k => k + ' x' + r.errors[k]).join(', ') : '', 'Did: ' + Object.keys(r.actions).map(k => k + ' x' + r.actions[k]).join(', ')]));
  c.actor.onprem_clients.forEach(r => box(f, 'On-prem session from ' + r.ip, ['~' + r.events + ' events on ports ' + (r.ports.join(', ') || '?'), r.clients.length ? 'SSH client: ' + r.clients.join(', ') : '', r.user_agents.length ? 'User agent: ' + r.user_agents.join(' | ') : '',
    r.usernames_tried.length ? 'Usernames tried: ' + r.usernames_tried.join(', ') : '', r.password_lengths.length ? 'Password lengths tried (the passwords are never stored): ' + r.password_lengths.join(', ') : '', 'Decoys hit: ' + r.decoys.join(', ')]));

  f.appendChild($('div', 'sec', 'What they touched'));
  c.touched.forEach(t => box(f, t.decoy + (t.boundary ? '   (planted credential)' : ''), ['~' + t.count + ' event' + (t.count === 1 ? '' : 's') + (t.kind ? ' | ' + t.kind.replace(/_/g, ' ') : ''), t.near_asset ? 'Sits next to: ' + t.near_asset : '']));
  if (c.exposure.downstream.length) box(f, 'Where they could go next', ['~Assets after the touched spot on a known attack path', c.exposure.downstream.join(', ')]);
  if (c.stages.length) box(f, 'Behaviour', ['Stages: ' + c.stages.join(' > '), 'Technique labels (heuristic guesses): ' + c.techniques.join('; ')]);
  c.links.forEach(l => box(f, 'Why these sessions are one actor (' + l.kind + ', ' + l.confidence + ' confidence)', [l.evidence]));

  f.appendChild($('div', 'sec', 'Timeline'));
  const tl = $('div', 'tl'); c.entries.forEach(e => { const d = $('div', 'te ' + e.source + (e.boundary_canary ? ' boundary' : '')); d.appendChild(document.createTextNode(e.action + '  ->  ' + e.target)); d.appendChild($('small', '', when(e.ts) + '  |  ' + e.source + '  |  ' + e.source_ip + '  |  ' + e.stage)); tl.appendChild(d); }); f.appendChild(tl);
  if (c.entries_truncated) f.appendChild($('div', 'empty', c.entries_truncated + ' more events not shown (see the JSON).'));

  f.appendChild($('div', 'sec', 'Remediation checklist'));
  f.appendChild($('div', 'warn', D.note));
  c.remediation.forEach((s, i) => { const d = $('div', 'step'), cb = document.createElement('input'); cb.type = 'checkbox'; cb.addEventListener('change', () => d.classList.toggle('done', cb.checked)); d.appendChild(cb);
    const b = $('div'), t = $('div', 't'); t.appendChild($('span', 'ph', s.phase)); t.appendChild(document.createTextNode(s.title)); b.appendChild(t); b.appendChild($('div', 'why', s.why));
    if (s.command) { b.appendChild($('pre', '', s.command)); const cp = $('button', 'ghost', 'Copy'); cp.style.marginTop = '8px'; cp.addEventListener('click', () => { if (navigator.clipboard) navigator.clipboard.writeText(s.command); cp.textContent = 'Copied'; }); b.appendChild(cp); }
    d.appendChild(b); f.appendChild(d); });
}
document.getElementById('q').addEventListener('input', list); list(); file();
__LIVE__
</script></body></html>
"""


LIVE_JS = """if (D.live) setInterval(async () => { try {
  const r = await fetch('cases.json' + location.search, {cache: 'no-store'}); if (!r.ok) return; const j = await r.json();
  const changed = JSON.stringify(j.cases) !== JSON.stringify(D.cases) || j.limits !== D.limits; if (!changed) return;
  const id = (D.cases[cur] || {}).id; D.cases = j.cases; D.limits = j.limits; const i = D.cases.findIndex(c => c.id === id); cur = i >= 0 ? i : 0; list(); file();
} catch (e) {} }, 5000);"""


def render_investigation(cases: list, title: str = "", nav: dict = None, notes: list = None, live: bool = False,
                         limits: str = "") -> str:
    nav = nav or {"dashboard": "dashboard.html", "assets": "assets.html", "investigation": "investigation.html"}
    limits = limits or " ".join(notes or []) or "Links are evidence-based; verdicts are weak evidence."
    empty = ("No visitors yet. The sensor is listening; the first one to touch a decoy appears here within seconds." if live else
             "No decoy was touched in the logs you gave. Nothing to investigate. (Run `anipot investigate --report <out>/report.json --cloudtrail <logs> --opencanary <logs>` once you have logs.)")
    data = {"cases": cases, "note": SAMPLE_NOTE, "limits": limits, "live": live, "empty": empty}
    return (PAGE.replace("__LIVE__", LIVE_JS if live else "").replace("__BASE__", BASE_CSS)
            .replace("__TOPBAR__", topbar("investigation", nav, title or "investigation", "Filter cases by IP, key, decoy or action..."))
            .replace("__DATA__", _embed(data)))
