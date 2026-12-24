"""Self-contained HTML for the unified timeline. No external requests. All event text is attacker
controlled, so it is embedded as escaped JSON and inserted only via textContent."""
import json


def _embed(obj) -> str:
    s = json.dumps(obj)
    return (s.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
             .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Anipot attacker timeline</title>
<style>
:root{--bg:#0b0818;--card:#1a1340;--line:#2f2766;--tx:#f1eefc;--mut:#8f88b5;--onp:#e8892b;--cld:#9a78ff;--hi:#d6336c;--ok:#7b4cff}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(1100px 700px at 5% 0,#4a1fc0 0,transparent 60%),var(--bg);color:var(--tx);font:14px/1.45 -apple-system,Segoe UI,Roboto,sans-serif;padding:24px;max-width:1100px;margin:auto}
h1{font-size:22px;margin:0 0 4px}.sub{color:var(--mut);margin-bottom:18px}.note{color:var(--mut);font-size:12px;margin:2px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:26px;padding:22px;margin:18px 0}
.badges span{display:inline-block;padding:2px 9px;border-radius:99px;font-size:12px;margin-right:6px;border:1px solid var(--line)}
.b-onprem{color:var(--onp);border-color:var(--onp)!important}.b-cloud{color:var(--cld);border-color:var(--cld)!important}
.link{margin:6px 0;padding:8px 10px;border-left:3px solid var(--ok);background:#150f33;border-radius:4px;font-size:13px}
.link.medium{border-color:var(--onp)}.verdict{margin:8px 0;font-size:13px}.verdict b{color:var(--hi)}
.tl{display:grid;grid-template-columns:1fr 20px 1fr;column-gap:10px;margin-top:14px}
.axis{grid-column:2;background:var(--line);width:2px;justify-self:center}
.ev{padding:10px 12px;border-radius:16px;border:1px solid var(--line);background:#150f33;margin:0 0 2px;font-size:13px}
.ev.onprem{grid-column:1;border-right:3px solid var(--onp);text-align:right}.ev.cloud{grid-column:3;border-left:3px solid var(--cld)}
.ev.canary{box-shadow:0 0 0 2px var(--hi) inset}
.t{color:var(--mut);font-size:12px}.act{font-weight:600;word-break:break-all}.meta{color:var(--mut);font-size:12px;word-break:break-all}
.chip{display:inline-block;font-size:11px;padding:1px 7px;border-radius:99px;background:#2a2160;margin-top:3px}
.gap{grid-column:1/4;text-align:center;color:var(--mut);font-size:11px;padding:2px 0}
.cross{grid-column:1/4;text-align:center;color:var(--hi);font-size:12px;font-weight:600;padding:4px 0;border-top:1px dashed var(--hi);border-bottom:1px dashed var(--hi);margin:4px 0}
@media(max-width:720px){body{padding:14px 10px}.card{padding:16px;border-radius:22px}.tl{grid-template-columns:1fr}.axis,.lane{display:none}.ev.onprem,.ev.cloud{grid-column:1;text-align:left;border-right:1px solid var(--line)}.ev.onprem{border-left:3px solid var(--onp)}.gap,.cross{grid-column:1}}
.lane{font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:var(--mut)}
</style></head><body>
<h1>Attacker timeline</h1><div class="sub" id="sub"></div><div id="notes"></div><div id="chains"></div>
<script>
const DATA = __DATA__;
const $ = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; };
const utc = ts => new Date(ts * 1000).toISOString().replace('T', ' ').replace(/\\.\\d+Z$/, 'Z');
const dur = s => s < 1 ? '<1s' : s < 90 ? Math.round(s) + 's' : s < 5400 ? Math.round(s / 60) + 'm' : (s / 3600).toFixed(1) + 'h';
const n = DATA.chains.length, x = DATA.chains.filter(c => c.sources.length > 1).length;
document.getElementById('sub').textContent = n + ' chain(s); ' + x + ' cross the cloud / on-prem boundary.';
DATA.notes.forEach(t => document.getElementById('notes').appendChild($('div', 'note', t)));
DATA.chains.forEach((c, i) => {
  const card = $('div', 'card');
  card.appendChild($('div', '', 'Chain ' + (i + 1) + ': ' + c.entries.length + ' events, ' + utc(c.start) + ' to ' + utc(c.end)));
  const bd = $('div', 'badges'); c.sources.forEach(s => bd.appendChild($('span', 'b-' + s, s === 'cloud' ? 'cloud (CloudTrail)' : 'on-prem (OpenCanary)')));
  card.appendChild(bd);
  c.links.forEach(l => card.appendChild($('div', 'link ' + l.confidence, l.kind + ' (' + l.confidence + '): ' + l.evidence)));
  if (c.sources.length > 1 && !c.links.length) card.appendChild($('div', 'note', 'No link evidence.'));
  const v = c.chain_verdict;
  if (v) { const d = $('div', 'verdict'); d.appendChild(document.createTextNode('Chain verdict: ')); d.appendChild($('b', '', v.verdict + ' (' + Math.round((v.confidence || 0) * 100) + '%)')); d.appendChild(document.createTextNode(' - weak evidence, never certain.')); card.appendChild(d); }
  Object.keys(c.verdicts).forEach(k => { const w = c.verdicts[k]; card.appendChild($('div', 'note', k + ' -> ' + w.verdict + ' (' + Math.round((w.confidence || 0) * 100) + '%)' + (w.signals.length ? '; signals: ' + w.signals.join(', ') : ''))); });
  const tl = $('div', 'tl');
  if (c.sources.length > 1) { const a = $('div', 'lane', 'on-prem'); a.style.textAlign = 'right'; tl.appendChild(a); tl.appendChild($('div')); tl.appendChild($('div', 'lane', 'cloud')); }
  let prev = null;
  c.entries.forEach(e => {
    if (prev) {
      if (prev.source !== e.source) tl.appendChild($('div', 'cross', 'crossed from ' + prev.source + ' to ' + e.source));
      tl.appendChild($('div', 'gap', '+' + dur(e.ts - prev.ts)));
    }
    const ev = $('div', 'ev ' + e.source + (e.boundary_canary ? ' canary' : ''));
    if (c.sources.length === 1) ev.style.cssText = 'grid-column:1/4;border:1px solid var(--line);border-left:3px solid var(--' + (e.source === 'cloud' ? 'cld' : 'onp') + ');text-align:left';
    ev.appendChild($('div', 't', utc(e.ts)));
    ev.appendChild($('div', 'act', e.action));
    ev.appendChild($('div', 'meta', [e.target && 'target ' + e.target, e.source_ip, e.boundary_canary && 'BOUNDARY CANARY'].filter(Boolean).join('  |  ')));
    if (e.stage && e.stage !== 'other') ev.appendChild($('span', 'chip', e.stage + (e.technique ? ' - ' + e.technique : '')));
    tl.appendChild(ev); prev = e;
  });
  card.appendChild(tl); document.getElementById('chains').appendChild(card);
});
</script></body></html>
"""


def render_timeline_html(tl: dict) -> str:
    return PAGE.replace("__DATA__", _embed(tl))
