"""Self-contained HTML replay of an attacker session. No external requests.

All event text is attacker-controlled. It is never concatenated into markup: server-side text is
html-escaped, and event data travels as JSON (with < > & escaped) that the page script renders
with textContent / createElementNS only.
"""
from __future__ import annotations
import html
import json
from typing import Dict, List, Optional

from .models import AttackPath, Event

LABELS = {"likely_ai_agent": "Likely AI agent", "likely_human": "Likely human",
          "likely_script": "Likely automated script", "unknown": "Unknown"}


def _safe_json(obj) -> str:
    s = json.dumps(obj, ensure_ascii=True)
    return s.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def _match(target: str, nodes: List[str]) -> Optional[str]:
    t = (target or "").lower()
    if not t:
        return None
    for n in nodes:
        if t == n.lower() or t == n.split(".")[-1].lower():
            return n
    for n in nodes:
        short = n.split(".")[-1].lower()
        if len(short) >= 4 and (short in t or (len(t) >= 4 and t in n.lower())):
            return n
    return None


def render_html(events: List[Event], paths: List[AttackPath], verdict: dict) -> str:
    evs = sorted(events, key=lambda e: e.ts)
    verdict = verdict or {}
    v = verdict.get("verdict", "unknown")
    conf = float(verdict.get("confidence", 0) or 0)
    label = LABELS.get(v, "Unknown")
    badge = label if v == "unknown" and conf == 0 else "%s \u2014 %d%% confidence" % (label, round(conf * 100))
    all_nodes: List[str] = []
    for p in paths:
        for n in p.nodes:
            if n not in all_nodes:
                all_nodes.append(n)
    data_events, touched = [], []
    for i, e in enumerate(evs):
        gap = 0.0 if i == 0 else max(0.0, e.ts - evs[i - 1].ts)
        node = _match(e.target, all_nodes)
        data_events.append({"gap": round(gap, 2), "t": round(e.ts - evs[0].ts, 2), "ts": e.ts,
                            "action": str(e.action), "target": str(e.target),
                            "ip": str(e.source_ip), "bait": bool((e.raw or {}).get("bait")),
                            "node": node})
        if node and node not in touched:
            touched.append(node)
    payload = {"events": data_events,
               "paths": [{"nodes": list(p.nodes), "why": p.why, "score": p.score} for p in paths]}
    sig_items = ""
    for s in verdict.get("signals", []) or []:
        w = float(s.get("weight", 0) or 0)
        sig_items += ('<li class="%s"><b>%s</b> <span class="w">%+.2f</span>'
                      '<div class="v">%s</div><div>%s</div></li>' % (
                          html.escape(str(s.get("favors", "none"))), html.escape(str(s.get("name", ""))),
                          w, html.escape(str(s.get("value", ""))), html.escape(str(s.get("explanation", "")))))
    if not sig_items:
        sig_items = "<li><i>No signals recorded.</i></li>"
    dur = (evs[-1].ts - evs[0].ts) if evs else 0
    summary = ("%d events over %.0f seconds from %d source address(es). Decoys touched: %s. "
               "Verdict: %s. This is a heuristic estimate, not proof." % (
                   len(evs), dur, len({e.source_ip for e in evs}),
                   ", ".join(touched) if touched else "none matched to an attack path", label))
    note = verdict.get("certainty_note", "")
    return PAGE.replace("%%BADGE%%", html.escape(badge)).replace("%%VCLASS%%", html.escape(v)) \
        .replace("%%SIGNALS%%", sig_items).replace("%%SUMMARY%%", html.escape(summary)) \
        .replace("%%NOTE%%", html.escape(str(note))).replace("%%DATA%%", _safe_json(payload))


PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Anipot session replay</title>
<style>
:root{--bg:#0b0818;--card:#1a1340;--line:#2f2766;--fg:#f1eefc;--mut:#8f88b5;--ai:#e8892b;--hu:#9a78ff;--sc:#e6c229;--hit:#d6336c}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(1000px 600px at 5% 0,#4a1fc0 0,transparent 60%),var(--bg);color:var(--fg);font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:1000px;margin:0 auto;padding:24px}h1{font-size:18px;margin:0 0 4px;color:var(--mut);font-weight:500}
.card{background:var(--card);border:1px solid var(--line);border-radius:22px;padding:18px;margin:14px 0}
.badge{display:inline-block;padding:6px 14px;border-radius:999px;font-weight:600;font-size:18px;border:1px solid var(--line)}
.likely_ai_agent{color:var(--ai);border-color:var(--ai)}.likely_human{color:var(--hu);border-color:var(--hu)}
.likely_script{color:var(--sc);border-color:var(--sc)}.unknown{color:var(--mut)}
ul{list-style:none;padding:0;margin:8px 0 0}li{padding:8px 0;border-top:1px solid var(--line)}
li .w{float:right;color:var(--mut);font-family:ui-monospace,monospace}li .v{color:var(--mut);font-family:ui-monospace,monospace;font-size:12px}
li.ai b{color:var(--ai)}li.human b{color:var(--hu)}li.script b{color:var(--sc)}
.ctrl{display:flex;gap:8px;align-items:center;margin-bottom:10px}
button,select{background:#241a52;color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:5px 12px;cursor:pointer}
#log{max-height:300px;overflow:auto;font-family:ui-monospace,monospace;font-size:12.5px}
.row{padding:3px 6px;border-radius:4px;white-space:pre-wrap;word-break:break-all}.row.bait{border-left:3px solid var(--hit)}
.row .g{color:var(--mut)}.row.cur{background:#241a52}
svg text{fill:var(--fg);font-size:11px}.node rect{fill:#241a52;stroke:var(--line)}.node.hit rect{fill:#5b1a1a;stroke:var(--hit);stroke-width:2}
.edge{stroke:var(--line);stroke-width:1.5}.note{color:var(--mut);font-size:12px}
</style></head><body><main>
<h1>Anipot session replay</h1>
<div class="card"><span class="badge %%VCLASS%%">%%BADGE%%</span>
<p>%%SUMMARY%%</p><p class="note">%%NOTE%%</p><ul>%%SIGNALS%%</ul></div>
<div class="card"><div class="ctrl"><button id="play">Play</button><button id="reset">Restart</button>
<label>Speed <select id="speed"><option value="1">1x</option><option value="4" selected>4x</option>
<option value="16">16x</option><option value="64">64x</option></select></label><span id="clock" class="note"></span></div>
<div id="log"></div></div>
<div class="card"><b>Attack path</b><div id="paths"></div></div>
<script type="application/json" id="data">%%DATA%%</script>
<script>
(function(){
var D=JSON.parse(document.getElementById('data').textContent),E=D.events,i=0,timer=null,hit={};
var log=document.getElementById('log'),playB=document.getElementById('play'),clock=document.getElementById('clock');
function txt(el,t){el.textContent=t;return el}
function step(){
  if(i>=E.length){stop();return}
  var e=E[i],r=document.createElement('div');r.className='row'+(e.bait?' bait':'');
  var g=document.createElement('span');g.className='g';g.textContent='+'+e.gap.toFixed(1)+'s  ';
  r.appendChild(g);r.appendChild(document.createTextNode(e.action+(e.target?'  -> '+e.target:'')+(e.bait?'  [bait]':'')));
  Array.prototype.forEach.call(log.querySelectorAll('.cur'),function(x){x.classList.remove('cur')});
  r.classList.add('cur');log.appendChild(r);log.scrollTop=log.scrollHeight;
  if(e.node){hit[e.node]=1;draw()}
  clock.textContent='event '+(i+1)+'/'+E.length+', t='+e.t.toFixed(1)+'s';
  i++;
  if(i<E.length){var sp=+document.getElementById('speed').value;
    timer=setTimeout(step,Math.min(2500,Math.max(120,E[i].gap*1000/sp)))}else stop();
}
function stop(){clearTimeout(timer);timer=null;playB.textContent='Play'}
playB.onclick=function(){if(timer){stop();return}
  if(i>=E.length)reset();playB.textContent='Pause';step()};
function reset(){stop();i=0;hit={};log.textContent='';clock.textContent='';draw()}
document.getElementById('reset').onclick=reset;
var NS='http://www.w3.org/2000/svg';
function draw(){
  var box=document.getElementById('paths');box.textContent='';
  if(!D.paths.length){txt(document.createElement('p'),'No attack paths supplied.');box.appendChild(txt(document.createElement('p'),'No attack paths supplied.'));return}
  D.paths.forEach(function(p){
    var n=p.nodes.length,W=Math.max(300,n*170),s=document.createElementNS(NS,'svg');
    s.setAttribute('viewBox','0 0 '+W+' 80');s.setAttribute('width','100%');
    p.nodes.forEach(function(id,k){
      var x=k*170+10;
      if(k>0){var l=document.createElementNS(NS,'line');l.setAttribute('x1',x-20);l.setAttribute('x2',x);
        l.setAttribute('y1',40);l.setAttribute('y2',40);l.setAttribute('class','edge');s.appendChild(l)}
      var g=document.createElementNS(NS,'g');g.setAttribute('class','node'+(hit[id]?' hit':''));
      var r=document.createElementNS(NS,'rect');r.setAttribute('x',x);r.setAttribute('y',20);
      r.setAttribute('width',140);r.setAttribute('height',40);r.setAttribute('rx',6);g.appendChild(r);
      var t=document.createElementNS(NS,'text');t.setAttribute('x',x+70);t.setAttribute('y',44);
      t.setAttribute('text-anchor','middle');t.textContent=id.length>22?id.slice(0,21)+'\\u2026':id;g.appendChild(t);
      s.appendChild(g)});
    box.appendChild(s);
    var w=document.createElement('div');w.className='note';w.textContent=p.why||'';box.appendChild(w)});
}
draw();
})();
</script></main></body></html>
"""
