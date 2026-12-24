"""Shared look for every Anipot page: palette, frame, top bar with tabs. Pure strings; no external requests."""
import html

BASE_CSS = r"""
:root{--ink:#0b0818;--panel:#120d28;--card:#1a1340;--card2:#211d21;--line:#2f2766;--acc:#7b4cff;--acc2:#6c3df0;--tx:#f1eefc;--sub:#cfc9ea;--mut:#8f88b5;
--crit:#d6336c;--high:#e8892b;--med:#e6c229;--low:#5aa9e6;--ok:#4cc38a}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;color:var(--tx);font:14px/1.5 "Avenir Next",-apple-system,Segoe UI,Roboto,sans-serif;padding:28px 18px;
 background:radial-gradient(1200px 700px at 8% 0,#6a2cf0 0,transparent 60%),radial-gradient(900px 700px at 100% 100%,#3a1a8f 0,transparent 55%),#1a0b4a}
.frame{max-width:1280px;margin:auto;background:var(--ink);border-radius:32px;padding:14px;box-shadow:0 30px 80px #0008}
.bar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;background:#15112b;border-radius:24px;padding:8px}
.logo{width:40px;height:40px;border-radius:13px;background:#0b0818;display:grid;place-items:center;font-weight:800;flex:none}
.tabs{display:flex;gap:4px;flex-wrap:wrap}
.tab{padding:9px 16px;border-radius:14px;color:var(--mut);text-decoration:none;font-size:14px;white-space:nowrap}
.tab:hover{color:#fff}.tab.on{background:var(--acc2);color:#fff}
.search{flex:1 1 200px;min-width:0;background:#1d1838;border-radius:14px;border:0;color:var(--tx);padding:11px 16px;font:inherit;outline:none}
.search::placeholder{color:var(--mut)}.search:focus{box-shadow:0 0 0 2px var(--acc)}
.pill{display:flex;gap:9px;align-items:center;background:#1d1838;border-radius:16px;padding:5px 14px 5px 5px;white-space:nowrap;min-width:0;max-width:260px}
.pill span{overflow:hidden;text-overflow:ellipsis}.av{width:34px;height:34px;border-radius:11px;background:var(--acc2);display:grid;place-items:center;font-weight:700;font-size:13px;flex:none}
h2{font-size:18px;font-weight:600;margin:0 0 14px;letter-spacing:.01em}h2 small{color:var(--mut);font-size:13px;font-weight:400;margin-left:8px}
.sec{color:var(--mut);font-size:12px;letter-spacing:.08em;text-transform:uppercase;margin:22px 0 12px}
.empty{color:var(--mut);padding:8px 0}
.chip{display:inline-block;font-size:12px;line-height:1;padding:5px 10px;border-radius:99px;background:#2a2160;color:var(--sub);margin:0 6px 6px 0;white-space:nowrap}
.dot{width:12px;height:12px;border-radius:50%;flex:none;display:inline-block}
@media(max-width:720px){body{padding:10px 8px}.frame{border-radius:24px;padding:10px}.pill{display:none}.search{order:5;flex-basis:100%}}
"""


def topbar(active: str, nav: dict, title: str, placeholder: str) -> str:
    """nav keys: dashboard, assets, investigation (hrefs), optional demo (href for a '<- Demo' tab)."""
    tabs = []
    if nav.get("demo"):
        tabs.append('<a class="tab" href="%s">&larr; Demo</a>' % html.escape(nav["demo"], quote=True))
    for key, label in (("dashboard", "Dashboard"), ("assets", "Assets"), ("investigation", "Investigation")):
        if nav.get(key):
            tabs.append('<a class="tab%s" href="%s">%s</a>' % (" on" if key == active else "",
                                                               html.escape(nav[key], quote=True), label))
    return ('<div class="bar"><div class="logo">A</div><div class="tabs">%s</div>'
            '<input id="q" class="search" placeholder="%s" autocomplete="off">'
            '<div class="pill"><div class="av">AP</div><span>%s</span></div></div>'
            % ("".join(tabs), html.escape(placeholder, quote=True), html.escape(title or "scan")))
