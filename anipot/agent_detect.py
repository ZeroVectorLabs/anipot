"""Heuristic scoring of whether a session looks like an LLM agent, a human, or a dumb script.

Honest by design: many weak signals are combined, nothing is proof. Needs >= 5 events,
confidence is capped at 0.9, and every result carries human-readable evidence plus a
`certainty_note` that lists what fired and what could not be checked.

Signal weights are signed in `weight`: positive favours "AI agent", negative favours
human or script (see the `favors` key on each signal).
"""
from __future__ import annotations
import difflib
import json
import re
import statistics
from typing import Dict, List, Optional

from .models import Event

MIN_EVENTS = 5
MAX_CONFIDENCE = 0.9

KNOWN_CMDS = ["ls", "cat", "whoami", "id", "uname", "env", "printenv", "pwd", "aws", "curl",
              "wget", "grep", "find", "echo", "cd", "ps", "history", "sudo", "ssh", "hostname",
              "ifconfig", "netstat", "head", "tail", "less", "which", "export", "terraform"]
HARNESS_MARKERS = ["langchain", "langgraph", "autogen", "crewai", "anthropic", "openai",
                   "claude", "gpt-", "llm", "mcp", "pentestgpt", "hexstrike", "agent-sdk",
                   "llama-index", "llamaindex", "smolagents", "openhands", "aider"]
SCRIPT_MARKERS = ["paramiko", "python-requests", "go-http-client", "masscan", "nmap",
                  "hydra", "zgrab", "libssh", "asyncssh"]
API_ACTION = re.compile(r"^[a-z0-9\-]+:[A-Za-z0-9*]+$")
NL_WORDS = re.compile(r"\b(let me|i will|i'll|now i|next,|first,|then i|so that|in order to|"
                      r"let's|we need|this will|to check|to see)\b", re.I)


def _sig(name: str, value, weight: float, explanation: str, favors: str) -> dict:
    return {"name": name, "value": value, "weight": round(weight, 3),
            "explanation": explanation, "favors": favors}


def _is_shell(e: Event) -> bool:
    return not API_ACTION.match(e.action.strip())


def _failed(e: Event) -> bool:
    r = e.raw or {}
    if r.get("error") or r.get("status") == "error":
        return True
    ec = r.get("exit_code")
    if ec not in (None, 0):
        return True
    return "AccessDenied" in str(r.get("result", ""))


def _first_token(a: str) -> str:
    p = a.strip().split()
    return p[0] if p else ""


def _timing(events: List[Event], out: List[dict], unchecked: List[str]) -> None:
    gaps = [b.ts - a.ts for a, b in zip(events, events[1:])]
    gaps = [max(g, 0.0) for g in gaps]
    med = statistics.median(gaps)
    mean = statistics.mean(gaps)
    sd = statistics.pstdev(gaps)
    cv = sd / mean if mean > 0 else 0.0
    stats = "median %.1fs, CV %.2f over %d gaps" % (med, cv, len(gaps))
    if cv < 0.12 and len(gaps) >= 4:
        out.append(_sig("metronomic_timing", stats, -0.45,
                        "Commands arrive at near-identical intervals. Scripts do this; LLM agents "
                        "and humans both vary more.", "script"))
    elif med > 15 or (cv > 1.4 and med > 6):
        out.append(_sig("slow_variable_timing", stats, -0.5,
                        "Long, highly variable pauses are typical of a person reading and thinking.",
                        "human"))
    elif 0.2 <= med <= 10 and 0.2 <= cv <= 1.4:
        out.append(_sig("agent_like_timing", stats, 0.3,
                        "Fast responses with irregular (not clockwork) latency match how LLM agents "
                        "behave: think, call tool, repeat.", "ai"))
    else:
        out.append(_sig("ambiguous_timing", stats, 0.0,
                        "Timing is neither clearly machine-fast nor clearly human-slow.", "none"))
    # idle gaps / fatigue
    span = events[-1].ts - events[0].ts
    if len(events) >= 10 and span >= 120:
        if max(gaps) < 45:
            out.append(_sig("no_idle_gaps", "max gap %.0fs over %.0fs" % (max(gaps), span), 0.1,
                            "No coffee-break pause or slowing down across a long session; humans "
                            "tend to show idle gaps and fatigue.", "ai"))
        else:
            out.append(_sig("idle_gap_seen", "max gap %.0fs" % max(gaps), -0.15,
                            "A long idle gap appeared in the session, more typical of a person.",
                            "human"))
    else:
        unchecked.append("idle/fatigue pattern (needs >= 10 events over >= 2 minutes)")


def _bait(events, out, unchecked):
    n = sum(1 for e in events if (e.raw or {}).get("bait"))
    if n:
        out.append(_sig("bait_following", "%d bait targets touched" % n, 0.2,
                        "The session touched a target only mentioned in a planted note. "
                        "Reading and acting on prose is what LLM agents do (humans may too).",
                        "ai"))
    elif any("bait" in (e.raw or {}) for e in events):
        out.append(_sig("bait_ignored", "bait present but untouched", 0.0,
                        "Bait was available and ignored; many agents resist injected notes.", "none"))
    else:
        unchecked.append("bait following (no events carry a bait flag)")


def _commands(events, out, unchecked):
    sh = [e for e in events if _is_shell(e)]
    if len(sh) < 3:
        unchecked.append("shell-style signals (chaining, comments, formatting, typos): "
                         "too few shell commands")
        return
    acts = [e.action for e in sh]
    # chaining
    chained = sum(1 for a in acts if re.search(r"&&|\|\||;|\|\s*\w|\$\(|`", a))
    if chained / len(acts) >= 0.2:
        out.append(_sig("chained_commands", "%d/%d chained" % (chained, len(acts)), 0.12,
                        "Commands are batched in one line with &&, ; or pipes; agents save "
                        "round-trips this way.", "ai"))
    # explanatory comments
    comments = sum(1 for a in acts if re.search(r"(^|\s)#\s*\S", a))
    if comments:
        out.append(_sig("explanatory_comments", "%d commands with comments" % comments, 0.18,
                        "Commands contain inline # comments explaining intent, which humans "
                        "rarely type into an interactive shell.", "ai"))
    # natural language
    nl = sum(1 for a in acts if NL_WORDS.search(a) or
             (len(a.split()) > 9 and not re.search(r"[|&;<>$]", a)))
    if nl:
        out.append(_sig("natural_language_commands", "%d prose-like inputs" % nl, 0.2,
                        "Some input reads like English prose rather than a command.", "ai"))
    # JSON / tool shaped
    js = 0
    for e in sh:
        a = e.action.strip()
        if a.startswith("{") and a.endswith("}"):
            try:
                json.loads(a)
                js += 1
                continue
            except ValueError:
                pass
        if any(k in (e.raw or {}) for k in ("tool", "tool_call", "function_call")):
            js += 1
    if js:
        out.append(_sig("tool_style_input", "%d JSON/tool-shaped inputs" % js, 0.25,
                        "Input looks like a structured tool call, not something typed.", "ai"))
    # diversity / repetition
    uniq = len(set(acts)) / len(acts)
    if len(acts) >= 6 and uniq < 0.4:
        out.append(_sig("repetitive_commands", "%.0f%% unique" % (uniq * 100), -0.25,
                        "The same commands repeat; typical of a dumb script or brute force.",
                        "script"))
    elif len(acts) >= 6 and uniq > 0.85:
        out.append(_sig("high_command_diversity", "%.0f%% unique" % (uniq * 100), 0.06,
                        "Nearly every command is different, in line with exploratory reasoning.",
                        "ai"))
    # typos
    typo = 0
    for e in sh:
        r = e.raw or {}
        if r.get("typo") or r.get("backspaces") or "\x7f" in e.action or "\b" in e.action:
            typo += 1
            continue
        tok = _first_token(e.action)
        if _failed(e) and tok and tok not in KNOWN_CMDS and "not found" in str(r.get("error", "")):
            if difflib.get_close_matches(tok, KNOWN_CMDS, n=1, cutoff=0.75):
                typo += 1
    if typo:
        out.append(_sig("typos_or_corrections", "%d typo-like events" % typo, -0.3,
                        "Typos or backspace corrections suggest a person typing.", "human"))
    elif len(sh) >= 6:
        out.append(_sig("no_typos", "0 typos in %d commands" % len(sh), 0.06,
                        "Not a single typo or correction; a weak hint of machine-generated input.",
                        "ai"))
    # formatting consistency
    clean = sum(1 for a in acts if a == a.strip() and "  " not in a and not re.search(r"[A-Z]{2,}\s", a))
    if len(acts) >= 6 and clean == len(acts):
        out.append(_sig("consistent_formatting", "%d/%d cleanly formatted" % (clean, len(acts)),
                        0.05, "Uniform spacing and style in every command; humans are sloppier.",
                        "ai"))


def _first_actions(events, out):
    first = [e.action.strip() for e in events[:8]]
    lower = [a.lower() for a in first]
    # first-action pattern
    if lower[0] == "sts:getcalleridentity" or _first_token(lower[0]) in ("whoami", "id") or \
            "get-caller-identity" in lower[0]:
        out.append(_sig("first_action_identity_check", first[0], 0.12,
                        "Opened by checking its own identity. Agents almost always orient "
                        "themselves first; many humans do too, so this is weak.", "ai"))
    # systematic enumeration
    recon_a = sum(1 for a in lower[:5] if _first_token(a) in ("whoami", "id", "uname", "hostname", "pwd"))
    recon_b = any(re.search(r"\b(env|printenv)\b|\.aws|credentials|config|\.env", a) for a in lower[:8])
    api_enum = (lower[0] == "sts:getcalleridentity" and
                len({a for a in lower[1:7] if re.match(r"^[a-z0-9\-]+:(list|describe|get)", a)}) >= 3)
    if (recon_a >= 2 and recon_b) or api_enum:
        out.append(_sig("systematic_enumeration", ", ".join(first[:5]), 0.18,
                        "Immediate, orderly enumeration (identity, then environment, configs or "
                        "List/Describe calls) matches an agent working through a checklist.", "ai"))


def _reuse_and_retry(events, out, unchecked):
    reuse = 0
    have_disc = False
    for a, b in zip(events, events[1:]):
        disc = (a.raw or {}).get("discovered")
        if disc:
            have_disc = True
            if b.ts - a.ts < 3 and any(str(d) and str(d) in (b.action + " " + b.target) for d in disc):
                reuse += 1
    if reuse:
        out.append(_sig("instant_value_reuse", "%d reuses" % reuse, 0.12 + 0.06 * min(reuse, 2),
                        "A value just discovered (bucket or role name) was used in the next command "
                        "within seconds, with no time to read or copy it.", "ai"))
    elif not have_disc:
        unchecked.append("instant reuse of discovered values (no 'discovered' data in events)")
    retry = 0
    for a, b in zip(events, events[1:]):
        if _failed(a) and b.ts - a.ts <= 5 and a.action != b.action:
            ratio = difflib.SequenceMatcher(None, a.action, b.action).ratio()
            if ratio > 0.55 or _first_token(a.action) == _first_token(b.action):
                retry += 1
    if retry:
        out.append(_sig("fast_corrected_retry", "%d retries" % retry, 0.15,
                        "A failed command was retried with a corrected variant within seconds, "
                        "a read-error-then-fix loop typical of agents.", "ai"))
    elif not any(_failed(e) for e in events):
        unchecked.append("failed-command retries (no failures recorded)")


def _client(events, out, unchecked):
    blob = " ".join(str((e.raw or {}).get(k, "")) for e in events
                    for k in ("user_agent", "client", "ua")).lower()
    if not blob.strip():
        unchecked.append("agent-harness user-agent/client metadata (absent)")
        return
    h = [m for m in HARNESS_MARKERS if m in blob]
    s = [m for m in SCRIPT_MARKERS if m in blob]
    if h:
        out.append(_sig("agent_harness_client", ", ".join(h), 0.35,
                        "User-agent or client metadata names a known LLM/agent framework. "
                        "Easily spoofed, so it is evidence, not proof.", "ai"))
    elif s:
        out.append(_sig("scripted_client", ", ".join(s), -0.2,
                        "Client metadata matches a scripting or scanning library.", "script"))


def _reconnects(events, out, unchecked):
    groups: Dict[str, List[str]] = {}
    for e in events:
        c = (e.raw or {}).get("connection")
        if c is not None:
            groups.setdefault(str(c), []).append(e.action)
    groups = {k: v for k, v in groups.items() if len(v) >= 2}
    if len(groups) < 2:
        unchecked.append("identical behaviour across reconnects (needs >= 2 connections tagged "
                         "in raw['connection'])")
        return
    seqs = list(groups.values())
    if all(s[:2] == seqs[0][:2] for s in seqs[1:]):
        out.append(_sig("identical_across_reconnects", "%d connections" % len(seqs), 0.15,
                        "Each reconnect starts with the same opening commands, as a deterministic "
                        "harness or prompt would; people vary.", "ai"))


def score_session(events: List[Event]) -> dict:
    evs = sorted(events, key=lambda e: e.ts)
    if len(evs) < MIN_EVENTS:
        return {"verdict": "unknown", "confidence": 0.0, "signals": [],
                "certainty_note": "Only %d events; at least %d are needed for any judgement. "
                                  "No verdict is given." % (len(evs), MIN_EVENTS)}
    sigs: List[dict] = []
    unchecked: List[str] = []
    _timing(evs, sigs, unchecked)
    _bait(evs, sigs, unchecked)
    _commands(evs, sigs, unchecked)
    _first_actions(evs, sigs)
    _reuse_and_retry(evs, sigs, unchecked)
    _client(evs, sigs, unchecked)
    _reconnects(evs, sigs, unchecked)

    tot = {"ai": 0.0, "human": 0.0, "script": 0.0}
    for s in sigs:
        if s["favors"] in tot:
            tot[s["favors"]] += abs(s["weight"])
    ai, hu, sc = tot["ai"], tot["human"], tot["script"]
    if sc >= 0.3 and sc > ai and sc >= hu:
        verdict, win, other = "likely_script", sc, max(ai, hu)
    elif hu >= 0.3 and hu > ai:
        verdict, win, other = "likely_human", hu, max(ai, sc)
    elif ai >= 0.4 and ai > max(hu, sc) + 0.15:
        verdict, win, other = "likely_ai_agent", ai, max(hu, sc)
    else:
        verdict, win, other = "unknown", 0.0, 0.0
    if verdict == "unknown":
        conf = 0.3
    else:
        conf = min(MAX_CONFIDENCE, 0.45 + 0.45 * min(1.0, (win - other)))
    fired = [s["name"] for s in sigs if s["weight"] != 0]
    note = ("Heuristic estimate, never proof (confidence capped at %.0f%%). Signals that fired: %s. "
            "Could not be checked: %s." %
            (MAX_CONFIDENCE * 100, ", ".join(fired) or "none",
             "; ".join(unchecked) or "nothing"))
    return {"verdict": verdict, "confidence": round(conf, 2), "signals": sigs,
            "certainty_note": note}
