"""Terraform expansion layer: turns raw .tf files into a flat list of concrete resources.

Handles what real repos use that a flat parse misses:
  * variables (defaults, terraform.tfvars, *.auto.tfvars, *.tfvars.json, module inputs)
  * locals (lazy, cycle-safe)
  * count and for_each (resources become  type.name[0]  /  type.name["key"])
  * local modules (source "./..."), nested, with count/for_each, inputs and outputs
  * a small expression evaluator: var/local/count/each/module traversals, conditionals,
    == != + - *, and toset/tolist/keys/values/length/lower/upper/tostring/coalesce/lookup/merge/concat

Anything it cannot evaluate (data sources, remote modules, unknown functions, resource
attributes) is LEFT AS TEXT, never guessed. Remote modules are skipped and reported in warnings.
Never raises on bad input. Read-only: never runs terraform or touches the network.
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import hcl2

MAX_DEPTH = 5
UNRES = object()          # sentinel: expression could not be evaluated
META = ("count", "for_each", "depends_on", "providers", "source", "version")
_BARE_REF = re.compile(r"(?<![\w.\-])(aws_[a-z0-9_]+\.)")


# ------------------------------------------------------------------ small helpers
def unq(s: Any) -> Any:
    """Strip hcl2's wrapping quotes from a string."""
    if isinstance(s, str):
        t = s.strip()
        if len(t) >= 2 and t[0] == '"' and t[-1] == '"':
            return t[1:-1]
        return t
    return s


def _as_list(v: Any) -> list:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def _scalar(v: Any) -> Any:
    while isinstance(v, list) and len(v) == 1:
        v = v[0]
    return v


def _split_top(text: str, seps: str) -> List[str]:
    """Split on any char in `seps` that is not inside quotes/brackets."""
    out, depth, cur, q = [], 0, [], False
    i = 0
    while i < len(text):
        c = text[i]
        if q:
            cur.append(c)
            if c == "\\" and i + 1 < len(text):
                i += 1
                cur.append(text[i])
            elif c == '"':
                q = False
        elif c == '"':
            q = True
            cur.append(c)
        elif c in "([{":
            depth += 1
            cur.append(c)
        elif c in ")]}":
            depth -= 1
            cur.append(c)
        elif c in seps and depth == 0:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    out.append("".join(cur))
    return out


def _find_top(text: str, token: str) -> int:
    """Index of the first top-level occurrence of `token` (outside quotes/brackets), or -1."""
    depth, q, i = 0, False, 0
    while i < len(text):
        c = text[i]
        if q:
            if c == "\\":
                i += 1
            elif c == '"':
                q = False
        elif c == '"':
            q = True
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif depth == 0 and text.startswith(token, i):
            return i
        i += 1
    return -1


def split_interp(text: str) -> List[Tuple[str, str]]:
    """Split 'a-${x}-b' into [('lit','a-'),('expr','x'),('lit','-b')] with balanced braces."""
    out: List[Tuple[str, str]] = []
    i, lit = 0, []
    while i < len(text):
        if text.startswith("${", i):
            depth, j, q = 1, i + 2, False
            while j < len(text) and depth:
                c = text[j]
                if q:
                    if c == "\\":
                        j += 1
                    elif c == '"':
                        q = False
                elif c == '"':
                    q = True
                elif c == "{":
                    depth += 1
                elif c == "}":
                    depth -= 1
                j += 1
            if depth:                       # unbalanced: treat rest as literal
                lit.append(text[i:])
                break
            if lit:
                out.append(("lit", "".join(lit)))
                lit = []
            out.append(("expr", text[i + 2:j - 1]))
            i = j
        else:
            lit.append(text[i])
            i += 1
    if lit:
        out.append(("lit", "".join(lit)))
    return out


def _tostr(v: Any) -> str:
    if v is True:
        return "true"
    if v is False:
        return "false"
    if v is None:
        return ""
    return str(v)


# ------------------------------------------------------------------ context + evaluator
@dataclass
class Ctx:
    variables: Dict[str, Any] = field(default_factory=dict)
    local_exprs: Dict[str, Any] = field(default_factory=dict)   # raw hcl2 values
    local_vals: Dict[str, Any] = field(default_factory=dict)    # memo
    local_busy: set = field(default_factory=set)
    count_index: Optional[int] = None
    each_key: Any = None
    each_value: Any = None
    has_each: bool = False
    modules: Dict[str, Dict[Any, Dict[str, Any]]] = field(default_factory=dict)  # name -> key -> outputs

    def child(self, **kw) -> "Ctx":
        c = Ctx(self.variables, self.local_exprs, self.local_vals, self.local_busy,
                self.count_index, self.each_key, self.each_value, self.has_each, self.modules)
        for k, v in kw.items():
            setattr(c, k, v)
        return c

    def get_local(self, name: str) -> Any:
        if name in self.local_vals:
            return self.local_vals[name]
        if name not in self.local_exprs or name in self.local_busy:
            return UNRES
        self.local_busy.add(name)
        try:
            # locals never see count/each
            val = ev(self.local_exprs[name], Ctx(self.variables, self.local_exprs, self.local_vals,
                                                 self.local_busy, modules=self.modules))
        finally:
            self.local_busy.discard(name)
        self.local_vals[name] = val
        return val


def ev(v: Any, ctx: Ctx) -> Any:
    """Evaluate a raw hcl2 value tree. Unresolvable pieces stay as text."""
    if isinstance(v, str):
        return ev_str(v, ctx)
    if isinstance(v, list):
        return [ev(x, ctx) for x in v]
    if isinstance(v, dict):
        return {unq(k): ev(x, ctx) for k, x in v.items() if k != "__is_block__"}
    return v


def _subst_text(text: str, ctx: Ctx) -> str:
    """Best-effort textual substitution inside an expression we could not evaluate."""
    def repl_wrapped(m):
        val = _lookup_root(m.group(1), m.group(2), ctx)
        return _tostr(val) if isinstance(val, (str, int, float, bool)) else m.group(0)

    def repl_bare(m):
        val = _lookup_root(m.group(1), m.group(2), ctx)
        return json.dumps(val) if isinstance(val, (str, int, float, bool)) else m.group(0)

    text = re.sub(r"\$\{\s*(var|local)\.([A-Za-z_][\w\-]*)\s*\}", repl_wrapped, text)
    text = re.sub(r"(?<![\w.])(var|local)\.([A-Za-z_][\w\-]*)(?![\w(])", repl_bare, text)
    if ctx.count_index is not None:
        text = re.sub(r"(?<![\w.])count\.index\b", str(ctx.count_index), text)
    if ctx.has_each:
        text = re.sub(r"(?<![\w.])each\.key\b", json.dumps(_tostr(ctx.each_key)), text)
        if isinstance(ctx.each_value, (str, int, float, bool)):
            text = re.sub(r"(?<![\w.])each\.value\b", json.dumps(ctx.each_value), text)
    return text


def ev_str(s: str, ctx: Ctx) -> Any:
    t = s.strip()
    quoted = len(t) >= 2 and t[0] == '"' and t[-1] == '"'
    inner = t[1:-1] if quoted else t
    segs = split_interp(inner)
    if not segs:
        return inner
    if len(segs) == 1 and segs[0][0] == "expr":
        val = eval_expr(segs[0][1], ctx)
        if val is UNRES:
            return "${" + _subst_text(segs[0][1], ctx) + "}"
        return val
    if all(k == "lit" for k, _ in segs):
        return inner
    parts = []
    for kind, txt in segs:
        if kind == "lit":
            parts.append(txt)
        else:
            val = eval_expr(txt, ctx)
            if val is UNRES:
                parts.append("${" + _subst_text(txt, ctx) + "}")
            elif isinstance(val, (list, dict)):
                parts.append(json.dumps(val))
            else:
                parts.append(_tostr(val))
    return "".join(parts)


def _lookup_root(root: str, name: str, ctx: Ctx) -> Any:
    if root == "var":
        return ctx.variables.get(name, UNRES)
    if root == "local":
        return ctx.get_local(name)
    return UNRES


_TRAV = re.compile(r"^(var|local|count|each|module)((?:\.[A-Za-z_][\w\-]*|\[[^\[\]]+\])*)$")
_STEP = re.compile(r"\.([A-Za-z_][\w\-]*)|\[([^\[\]]+)\]")
_NUM = re.compile(r"^-?\d+(\.\d+)?$")


def _step(cur: Any, step: Any) -> Any:
    if isinstance(cur, dict):
        return cur.get(str(step), UNRES)
    if isinstance(cur, list):
        try:
            return cur[int(step)]
        except (ValueError, IndexError):
            return UNRES
    return UNRES


def eval_expr(expr: str, ctx: Ctx) -> Any:
    try:
        return _eval(expr.strip(), ctx)
    except Exception:
        return UNRES


def _eval(e: str, ctx: Ctx) -> Any:
    if not e:
        return UNRES
    # conditional  a ? b : c
    qi = _find_top(e, "?")
    if qi > 0:
        rest = e[qi + 1:]
        ci = _find_top(rest, ":")
        if ci >= 0:
            cond = _eval(e[:qi].strip(), ctx)
            if cond is UNRES:
                return UNRES
            return _eval((rest[:ci] if cond else rest[ci + 1:]).strip(), ctx)
    # comparison
    for op in ("==", "!="):
        i = _find_top(e, op)
        if i > 0:
            a, b = _eval(e[:i].strip(), ctx), _eval(e[i + 2:].strip(), ctx)
            if a is UNRES or b is UNRES:
                return UNRES
            return (a == b) if op == "==" else (a != b)
    if e.startswith("!") and not e.startswith("!="):
        v = _eval(e[1:].strip(), ctx)
        return UNRES if v is UNRES else (not v)
    # arithmetic (spaced operators only, so names with '-' are safe)
    for op in (" + ", " - "):
        i = _find_top(e, op)
        if i > 0:
            a, b = _eval(e[:i].strip(), ctx), _eval(e[i + 3:].strip(), ctx)
            if isinstance(a, (int, float)) and isinstance(b, (int, float)):
                return a + b if op == " + " else a - b
            return UNRES
    i = _find_top(e, " * ")
    if i > 0:
        a, b = _eval(e[:i].strip(), ctx), _eval(e[i + 3:].strip(), ctx)
        return a * b if isinstance(a, (int, float)) and isinstance(b, (int, float)) else UNRES
    # literals
    if e in ("true", "false"):
        return e == "true"
    if e == "null":
        return None
    if _NUM.match(e):
        return float(e) if "." in e else int(e)
    if len(e) >= 2 and e[0] == '"' and e[-1] == '"':
        return ev_str(e, ctx)
    if e.startswith("(") and e.endswith(")"):
        return _eval(e[1:-1].strip(), ctx)
    if e.startswith("["):
        if not e.endswith("]"):
            return UNRES
        items = [x.strip() for x in _split_top(e[1:-1], ",") if x.strip()]
        out = [_eval(x, ctx) for x in items]
        return UNRES if any(o is UNRES for o in out) else out
    if e.startswith("{"):
        if not e.endswith("}"):
            return UNRES
        out = {}
        for item in _split_top(e[1:-1], ",\n"):
            item = item.strip()
            if not item:
                continue
            j = _find_top(item, "=")
            j = j if j > 0 else _find_top(item, ":")
            if j <= 0:
                return UNRES
            k = _eval(item[:j].strip(), ctx)
            if k is UNRES:
                k = unq(item[:j].strip())
            val = _eval(item[j + 1:].strip(), ctx)
            if val is UNRES:
                return UNRES
            out[str(k)] = val
        return out
    # function call
    m = re.match(r"^([a-z0-9_]+)\((.*)\)$", e, re.S)
    if m:
        return _call(m.group(1), [a.strip() for a in _split_top(m.group(2), ",") if a.strip()], ctx)
    # traversals
    m = _TRAV.match(e)
    if m:
        return _traverse(m.group(1), m.group(2), ctx)
    return UNRES


def _call(name: str, raw_args: List[str], ctx: Ctx) -> Any:
    args = [_eval(a, ctx) for a in raw_args]
    if any(a is UNRES for a in args):
        return UNRES
    if name in ("toset", "tolist") and len(args) == 1:
        if isinstance(args[0], dict):
            return list(args[0].values())
        return list(dict.fromkeys(args[0])) if name == "toset" and all(
            isinstance(x, (str, int, float, bool)) for x in args[0]) else list(args[0])
    if name == "keys" and isinstance(args[0], dict):
        return sorted(args[0].keys())
    if name == "values" and isinstance(args[0], dict):
        return [args[0][k] for k in sorted(args[0].keys())]
    if name == "length":
        return len(args[0]) if isinstance(args[0], (list, dict, str)) else UNRES
    if name == "lower" and isinstance(args[0], str):
        return args[0].lower()
    if name == "upper" and isinstance(args[0], str):
        return args[0].upper()
    if name == "tostring":
        return _tostr(args[0])
    if name == "tonumber":
        return float(args[0]) if "." in str(args[0]) else int(args[0])
    if name == "coalesce":
        for a in args:
            if a not in (None, ""):
                return a
        return UNRES
    if name == "lookup" and isinstance(args[0], dict) and len(args) >= 2:
        return args[0].get(str(args[1]), args[2] if len(args) > 2 else UNRES)
    if name == "merge" and all(isinstance(a, dict) for a in args):
        out: Dict[str, Any] = {}
        for a in args:
            out.update(a)
        return out
    if name == "concat" and all(isinstance(a, list) for a in args):
        return [x for a in args for x in a]
    return UNRES


def _traverse(root: str, path: str, ctx: Ctx) -> Any:
    steps = [(m.group(1) if m.group(1) is not None else _eval(m.group(2).strip(), ctx))
             for m in _STEP.finditer(path)]
    if any(s is UNRES for s in steps):
        return UNRES
    if root == "count":
        return ctx.count_index if steps == ["index"] and ctx.count_index is not None else UNRES
    if root == "each":
        if not ctx.has_each or not steps:
            return UNRES
        cur = ctx.each_key if steps[0] == "key" else ctx.each_value if steps[0] == "value" else UNRES
        for s in steps[1:]:
            if cur is UNRES:
                break
            cur = _step(cur, s)
        return cur
    if root == "module":
        if not steps:
            return UNRES
        inst = ctx.modules.get(str(steps[0]))
        if inst is None:
            return UNRES
        rest = steps[1:]
        if None in inst:                       # single instance
            outs = inst[None]
        elif rest and rest[0] in inst:         # module[key].out
            outs, rest = inst[rest[0]], rest[1:]
        else:
            return UNRES
        if not rest:
            return UNRES
        cur = outs.get(str(rest[0]), UNRES)
        for s in rest[1:]:
            if cur is UNRES:
                break
            cur = _step(cur, s)
        return cur
    if not steps:
        return UNRES
    first = str(steps[0])
    cur = ctx.variables.get(first, UNRES) if root == "var" else ctx.get_local(first)
    for s in steps[1:]:
        if cur is UNRES:
            return UNRES
        cur = _step(cur, s)
    return cur


# ------------------------------------------------------------------ loading
@dataclass
class Resource:
    rtype: str
    rname: str
    key: Any                  # None, int (count) or str (for_each)
    attrs: Dict[str, Any]
    source_file: str
    prefix: str = ""          # "module.app." for resources inside module "app"

    @property
    def id(self) -> str:
        return "%s%s.%s%s" % (self.prefix, self.rtype, self.rname, _key_suffix(self.key))


def _key_suffix(key: Any) -> str:
    if key is None:
        return ""
    return "[%d]" % key if isinstance(key, int) else '["%s"]' % key


@dataclass
class Loaded:
    variables: Dict[str, Any] = field(default_factory=dict)       # name -> raw default (or UNRES)
    locals: Dict[str, Any] = field(default_factory=dict)
    resources: List[Tuple[str, str, dict, str]] = field(default_factory=list)  # rtype,rname,body,file
    modules: List[Tuple[str, dict, str]] = field(default_factory=list)         # name, body, file
    outputs: Dict[str, Any] = field(default_factory=dict)


def load_dir(path: str, root: str) -> Loaded:
    """Parse every *.tf directly in `path` (non-recursive)."""
    L = Loaded()
    try:
        names = sorted(f for f in os.listdir(path) if f.endswith(".tf"))
    except OSError:
        return L
    for fn in names:
        full = os.path.join(path, fn)
        try:
            with open(full, "r", encoding="utf-8", errors="replace") as fh:
                data = hcl2.load(fh)
        except Exception:
            continue
        rel = os.path.relpath(full, root)
        for blk in _as_list(data.get("variable")):
            if isinstance(blk, dict):
                for vname, body in blk.items():
                    body = _scalar(body)
                    L.variables[unq(vname)] = body.get("default", UNRES) if isinstance(body, dict) else UNRES
        for blk in _as_list(data.get("locals")):
            if isinstance(blk, dict):
                for k, v in blk.items():
                    if k != "__is_block__":
                        L.locals[unq(k)] = v
        for blk in _as_list(data.get("resource")):
            if not isinstance(blk, dict):
                continue
            for rtype, named in blk.items():
                if not isinstance(named, dict):
                    continue
                for rname, body in named.items():
                    body = _scalar(body)
                    if isinstance(body, dict):
                        L.resources.append((unq(rtype), unq(rname), body, rel))
        for blk in _as_list(data.get("module")):
            if isinstance(blk, dict):
                for mname, body in blk.items():
                    body = _scalar(body)
                    if isinstance(body, dict):
                        L.modules.append((unq(mname), body, rel))
        for blk in _as_list(data.get("output")):
            if isinstance(blk, dict):
                for oname, body in blk.items():
                    body = _scalar(body)
                    if isinstance(body, dict) and "value" in body:
                        L.outputs[unq(oname)] = body["value"]
    return L


def load_tfvars(path: str) -> Dict[str, Any]:
    """terraform.tfvars, *.auto.tfvars, *.tfvars.json (later files win, like terraform)."""
    out: Dict[str, Any] = {}
    try:
        names = sorted(os.listdir(path))
    except OSError:
        return out
    order = [n for n in names if n == "terraform.tfvars" or n == "terraform.tfvars.json"]
    order += [n for n in names if n.endswith(".auto.tfvars") or n.endswith(".auto.tfvars.json")]
    for fn in order:
        full = os.path.join(path, fn)
        try:
            with open(full, "r", encoding="utf-8", errors="replace") as fh:
                data = json.load(fh) if fn.endswith(".json") else hcl2.load(fh)
        except Exception:
            continue
        for k, v in data.items():
            if k != "__is_block__":
                out[unq(k)] = ev(v, Ctx()) if not fn.endswith(".json") else v
    return out


def referenced_module_dirs(path: str) -> set:
    """Directories pulled in by local `module` sources from the .tf files in `path`."""
    refs = set()
    L = load_dir(path, path)
    for _, body, _ in L.modules:
        src = unq(_scalar(body.get("source")))
        if isinstance(src, str) and src.startswith("."):
            refs.add(os.path.normpath(os.path.join(path, src)))
    return refs


# ------------------------------------------------------------------ expansion
def _prefix_refs(v: Any, prefix: str) -> Any:
    if not prefix:
        return v
    if isinstance(v, str):
        return _BARE_REF.sub(lambda m: prefix + m.group(1), v)
    if isinstance(v, list):
        return [_prefix_refs(x, prefix) for x in v]
    if isinstance(v, dict):
        return {k: _prefix_refs(x, prefix) for k, x in v.items()}
    return v


def _instances(body: dict, ctx: Ctx, warnings: List[str], label: str):
    """Yield (key, ctx) per instance for count / for_each, or a single (None, ctx)."""
    if "count" in body:
        n = ev(body["count"], ctx)
        n = _scalar(n)
        try:
            n = int(n)
        except (TypeError, ValueError):
            warnings.append("%s: count could not be resolved; treated as one instance" % label)
            return [(None, ctx)]
        return [(i, ctx.child(count_index=i)) for i in range(max(n, 0))]
    if "for_each" in body:
        fe = _scalar(ev(body["for_each"], ctx))
        if isinstance(fe, dict):
            return [(str(k), ctx.child(has_each=True, each_key=k, each_value=v)) for k, v in fe.items()]
        if isinstance(fe, list) and all(isinstance(x, (str, int, float, bool)) for x in fe):
            return [(str(x), ctx.child(has_each=True, each_key=x, each_value=x)) for x in fe]
        warnings.append("%s: for_each could not be resolved; treated as one instance" % label)
    return [(None, ctx)]


def expand_dir(path: str, root: str, inputs: Optional[Dict[str, Any]] = None, prefix: str = "",
               warnings: Optional[List[str]] = None, depth: int = 0, stack: Tuple[str, ...] = (),
               use_tfvars: bool = True) -> Tuple[List[Resource], Dict[str, Any]]:
    """Expand one module directory. Returns (resources, evaluated outputs)."""
    warnings = warnings if warnings is not None else []
    path = os.path.normpath(path)
    L = load_dir(path, root)
    ctx = Ctx(local_exprs=dict(L.locals))
    # variables: default < tfvars < explicit inputs
    base = Ctx()
    for name, default in L.variables.items():
        ctx.variables[name] = UNRES if default is UNRES else ev(default, base)
    if use_tfvars:
        ctx.variables.update(load_tfvars(path))
    if inputs:
        ctx.variables.update(inputs)
    ctx.variables = {k: v for k, v in ctx.variables.items() if v is not UNRES}

    out: List[Resource] = []

    # modules first, so resources can reference module outputs
    for mname, body, mfile in L.modules:
        label = "module.%s" % mname
        src = _scalar(ev(body.get("source"), ctx))
        if not isinstance(src, str) or not src.startswith("."):
            warnings.append("%s: remote/unknown module source %r skipped (only local ./ modules are read)"
                            % (label, src))
            continue
        mdir = os.path.normpath(os.path.join(path, src))
        if depth >= MAX_DEPTH or mdir in stack or not os.path.isdir(mdir):
            warnings.append("%s: skipped (%s)" % (label, "cycle or too deep" if os.path.isdir(mdir)
                                                  else "directory not found: %s" % src))
            continue
        ctx.modules.setdefault(mname, {})
        for key, ictx in _instances(body, ctx, warnings, label):
            mi = {k: ev(_prefix_refs(v, prefix), ictx) for k, v in body.items()
                  if k not in META and k != "__is_block__"}
            child_prefix = "%smodule.%s%s." % (prefix, mname, _key_suffix(key))
            res, outs = expand_dir(mdir, root, mi, child_prefix, warnings, depth + 1,
                                   stack + (path,), use_tfvars=False)
            out += res
            ctx.modules[mname][key] = outs

    for rtype, rname, body, rfile in L.resources:
        label = "%s.%s" % (rtype, rname)
        for key, ictx in _instances(body, ctx, warnings, label):
            # prefix refs in the module's OWN source text first, so values injected from the
            # caller (already qualified) are not prefixed a second time
            attrs = {unq(k): ev(_prefix_refs(v, prefix), ictx) for k, v in body.items()
                     if k not in ("count", "for_each", "depends_on", "__is_block__")}
            out.append(Resource(rtype, rname, key, attrs, rfile, prefix))

    outputs = {name: ev(_prefix_refs(val, prefix), ctx) for name, val in L.outputs.items()}
    return out, outputs
