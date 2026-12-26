"""Build prompts and context from the model."""
import re

from .settings import AI_NEEDS_TARGET, AI_SYSTEM, AI_TASKS
from ..analysis.metrics import compute_metrics
from ..analysis.rules import analyze_script
from ..model.core import Model
from ..palette import SEV_ORDER
from ..reports.gaps import gap_what
from ..util import short_type


_SECRET_RX = re.compile(r"""(?i)(\b(?:password|passwd|pwd|secret|api[_-]?key|token)\w*["']?\s*[=:]\s*)(["'])[^"'\n]+\2""")


def redact_text(t):
    """Replace string values assigned to password/secret/token-like names."""
    return _SECRET_RX.sub(lambda m: m.group(1) + m.group(2) + "<REDACTED>" + m.group(2), t)


def est_tokens(text):
    return max(1, len(text) // 4)


def script_findings(s, code):
    """Findings computed on exactly `code`, so line numbers match what is shown/exported."""
    out = [dict(sev=sev, rule=rule, line=line, func=func, tip=tip) for sev, rule, func, line, tip in analyze_script(code, s["browser"], **s["scope"])]
    for mt in compute_metrics(code):
        for sev, rule, tip in Model._metric_findings(mt):
            out.append(dict(sev=sev, rule=rule, line=mt["line"], func=mt["name"], tip=tip))
    out.sort(key=lambda f: (SEV_ORDER[f["sev"]], f["line"]))
    return out


def _cap(text, n):
    return text if len(text) <= n else text[:n] + "\n... [truncated]"


def _dep_lines(model, key, limit=25):
    out = []
    if key and key in model.nodes:
        for label, edges, side in (("Uses", model.out_e.get(key, ()), "dst"), ("Used by", model.in_e.get(key, ()), "src")):
            kinds = {}
            for e in edges:
                if e[side] != key:
                    kinds.setdefault(e[side], set()).add(e["kind"])
            items = ["%s \"%s\" (%s)" % (short_type(k[0]), k[1], ", ".join(sorted(v))) for k, v in sorted(kinds.items(), key=lambda kv: kv[0][1])]
            out.append("- %s: %s%s" % (label, "; ".join(items[:limit]) or "nothing", " ..." if len(items) > limit else ""))
        calls = sorted({"%s() calls %s()" % (i["caller"], i["callee"]) for i in model.internal if i["owner"] == key})
        if calls:
            out.append("- Internal calls: " + "; ".join(calls[:limit]))
    return out


def _gap_lines(model, key, limit=15):
    """Objects this object depends on that are NOT in the SIF, so the AI knows what it cannot see."""
    out = []
    if not key:
        return out
    miss = [g for g in model.gaps if key in g["users"]][:limit]
    if miss:
        out.append("- Referenced but NOT in this export (do not guess what they do): " + "; ".join(
            "%s \"%s\"%s" % (short_type(g["type"]), g["name"], " (%s)" % gap_what(g) if gap_what(g) else "") for g in miss))
    dyn = [d for d in model.dynamic if d["owner"] == key[1]][:limit]
    if dyn:
        out.append("- Names built at run time (target unknown): " + "; ".join("%s(%s) line %d" % (d["call"], d["expr"], d["line"]) for d in dyn))
    return out


def build_context(model, sid, opts, budget=70000):
    """Context text for one target script."""
    s = model.scripts[sid]
    code = s["base"] or s["raw"]
    parts = ["## Target script",
             "- Project: %s\n- Object: %s \"%s\"\n- Script: %s (%s script, %d lines)" % (
                 s["project"], s["owner_type"], s["owner"], s["name"], "browser" if s["browser"] else "server", code.count("\n") + 1),
             "```javascript\n%s\n```" % _cap(code, int(budget * 0.55))]
    shared = sorted(s["scope"]["shared"])
    if shared and not s["scope"]["is_decl"]:
        parts += ["## Variables from this object's (declarations) section", ", ".join(shared)]
    fl = script_findings(s, code) if (opts.get("findings") or opts.get("metrics")) else []
    if opts.get("findings"):
        lines = code.split("\n")
        rows = ["- [%s] %s (line %d%s): %s" % (f["sev"], f["rule"], f["line"],
                                              ", `%s`" % lines[f["line"] - 1].strip()[:120] if 1 <= f["line"] <= len(lines) else "", f["tip"]) for f in fl]
        parts += ["## Automated findings (line numbers refer to the code above)", "\n".join(rows) or "None."]
    if opts.get("metrics"):
        parts += ["## Metrics", "\n".join("- %s: %d lines of code, cyclomatic complexity %d, nesting %d, maintainability index %.1f (%s)" % (
            m["name"], m["loc"], m["cc"], m["nest"], m["mi"], m["grade"]) for m in compute_metrics(code))]
    if opts.get("deps") and s["top"]:
        parts += ["## Dependencies of this object (from the SIF)", "\n".join(_dep_lines(model, s["top"]) + _gap_lines(model, s["top"])) or "None found."]
    if opts.get("fields") and s["top"] in model.top_el:
        el = model.top_el[s["top"]]
        attrs = ", ".join("%s=%s" % (k, v[:60]) for k, v in el.attrib.items() if k != "SCRIPT")
        names = [c.get("NAME", "") for c in el if c.tag == "FIELD" or c.tag.endswith("_FIELD")]
        parts += ["## Object definition", "- Attributes: " + (attrs or "-"),
                  "- Fields (%d): %s" % (len(names), ", ".join(names[:150]) + (" ..." if len(names) > 150 else ""))]
    if opts.get("related") and s["top"]:
        shown = 0
        for dst in sorted(model.callees(s["top"])):
            if dst[0] != "BUSINESS_SERVICE" or shown >= 4:
                continue
            for o in model.scripts:
                if o["top"] == dst and not o["browser"]:
                    parts += ["## Related service script: %s > %s" % (o["owner"], o["name"]), "```javascript\n%s\n```" % _cap(o["base"] or o["raw"], 5000)]
                    shown += 1
    return _cap("\n\n".join(parts), budget)


_STOP = set("the and for with that this what where when which how does did can you are was were from have has into about "
            "script scripts code function functions object objects used use using find show tell give list all any not".split())


def retrieve_context(model, question, k=6, budget=60000):
    """Keyword retrieval for 'Ask the repository': the best-matching scripts plus an overview."""
    toks = [t for t in dict.fromkeys(x.lower() for x in re.findall(r"[A-Za-z_][A-Za-z0-9_$]{2,}", question)) if t not in _STOP]
    scored = []
    for s in model.scripts:
        code = s["base"] or s["raw"]
        low, name = code.lower(), ("%s %s" % (s["owner"], s["name"])).lower()
        sc = sum(low.count(t) for t in toks) + 8 * sum(1 for t in toks if t in name)
        if sc:
            scored.append((sc, s["id"]))
    scored.sort(reverse=True)
    by_type = {}
    for (t, n) in sorted(model.defined):
        by_type.setdefault(t, []).append(n)
    over = ["- %s: %d (%s%s)" % (short_type(t), len(v), ", ".join(v[:12]), " ..." if len(v) > 12 else "") for t, v in sorted(by_type.items())]
    parts = ["## Repository overview", "\n".join(over) or "(no top-level objects)"]
    if model.gaps:
        parts.append("Referenced by scripts but NOT in this export (their behaviour is unknown): " + ", ".join(
            "%s: %s" % (short_type(g["type"]), g["name"]) for g in model.gaps[:20]) + (" ..." if len(model.gaps) > 20 else ""))
    if not scored:
        parts.append("No script matched the keywords in the question.")
    seen = set()
    for _sc, sid in scored[:k]:
        s = model.scripts[sid]
        parts += ["## Script: %s \"%s\" > %s (%s)" % (s["owner_type"], s["owner"], s["name"], s["project"]),
                  "```javascript\n%s\n```" % _cap(s["base"] or s["raw"], 9000)]
        if s["top"] and s["top"] not in seen:
            seen.add(s["top"])
            d = _dep_lines(model, s["top"], 12)
            if d:
                parts += ["Dependencies of %s:" % s["owner"], "\n".join(d)]
    return _cap("\n\n".join(parts), budget)


def build_prompt(model, task, sid, instruction, opts, standards=""):
    """Returns (system, user)."""
    system = AI_SYSTEM + ("\n\nTeam standards (follow these):\n" + standards.strip() if standards.strip() else "")
    instruction = (instruction or "").strip()
    if task in AI_NEEDS_TARGET:
        if sid is None:
            raise ValueError("Select a script first (Skeleton, Findings or Script tab, then 'Use current script').")
        ctx = build_context(model, sid, opts)
        user = AI_TASKS[task] + (("\n\nAdditional instruction: " + instruction) if instruction else "") + "\n\n" + ctx
    else:
        if not instruction:
            raise ValueError("Type a question or instruction first.")
        ctx = build_context(model, sid, opts) if (task == "Custom instruction" and sid is not None) else retrieve_context(model, instruction)
        user = AI_TASKS[task] + "\n\nQuestion / instruction: " + instruction + "\n\n" + ctx
    if opts.get("redact"):
        system, user = redact_text(system), redact_text(user)
    return system, user
