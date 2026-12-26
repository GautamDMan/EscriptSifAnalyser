"""Check AI-written code before it can be exported."""
import re

from ..analysis.metrics import compute_metrics
from ..analysis.rules import analyze_script
from ..analysis.scope import var_names
from ..escript.formatter import format_escript
from ..escript.parser import find_functions, scan


def extract_code_block(text):
    """The longest fenced code block in an AI answer (the full rewrite), or None."""
    blocks = [m.group(2) for m in re.finditer(r"```[ \t]*([\w+#-]*)[ \t]*\r?\n(.*?)```", text, re.S)]
    if blocks:
        return max(blocks, key=len).strip("\n")
    t = text.strip()
    return t if re.match(r"^(?:function\b|var\b|//|/\*)", t) else None


def validate_ai_code(base, new, browser=False, scope=None):
    scope = scope or {}
    """Sanity-check AI-written script text against the original before it can be queued for export."""
    res = {"ok": True, "errors": [], "warnings": [], "code": "", "before": 0, "after": 0, "cc_before": 0, "cc_after": 0}
    new = new.replace("\r\n", "\n").replace("\r", "\n").strip("\n")
    if not new.strip():
        res["ok"] = False; res["errors"].append("The code block is empty."); return res
    try:
        out = format_escript(new)
    except Exception as ex:  # noqa
        res["ok"] = False; res["errors"].append("Could not process the code: %s" % ex); return res
    nc, mk = scan(out)
    if mk.count("{") != mk.count("}") or mk.count("(") != mk.count(")") or mk.count("[") != mk.count("]"):
        res["errors"].append("Unbalanced braces/brackets/parentheses: the code looks incomplete or truncated.")
    old_f = {f[0] for f in find_functions(scan(base)[1])}
    new_f = {f[0] for f in find_functions(mk)}
    if old_f - new_f:
        res["errors"].append("Missing function(s) present in the original: %s" % ", ".join(sorted(old_f - new_f)))
    if new_f - old_f:
        res["warnings"].append("New function(s) added: %s" % ", ".join(sorted(new_f - old_f)))
    if len(base) > 300 and len(out) < 0.4 * len(base):
        res["warnings"].append("The new code is much shorter than the original: it may omit parts.")
    short = len(base) > 300 and len(out) < 0.4 * len(base)
    if re.search(r"(?i)(rest of (the )?(code|function|script)|unchanged|same as (before|above)|\.\.\.\s*\)|//\s*\.\.\.|/\*\s*\.\.\.)", new):
        if short:
            res["errors"].append("The code is much shorter than the original and contains placeholder text: the AI left code out. Ask it for the COMPLETE script.")
        else:
            res["warnings"].append("Contains placeholder-style text (for example '...' or 'unchanged'): the AI may have left code out.")
    if not browser and (re.search(r"\b(let|const)\s+\w+", mk) or "=>" in mk or "`" in new):
        res["warnings"].append("Uses ES6 syntax (let/const, arrow functions or template strings) that eScript does not support.")
    res["before"], res["after"] = len(analyze_script(base, browser, **scope)), len(analyze_script(out, browser, **scope))
    if scope.get("is_decl"):
        gone = set(var_names(scan(base)[1])) - set(var_names(mk))
        if gone:
            res["errors"].append("Removes shared declaration(s) that other scripts may use: %s" % ", ".join(sorted(gone)))
    res["cc_before"] = max((m["cc"] for m in compute_metrics(base)), default=0)
    res["cc_after"] = max((m["cc"] for m in compute_metrics(out)), default=0)
    if res["after"] > res["before"]:
        res["warnings"].append("The new code triggers more rule findings (%d) than the original (%d)." % (res["after"], res["before"]))
    res["ok"] = not res["errors"]
    res["code"] = out
    return res
