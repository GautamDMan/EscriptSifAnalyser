"""Safe, mechanical auto-fixes."""
import difflib
import re

from .scope import local_names
from ..escript.formatter import format_escript
from ..escript.parser import find_functions, match, scan


# Auto-fix engine (safe, mechanical fixes only) and rule guidance
_QRY = r"(?:ClearToQuery|SetSearchSpec|SetSearchExpr|SetSortSpec|SetViewMode|ExecuteQuery)"


_LITERAL = r"""(?:null|true|false|-?\d[\w.]*|"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')"""


def _braceless(prev):
    """True if the previous code line is an if/for/while/else header without a brace (inserting/removing a
    statement after it would change what the header controls)."""
    p = prev.strip()
    return bool(re.match(r"^(?:\}\s*)?(?:if|for|while)\b.*\)$", p) or re.match(r"^(?:\}\s*)?else(?:\s+if\b.*\))?$", p) or p == "do")


def _inline_control(line):
    """True if a statement shares its line with inline if/else/for/while/switch/case control flow."""
    p = line.strip()
    return bool(re.match(
        r"(?:^(?:\}\s*)?(?:if|else|for|while|do|switch|case)\b|.*[;{}]\s*(?:if|else|for|while|do|switch|case)\b)",
        p,
    ))


def _prev_code(rows, i):
    for j in range(i - 1, -1, -1):
        if rows[j][1].strip():
            return rows[j][1]
    return ""


def _func_ranges(code):
    nc, mk = scan(code)
    return [(n, nc.count("\n", 0, s), nc.count("\n", 0, e)) for n, s, _b, e in find_functions(mk)]


def _line_fixer(fn):
    """Run fn(rows) on each function's [original_line, comment_free_line] rows, last function first."""
    def run(code):
        nc, _mk = scan(code)
        rows = [[l, c] for l, c in zip(code.split("\n"), nc.split("\n"))]
        ranges = [(a, b) for _n, a, b in _func_ranges(code)] or [(0, len(rows) - 1)]
        total = 0
        for a, b in reversed(ranges):
            seg = rows[a:b + 1]
            total += fn(seg)
            rows[a:b + 1] = seg
        return "\n".join(r[0] for r in rows), total
    return run


def _indent(line):
    return line[:len(line) - len(line.lstrip())]


@_line_fixer
def _fx_trace(seg):
    n, i = 0, 0
    while i < len(seg):
        if re.match(r"^\s*TheApplication\s*\(\s*\)\s*\.\s*(?:Trace|TraceOn)\s*\(.*\)\s*;\s*$", seg[i][1]) \
                and not _braceless(_prev_code(seg, i)):
            del seg[i]; n += 1
        else:
            i += 1
    return n


def _fx_forwardonly(code):
    nc, mk = scan(code)
    edits = []
    for _n, s, _b, e in find_functions(mk) or [("(script)", 0, 0, len(mk) - 1)]:
        seg = nc[s:e + 1]
        if re.search(r"\.\s*(?:PreviousRecord|LastRecord)\s*\(", seg):
            continue
        edits += [(s + m.start(1), s + m.end(1)) for m in re.finditer(r"ExecuteQuery\s*\(\s*(ForwardBackward)\s*\)", seg)]
    for a, b in reversed(edits):
        code = code[:a] + "ForwardOnly" + code[b:]
    return code, len(edits)


@_line_fixer
def _fx_activate(seg):
    n = 0
    text = "\n".join(r[1] for r in seg)
    for v in dict.fromkeys(re.findall(r"\b(\w+)\s*\.\s*ExecuteQuery\s*\(", text)):
        if v == "this":
            continue
        qi = next((i for i, r in enumerate(seg) if re.search(r"\b%s\s*\.\s*ExecuteQuery\s*\(" % v, r[1])), None)
        if qi is None or _inline_control(seg[qi][1]):
            continue
        pat = r"""^\s*%s\s*\.\s*ActivateField\s*\(\s*(["'])[^"']*\1\s*\)\s*;\s*$""" % v
        late = [i for i in range(qi + 1, len(seg))
                if re.match(pat, seg[i][1])
                and not _braceless(_prev_code(seg, i))
                and not _inline_control(seg[i][1])]
        first = next((i for i, r in enumerate(seg) if re.search(r"\b%s\s*\.\s*%s\b" % (v, _QRY), r[1])), None)
        if not late or first is None or _braceless(_prev_code(seg, first)) or _inline_control(seg[first][1]):
            continue
        existing = {r[1].strip() for r in seg[:qi]}
        moved = [seg[i][1].strip() for i in late]
        for i in reversed(late):
            del seg[i]
        ind = _indent(seg[first][0])
        seg[first:first] = [[ind + st, st] for st in dict.fromkeys(moved) if st not in existing]
        n += len(late)
    return n


@_line_fixer
def _fx_clear(seg):
    n = 0
    text = "\n".join(r[1] for r in seg)
    for v in dict.fromkeys(re.findall(r"\b(\w+)\s*\.\s*ExecuteQuery\s*\(", text)):
        if v == "this" or re.search(r"\b%s\s*\.\s*ClearToQuery\s*\(" % v, text):
            continue
        ins = next((i for i, r in enumerate(seg) if re.search(r"\b%s\s*\.\s*%s\b" % (v, _QRY), r[1])), None)
        if ins is None or _braceless(_prev_code(seg, ins)) or _inline_control(seg[ins][1]):
            continue
        stmt = "%s.ClearToQuery();" % v
        seg.insert(ins, [_indent(seg[ins][0]) + stmt, stmt]); n += 1
    return n


@_line_fixer
def _fx_unused(seg):
    text = "\n".join(r[1] for r in seg)
    n, i = 0, 0
    while i < len(seg):
        m = re.match(r"^\s*var\s+(\w+)\s*(?:=\s*%s)?\s*;\s*$" % _LITERAL, seg[i][1])
        if m and len(re.findall(r"\b%s\b" % m.group(1), text)) == 1 and not _braceless(_prev_code(seg, i)):
            del seg[i]; n += 1
        else:
            i += 1
    return n


def _fx_release(code, shared=frozenset()):
    nc, mk = scan(code)
    n = 0
    for _n, s, b, e in reversed(find_functions(mk)):
        seg, sm = nc[s:e + 1], mk[s:e + 1]
        names = []
        keep = shared - local_names(sm)
        for m in re.finditer(r"\b(\w+)\s*(?::\s*\w+\s*)?=\s*[^;=]*?\.\s*(?:GetBusObject|GetBusComp|GetService|NewPropertySet)\s*\(", seg):
            v = m.group(1)
            if v not in keep and v not in names and not re.search(r"\b%s\s*=\s*null\b" % v, seg):
                names.append(v)
        if not names:
            continue
        rel = "\n".join("%s = null;" % v for v in reversed(names))        # release in reverse order of creation
        fin = re.search(r"\bfinally\s*\{", sm)
        if fin:
            opening = fin.end() - 1
            closing = match(sm, opening, "{", "}")
            before = sm[b - s:fin.start()]
            # only the function's single, outermost finally, and only if nothing jumps out of it
            if (len(re.findall(r"\bfinally\s*\{", sm)) != 1 or before.count("{") - before.count("}") != 1
                    or re.search(r"\b(?:return|throw|break|continue)\b", sm[opening:closing])):
                continue
            pos = s + closing
            code = code[:pos] + "\n" + rel + "\n" + code[pos:]
        elif not re.search(r"\btry\b", sm):
            code = code[:e] + "\n} finally {\n" + rel + "\n}\n" + code[e:]
            code = code[:b + 1] + "\ntry {\n" + code[b + 1:]
        else:
            continue                                                       # try without finally: leave to a human
        n += len(names)
    return code, n


# key, label, function, server-only
FIXERS = [
    ("trace", "Remove debug trace calls", _fx_trace, False),
    ("forwardonly", "Use ForwardOnly instead of ForwardBackward", _fx_forwardonly, True),
    ("activate", "Move ActivateField before ExecuteQuery", _fx_activate, True),
    ("cleartoquery", "Add ClearToQuery before search specs", _fx_clear, True),
    ("unused", "Remove unused variables", _fx_unused, False),
    ("release", "Release objects in a finally block", _fx_release, True),
]


RULE_FIXKEY = {"Debug trace left in code": "trace", "ForwardBackward cursor not needed": "forwardonly",
               "ActivateField after ExecuteQuery": "activate", "Missing ClearToQuery": "cleartoquery",
               "Unused variable": "unused", "Object not released": "release"}


def _run(key, fn, code, shared, is_decl):
    if key == "unused" and is_decl:          # other scripts may rely on these
        return code, 0
    return fn(code, shared) if key == "release" else fn(code)


def plan_fixes(code, browser=False, shared=frozenset(), is_decl=False, used_elsewhere=frozenset()):
    """[(key, label, count)] for fixes that would change `code` (expects formatted code)."""
    out = []
    for key, label, fn, server_only in FIXERS:
        if server_only and browser:
            continue
        try:
            _c, n = _run(key, fn, code, shared, is_decl)
        except Exception:  # noqa
            continue
        if n:
            out.append((key, label, n))
    return out


def apply_fixes(code, keys, shared=frozenset(), is_decl=False, used_elsewhere=frozenset()):
    """Apply the selected fixes in a safe order and re-format. Returns None if the result looks broken."""
    try:
        for key, _label, fn, _so in FIXERS:
            if key in keys:
                code, _n = _run(key, fn, code, shared, is_decl)
        out = format_escript(code)
        _nc, mk = scan(out)
        if mk.count("{") != mk.count("}") or mk.count("(") != mk.count(")") or mk.count("[") != mk.count("]"):
            return None
        return out
    except Exception:  # noqa
        return None


def make_diff(before, after):
    return "\n".join(difflib.unified_diff(format_escript(before).splitlines(), after.splitlines(),
                                          "original", "fixed", lineterm="", n=3))
