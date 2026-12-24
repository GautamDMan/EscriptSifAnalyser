"""Complexity and maintainability metrics."""
import math
import re
from collections import Counter

from ..escript.formatter import JS_KEYWORDS, tokenize
from ..escript.parser import find_functions, scan


# Complexity / maintainability metrics
def compute_metrics(code):
    """Per-function metrics: LOC, cyclomatic complexity, nesting, parameters, Halstead volume,
    maintainability index (0-100). Grade = worst of: MI (<10 Poor, <20 Moderate), CC (>25 Poor, >15 Moderate),
    nesting (>4 Moderate)."""
    nc, mk = scan(code)
    real = find_functions(mk)
    funcs = real or [("(script)", 0, 0, len(mk) - 1)]
    out = []
    for fname, s, b, e in funcs:
        sn, sm, orig = nc[s:e + 1], mk[s:e + 1], code[s:e + 1]
        loc = sum(1 for l in sn.splitlines() if l.strip())
        com = sum(1 for lo, ln in zip(orig.splitlines(), sn.splitlines()) if lo.strip() and not ln.strip())
        cc = 1 + len(re.findall(r"\b(?:if|for|while|case|catch)\b", sm)) + sm.count("&&") + sm.count("||") + sm.count("?")
        depth = mx = 0
        for ch in sm[b - s:]:
            if ch == "{":
                depth += 1; mx = max(mx, depth)
            elif ch == "}":
                depth -= 1
        nest = max(0, mx - (1 if real else 0))
        pm = re.match(r"function\s+\w+\s*\(([^)]*)\)", sm)
        params = len([p for p in pm.group(1).split(",") if p.strip()]) if pm else 0
        ops, opd = Counter(), Counter()
        for kind, text, _n, _p in tokenize(sn):
            if kind == "op" or (kind == "word" and text in JS_KEYWORDS):
                ops[text] += 1
            else:
                opd[text] += 1
        vocab = len(ops) + len(opd)
        vol = (sum(ops.values()) + sum(opd.values())) * math.log2(vocab) if vocab > 1 else 0.0
        mi = max(0.0, (171 - 5.2 * math.log(max(vol, 1)) - 0.23 * cc - 16.2 * math.log(max(loc, 1))) * 100 / 171)
        out.append(dict(name=fname, line=nc.count("\n", 0, s) + 1, loc=loc, comments=com, cc=cc, nest=nest,
                        params=params, volume=round(vol), mi=round(mi, 1),
                        grade="Poor" if (mi < 10 or cc > 25) else "Moderate" if (mi < 20 or cc > 15 or nest > 4) else "Good"))
    return out
