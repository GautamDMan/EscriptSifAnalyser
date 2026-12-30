"""Static-analysis rules."""
import re

from .rules_extra import extra_checks
from .scope import local_names, var_names, var_statements
from ..escript.parser import find_functions, match, scan
from ..palette import SEV_ORDER


def used_before_declaration(masked):
    """Return [(name, offset of first early use)] for one function or declarations block."""
    declared = {}
    for pos, body in var_statements(masked):
        for name in var_names("var" + body):
            declared.setdefault(name, pos)
    params = re.match(r"\s*function\s+\w+\s*\(([^)]*)\)", masked)
    skip = {p.split(":")[0].strip() for p in params.group(1).split(",")} if params else set()
    out = []
    for name, pos in declared.items():
        if name in skip:
            continue
        for u in re.finditer(r"(?<![\w$])%s(?![\w$])" % re.escape(name), masked[:pos]):
            before = masked[:u.start()].rstrip()
            member = before.endswith(".")
            key = before.endswith(("{", ",")) and masked[u.end():].lstrip().startswith(":")
            if not member and not key:
                out.append((name, u.start()))
                break
    return out


def analyze_script(code, browser=False, shared=frozenset(), is_decl=False, used_elsewhere=frozenset()):
    """Return list of (severity, rule, function, line, suggestion)."""
    nc, mk = scan(code)
    res = []
    line_of = lambda off: nc.count("\n", 0, off) + 1
    funcs = find_functions(mk) or [("(script)", 0, 0, len(mk) - 1)]

    outside = mk
    for _n, s, _b, e in reversed(find_functions(mk)):
        outside = outside[:s] + outside[e + 1:]
    top_names = set(var_names(outside))

    for fname, s, b, e in funcs:
        seg, sm = nc[s:e + 1], mk[s:e + 1]

        def add(sev, rule, off, tip, fname=fname, s=s):
            res.append((sev, rule, fname, line_of(s + off), tip))

        for hit in extra_checks(fname, seg, sm, browser, set(shared) | top_names):
            add(*hit)

        loc = sum(1 for l in seg.splitlines() if l.strip())
        hidden = local_names(sm) if shared else set()

        if not browser:
            # 1. Objects never released
            seen = set()
            for m in re.finditer(r"\b(\w+)\s*(?::\s*\w+\s*)?=\s*[^;=]*?\.\s*(GetBusObject|GetBusComp|GetService|NewPropertySet)\s*\(", seg):
                v = m.group(1)
                if v in seen:
                    continue
                seen.add(v)
                if re.search(r"\b%s\s*=\s*null\b" % v, seg):
                    continue
                if v in shared and v not in hidden:
                    add("LOW", "Shared object not released", m.start(),
                        "'%s' is declared in (declarations), so it may be kept on purpose. Check where it should be "
                        "set to null." % v)
                else:
                    add("HIGH", "Object not released", m.start(),
                        "'%s' (%s) is never set to null. Release it, ideally in a finally block, "
                        "to avoid memory leaks in the Object Manager." % (v, m.group(2)))

            # 2. Heavy calls inside loops
            bodies = []
            for m in re.finditer(r"\b(while|for)\s*\(", sm):
                p = match(sm, m.end() - 1, "(", ")")
                k = p + 1
                while k < len(sm) and sm[k].isspace():
                    k += 1
                if k < len(sm) and sm[k] == "{":
                    end = match(sm, k, "{", "}")
                else:
                    end = sm.find(";", k)
                    end = len(sm) - 1 if end < 0 else end
                bodies.append((k, end))
            for m in re.finditer(r"\bdo\s*\{", sm):
                bodies.append((m.end() - 1, match(sm, m.end() - 1, "{", "}")))
            for k, end in bodies:
                for hm in re.finditer(r"\.\s*(ExecuteQuery|GetBusObject|GetBusComp|GetService)\s*\(", seg[k:end + 1]):
                    sev = "MEDIUM" if hm.group(1) == "GetBusComp" else "HIGH"
                    add(sev, "Heavy call inside loop", k + hm.start(),
                        "%s is called inside a loop. Move it outside, cache the object, or restructure "
                        "(e.g. one query with SetSearchExpr using OR) to cut round trips." % hm.group(1))

            # 3. Query hygiene
            pending = {}                       # BC variable -> search spec set since its last clear/query
            for m in re.finditer(r"\b(\w+)\s*\.\s*(SetSearchSpec|SetSearchExpr|SetSortSpec|ClearToQuery|ExecuteQuery2?)\s*\(", sm):
                v, op = m.group(1), m.group(2)
                if op.startswith("Set"):
                    pending[v] = True
                    continue
                if op == "ClearToQuery" and pending.get(v):
                    add("HIGH", "ClearToQuery after search spec", m.start(),
                        "%s.ClearToQuery() wipes the criteria set above it. Call it before setting them." % v)
                pending[v] = False
            first_q, cleared = {}, set()
            for m in re.finditer(r"\b(\w+)\s*\.\s*ExecuteQuery\s*\(([^)]*)\)", seg):
                v, arg = m.group(1), m.group(2)
                first_q.setdefault(v, m.start())
                if v != "this" and v not in cleared and not re.search(r"\b%s\s*\.\s*ClearToQuery\s*\(" % v, seg):
                    cleared.add(v)
                    add("MEDIUM", "Missing ClearToQuery", m.start(),
                        "Call %s.ClearToQuery() before setting search specs to avoid stale criteria." % v)
                if "ForwardBackward" in arg and not re.search(r"\.\s*(PreviousRecord|LastRecord)\s*\(", seg):
                    add("LOW", "ForwardBackward cursor not needed", m.start(),
                        "Use ForwardOnly; it is cheaper when you never move backward.")
            for v, pos in first_q.items():
                for a in re.finditer(r"\b%s\s*\.\s*ActivateField\s*\(" % v, seg):
                    if a.start() > pos:
                        add("MEDIUM", "ActivateField after ExecuteQuery", a.start(),
                            "ActivateField must be called BEFORE ExecuteQuery or it has no effect on the cursor.")

            for m in re.finditer(r"SetSearch(Spec|Expr)\s*\(", sm):
                args = seg[m.end():match(sm, m.end() - 1, "(", ")")]
                lead = re.search(r"""(?i)(?:\bLIKE|=)\s*\\?["']\s*[*%]""", args)
                if m.group(1) == "Spec":
                    lead = lead or re.search(r""",\s*["']\s*[*%]""", args)
                else:
                    lead = lead or re.match(r"""\s*["']\s*[*%]""", args)
                if lead:
                    add("HIGH", "Leading wildcard in search", m.start(),
                        "A leading * / % defeats index use and forces a full table scan.")
            for m in re.finditer(r"SetSearch(?:Spec|Expr)\s*\([^;]*?\+", seg):
                add("LOW", "Concatenated search spec", m.start(),
                    "Escape quotes in concatenated values (e.g. replace ' with '') to avoid broken or injectable queries.")
            n_spec = len(re.findall(r"\.\s*SetSearchSpec\s*\(", seg))
            if n_spec > 3:
                m = re.search(r"\.\s*SetSearchSpec\s*\(", seg)
                add("LOW", "Many SetSearchSpec calls", m.start(),
                    "%d SetSearchSpec calls: consider a single SetSearchExpr for clarity and control." % n_spec)
            for m in re.finditer(r"\.\s*CountRecords\s*\(", seg):
                add("LOW", "CountRecords usage", m.start(),
                    "CountRecords can be expensive on large result sets; prefer FirstRecord() to test existence.")

            # 4. Security / hygiene
            for m in re.finditer(r"\.\s*(Trace|TraceOn)\s*\(", seg):
                add("LOW", "Debug trace left in code", m.start(), "Remove or guard trace calls in production code.")
            for m in re.finditer(r"[\"']\d{1,2}-[A-Z0-9]{4,}[\"']", seg):
                add("MEDIUM", "Hard-coded Row ID", m.start(), "Row IDs differ between environments; use an LOV, System Preference or lookup.")
            for m in re.finditer(r"(?i)\b(password|passwd|pwd)\w*\s*[=:]\s*[\"'][^\"']+[\"']", seg):
                add("HIGH", "Hard-coded credential", m.start(), "Do not embed passwords in scripts; use a secure store or system preference.")
            for m in re.finditer(r"\bClib\s*\.\s*(system|exec\w*|popen)\s*\(", seg):
                add("HIGH", "OS command execution", m.start(), "Clib.%s runs OS commands from the server; avoid it or tightly validate input." % m.group(1))
            if len(re.findall(r"\bTheApplication\s*\(\s*\)", sm)) > 5:
                add("LOW", "Repeated TheApplication() calls", 0, "Cache TheApplication() in a local variable.")
        else:
            for m in re.finditer(r"\balert\s*\(|\bconsole\s*\.\s*log\s*\(", seg):
                add("LOW", "Debug output left in browser script", m.start(), "Remove alert/console output from production scripts.")

        # Generic rules
        for m in re.finditer(r"\beval\s*\(", sm):
            add("MEDIUM", "Use of eval", m.start(), "eval is slow and risky; avoid it.")
        if loc > 10 and not re.search(r"\btry\b", sm):
            add("LOW", "No error handling", 0, "No try/catch/finally found. Wrap risky logic and release objects in finally.")
        for m in re.finditer(r"catch\s*\(\s*\w+\s*\)\s*\{\s*\}", sm):
            add("MEDIUM", "Swallowed exception", m.start(), "Empty catch hides failures; log or re-throw the error.")
        if loc > 80:
            add("MEDIUM", "Large function", 0, "%d lines of code. Split into smaller functions or a Business Service." % loc)
        for m in re.finditer(r"\bvar\s+(\w+)", sm):
            v = m.group(1)
            if len(re.findall(r"\b%s\b" % v, sm)) != 1 or v in used_elsewhere:
                continue
            if is_decl:
                add("LOW", "Unused declaration", m.start(),
                    "'%s' is not used by any script on this object in this SIF. Review before removing it." % v)
            else:
                add("LOW", "Unused variable", m.start(), "'%s' is declared but never used." % v)
        if fname != "(script)" and not sm[b - s + 1:e - s].strip():
            add("LOW", "Empty function", 0, "Empty handler: delete the script so the engine does not invoke it needlessly.")

    # Used before declaration: inside each function, and in code outside functions
    top, blocks = mk, []
    for _n, s, _b, e in reversed(find_functions(mk)):
        blocks.append((_n, s, mk[s:e + 1]))
        top = top[:s] + re.sub(r"[^\n]", " ", top[s:e + 1]) + top[e + 1:]
    blocks.append(("(script)", 0, top))
    for fname, start, block in blocks:
        for name, off in used_before_declaration(block):
            res.append(("MEDIUM", "Variable used before declaration", fname, line_of(start + off),
                        "'%s' is used before its var statement. Declare it before first use." % name))

    # Script-level rules
    lines = code.splitlines()
    dead = sum(1 for l in lines if re.match(r"^\s*//.*[;{}]\s*$", l))
    if dead > 5:
        res.append(("LOW", "Commented-out code", "(script)", 1, "%d commented-out code lines. Remove dead code; rely on version control." % dead))
    if sum(1 for l in lines if l.strip()) > 500:
        res.append(("MEDIUM", "Very large script", "(script)", 1, "Over 500 lines in one script. Consider moving logic into a Business Service."))

    uniq, seen = [], set()
    for r in res:
        k = (r[1], r[3], r[4])
        if k not in seen:
            seen.add(k); uniq.append(r)
    return sorted(uniq, key=lambda r: (r[3], SEV_ORDER[r[0]]))
