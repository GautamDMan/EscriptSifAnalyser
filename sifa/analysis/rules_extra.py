"""Additional eScript checks. Heuristic: each hit is something to review."""
import re

from .scope import local_names
from ..escript.parser import match

_SYSTEM = {"Id", "Created", "Updated", "Created By", "Updated By"}
_BUILTIN = {"this", "ContinueOperation", "CancelOperation"}


def extra_checks(fname, seg, mk, browser, known):
    """seg has comments blanked, mk also has strings blanked. Yields (sev, rule, offset, tip)."""
    for m in re.finditer(r"\bfinally\s*\{", mk):
        block = mk[m.end() - 1:match(mk, m.end() - 1, "{", "}") + 1]
        r = re.search(r"\breturn\b", block)
        if r:
            yield "HIGH", "Return inside finally", m.end() - 1 + r.start(), "This can silently swallow an exception."
    for m in re.finditer(r"[\"'](https?://|\\\\\\\\|[A-Za-z]:\\\\|/siebel/)[^\"'\n]*[\"']", seg):
        yield "MEDIUM", "Hard-coded environment value", m.start(), "Move URLs, paths and server names to a system preference."
    if browser:
        return

    declared = known | local_names(mk) | _BUILTIN
    seen = set()
    # blank type annotations (": BusComp =") so type names are not read as assignments
    untyped = re.sub(r":\s*\w+(?=\s*=)", lambda t: " " * len(t.group()), mk)
    for m in re.finditer(r"(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?:=(?!=)|\+\+|--|[-+*/]=)", untyped):
        name = m.group(1)
        if name not in declared and name not in seen:
            seen.add(name)
            yield "MEDIUM", "Undeclared variable", m.start(), "'%s' is assigned but has no var statement." % name

    for m in re.finditer(r"\bwhile\s*\(", mk):
        p = match(mk, m.end() - 1, "(", ")")
        cond = seg[m.end():p].strip()
        flag = re.fullmatch(r"\w+", cond) and re.search(r"\b%s\s*=\s*\w+\.(First|Next)Record" % cond, seg)
        k = mk.find("{", p)
        if (flag or re.search(r"(First|Next)Record", cond)) and k >= 0:
            body = mk[k:match(mk, k, "{", "}") + 1]
            src = re.search(r"\b(\w+)\.(?:First|Next)Record", cond) or (
                flag and re.search(r"\b%s\s*=\s*(\w+)\.(?:First|Next)Record" % cond, seg))
            step = r"(?<![\w$.])%s\.NextRecord" % src.group(1) if src else "NextRecord"
            if not re.search(step + r"|\bbreak\b|\breturn\b|\bthrow\b", body):
                yield "HIGH", "Record loop without NextRecord", m.start(), "The loop may never end."

    for m in re.finditer(r"\b(\w+)\.ExecuteQuery2?\s*\(", seg):
        v = m.group(1)
        after = seg[m.end():]
        use = re.search(r"\b%s\.(Get|Set)FieldValue\s*\(" % v, after)
        if use and not re.search(r"\b%s\.(First|Last|Next)Record\s*\(" % v, after[:use.start()]):
            yield "HIGH", "No record check after query", m.end() + use.start(), "Test %s.FirstRecord() before using fields." % v
        active = set(re.findall(r"\b%s\.ActivateField\s*\(\s*[\"']([^\"']+)" % v, seg))
        for g in re.finditer(r"\b%s\.GetFieldValue\s*\(\s*[\"']([^\"']+)" % v, after):
            if g.group(1) not in active | _SYSTEM:
                yield "LOW", "Field not activated", m.end() + g.start(), "'%s' is read from %s without ActivateField." % (g.group(1), v)

    for m in re.finditer(r"\b(\w+)\.(NewRecord|SetFieldValue)\s*\(", seg):
        v = m.group(1)
        if v != "this" and not re.search(r"\b%s\.WriteRecord\s*\(" % v, seg):
            yield "MEDIUM", "Missing WriteRecord", m.start(), "%s is changed but never saved here." % v

    if re.search(r"WriteRecord", fname):
        for m in re.finditer(r"\bthis\.WriteRecord\s*\(", mk):
            yield "HIGH", "Recursive write event", m.start(), "WriteRecord inside a write event can recurse."

    if "PreInvoke" in fname:
        other = re.search(r"\breturn\b(?!\s*\(?\s*(ContinueOperation|CancelOperation)\b)", mk)
        ends = re.search(r"\breturn\s*\(?\s*(ContinueOperation|CancelOperation)\s*\)?\s*;?\s*\}\s*$", mk)
        if other or not ends:
            yield "MEDIUM", "PreInvoke return value", other.start() if other else 0, \
                "Every path should return ContinueOperation or CancelOperation."

    for m in re.finditer(r"\bthis\.BusComp\(\)\.ExecuteQuery", seg):
        yield "MEDIUM", "Query on UI business component", m.start(), "This can move the user's current record."
    for m in re.finditer(r"\b(\w+)\s*(?::\s*\w+\s*)?=\s*(?:this\.BusComp\(\)|[^;\n]*Active(?:BusObject|BusComp)\b)", seg):
        q = re.search(r"\b%s\.ExecuteQuery" % m.group(1), seg)
        if q:
            yield "MEDIUM", "Query on UI business component", q.start(), "This can move the user's current record."

    for m in re.finditer(r"\bSetViewMode\s*\(\s*AllView\b", mk):
        yield "MEDIUM", "AllView visibility", m.start(), "AllView can bypass intended data access restrictions."

    for m in re.finditer(r"\bvar\s+(\w+)\s*(?==|;)", mk):
        v = m.group(1)
        if re.search(r"(?<![\w$.])%s\s*=[^;\n]*\b(GetBusObject|GetBusComp|GetService|NewPropertySet)\s*\(" % v, mk):
            yield "LOW", "Untyped Siebel object", m.start(), "Declare a type for '%s' to use the ST engine." % v

    for m in re.finditer(r"\b(\w+)\s*(?::\s*\w+\s*)?=\s*(\w+)\.GetBusComp\s*\(", mk):
        child, parent = m.group(1), m.group(2)
        p = re.search(r"(?<![\w$.])%s\s*=\s*null\b" % parent, mk)
        c = re.search(r"(?<![\w$.])%s\s*=\s*null\b" % child, mk)
        if p and c and p.start() < c.start():
            yield "LOW", "Release order", p.start(), "Release '%s' before its parent '%s'." % (child, parent)
