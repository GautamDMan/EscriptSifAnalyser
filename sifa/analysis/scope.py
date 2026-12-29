"""Variables in an object's (declarations) section, shared by all of its scripts."""
import re

from ..escript.parser import find_functions, scan


def is_declarations(name):
    return name.strip().lower() == "(declarations)"


def var_statements(masked):
    """Yield (offset, body) per `var` statement, following lists that span lines."""
    for m in re.finditer(r"\bvar\b", masked):
        i, depth, last = m.end(), 0, ""
        while i < len(masked):
            c = masked[i]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
                if depth < 0:
                    break
            elif c == ";" and not depth:
                break
            elif c == "\n" and not depth and last and last not in ",=+-*/&|?:.":
                if not re.compile(r"\s*[,=+*/&|?.]").match(masked, i):
                    break
            if not c.isspace():
                last = c
            i += 1
        yield m.start(), masked[m.end():i]


def var_names(masked):
    """Names introduced by `var` statements, including `var a, b : BusComp;`."""
    names = []
    for _pos, stmt in var_statements(masked):
        old = None
        while stmt != old:                    # drop (...), [...] and {...} so their commas are ignored
            old, stmt = stmt, re.sub(r"\([^()]*\)|\[[^\[\]]*\]|\{[^{}]*\}", "", stmt)
        for part in stmt.split(","):
            n = re.match(r"\s*([A-Za-z_$][\w$]*)", part)
            if n:
                names.append(n.group(1))
    return names


def declared_shared(code):
    """Variables declared outside any function in a (declarations) script."""
    mk = scan(code)[1]
    for _n, s, _b, e in reversed(find_functions(mk)):
        mk = mk[:s] + mk[e + 1:]
    return frozenset(var_names(mk))


def local_names(masked_function):
    """Parameters and local variables: these hide a shared variable of the same name."""
    params = re.match(r"\s*function\s+\w+\s*\(([^)]*)\)", masked_function)
    names = set(var_names(masked_function))
    if params:
        names.update(p.split(":")[0].strip() for p in params.group(1).split(","))
    return names


def build_scopes(scripts):
    """Set s["scope"] on each script. Server and browser scripts have separate scopes."""
    groups = {}
    for s in scripts:
        groups.setdefault((s["parent"], s["browser"]), []).append(s)
    for members in groups.values():
        shared = frozenset().union(*(declared_shared(s["code"]) for s in members if is_declarations(s["name"])))
        for s in members:
            is_decl = is_declarations(s["name"])
            used = set()
            if is_decl:
                for other in members:
                    if other is not s:
                        used.update(re.findall(r"[A-Za-z_$][\w$]*", scan(other["code"])[1]))
            s["scope"] = dict(shared=shared, is_decl=is_decl, used_elsewhere=frozenset(used))
