"""Extract references to other objects from scripts."""
import re

from ..escript.formatter import JS_KEYWORDS
from ..escript.parser import find_functions, scan


# Dependency extraction
REF_ATTRS = {  # attribute on a repository element -> (target object type, edge kind)
    "BUSINESS_COMPONENT": ("BUSINESS_COMPONENT", "config: business component"),
    "PARENT_BUSINESS_COMPONENT": ("BUSINESS_COMPONENT", "config: link parent"),
    "CHILD_BUSINESS_COMPONENT": ("BUSINESS_COMPONENT", "config: link child"),
    "BUSINESS_OBJECT": ("BUSINESS_OBJECT", "config: business object"),
    "APPLET": ("APPLET", "config: applet"),
    "BUSINESS_SERVICE": ("BUSINESS_SERVICE", "config: business service"),
}


_Q = r"""\(\s*["']([^"'\n]+)["'](?!\s*\+)"""   # (?!\s*\+): "Name " + x is a dynamic name, not the literal "Name "


_RX_SVC = re.compile(r"\.\s*GetService\s*" + _Q)


_RX_SVC_VAR = re.compile(r"\b(\w+)\s*(?::\s*\w+\s*)?=\s*[^;=]*?\.\s*GetService\s*" + _Q)


_RX_INVOKE = re.compile(r"\b(\w+)\s*\.\s*InvokeMethod\s*" + _Q)


_RX_BO = re.compile(r"\.\s*GetBusObject\s*" + _Q)


_RX_BC = re.compile(r"\.\s*GetBusComp\s*" + _Q)


_RX_WF = re.compile(r"""["']ProcessName["']\s*,\s*["']([^"'\n]+)["']""")


_RX_CALL = re.compile(r"(?<![.\w$])([A-Za-z_$][\w$]*)\s*\(")


_RX_THIS_CALL = re.compile(r"\bthis\s*\.\s*([A-Za-z_$][\w$]*)\s*\(")


_RX_VIEW = re.compile(r"\.\s*GotoView\s*" + _Q)


_RX_IO = re.compile(r"""["']IntObjectName["']\s*,\s*["']([^"'\n]+)["']""")


_RX_LOV = re.compile(r"""(?:InvokeMethod\s*\(\s*["'](?:LookupValue|LookupName)["']\s*,|\b(?:LookupValue|LookupName)\s*\()\s*["']([^"'\n]+)["']""")


_RX_BC_VAR = re.compile(r"\b(\w+)\s*(?::\s*\w+\s*)?=\s*[^;=]*?\.\s*GetBusComp\s*" + _Q)


_FIELD_OPS = {"GetFieldValue": "read", "GetFormattedFieldValue": "read", "SetFieldValue": "write", "SetFormattedFieldValue": "write",
              "ActivateField": "activate", "SetSearchSpec": "search"}


_RX_FIELD = re.compile(r"\b(\w+)\s*\.\s*(%s)\s*\(\s*[\"']([^\"'\n]+)[\"']" % "|".join(_FIELD_OPS))


# GetService/GetBusObject/GetBusComp whose name is not a plain string literal (variable, expression, concatenation)
_RX_DYN = re.compile(r"""\.\s*(GetService|GetBusObject|GetBusComp)\s*\(\s*((?![\s"'])[^)\n]{1,80}|["'][^"'\n]*["']\s*\+[^)\n]{0,60})""")


def extract_refs(code):
    """Return (refs, calls, function_names).
    refs  = [(target_type, target_name, kind, function, line, detail)]
    calls = [(function, called_identifier, line)] candidates for in-object function calls."""
    nc, mk = scan(code)
    funcs = find_functions(mk) or [("(script)", 0, 0, len(mk) - 1)]
    refs, calls = [], []
    for fname, s, b, e in funcs:
        seg = nc[s:e + 1]
        ln = lambda m, s=s: nc.count("\n", 0, s + m.start()) + 1
        svc = {m.group(1): m.group(2) for m in _RX_SVC_VAR.finditer(seg)}
        for m in _RX_SVC.finditer(seg):
            refs.append(("BUSINESS_SERVICE", m.group(1), "calls service", fname, ln(m), ""))
        for m in _RX_INVOKE.finditer(seg):
            if m.group(1) in svc:
                refs.append(("BUSINESS_SERVICE", svc[m.group(1)], "calls service", fname, ln(m), "method " + m.group(2)))
        for m in _RX_BO.finditer(seg):
            refs.append(("BUSINESS_OBJECT", m.group(1), "uses business object", fname, ln(m), ""))
        for m in _RX_BC.finditer(seg):
            refs.append(("BUSINESS_COMPONENT", m.group(1), "uses business component", fname, ln(m), ""))
        for m in _RX_WF.finditer(seg):
            refs.append(("WORKFLOW_PROCESS", m.group(1), "runs workflow", fname, ln(m), ""))
        for m in _RX_VIEW.finditer(seg):
            refs.append(("VIEW", m.group(1), "navigates to view", fname, ln(m), ""))
        for m in _RX_IO.finditer(seg):
            refs.append(("INTEGRATION_OBJECT", m.group(1), "uses integration object", fname, ln(m), ""))
        for rx in (_RX_CALL, _RX_THIS_CALL):
            for m in rx.finditer(seg):
                if m.group(1) not in JS_KEYWORDS:
                    calls.append((fname, m.group(1), ln(m)))
    return refs, calls, [f[0] for f in funcs]


def extract_usage(code, owner_bc=None):
    """What a script does with objects that live outside it. Returns a dict:
    fields  = [(bc, field, op, function, line)]   fields touched on a business component (op: read/write/activate/search)
    lovs    = [(lov_type, function, line)]        List-of-Values types looked up (data, never inside a SIF)
    dynamic = [(call, expression, function, line)] object names that are built at run time and cannot be resolved
    owner_bc = name of the BC the script belongs to, so that this.GetFieldValue(...) can be attributed."""
    nc, mk = scan(code)
    funcs = find_functions(mk) or [("(script)", 0, 0, len(mk) - 1)]
    out = dict(fields=[], lovs=[], dynamic=[])
    for fname, s, b, e in funcs:
        seg = nc[s:e + 1]
        ln = lambda m, s=s: nc.count("\n", 0, s + m.start()) + 1
        names = {}                                     # variable -> set of BC names it is assigned from
        for m in _RX_BC_VAR.finditer(seg):
            names.setdefault(m.group(1), set()).add(m.group(2))
        if owner_bc:
            names.setdefault("this", set()).add(owner_bc)
        for m in _RX_FIELD.finditer(seg):
            bcs = names.get(m.group(1))
            if bcs and len(bcs) == 1:                  # skip variables that point at different BCs in one function
                out["fields"].append((next(iter(bcs)), m.group(3), _FIELD_OPS[m.group(2)], fname, ln(m)))
        for m in _RX_LOV.finditer(seg):
            out["lovs"].append((m.group(1), fname, ln(m)))
        for m in _RX_DYN.finditer(seg):
            out["dynamic"].append((m.group(1), m.group(2).strip(), fname, ln(m)))
    return out
