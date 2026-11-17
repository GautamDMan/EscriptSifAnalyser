#!/usr/bin/env python3
"""
Siebel SIF Analyzer - desktop tool
----------------------------------
Open a Siebel Archive (.sif) file, browse its object skeleton, and get
static-analysis findings + optimization suggestions for the eScript inside.

Run:        python sif_analyzer.py [file.sif]
Headless:   python sif_analyzer.py file.sif --cli   (add --raw to skip code formatting)
Build exe:  pyinstaller --onefile --windowed --name SiebelSIFAnalyzer sif_analyzer.py
"""
import bisect
import csv
import html
import os
import queue
import re
import sys
import threading
import xml.etree.ElementTree as ET
from collections import Counter
from ctypes import windll


try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
except ImportError:  # headless environment (--cli still works)
    tk = None

# Enable DPI awareness before creating the root window
try:
    windll.shcore.SetProcessDpiAwareness(1)
except Exception:
    pass

SEV_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
SEV_BG = {"HIGH": "#fde2e2", "MEDIUM": "#ffedd5", "LOW": "#e0f2fe"}
SEV_FG = {"HIGH": "#b91c1c", "MEDIUM": "#c2410c", "LOW": "#0369a1"}
SEV_BG2 = {"HIGH": "#fecaca", "MEDIUM": "#fed7aa", "LOW": "#bae6fd"}   # code-view line highlight
SEV_SOLID = {"HIGH": "#dc2626", "MEDIUM": "#ea580c", "LOW": "#0284c7"}  # gutter markers


# --------------------------------------------------------------------------
# Analysis engine
# --------------------------------------------------------------------------
def scan(code):
    """Return (no_comments, masked). Both keep original length and newlines.
    masked additionally blanks string contents so braces in strings are safe."""
    nc, mk = [], []
    i, n, state = 0, len(code), None
    while i < n:
        c = code[i]
        d = code[i + 1] if i + 1 < n else ""
        if state is None:
            if c == "/" and d == "/":
                state = "line"; nc += "  "; mk += "  "; i += 2; continue
            if c == "/" and d == "*":
                state = "block"; nc += "  "; mk += "  "; i += 2; continue
            if c in "\"'":
                state = c
            nc.append(c); mk.append(c); i += 1
        elif state == "line":
            if c == "\n":
                state = None; nc.append(c); mk.append(c)
            else:
                nc.append(" "); mk.append(" ")
            i += 1
        elif state == "block":
            if c == "*" and d == "/":
                state = None; nc += "  "; mk += "  "; i += 2; continue
            k = "\n" if c == "\n" else " "
            nc.append(k); mk.append(k); i += 1
        else:  # inside a string
            if c == "\\" and i + 1 < n:
                nc += [c, d]; mk += [" ", "\n" if d == "\n" else " "]; i += 2; continue
            if c == state:
                state = None; nc.append(c); mk.append(c)
            elif c == "\n":
                state = None; nc.append(c); mk.append(c)
            else:
                nc.append(c); mk.append(" ")
            i += 1
    return "".join(nc), "".join(mk)


def match(text, i, open_c, close_c):
    depth = 0
    for j in range(i, len(text)):
        if text[j] == open_c:
            depth += 1
        elif text[j] == close_c:
            depth -= 1
            if depth == 0:
                return j
    return len(text) - 1


def find_functions(masked):
    out, last_end = [], -1
    for m in re.finditer(r"\bfunction\s+(\w+)\s*\(", masked):
        if m.start() < last_end:
            continue
        b = masked.find("{", m.end())
        if b < 0:
            continue
        e = match(masked, b, "{", "}")
        out.append((m.group(1), m.start(), b, e))
        last_end = e
    return out


def analyze_script(code, browser=False):
    """Return list of (severity, rule, function, line, suggestion)."""
    nc, mk = scan(code)
    res = []
    line_of = lambda off: nc.count("\n", 0, off) + 1
    funcs = find_functions(mk) or [("(script)", 0, 0, len(mk) - 1)]

    for fname, s, b, e in funcs:
        seg, sm = nc[s:e + 1], mk[s:e + 1]

        def add(sev, rule, off, tip, fname=fname, s=s):
            res.append((sev, rule, fname, line_of(s + off), tip))

        loc = sum(1 for l in seg.splitlines() if l.strip())

        if not browser:
            # 1. Objects never released
            seen = set()
            for m in re.finditer(r"\b(\w+)\s*=\s*[^;=]*?\.\s*(GetBusObject|GetBusComp|GetService|NewPropertySet)\s*\(", seg):
                v = m.group(1)
                if v in seen:
                    continue
                seen.add(v)
                if not re.search(r"\b%s\s*=\s*null\b" % v, seg):
                    add("HIGH", "Object not released", m.start(),
                        "'%s' (%s) is never set to null. Release it, ideally in a finally block, "
                        "to avoid memory leaks in the Object Manager." % (v, m.group(2)))

            # 2. Heavy calls inside loops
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
                for hm in re.finditer(r"\.\s*(ExecuteQuery|GetBusObject|GetBusComp|GetService)\s*\(", seg[k:end + 1]):
                    sev = "MEDIUM" if hm.group(1) == "GetBusComp" else "HIGH"
                    add(sev, "Heavy call inside loop", k + hm.start(),
                        "%s is called inside a loop. Move it outside, cache the object, or restructure "
                        "(e.g. one query with SetSearchExpr using OR) to cut round trips." % hm.group(1))

            # 3. Query hygiene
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

            for m in re.finditer(r"SetSearch(?:Spec|Expr)\s*\(\s*(?:[^,()]+,\s*)?[\"'][^\"']*?(?:LIKE\s*)?\\?[\"']?\s*[*%]", seg):
                if re.search(r"[\"']\s*[*%]|LIKE\s*\\?['\"]\s*[*%]", m.group(0)):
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
            if len(re.findall(r"\b%s\b" % m.group(1), sm)) == 1:
                add("LOW", "Unused variable", m.start(), "'%s' is declared but never used." % m.group(1))
        if fname != "(script)" and not sm[b - s + 1:e - s].strip():
            add("LOW", "Empty function", 0, "Empty handler: delete the script so the engine does not invoke it needlessly.")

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


# --------------------------------------------------------------------------
# eScript formatter (dependency-free, token based)
# --------------------------------------------------------------------------
JS_KEYWORDS = {"var", "function", "if", "else", "for", "while", "do", "return", "try", "catch", "finally",
               "throw", "switch", "case", "default", "break", "continue", "new", "delete", "typeof", "in",
               "null", "true", "false", "this", "with", "void"}
SIEBEL_WORDS = {"TheApplication", "ContinueOperation", "CancelOperation", "ForwardOnly", "ForwardBackward",
                "Clib", "SiebelApp"}
_KW_PAREN = {"if", "for", "while", "switch", "catch", "with", "return", "typeof", "in", "case", "do",
             "else", "throw", "new", "delete", "void"}
_UNARY_AFTER = {"return", "typeof", "case", "in", "delete", "void", "throw"}

_TOKEN_RE = re.compile(r"""
    (?P<ws>\s+)
  | (?P<lc>//[^\n]*)
  | (?P<bc>/\*.*?\*/)
  | (?P<str>"(?:\\.|[^"\\\n])*"?|'(?:\\.|[^'\\\n])*'?)
  | (?P<num>\d[\w.]*)
  | (?P<word>[A-Za-z_$][\w$]*)
  | (?P<op>>>>=|===|!==|<<=|>>=|>>>|\+\+|--|&&|\|\||==|!=|<=|>=|\+=|-=|\*=|/=|%=|<<|>>|&=|\|=|\^=|[{}()\[\];,.:?+\-*/%<>=!&|^~])
  | (?P<other>.)
""", re.X | re.S)
_REGEX_RE = re.compile(r"/(?![*/])(?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n\[])+/[a-z]*")


def tokenize(code):
    """Return [(kind, text, newlines_before, offset)]. Whitespace is dropped."""
    toks, pos, nl = [], 0, 0
    while pos < len(code):
        m = _TOKEN_RE.match(code, pos)
        kind, text = m.lastgroup, m.group()
        if kind == "ws":
            nl += text.count("\n"); pos = m.end(); continue
        if kind == "op" and text in ("/", "/="):
            p = toks[-1] if toks else None
            if p is None or (p[0] == "op" and p[1] not in (")", "]", "}")) or (p[0] == "word" and p[1] in _UNARY_AFTER):
                rm = _REGEX_RE.match(code, pos)
                if rm:
                    kind, text = "str", rm.group()
        toks.append((kind, text, nl, pos)); nl = 0; pos += len(text)
    return toks


class _Fmt:
    def __init__(self, indent):
        self.ind = indent
        self.out, self.cur, self.stack = [], [], []
        self.depth = self.line_ind = self.paren = self.tern = 0
        self.cont = self.pending = self.no_space = self.in_case = self.last_comment = self.last_closed_do = False
        self.prev = None

    def flush(self):
        if self.cur:
            self.out.append(self.ind * (self.line_ind + (1 if self.cont else 0)) + "".join(self.cur))
        self.cur, self.cont, self.pending = [], False, False

    def add(self, text, space=True):
        if not self.cur:
            self.line_ind = self.depth
            self.cur.append(text)
        else:
            self.cur.append((" " if space else "") + text)

    def postfix(self):
        p = self.prev
        return bool(self.cur and p and ((p[0] in ("word", "num") and p[1] not in _UNARY_AFTER) or p[1] in (")", "]")))

    def space_before(self, text, ns):
        p = self.prev
        if p is None:
            return False
        pk, pt = p
        if ns:
            return text[0] == pt[0] and text[0] in "+-"
        if pk == "op" and pt in ("(", "[", ".", "!", "~"):
            return False
        if text in (")", "]", ",", ";", "."):
            return False
        if text == ":":
            return self.tern > 0
        if text in ("++", "--") and self.postfix():
            return False
        if text == "(":
            return pt in _KW_PAREN if pk == "word" else pt not in (")", "]")
        if text == "[":
            return pk == "op" and pt not in (")", "]")
        return True

    def feed(self, kind, text, nl):
        ns, self.no_space = self.no_space, False
        p = self.prev
        is_c = kind in ("lc", "bc")
        attached = False
        if self.pending:
            if is_c and nl == 0:
                pass
            elif (not self.last_comment and p and p[0] == "op" and p[1] == "}" and
                  ((kind == "word" and (text in ("else", "catch", "finally") or (text == "while" and self.last_closed_do)))
                   or (kind == "op" and text in (")", ";", ",", ".")))):
                self.pending, attached = False, True
            else:
                self.flush()

        if is_c:
            if kind == "bc" and "\n" in text:
                base = self.ind * self.depth
                parts = text.split("\n")
                text = parts[0] + "".join("\n" + base + (" " if s.strip().startswith("*") else "") + s.strip() for s in parts[1:])
            if self.cur and self.pending and nl == 0:           # trailing comment after ; { }
                self.cur.append("  " + text); self.flush()
            elif self.cur and nl == 0 and not self.pending:     # inline comment mid-statement
                self.add(text)
                if kind == "lc":
                    self.flush(); self.cont = True
            else:                                               # comment on its own line
                self.flush()
                if nl >= 2 and self.out and self.out[-1] != "":
                    self.out.append("")
                self.add(text); self.pending = True
            self.last_comment = True
            return

        if not self.cur and nl >= 2 and self.out and self.out[-1] != "" and not (p and p[1] == "{") and text != "}":
            self.out.append("")

        if kind == "word" and text in ("case", "default") and not self.cur and self.stack and self.stack[-1]["t"] == "blk":
            top = self.stack[-1]
            if top["case"]:
                self.depth -= 1; top["case"] = False
            self.in_case = True

        if self.cur and nl > 0 and not attached and text not in ("{", ")", "]", ",", ";", ".", "}"):
            self.flush(); self.cont = True                      # keep source line breaks inside statements

        sp = bool(self.cur) and self.space_before(text, ns) if kind != "op" or text not in ("{", "}") else True
        if kind == "op":
            self.op(text, sp, p)
        else:
            self.add(text, sp)
        self.prev, self.last_comment = (kind, text), False

    def op(self, text, sp, p):
        if text == "{":
            blk = (p is None or (p[0] == "op" and p[1] in (")", ";", "{", "}")) or
                   (p[0] == "word" and p[1] in ("else", "do", "try", "finally")))
            self.add("{", sp)
            if blk:
                self.stack.append({"t": "blk", "case": False, "paren": self.paren, "do": bool(p and p[1] == "do")})
                self.paren, self.tern = 0, 0
                self.depth += 1; self.pending = True
            else:
                self.stack.append({"t": "obj"})
        elif text == "}":
            top = self.stack[-1] if self.stack else {"t": "blk", "case": False, "paren": 0}
            if top["t"] == "obj":
                self.stack.pop(); self.add("}", True)
                return
            self.flush()
            if top["case"]:
                self.depth -= 1
            self.depth = max(0, self.depth - 1)
            if self.stack:
                self.stack.pop()
            self.paren, self.last_closed_do = top["paren"], top.get("do", False)
            self.add("}", False); self.pending = True
        elif text == ";":
            self.add(";", False)
            if self.paren == 0 and not (self.stack and self.stack[-1]["t"] == "obj"):
                self.pending, self.tern, self.in_case = True, 0, False
        elif text == ":":
            if self.tern > 0:
                self.add(":", True); self.tern -= 1
            elif self.in_case and self.paren == 0:
                self.add(":", False); self.flush(); self.in_case = False
                if self.stack and self.stack[-1]["t"] == "blk":
                    self.stack[-1]["case"] = True; self.depth += 1
            else:
                self.add(":", False)
        else:
            self.add(text, sp)
            if text == "(":
                self.paren += 1
            elif text == ")":
                self.paren = max(0, self.paren - 1)
            elif text == "?":
                self.tern += 1
            elif text in ("+", "-"):
                if p is None or (p[0] == "op" and p[1] not in (")", "]", "++", "--")) or (p[0] == "word" and p[1] in _UNARY_AFTER):
                    self.no_space = True
            elif text in ("++", "--"):
                if not (p and ((p[0] in ("word", "num") and p[1] not in _UNARY_AFTER) or p[1] in (")", "]"))):
                    self.no_space = True


def format_escript(code, indent="    "):
    f = _Fmt(indent)
    for kind, text, nl, _pos in tokenize(code):
        f.feed(kind, text, nl)
    f.flush()
    while f.out and f.out[-1] == "":
        f.out.pop()
    return "\n".join(f.out)


def _sig(code):
    return [re.sub(r"\s+", "", t[1]) for t in tokenize(code)]


def try_format(code):
    """Return (code, formatted_ok). Falls back to the original if the token stream would change."""
    try:
        out = format_escript(code)
        if out and _sig(out) == _sig(code):
            return out, True
    except Exception:  # noqa
        pass
    return code, False


# --------------------------------------------------------------------------
# SIF model
# --------------------------------------------------------------------------
def load_xml(path):
    with open(path, "rb") as f:
        raw = f.read()
    try:
        return ET.fromstring(raw)
    except ET.ParseError:
        txt = raw.decode("utf-8", errors="replace")
        txt = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]", "", txt)
        txt = re.sub(r"^\s*<\?xml[^>]*\?>", "", txt)
        return ET.fromstring(txt)


def pretty(tag):
    return tag.replace("_", " ").title()


def script_of(el):
    s = el.get("SCRIPT")
    if s and s.strip():
        return s
    if "SCRIPT" in el.tag.upper() and el.text and el.text.strip():
        return el.text
    return None


class Model:
    def __init__(self, root, fmt=True):
        self.root, self.fmt = root, fmt
        self.scripts, self.findings, self._objf = [], [], []
        self.tag_counts = Counter(e.tag for e in root.iter())
        self.tree = self._node(root, None, "")
        self._analyze()
        self._roll(self.tree)

    def _node(self, el, owner, project):
        name = el.get("NAME", "")
        if el.tag == "PROJECT":
            project = name
        node = {"label": "%s: %s" % (pretty(el.tag), name) if name else pretty(el.tag),
                "el": el, "kids": [], "script": None, "objf": []}
        code = script_of(el)
        if code is not None:
            raw = code.replace("\r\n", "\n").replace("\r", "\n")
            text, ok = try_format(raw) if self.fmt else (raw, False)
            self.scripts.append(dict(
                id=len(self.scripts), tag=el.tag, name=name or pretty(el.tag),
                browser="BROWSER" in el.tag.upper(),
                owner_type=pretty(owner.tag) if owner is not None else "",
                owner=owner.get("NAME", "") if owner is not None else "",
                project=project, code=text, raw=raw, formatted=ok, findings=[]))
            node["script"] = len(self.scripts) - 1
        groups = {}
        for ch in el:
            groups.setdefault(ch.tag, []).append(ch)
        n_scripts = sum(1 for ch in el if script_of(ch))
        if n_scripts > 15:
            f = dict(sev="MEDIUM", rule="Heavily scripted object", project=project,
                     owner_type=pretty(el.tag), owner=name, method="", line=0, script=None,
                     tip="%d scripts on one object. Replace simple ones with declarative config "
                         "(calculated fields, user properties, run-time events, workflows)." % n_scripts)
            node["objf"].append(f); self._objf.append(f)
        for tag, items in groups.items():
            kids = [self._node(c, el, project) for c in items]
            if len(kids) > 1:
                node["kids"].append({"label": "%s (%d)" % (pretty(tag), len(kids)), "el": None,
                                     "kids": kids, "script": None, "objf": []})
            else:
                node["kids"] += kids
        return node

    def _analyze(self):
        self.findings = list(self._objf)
        for s in self.scripts:
            for sev, rule, func, line, tip in analyze_script(s["code"], s["browser"]):
                method = s["name"] if func in ("(script)", s["name"]) else "%s > %s" % (s["name"], func)
                f = dict(sev=sev, rule=rule, project=s["project"], owner_type=s["owner_type"],
                         owner=s["owner"], method=method, line=line, tip=tip, script=s["id"])
                s["findings"].append(f); self.findings.append(f)
        self.findings.sort(key=lambda f: (SEV_ORDER[f["sev"]], f["owner"], f["method"], f["line"]))

    def _roll(self, node):
        c = Counter()
        if node["script"] is not None:
            c.update(f["sev"] for f in self.scripts[node["script"]]["findings"])
        c.update(f["sev"] for f in node["objf"])
        for k in node["kids"]:
            c.update(self._roll(k))
        node["c"] = c
        return c


# --------------------------------------------------------------------------
# Reports
# --------------------------------------------------------------------------
COLS = ["sev", "rule", "project", "owner_type", "owner", "method", "line", "tip"]


def write_csv(model, path):
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(["Severity", "Rule", "Project", "Object Type", "Object", "Script", "Line", "Suggestion"])
        for f in model.findings:
            w.writerow([f[c] for c in COLS])


def write_html(model, path, src=""):
    c = Counter(f["sev"] for f in model.findings)
    rows = "".join(
        "<tr class='%s'>%s</tr>" % (f["sev"], "".join("<td>%s</td>" % html.escape(str(f[k])) for k in COLS))
        for f in model.findings)
    doc = """<!doctype html><meta charset="utf-8"><title>SIF Analysis</title>
<style>body{font-family:Segoe UI,Arial,sans-serif;margin:24px}table{border-collapse:collapse;width:100%%;font-size:13px}
td,th{border:1px solid #ddd;padding:5px 8px;text-align:left;vertical-align:top}th{background:#f3f4f6}
.HIGH{background:%s}.MEDIUM{background:%s}.LOW{background:%s}</style>
<h2>Siebel SIF analysis</h2><p>%s<br>Scripts analysed: %d &middot; High: %d &middot; Medium: %d &middot; Low: %d</p>
<table><tr><th>Severity</th><th>Rule</th><th>Project</th><th>Type</th><th>Object</th><th>Script</th><th>Line</th><th>Suggestion</th></tr>%s</table>""" % (
        SEV_BG["HIGH"], SEV_BG["MEDIUM"], SEV_BG["LOW"], html.escape(src), len(model.scripts),
        c["HIGH"], c["MEDIUM"], c["LOW"], rows)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)


def summary_text(model, path):
    c = Counter(f["sev"] for f in model.findings)
    loc = sum(s["code"].count("\n") + 1 for s in model.scripts)
    out = ["FILE: %s" % path, "",
           "Scripts analysed : %d (%d server, %d browser)" % (
               len(model.scripts), sum(1 for s in model.scripts if not s["browser"]),
               sum(1 for s in model.scripts if s["browser"])),
           "Lines of script  : {:,}".format(loc), "",
           "FINDINGS  (total %d)" % len(model.findings),
           "  High   : %d" % c["HIGH"], "  Medium : %d" % c["MEDIUM"], "  Low    : %d" % c["LOW"], "",
           "TOP RULES"]
    out += ["  %4d  %s" % (n, r) for r, n in Counter(f["rule"] for f in model.findings).most_common(10)] or ["  none"]
    out += ["", "MOST AFFECTED OBJECTS"]
    out += ["  %4d  %s: %s" % (n, t, o) for (t, o), n in
            Counter((f["owner_type"], f["owner"]) for f in model.findings).most_common(10)] or ["  none"]
    out += ["", "LARGEST SCRIPTS"]
    big = sorted(model.scripts, key=lambda s: -s["code"].count("\n"))[:10]
    out += ["  %5d lines  %s > %s" % (s["code"].count("\n") + 1, s["owner"], s["name"]) for s in big] or ["  none"]
    out += ["", "ELEMENT TYPES IN FILE"]
    out += ["  %5d  %s" % (n, t) for t, n in model.tag_counts.most_common(12)]
    return "\n".join(out)


# --------------------------------------------------------------------------
# Desktop UI
# --------------------------------------------------------------------------
class App:
    def __init__(self, root):
        self.root, self.model, self.path = root, None, ""
        self.node_of, self.cur_lines, self.cur_script = {}, {}, None
        self.xml_root, self.cur_findings = None, []
        self.fmt_var = tk.BooleanVar(value=True)
        root.title("Siebel SIF Analyzer")
        root.geometry("1300x780"); root.minsize(950, 520)

        st = ttk.Style()
        try:
            st.theme_use("clam")
        except tk.TclError:
            pass
        # Work around Tk 8.6.9 treeview tag-colour bug
        for opt in ("foreground", "background"):
            st.map("Treeview", **{opt: [e for e in st.map("Treeview", query_opt=opt) if e[:2] != ("!disabled", "!selected")]})
        st.configure("Treeview", rowheight=22)

        self._toolbar(); self._body(); self._statusbar()
        root.bind("<Control-o>", lambda e: self.open_file())

    # ---- layout ----
    def _toolbar(self):
        bar = ttk.Frame(self.root, padding=6); bar.pack(fill="x")
        ttk.Button(bar, text="Open SIF file...", command=self.open_file).pack(side="left")
        ttk.Button(bar, text="Export report...", command=self.export).pack(side="left", padx=6)
        self.file_lbl = ttk.Label(bar, text="No file loaded", foreground="#555")
        self.file_lbl.pack(side="left", padx=10)
        ttk.Checkbutton(bar, text="Format code", variable=self.fmt_var, command=self.reanalyze).pack(side="left", padx=8)
        self.sev_var, self.q_var = tk.StringVar(value="All"), tk.StringVar()
        cb = ttk.Combobox(bar, textvariable=self.sev_var, values=["All", "HIGH", "MEDIUM", "LOW"], width=9, state="readonly")
        cb.pack(side="right"); ttk.Label(bar, text="Severity:").pack(side="right", padx=4)
        ent = ttk.Entry(bar, textvariable=self.q_var, width=26); ent.pack(side="right", padx=8)
        ttk.Label(bar, text="Filter findings:").pack(side="right")
        cb.bind("<<ComboboxSelected>>", lambda e: self.refresh_findings())
        self.q_var.trace_add("write", lambda *a: self.refresh_findings())

    def _body(self):
        pw = ttk.PanedWindow(self.root, orient="horizontal"); pw.pack(fill="both", expand=True)
        left = ttk.Frame(pw); pw.add(left, weight=1)
        ttk.Label(left, text=" Skeleton", font=("TkDefaultFont", 10, "bold")).pack(anchor="w")
        self.tree = ttk.Treeview(left, show="tree", selectmode="browse")
        sy = ttk.Scrollbar(left, command=self.tree.yview); sx = ttk.Scrollbar(left, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=sy.set, xscrollcommand=sx.set)
        sx.pack(side="bottom", fill="x"); sy.pack(side="right", fill="y"); self.tree.pack(fill="both", expand=True)
        self.tree.column("#0", width=380, minwidth=2000, stretch=False)
        for s, col in SEV_FG.items():
            self.tree.tag_configure(s, foreground=col)
        self.tree.bind("<<TreeviewSelect>>", self.on_select)

        self.nb = ttk.Notebook(pw); pw.add(self.nb, weight=3)
        self.tab_sum, self.tab_find, self.tab_script, self.tab_det = (ttk.Frame(self.nb) for _ in range(4))
        for t, n in ((self.tab_sum, "Summary"), (self.tab_find, "Findings"), (self.tab_script, "Script"), (self.tab_det, "Details")):
            self.nb.add(t, text=n)

        self.sum_text = self._text(self.tab_sum, font=("Consolas", 10))
        self.det_text = self._text(self.tab_det, font=("Consolas", 10))

        # findings
        cols = ("sev", "rule", "owner", "method", "line")
        self.ftree = ttk.Treeview(self.tab_find, columns=cols, show="headings", selectmode="browse")
        for c, w in zip(cols, (70, 220, 220, 230, 50)):
            self.ftree.heading(c, text=c.title(), command=lambda c=c: self.sort_findings(c))
            self.ftree.column(c, width=w, anchor="e" if c == "line" else "w")
        fs = ttk.Scrollbar(self.tab_find, command=self.ftree.yview); self.ftree.configure(yscrollcommand=fs.set)
        self.tip = self._text(self.tab_find, height=5, side="bottom", wrap="word", expand=False)
        fs.pack(side="right", fill="y"); self.ftree.pack(fill="both", expand=True)
        for s, col in SEV_BG.items():
            self.ftree.tag_configure(s, background=col)
        self.ftree.bind("<<TreeviewSelect>>", self.on_finding)
        self.ftree.bind("<Double-1>", self.on_finding_open)

        # script viewer
        self.script_hdr = ttk.Label(self.tab_script, text="Select a script in the skeleton or double-click a finding.", padding=4)
        self.script_hdr.pack(fill="x")
        self.line_info = ttk.Label(self.tab_script, text="", wraplength=1000, padding=4, foreground="#7c2d12")
        self.line_info.pack(side="bottom", fill="x")
        iss = ttk.Frame(self.tab_script); iss.pack(side="bottom", fill="x")
        self.sissues = ttk.Treeview(iss, columns=("sev", "line", "msg"), show="headings", height=5, selectmode="browse")
        for c, w, an, t in (("sev", 80, "w", "Severity"), ("line", 55, "e", "Line"), ("msg", 900, "w", "Issue and suggestion")):
            self.sissues.heading(c, text=t); self.sissues.column(c, width=w, anchor=an, stretch=(c == "msg"))
        isb = ttk.Scrollbar(iss, command=self.sissues.yview); self.sissues.configure(yscrollcommand=isb.set)
        isb.pack(side="right", fill="y"); self.sissues.pack(fill="x")
        for sv, col in SEV_BG.items():
            self.sissues.tag_configure(sv, background=col)
        self.sissues.bind("<<TreeviewSelect>>", self.on_issue)
        box = ttk.Frame(self.tab_script); box.pack(fill="both", expand=True)
        mono = ("Consolas", 10)
        self.gutter = tk.Text(box, width=6, font=mono, bg="#f3f4f6", fg="#6b7280", bd=0, state="disabled", takefocus=0, cursor="arrow")
        self.stext = tk.Text(box, font=mono, wrap="none", undo=False, state="disabled", tabs="32")
        sb = ttk.Scrollbar(box, command=lambda *a: (self.gutter.yview(*a), self.stext.yview(*a)))
        sbx = ttk.Scrollbar(box, orient="horizontal", command=self.stext.xview)
        self.stext.configure(yscrollcommand=lambda a, b: (sb.set(a, b), self.gutter.yview_moveto(a)), xscrollcommand=sbx.set)
        sb.pack(side="right", fill="y"); sbx.pack(side="bottom", fill="x")
        self.gutter.pack(side="left", fill="y"); self.stext.pack(side="left", fill="both", expand=True)
        for sv in ("LOW", "MEDIUM", "HIGH"):
            self.stext.tag_configure(sv, background=SEV_BG2[sv])
            self.gutter.tag_configure("g" + sv, background=SEV_SOLID[sv], foreground="#ffffff")
        for tag, col in (("com", "#6b7280"), ("str", "#047857"), ("kw", "#1d4ed8"), ("sb", "#7c3aed"), ("num", "#b45309")):
            self.stext.tag_configure(tag, foreground=col)
        self.stext.tag_configure("focus", background="#fde047")
        self.stext.bind("<ButtonRelease-1>", self.on_script_click)
        self.gutter.bind("<MouseWheel>", lambda e: (self.stext.yview_scroll(-1 * (e.delta // 120), "units"), "break")[1])

    def _text(self, parent, side="top", expand=True, **kw):
        kw.setdefault("wrap", "none")
        t = tk.Text(parent, state="disabled", **kw)
        sb = ttk.Scrollbar(parent, command=t.yview); t.configure(yscrollcommand=sb.set)
        if side == "top":
            sb.pack(side="right", fill="y")
        t.pack(side=side, fill="both" if expand else "x", expand=expand)
        return t

    def _statusbar(self):
        f = ttk.Frame(self.root); f.pack(fill="x", side="bottom")
        self.status = tk.StringVar(value="Ready. Open a .sif file (Ctrl+O).")
        ttk.Label(f, textvariable=self.status, padding=4).pack(side="left")
        self.progress = ttk.Progressbar(f, mode="indeterminate", length=120)
        self.progress.pack(side="right", padx=6)

    @staticmethod
    def _set(widget, text):
        widget.configure(state="normal"); widget.delete("1.0", "end"); widget.insert("1.0", text); widget.configure(state="disabled")

    # ---- loading ----
    def open_file(self, path=None):
        path = path or filedialog.askopenfilename(title="Open SIF file", filetypes=[("Siebel SIF", "*.sif *.xml"), ("All files", "*.*")])
        if not path:
            return
        fmt = self.fmt_var.get()

        def task():
            r = load_xml(path)
            return r, Model(r, fmt)
        self._start(task, path, "Parsing and analysing %s ..." % os.path.basename(path))

    def reanalyze(self):
        """Re-run analysis after toggling 'Format code' (line numbers change with formatting)."""
        if not self.xml_root:
            return
        fmt, r = self.fmt_var.get(), self.xml_root
        self._start(lambda: (r, Model(r, fmt)), self.path, "Re-analysing ...", keep_view=True)

    def _start(self, task, path, msg, keep_view=False):
        self.status.set(msg); self.progress.start(12)
        q = queue.Queue()

        def work():
            try:
                q.put(("ok", task()))
            except Exception as ex:  # noqa
                q.put(("err", ex))
        threading.Thread(target=work, daemon=True).start()
        self.root.after(100, lambda: self._poll(q, path, keep_view))

    def _poll(self, q, path, keep_view):
        try:
            kind, val = q.get_nowait()
        except queue.Empty:
            self.root.after(100, lambda: self._poll(q, path, keep_view)); return
        self.progress.stop()
        if kind == "err":
            self.status.set("Failed to load file.")
            messagebox.showerror("Could not read SIF", "%s: %s" % (type(val).__name__, val)); return
        tab = self.nb.select()
        self.xml_root, self.model = val
        self.path = path
        self.file_lbl.config(text=os.path.basename(path))
        self.tree.delete(*self.tree.get_children()); self.node_of.clear()
        self._insert("", self.model.tree)
        self._set(self.sum_text, summary_text(self.model, path))
        self.refresh_findings()
        if keep_view and self.cur_script is not None and self.cur_script < len(self.model.scripts):
            if tab == str(self.tab_script):
                self.show_script(self.cur_script)
            else:
                self.nb.select(tab)
        else:
            self.cur_script = None
            self.nb.select(self.tab_sum)
        c = Counter(f["sev"] for f in self.model.findings)
        self.status.set("%d scripts | %d findings (High %d, Medium %d, Low %d) | %s" % (
            len(self.model.scripts), len(self.model.findings), c["HIGH"], c["MEDIUM"], c["LOW"],
            "code formatted" if self.model.fmt else "original code"))

    def _insert(self, parent, node, depth=0):
        n = sum(node["c"].values())
        label = ("> " if node["script"] is not None else "") + node["label"] + ("   (%d issue%s)" % (n, "" if n == 1 else "s") if n else "")
        worst = next((s for s in ("HIGH", "MEDIUM", "LOW") if node["c"].get(s)), "")
        iid = self.tree.insert(parent, "end", text=label, open=depth < 2, tags=(worst,) if worst else ())
        self.node_of[iid] = node
        for k in node["kids"]:
            self._insert(iid, k, depth + 1)

    # ---- findings ----
    def refresh_findings(self):
        self.ftree.delete(*self.ftree.get_children())
        if not self.model:
            return
        sev, q = self.sev_var.get(), self.q_var.get().lower().strip()
        for i, f in enumerate(self.model.findings):
            if sev != "All" and f["sev"] != sev:
                continue
            if q and q not in " ".join(str(f[k]) for k in COLS).lower():
                continue
            self.ftree.insert("", "end", iid=str(i), tags=(f["sev"],),
                              values=(f["sev"], f["rule"], f["owner"], f["method"], f["line"] or ""))

    def sort_findings(self, col):
        rev = getattr(self, "_rev", False) and getattr(self, "_col", "") == col
        self._col, self._rev = col, not rev
        key = (lambda i: SEV_ORDER[self.ftree.set(i, col)]) if col == "sev" else \
              (lambda i: int(self.ftree.set(i, col) or 0)) if col == "line" else (lambda i: self.ftree.set(i, col).lower())
        for pos, i in enumerate(sorted(self.ftree.get_children(), key=key, reverse=rev)):
            self.ftree.move(i, "", pos)

    def _current_finding(self):
        sel = self.ftree.selection()
        return self.model.findings[int(sel[0])] if sel and self.model else None

    def on_finding(self, _e=None):
        f = self._current_finding()
        if f:
            self._set(self.tip, "[%s] %s\n%s > %s  (line %s)\n\n%s" % (
                f["sev"], f["rule"], f["owner"], f["method"] or "-", f["line"] or "-", f["tip"]))

    def on_finding_open(self, _e=None):
        f = self._current_finding()
        if f and f["script"] is not None:
            self.show_script(f["script"], f["line"])

    # ---- skeleton selection ----
    def on_select(self, _e=None):
        sel = self.tree.selection()
        node = self.node_of.get(sel[0]) if sel else None
        if not node:
            return
        if node["script"] is not None:
            self.show_script(node["script"])
        el, lines = node["el"], []
        if el is not None:
            lines.append(node["label"]); lines.append("=" * len(node["label"]))
            for k, v in el.attrib.items():
                v = "<%d chars>" % len(v) if k == "SCRIPT" else v
                lines.append("%-28s %s" % (k, v[:300]))
            kinds = Counter(c.tag for c in el)
            if kinds:
                lines += ["", "Children:"] + ["  %-34s %d" % (t, n) for t, n in kinds.items()]
        else:
            lines.append(node["label"])
        n = sum(node["c"].values())
        lines += ["", "Findings in this subtree: %d" % n]
        self._set(self.det_text, "\n".join(lines))
        if node["script"] is None:
            self.nb.select(self.tab_det)

    # ---- script view ----
    @staticmethod
    def _idx(starts, off):
        ln = bisect.bisect_right(starts, off)
        return "%d.%d" % (ln, off - starts[ln - 1])

    def show_script(self, sid, line=None):
        s = self.model.scripts[sid]
        self.cur_script = sid
        state = "formatted" if s["formatted"] else ("original (could not format)" if self.model.fmt else "original")
        self.script_hdr.config(text="%s  >  %s  >  %s    [%s script | %d lines | %s | %d findings]" % (
            s["project"], s["owner"], s["name"], "browser" if s["browser"] else "server",
            s["code"].count("\n") + 1, state, len(s["findings"])))
        code, t = s["code"], self.stext
        t.configure(state="normal"); t.delete("1.0", "end"); t.insert("1.0", code)
        for tag in ("HIGH", "MEDIUM", "LOW", "focus", "com", "str", "kw", "sb", "num"):
            t.tag_remove(tag, "1.0", "end")
        starts = [0] + [m.end() for m in re.finditer("\n", code)]
        for kind, text, _nl, pos in tokenize(code):
            tag = {"lc": "com", "bc": "com", "str": "str", "num": "num"}.get(kind)
            if kind == "word":
                tag = "kw" if text in JS_KEYWORDS else ("sb" if text in SIEBEL_WORDS else None)
            if tag:
                t.tag_add(tag, self._idx(starts, pos), self._idx(starts, pos + len(text)))
        self.cur_lines = {}
        for f in s["findings"]:
            if f["line"] > 0:
                self.cur_lines.setdefault(f["line"], []).append(f)
        worst = {ln: min((f["sev"] for f in fl), key=SEV_ORDER.get) for ln, fl in self.cur_lines.items()}
        for ln, sv in worst.items():
            t.tag_add(sv, "%d.0" % ln, "%d.0 lineend+1c" % ln)
        t.configure(state="disabled")

        g = self.gutter
        g.configure(state="normal"); g.delete("1.0", "end")
        g.insert("1.0", "\n".join("%4d " % i for i in range(1, len(starts) + 1)))
        for g_tag in ("gHIGH", "gMEDIUM", "gLOW"):
            g.tag_remove(g_tag, "1.0", "end")
        for ln, sv in worst.items():
            g.tag_add("g" + sv, "%d.0" % ln, "%d.0 lineend" % ln)
        g.configure(state="disabled")

        self.cur_findings = sorted(s["findings"], key=lambda f: (f["line"], SEV_ORDER[f["sev"]]))
        self.sissues.delete(*self.sissues.get_children())
        for i, f in enumerate(self.cur_findings):
            self.sissues.insert("", "end", iid=str(i), tags=(f["sev"],),
                                values=(f["sev"], f["line"], "%s - %s" % (f["rule"], f["tip"])))
        self.nb.select(self.tab_script)
        self.focus_line(line)

    def focus_line(self, line):
        t = self.stext
        t.tag_remove("focus", "1.0", "end")
        fl = []
        if line and line > 0:
            t.tag_add("focus", "%d.0" % line, "%d.0 lineend+1c" % line)
            t.tag_raise("focus"); t.see("%d.0" % line)
            fl = self.cur_lines.get(line, [])
        self.line_info.config(text="\n".join("[%s] %s: %s" % (f["sev"], f["rule"], f["tip"]) for f in fl)
                              or ("No findings on line %d." % line if line else
                                  "Coloured lines have findings. Click a line or pick an issue below."))

    def on_issue(self, _e=None):
        sel = self.sissues.selection()
        if sel:
            self.focus_line(self.cur_findings[int(sel[0])]["line"])

    def on_script_click(self, e):
        self.focus_line(int(self.stext.index("@%d,%d" % (e.x, e.y)).split(".")[0]))

    # ---- export ----
    def export(self):
        if not self.model:
            messagebox.showinfo("Nothing to export", "Open a SIF file first."); return
        p = filedialog.asksaveasfilename(defaultextension=".html", initialfile="sif_analysis",
                                         filetypes=[("HTML report", "*.html"), ("CSV (Excel)", "*.csv")])
        if not p:
            return
        (write_csv if p.lower().endswith(".csv") else lambda m, x: write_html(m, x, self.path))(self.model, p)
        self.status.set("Report saved: %s" % p)


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if "--cli" in sys.argv:
        if not args:
            sys.exit("usage: sif_analyzer.py file.sif --cli")
        m = Model(load_xml(args[0]), fmt="--raw" not in sys.argv)
        print(summary_text(m, args[0]), "\n")
        for f in m.findings:
            print("[%-6s] %s > %s | line %s | %s: %s" % (f["sev"], f["owner"], f["method"], f["line"], f["rule"], f["tip"]))
        return
    if tk is None:
        sys.exit("Tkinter is not available in this Python install.")
    root = tk.Tk()
    app = App(root)
    if "--raw" in sys.argv:
        app.fmt_var.set(False)
    if args:
        root.after(200, lambda: app.open_file(args[0]))
    root.mainloop()


if __name__ == "__main__":
    main()
