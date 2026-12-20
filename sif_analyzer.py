#!/usr/bin/env python3
"""
Siebel SIF Analyzer - desktop tool
----------------------------------
Open a Siebel Archive (.sif) file, browse its object skeleton, and get
static-analysis findings + optimization suggestions for the eScript inside.

Run:        python sif_analyzer.py [file.sif]
Headless:   python sif_analyzer.py file.sif --cli   (add --raw to skip code formatting)
AI bundle: python sif_analyzer.py file.sif --bundle OUTPUT_DIR [--no-redact] [--no-zip]
Missing:    python sif_analyzer.py file.sif --gaps [report.csv|.md|.json]   (objects you still need to export)
Build exe:  pyinstaller --onefile --windowed --name SiebelSIFAnalyzer sif_analyzer.py
"""
import bisect
import codecs
import colorsys
import csv
import difflib
import html
import io
import json
import math
import os
import queue
import re
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
import zipfile
import xml.etree.ElementTree as ET
from collections import Counter

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
except ImportError:  # headless environment (--cli still works)
    tk = None

if tk is not None:
    # ttk.Treeview cannot list its tags, so remember what was configured. The theme switcher re-tones them.
    _tv_tag_configure = ttk.Treeview.tag_configure

    def _tv_tag_configure_rec(self, tagname, option=None, **kw):
        if kw:
            self.__dict__.setdefault("_sif_tags", {}).setdefault(tagname, {}).update(kw)
        return _tv_tag_configure(self, tagname, option, **kw)
    ttk.Treeview.tag_configure = _tv_tag_configure_rec

SEV_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
SEV_BG = {"HIGH": "#fde2e2", "MEDIUM": "#ffedd5", "LOW": "#e0f2fe"}
SEV_FG = {"HIGH": "#b91c1c", "MEDIUM": "#c2410c", "LOW": "#0369a1"}
SEV_BG2 = {"HIGH": "#fecaca", "MEDIUM": "#fed7aa", "LOW": "#bae6fd"}   # code-view line highlight
SEV_SOLID = {"HIGH": "#dc2626", "MEDIUM": "#ea580c", "LOW": "#0284c7"}  # gutter markers
TYPE_COLORS = {"BUSINESS_SERVICE": "#dbeafe", "BUSINESS_COMPONENT": "#dcfce7", "BUSINESS_OBJECT": "#fef9c3",
               "APPLET": "#fae8ff", "WORKFLOW_PROCESS": "#ffe4e6", "VIEW": "#e0e7ff"}


# Dark palette. Every other colour in the app is derived from its light value by dark_color().
DARK = dict(bg="#1f2023", bg2="#2a2c30", field="#1c1c1c", fg="#e5e7eb", muted="#9ca3af", border="#3b3f45",
            btn="#34373d", btn_hover="#40444b", btn_active="#4b5058", sel="#2f5fb3", sel_off="#34476b",
            selfg="#ffffff", trough="#17181a", accent="#60a5fa")


def dark_color(rgb, kind):
    """Re-tone a light-theme colour for a dark background. kind: 'bg' (fills) or 'fg' (text/lines)."""
    h, l, s = colorsys.rgb_to_hls(*(v / 255.0 for v in rgb))
    grey = s < 0.15
    if kind == "bg":
        l2 = 0.11 + (1 - l) * 0.6 if grey else 0.13 + (1 - l) * 0.5
        s = s if grey else s * 0.6
    else:
        l2 = min(max(1 - l, 0.68 if grey else 0.66), 0.92)
    r, g, b = colorsys.hls_to_rgb(h, l2, s)
    return "#%02x%02x%02x" % (round(r * 255), round(g * 255), round(b * 255))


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
  | (?P<bc>/\*.*?(?:\*/|\Z))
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
        self.cur_bc = False      # current line holds a one-line /* */ comment
        self.src = ""            # original source (to measure comment columns)
        self.prev = None

    def flush(self):
        if self.cur:
            self.out.append(self.ind * (self.line_ind + (1 if self.cont else 0)) + "".join(self.cur))
        self.cur, self.cont, self.pending, self.cur_bc = [], False, False, False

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

    def block_comment(self, text, pos, depth):
        """Re-indent the continuation lines of a /* ... */ comment, keeping their relative layout."""
        base = self.ind * depth
        lines = [l.expandtabs(4) for l in text.split("\n")]
        rest = lines[1:]
        prefix = self.src[self.src.rfind("\n", 0, pos) + 1:pos].expandtabs(4)
        body = [r for r in rest if r.strip()]
        star = bool(body) and all(r.lstrip().startswith("*") for r in body)
        if not prefix.strip():
            col = len(prefix)                       # comment starts its own line: keep offsets relative to it
        else:                                       # comment follows code: align to the least-indented line
            col = min((len(r) - len(r.lstrip()) for r in body), default=0) - (1 if star else 0)
        out = [lines[0].rstrip()]
        for r in rest:
            if not r.strip():
                out.append("")
            else:
                out.append(base + " " * max(0, len(r) - len(r.lstrip()) - col) + r.strip())
        return "\n".join(out)

    def feed(self, kind, text, nl, pos=0):
        ns, self.no_space = self.no_space, False
        p = self.prev
        is_c = kind in ("lc", "bc")
        attached = False
        if self.pending:
            if is_c and nl == 0:
                pass
            elif self.last_comment and self.cur_bc and nl == 0:
                self.pending, attached = False, True            # code after a one-line /* */ stays on its line
            elif (not self.last_comment and p and p[0] == "op" and p[1] == "}" and
                  ((kind == "word" and (text in ("else", "catch", "finally") or (text == "while" and self.last_closed_do)))
                   or (kind == "op" and text in (")", ";", ",", ".")))):
                self.pending, attached = False, True
            else:
                self.flush()

        if is_c:
            trailing = bool(self.cur) and nl == 0
            if kind == "bc" and "\n" in text:
                text = self.block_comment(text, pos, self.line_ind if trailing else self.depth)
            if trailing and self.pending:                       # trailing comment after ; { }
                self.cur.append("  " + text); self.flush()
            elif trailing:                                      # comment in the middle of a statement
                self.cur.append(("  " if kind == "lc" else " ") + text)
                if kind == "lc":
                    self.flush(); self.cont = True
            else:                                               # comment on its own line
                self.flush()
                if nl >= 2 and self.out and self.out[-1] != "" and not (p and p[1] == "{"):
                    self.out.append("")
                self.add(text); self.pending = True
                self.cur_bc = kind == "bc" and "\n" not in text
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
            if not self.cur:
                self.cont = False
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
                self.add(":", False); self.in_case = False; self.pending = True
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
    f.src = code
    for kind, text, nl, pos in tokenize(code):
        f.feed(kind, text, nl, pos)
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
# Complexity / maintainability metrics
# --------------------------------------------------------------------------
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


# --------------------------------------------------------------------------
# Dependency extraction
# --------------------------------------------------------------------------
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
_RX_SVC_VAR = re.compile(r"\b(\w+)\s*=\s*[^;=]*?\.\s*GetService\s*" + _Q)
_RX_INVOKE = re.compile(r"\b(\w+)\s*\.\s*InvokeMethod\s*" + _Q)
_RX_BO = re.compile(r"\.\s*GetBusObject\s*" + _Q)
_RX_BC = re.compile(r"\.\s*GetBusComp\s*" + _Q)
_RX_WF = re.compile(r"""["']ProcessName["']\s*,\s*["']([^"'\n]+)["']""")
_RX_CALL = re.compile(r"(?<![.\w$])([A-Za-z_$][\w$]*)\s*\(")
_RX_THIS_CALL = re.compile(r"\bthis\s*\.\s*([A-Za-z_$][\w$]*)\s*\(")
_RX_VIEW = re.compile(r"\.\s*GotoView\s*" + _Q)
_RX_IO = re.compile(r"""["']IntObjectName["']\s*,\s*["']([^"'\n]+)["']""")
_RX_LOV = re.compile(r"""(?:InvokeMethod\s*\(\s*["'](?:LookupValue|LookupName)["']\s*,|\b(?:LookupValue|LookupName)\s*\()\s*["']([^"'\n]+)["']""")
_RX_BC_VAR = re.compile(r"\b(\w+)\s*=\s*[^;=]*?\.\s*GetBusComp\s*" + _Q)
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


# --------------------------------------------------------------------------
# Auto-fix engine (safe, mechanical fixes only) and rule guidance
# --------------------------------------------------------------------------
_QRY = r"(?:ClearToQuery|SetSearchSpec|SetSearchExpr|SetSortSpec|SetViewMode|ExecuteQuery)"
_LITERAL = r"""(?:null|true|false|-?\d[\w.]*|"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')"""


def _braceless(prev):
    """True if the previous code line is an if/for/while/else header without a brace (inserting/removing a
    statement after it would change what the header controls)."""
    p = prev.strip()
    return bool(re.match(r"^(?:\}\s*)?(?:if|for|while)\b.*\)$", p) or re.match(r"^(?:\}\s*)?else(?:\s+if\b.*\))?$", p) or p == "do")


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
        if qi is None:
            continue
        pat = r"""^\s*%s\s*\.\s*ActivateField\s*\(\s*(["'])[^"']*\1\s*\)\s*;\s*$""" % v
        late = [i for i in range(qi + 1, len(seg)) if re.match(pat, seg[i][1]) and not _braceless(_prev_code(seg, i))]
        first = next((i for i, r in enumerate(seg) if re.search(r"\b%s\s*\.\s*%s\b" % (v, _QRY), r[1])), None)
        if not late or first is None or _braceless(_prev_code(seg, first)):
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
        if ins is None or _braceless(_prev_code(seg, ins)):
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


def _fx_release(code):
    nc, mk = scan(code)
    n = 0
    for _n, s, b, e in reversed(find_functions(mk)):
        seg, sm = nc[s:e + 1], mk[s:e + 1]
        names = []
        for m in re.finditer(r"\b(\w+)\s*=\s*[^;=]*?\.\s*(?:GetBusObject|GetBusComp|GetService|NewPropertySet)\s*\(", seg):
            v = m.group(1)
            if v not in names and not re.search(r"\b%s\s*=\s*null\b" % v, seg):
                names.append(v)
        if not names:
            continue
        rel = "\n".join("%s = null;" % v for v in reversed(names))        # release in reverse order of creation
        fin = re.search(r"\bfinally\s*\{", sm)
        if fin:
            pos = s + fin.end()
            code = code[:pos] + "\n" + rel + code[pos:]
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


def plan_fixes(code, browser=False):
    """[(key, label, count)] for fixes that would change `code` (expects formatted code)."""
    out = []
    for key, label, fn, server_only in FIXERS:
        if server_only and browser:
            continue
        try:
            _c, n = fn(code)
        except Exception:  # noqa
            continue
        if n:
            out.append((key, label, n))
    return out


def apply_fixes(code, keys):
    """Apply the selected fixes in a safe order and re-format. Returns None if the result looks broken."""
    try:
        for key, _label, fn, _so in FIXERS:
            if key in keys:
                code, _n = fn(code)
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


RULE_HELP = {
    "Object not released": dict(
        why="BusObject, BusComp, Service and PropertySet variables hold memory and database cursors until they are released. "
            "Unreleased objects pile up for the life of the session and slow the Object Manager.",
        fix="Set each object variable to null when you are done, in reverse order of creation, inside a finally block so it "
            "also happens when an error is thrown.",
        before='var bo = TheApplication().GetBusObject("Contact");\nvar bc = bo.GetBusComp("Contact");\n// ... work ...',
        after='var bo = null, bc = null;\ntry {\n    bo = TheApplication().GetBusObject("Contact");\n    bc = bo.GetBusComp("Contact");\n'
              '    // ... work ...\n} finally {\n    bc = null;\n    bo = null;\n}'),
    "Heavy call inside loop": dict(
        why="A query or object creation inside a loop runs once per iteration, so a list of 500 items means 500 round trips.",
        fix="Create BusObjects and Services once before the loop and reuse them. Replace per-item queries with a single query "
            "(SetSearchExpr with OR conditions) or one query you walk with NextRecord.",
        before='while (bc.NextRecord()) {\n    var o = TheApplication().GetBusObject("Order");\n    var oc = o.GetBusComp("Order");\n    oc.ExecuteQuery(ForwardOnly);\n}',
        after='var o = TheApplication().GetBusObject("Order");\nvar oc = o.GetBusComp("Order");\nwhile (bc.NextRecord()) {\n    oc.ClearToQuery();\n    // set the spec for this record, then query\n}'),
    "Missing ClearToQuery": dict(
        why="A BusComp remembers earlier search and sort specs. Without ClearToQuery your new criteria silently combine with old ones.",
        fix="Call ClearToQuery() before setting search specs, then set specs, then ExecuteQuery.",
        before='bc.SetSearchSpec("Name", "Acme");\nbc.ExecuteQuery(ForwardOnly);',
        after='bc.ClearToQuery();\nbc.SetSearchSpec("Name", "Acme");\nbc.ExecuteQuery(ForwardOnly);'),
    "ForwardBackward cursor not needed": dict(
        why="A ForwardBackward cursor keeps extra state so you can move backward, costing memory and time on large result sets.",
        fix="Use ForwardOnly unless the code calls PreviousRecord() or LastRecord().",
        before="bc.ExecuteQuery(ForwardBackward);", after="bc.ExecuteQuery(ForwardOnly);"),
    "ActivateField after ExecuteQuery": dict(
        why="Only fields activated before the query are included in the SQL. Activating afterwards has no effect on the cursor, so reads "
            "return empty values or force an extra query.",
        fix="Move every ActivateField call above ExecuteQuery.",
        before='bc.ExecuteQuery(ForwardOnly);\nbc.ActivateField("Email");',
        after='bc.ActivateField("Email");\nbc.ExecuteQuery(ForwardOnly);'),
    "Leading wildcard in search": dict(
        why="A search like '*son' cannot use a database index, so the database scans the whole table.",
        fix="Search on a prefix ('Smi*'), an exact value, or an indexed field. If a contains-search is unavoidable, restrict it with "
            "another indexed condition so the scan is small.",
        before='bc.SetSearchSpec("Last Name", "*son");', after='bc.SetSearchSpec("Last Name", "Smi*");   // prefix search can use an index'),
    "Concatenated search spec": dict(
        why="A value containing a quote or special character breaks a concatenated expression and can change what the query matches.",
        fix="For a single field use SetSearchSpec(field, value). When you need SetSearchExpr, validate or escape the value first.",
        before='bc.SetSearchExpr("[Name] = \'" + name + "\'");', after='bc.SetSearchSpec("Name", name);'),
    "Many SetSearchSpec calls": dict(
        why="Several separate specs are harder to read and AND together implicitly.",
        fix="Use one SetSearchExpr so the full condition (including OR) is visible in one place.",
        before='bc.SetSearchSpec("Type", "A");\nbc.SetSearchSpec("Status", "Open");',
        after='bc.SetSearchExpr("[Type] = \'A\' AND [Status] = \'Open\'");'),
    "CountRecords usage": dict(
        why="CountRecords runs a count over the full result set, which is expensive on large tables.",
        fix="To test for existence use FirstRecord(); to loop use FirstRecord/NextRecord.",
        before="if (bc.CountRecords() > 0) { ... }", after="if (bc.FirstRecord()) { ... }"),
    "Debug trace left in code": dict(
        why="Trace calls cost time on every execution and can leak data into logs.",
        fix="Remove them, or guard them behind a system preference or log level. (Auto-fix available.)",
        before='TheApplication().Trace("x=" + x);', after="// removed"),
    "Hard-coded Row ID": dict(
        why="Row IDs differ between environments, so the script works in one and fails in another.",
        fix="Look the record up by a stable key (Name or an LOV value), or store the value in a system preference.",
        before='bc.SetSearchSpec("Id", "1-2ABC3");', after='bc.SetSearchSpec("Name", TheApplication().GetProfileAttr("DefaultAccountName"));'),
    "Hard-coded credential": dict(
        why="Passwords in repository scripts are visible to anyone with Tools access and end up in exports and source control.",
        fix="Use Siebel's encrypted data sources, a system preference with an encrypted value, or an external vault. Rotate any password that was exposed.",
        before='var pwd = "Secret123";', after="var pwd = TheApplication().GetSharedGlobal(\"SvcPwd\");   // populated from a secure source"),
    "OS command execution": dict(
        why="Clib.system and similar calls run operating-system commands on the Siebel server, a serious security and stability risk.",
        fix="Replace with a Business Service (EAI file or HTTP transport) or move the work outside the Object Manager. If unavoidable, never pass user input.",
        before='Clib.system("del " + path);', after="// use EAI File Transport or a dedicated service"),
    "Repeated TheApplication() calls": dict(
        why="Each TheApplication() call is a function call; repeating it clutters the code.",
        fix="Store it once in a local variable.",
        before="TheApplication().Trace(a);\nTheApplication().GetProfileAttr(b);", after="var app = TheApplication();\napp.GetProfileAttr(b);"),
    "Use of eval": dict(
        why="eval is slow, hard to debug, and dangerous when its input is not fully controlled.",
        fix="Replace with explicit logic, a lookup table or a switch statement.",
        before='eval("x = " + expr);', after='switch (op) { case "add": x = a + b; break; /* ... */ }'),
    "No error handling": dict(
        why="Unhandled errors leave objects unreleased and give users unhelpful messages.",
        fix="Wrap risky logic in try/catch/finally. Release objects in finally; in catch log or raise a meaningful message.",
        before="var bc = bo.GetBusComp(\"X\");\nbc.ExecuteQuery(ForwardOnly);",
        after='try {\n    var bc = bo.GetBusComp("X");\n    bc.ExecuteQuery(ForwardOnly);\n} catch (e) {\n    TheApplication().RaiseErrorText("X query failed: " + e.toString());\n} finally {\n    bc = null;\n}'),
    "Swallowed exception": dict(
        why="An empty catch hides failures, so problems surface later and are hard to trace.",
        fix="Log the error or raise a meaningful message; rethrow if the caller needs to know.",
        before="catch (e) { }", after='catch (e) {\n    TheApplication().RaiseErrorText("Operation failed: " + e.toString());\n}'),
    "Large function": dict(
        why="Long functions are hard to read, test and review.",
        fix="Split into smaller functions with one purpose each, or move shared logic into a Business Service.",
        before="function Big() { /* 150 lines */ }", after="function Big() { Validate(); Load(); Save(); }"),
    "Unused variable": dict(
        why="Dead variables add noise and may hide a logic mistake.",
        fix="Delete the declaration. (Auto-fix available for literal initialisers.)", before="var unused = 5;", after="// removed"),
    "Empty function": dict(
        why="The engine still invokes an empty script, costing a little time on every event.",
        fix="Delete the script from the object.", before="function BusComp_Click() { }", after="// delete the script"),
    "Commented-out code": dict(
        why="Dead code in comments confuses readers and is never maintained.",
        fix="Delete it; version control keeps the history.", before="// bc.SetSearchSpec(...);", after="// removed"),
    "Very large script": dict(
        why="One huge script is hard to maintain and loaded in full on each call.",
        fix="Move reusable logic into Business Services and keep event handlers thin.", before="", after=""),
    "Debug output left in browser script": dict(
        why="alert() and console.log interrupt users or expose internals.", fix="Remove them from production scripts.", before="alert(x);", after="// removed"),
    "Very high cyclomatic complexity": dict(
        why="Many decision paths mean many test cases and a high chance of bugs.",
        fix="Extract each branch into a named function, replace if/else chains with a switch or lookup, use early returns, and consider a "
            "workflow for orchestration.",
        before='if (t == "A") {...} else if (t == "B") {...} else if (t == "C") {...}',
        after='switch (t) {\n    case "A": HandleA(); break;\n    case "B": HandleB(); break;\n    case "C": HandleC(); break;\n}'),
    "High cyclomatic complexity": dict(
        why="Many decision paths make the function hard to test and change.",
        fix="Split into smaller functions, use early returns and a switch for multi-way branches.", before="", after=""),
    "Deep nesting": dict(
        why="Deeply nested blocks are hard to follow.",
        fix="Use guard clauses (return early) and extract inner blocks into functions.",
        before="if (a) {\n    if (b) {\n        if (c) { work(); }\n    }\n}",
        after="if (!a) { return; }\nif (!b) { return; }\nif (!c) { return; }\nwork();"),
    "Too many parameters": dict(
        why="Long parameter lists are easy to call wrongly.", fix="Pass a PropertySet holding the related values.",
        before="function F(a, b, c, d, e, f) { }", after="function F(ps) { var a = ps.GetProperty(\"A\"); /* ... */ }"),
    "Low maintainability index": dict(
        why="The function is large and complex enough to be costly to maintain.",
        fix="Reduce size and complexity: split it, remove duplication, add comments for the non-obvious parts.", before="", after=""),
    "Heavily scripted object": dict(
        why="Many scripts on one object slow every event and make behaviour hard to follow.",
        fix="Replace simple scripts with declarative configuration: calculated fields, user properties, run-time events, workflows.", before="", after=""),
    "Circular service dependency": dict(
        why="Services that call each other in a cycle can recurse endlessly and are hard to change.",
        fix="Move the shared logic into a third service that both call, or pass the needed data in as input.", before="", after=""),
}


def explain_finding(model, f):
    """Full guidance text for the Findings tab."""
    h = RULE_HELP.get(f["rule"], {})
    out = ["[%s] %s" % (f["sev"], f["rule"]),
           "%s > %s%s" % (f["owner"] or "-", f["method"] or "-", "   (line %d)" % f["line"] if f["line"] else ""),
           "", "FOUND", "  " + f["tip"]]
    if h.get("why"):
        out += ["", "WHY IT MATTERS", "  " + h["why"]]
    if h.get("fix"):
        out += ["", "HOW TO FIX", "  " + h["fix"]]
    if h.get("before"):
        out += ["", "EXAMPLE", "  Before:"] + ["      " + l for l in h["before"].split("\n")]
        out += ["  After:"] + ["      " + l for l in h["after"].split("\n")]
    key = RULE_FIXKEY.get(f["rule"])
    if key:
        sc = model.scripts[f["script"]] if f["script"] is not None else None
        ok = bool(sc and any(k == key for k, _l, _n in sc.get("fixes", [])))
        out += ["", "AUTO-FIX: " + ("available - see the Fixes tab" if ok else "not available for this occurrence; apply the change manually")]
    else:
        out += ["", "AUTO-FIX: not available (needs a human decision)"]
    return "\n".join(out)


RULE_HELP["Field not found on business component"] = dict(
    why="Script calls GetFieldValue, SetFieldValue, ActivateField or SetSearchSpec with a field name that the business component in this SIF does not define. "
        "At run time Siebel raises an error (or the value is silently empty after ActivateField), and typos here are easy to miss because the name is only a string.",
    fix="Check the spelling and case against the business component's field list (the Details tab or the object definition in the AI bundle). If the field really "
        "exists in the target repository, the BC export in this SIF is out of date: re-export it.",
    before='bc.GetFieldValue("Region Code");   // BC has "Region" only',
    after='bc.GetFieldValue("Region");')

# --------------------------------------------------------------------------
# SIF model
# --------------------------------------------------------------------------
def _keep_attr_whitespace(raw):
    """XML parsers normalise raw newlines/tabs in attribute values to spaces, which would turn
    everything after a // comment into one giant comment. Encode them as character references."""
    def fix(m):
        v = m.group(2)
        if b"\n" not in v and b"\r" not in v and b"\t" not in v:
            return m.group(0)
        v = v.replace(b"\r\n", b"&#10;").replace(b"\n", b"&#10;").replace(b"\r", b"&#10;").replace(b"\t", b"&#9;")
        return m.group(1) + v + m.group(3)
    raw = re.sub(rb'(=\s*")([^"]*)(")', fix, raw)
    return re.sub(rb"(=\s*')([^']*)(')", fix, raw)


def parse_bytes(raw):
    raw = _keep_attr_whitespace(raw)
    try:
        return ET.fromstring(raw)
    except ET.ParseError:
        txt = raw.decode("utf-8", errors="replace")
        txt = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]", "", txt)
        txt = re.sub(r"^\s*<\?xml[^>]*\?>", "", txt)
        return ET.fromstring(txt)


def load_xml(path):
    with open(path, "rb") as f:
        return parse_bytes(f.read())


# --------------------------------------------------------------------------
# Safe SIF export: patch only the SCRIPT values in the original text
# --------------------------------------------------------------------------
class ExportError(Exception):
    pass


_TAG_NAME = re.compile(r"[^\s/>=<\"']+")
_ATTR = re.compile(r"""\s*([^\s=/>]+)\s*=\s*(["'])""")


def scan_tags(text):
    """Start tags in document order: [{'name', 'attrs': {attr: (value_start, value_end, quote)}}].
    Works on the raw text so everything else in the file can stay byte-for-byte identical."""
    tags, i, n = [], 0, len(text)
    while True:
        i = text.find("<", i)
        if i < 0:
            break
        if text.startswith("<!--", i):
            j = text.find("-->", i + 4); i = n if j < 0 else j + 3; continue
        if text.startswith("<![CDATA[", i):
            j = text.find("]]>", i); i = n if j < 0 else j + 3; continue
        if text.startswith("<?", i):
            j = text.find("?>", i); i = n if j < 0 else j + 2; continue
        if text.startswith("<!", i):                         # DOCTYPE, possibly with an internal subset
            j = text.find(">", i)
            b = text.find("[", i, j if j >= 0 else n)
            if b >= 0:
                e = text.find("]", b)
                j = text.find(">", e if e >= 0 else b)
            i = n if j < 0 else j + 1; continue
        if text.startswith("</", i):
            j = text.find(">", i); i = n if j < 0 else j + 1; continue
        m = _TAG_NAME.match(text, i + 1)
        if not m:
            raise ExportError("Unexpected '<' at offset %d" % i)
        attrs, k = {}, m.end()
        while True:
            am = _ATTR.match(text, k)
            if not am:
                break
            q, vs = am.group(2), am.end()
            ve = text.find(q, vs)
            if ve < 0:
                raise ExportError("Unterminated attribute value near offset %d" % vs)
            attrs[am.group(1)] = (vs, ve, q)
            k = ve + 1
        while k < n and text[k].isspace():
            k += 1
        if text.startswith("/>", k):
            k += 2
        elif text.startswith(">", k):
            k += 1
        else:
            raise ExportError("Malformed tag near offset %d" % k)
        tags.append({"name": m.group(), "attrs": attrs})
        i = k
    return tags


def _decode(raw):
    if raw.startswith(codecs.BOM_UTF8):
        return raw[len(codecs.BOM_UTF8):].decode("utf-8"), "utf-8", True
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        raise ExportError("UTF-16 encoded SIF files are not supported for export.")
    m = re.match(rb"""\s*<\?xml[^>]*?encoding\s*=\s*["']([\w.:-]+)["']""", raw)
    enc = m.group(1).decode("ascii") if m else "utf-8"
    try:
        return raw.decode(enc), enc, False
    except (LookupError, UnicodeDecodeError) as ex:
        raise ExportError("Cannot decode the file as %s: %s" % (enc, ex))


def detect_style(text, tags):
    """How does this file escape things inside SCRIPT values? New values are written the same way."""
    blob = "\x00".join(text[vs:ve] for t in tags for nm, (vs, ve, _q) in t["attrs"].items() if nm == "SCRIPT")
    c = blob.count
    options = [("&#13;&#10;", c("&#13;&#10;")), ("&#xD;&#xA;", c("&#xD;&#xA;")), ("&#xd;&#xa;", c("&#xd;&#xa;")),
               ("&#10;", c("&#10;") - c("&#13;&#10;")), ("&#xA;", c("&#xA;") - c("&#xD;&#xA;")),
               ("&#xa;", c("&#xa;") - c("&#xd;&#xa;")), ("\r\n", c("\r\n")), ("\n", c("\n") - c("\r\n"))]
    nl, cnt = max(options, key=lambda o: o[1])
    return {"nl": nl if cnt > 0 else "&#10;",
            "gt": c("&gt;") >= c(">"),
            "apos": c("&apos;") > 0,
            "tab": "&#x9;" if (c("&#x9;") and not c("&#9;")) else "&#9;"}


def encode_script(code, quote, st):
    v = code.replace("&", "&amp;").replace("<", "&lt;")
    if st["gt"]:
        v = v.replace(">", "&gt;")
    v = v.replace(quote, "&quot;" if quote == '"' else "&apos;")
    if st["apos"] and quote == '"':
        v = v.replace("'", "&apos;")
    return v.replace("\t", st["tab"]).replace("\n", st["nl"])


def export_fixed_sif_file(src_path, xml_root, scripts, fixed, dest):
    """Write a copy of src_path in which only the SCRIPT values of `fixed` ({script id: code}) are replaced.
    The result is re-parsed and compared with the original tree; nothing is written if anything else differs."""
    with open(src_path, "rb") as fh:
        raw = fh.read()
    text, enc, bom = _decode(raw)
    tags = scan_tags(text)
    elems = list(xml_root.iter())
    if len(tags) != len(elems):
        raise ExportError("The file on disk no longer matches the loaded data (%d vs %d elements). Re-open it and try again." % (len(tags), len(elems)))
    st = detect_style(text, tags)
    edits, skipped, patched = [], [], {}
    for sid, code in fixed.items():
        sc = scripts[sid]
        tag = tags[sc["eidx"]]
        if sc["src"] != "attr" or "SCRIPT" not in tag["attrs"] or tag["name"] != sc["el"].tag:
            skipped.append("%s > %s (script is not stored in a SCRIPT attribute)" % (sc["owner"], sc["name"])); continue
        vs, ve, q = tag["attrs"]["SCRIPT"]
        edits.append((vs, ve, encode_script(code, q, st)))
        patched[sc["eidx"]] = code
    if not edits:
        raise ExportError("None of the selected scripts could be patched.")
    out = text
    for vs, ve, val in sorted(edits, reverse=True):
        out = out[:vs] + val + out[ve:]
    data = out.encode(enc, errors="xmlcharrefreplace")
    if bom:
        data = codecs.BOM_UTF8 + data
    # ---- verify: re-parse and compare with the original tree ----
    try:
        new_root = parse_bytes(data)
    except ET.ParseError as ex:
        raise ExportError("The patched file is not well-formed XML (%s). Nothing was written." % ex)
    new_elems = list(new_root.iter())
    if len(new_elems) != len(elems):
        raise ExportError("Element count changed. Nothing was written.")
    for i, (a, b) in enumerate(zip(elems, new_elems)):
        if a.tag != b.tag or (a.text or "") != (b.text or "") or (a.tail or "") != (b.tail or ""):
            raise ExportError("Structure changed near element %d (%s). Nothing was written." % (i, a.tag))
        if i in patched:
            aa, bb = dict(a.attrib), dict(b.attrib)
            aa.pop("SCRIPT", None)
            got = bb.pop("SCRIPT", None)
            if got is None or got.replace("\r\n", "\n").replace("\r", "\n") != patched[i] or aa != bb:
                raise ExportError("Script value verification failed for %s. Nothing was written." % a.get("NAME", a.tag))
        elif a.attrib != b.attrib:
            raise ExportError("Attributes changed near element %d (%s). Nothing was written." % (i, a.tag))
    with open(dest, "wb") as fh:
        fh.write(data)
    return {"patched": len(edits), "skipped": skipped, "style": st, "encoding": enc}


def pretty(tag):
    return "LOV Type" if tag == "LOV_TYPE" else tag.replace("_", " ").title()


_SHORT = {"BUSINESS_COMPONENT": "BC", "BUSINESS_OBJECT": "BO", "BUSINESS_SERVICE": "Service", "WORKFLOW_PROCESS": "Workflow",
          "INTEGRATION_OBJECT": "Int Object", "LOV_TYPE": "LOV type"}


def short_type(tag):
    return _SHORT.get(tag, pretty(tag))


def short_kind(kind):
    return (kind.replace("config: ", "cfg: ").replace("business component", "BC")
            .replace("business object", "BO").replace("business service", "service"))


def script_of(el):
    s = el.get("SCRIPT")
    if s and s.strip():
        return s
    if "SCRIPT" in el.tag.upper() and el.text and el.text.strip():
        return el.text
    return None


# --------------------------------------------------------------------------
# Information gaps: which objects does this SIF refer to that it does not contain?
# --------------------------------------------------------------------------
# Business Services that ship with Siebel. Used only to LOWER the priority of a gap; edit freely.
STANDARD_SERVICES = {x.lower() for x in (
    "Workflow Process Manager", "Workflow Utilities", "EAI Siebel Adapter", "EAI XML Converter", "EAI XML Read from File",
    "EAI XML Write to File", "EAI Data Transformation Engine", "EAI Dispatch Service", "EAI HTTP Transport", "EAI JMS Transport",
    "EAI MQSeries Server Transport", "Outbound Communications Manager", "Communications Client", "Server Requests",
    "Data Validation Manager", "Message Bar")}

GAP_HOW = {
    "BUSINESS_SERVICE": "In Siebel Tools query Business Service by Name and export it to an archive (.sif): you get its scripts, methods and user properties.",
    "BUSINESS_COMPONENT": "In Siebel Tools query Business Component by Name and export it: fields, joins, multi-value links, picklists and scripts come with it. The underlying table does not.",
    "BUSINESS_OBJECT": "In Siebel Tools query Business Object by Name and export it: it lists the business components and links that make it up.",
    "WORKFLOW_PROCESS": "Export the workflow process (the version you actually run) from Siebel Tools, or read its steps in Administration - Business Process.",
    "VIEW": "Export the view from Siebel Tools; its applets and business object explain what the script is navigating to.",
    "APPLET": "Export the applet from Siebel Tools to see its business component, controls and scripts.",
    "INTEGRATION_OBJECT": "Export the integration object from Siebel Tools to see its components and fields.",
    "LOV_TYPE": "Not a repository object, so it will never be in a SIF. Query it in Administration - Data > List of Values (Type = this value) or export the LOV data.",
}


def custom_prefixes(defined):
    """Naming prefixes that dominate this SIF's own objects (for example 'ABC'), so a missing object with the
    same prefix can be recognised as custom work rather than a standard object."""
    firsts = Counter()
    for _t, name in defined:
        m = re.match(r"([A-Za-z][A-Za-z0-9]+)[\s_\-]", name)
        if m:
            firsts[m.group(1)] += 1
    need = max(3, int(0.2 * max(1, len(defined))))
    return {w for w, n in firsts.most_common(3) if n >= need}


def _norm(name):
    return re.sub(r"\s+", " ", name.strip()).lower()


def gap_query(names):
    """Siebel Tools query-by-example text for a list of names: 'A' OR 'B'."""
    return " OR ".join(('"%s"' % n) if "'" in n else ("'%s'" % n) for n in names)


class Model:
    def __init__(self, root, fmt=True):
        self.root, self.fmt = root, fmt
        self.scripts, self.findings, self._objf = [], [], []
        self.defined, self._cfg, self.metrics, self.top_el = set(), [], [], {}
        self.gaps, self.dynamic, self._uf, self._ul = [], [], [], []
        self.tag_counts = Counter(e.tag for e in root.iter())
        self.el_index = {id(e): i for i, e in enumerate(root.iter())}
        self.tree = self._node(root, None, "")
        self._analyze()
        self._roll(self.tree)

    def _node(self, el, owner, project, top=None):
        name = el.get("NAME", "")
        if el.tag == "PROJECT":
            project = name
        if top is None and owner is not None and name and el.tag != "PROJECT" and (
                owner is self.root or owner.tag in ("PROJECT", "REPOSITORY")):
            top = el                                   # a top-level repository object
        if top is not None:
            tkey = (top.tag, top.get("NAME", ""))
            if top is el:
                self.defined.add(tkey)
                self.top_el[tkey] = el
            for attr, (dtype, kind) in REF_ATTRS.items():
                v = el.get(attr)
                if v and (dtype, v) != tkey:
                    self._cfg.append((tkey, (dtype, v), kind, ("%s %s" % (pretty(el.tag), name)).strip()))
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
                project=project, code=text, raw=raw, formatted=ok, findings=[], base=None, fixes=[], el=el, eidx=self.el_index[id(el)],
                src="attr" if (el.get("SCRIPT") or "").strip() else "text",
                top=(top.tag, top.get("NAME", "")) if top is not None else None))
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
            kids = [self._node(c, el, project, top) for c in items]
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
        for s in self.scripts:
            for mt in compute_metrics(s["code"]):
                mt.update(script=s["id"], owner=s["owner"], owner_type=s["owner_type"], project=s["project"], sname=s["name"])
                self.metrics.append(mt)
                method = s["name"] if mt["name"] in ("(script)", s["name"]) else "%s > %s" % (s["name"], mt["name"])
                for sev, rule, tip in self._metric_findings(mt):
                    f = dict(sev=sev, rule=rule, project=s["project"], owner_type=s["owner_type"], owner=s["owner"],
                             method=method, line=mt["line"], tip=tip, script=s["id"])
                    s["findings"].append(f); self.findings.append(f)
        self._build_graph()
        self._field_findings()
        self.fix_rows = []
        for sc in self.scripts:
            if self.fmt and sc["formatted"]:
                base = sc["code"]
            else:
                b, ok = try_format(sc["raw"])
                base = b if ok else None
            sc["base"] = base
            sc["fixes"] = plan_fixes(base, sc["browser"]) if base else []
            self.fix_rows += [(sc["id"], key, label, n) for key, label, n in sc["fixes"]]
        for cyc in self.cycles:
            names = [k[1] for k in cyc]
            self.findings.append(dict(
                sev="MEDIUM", rule="Circular service dependency", project="", owner_type="Business Service", owner=names[0],
                method="", line=0, script=None,
                tip="Business Services call each other in a cycle: %s -> %s. Break the cycle, for example by moving "
                    "shared logic into a third service." % (" -> ".join(names), names[0])))
        self.findings.sort(key=lambda f: (SEV_ORDER[f["sev"]], f["owner"], f["method"], f["line"]))

    @staticmethod
    def _metric_findings(mt):
        out = []
        if mt["cc"] > 25:
            out.append(("HIGH", "Very high cyclomatic complexity", "Complexity %d (over 25): hard to test and maintain. Split into smaller functions or move logic to a Business Service or workflow." % mt["cc"]))
        elif mt["cc"] > 15:
            out.append(("MEDIUM", "High cyclomatic complexity", "Complexity %d (over 15). Consider splitting into smaller functions." % mt["cc"]))
        if mt["nest"] > 4:
            out.append(("MEDIUM", "Deep nesting", "Nesting depth %d. Use early returns or guard clauses, or extract inner blocks into functions." % mt["nest"]))
        if mt["params"] > 5:
            out.append(("LOW", "Too many parameters", "%d parameters. Group related values into a PropertySet." % mt["params"]))
        if mt["mi"] < 10 and mt["loc"] > 30:
            out.append(("MEDIUM", "Low maintainability index", "Maintainability index %.1f (below 10 is Poor). Reduce size and complexity." % mt["mi"]))
        return out

    # ---- dependency graph ----
    def _build_graph(self):
        self.nodes, self.edges, self.internal = {}, [], []
        self._uf, self._ul, self.dynamic = [], [], []

        def node(k):
            self.nodes.setdefault(k, {"type": k[0], "name": k[1], "defined": k in self.defined})
        for k in self.defined:
            node(k)
        for src, dst, kind, detail in self._cfg:
            node(src); node(dst)
            self.edges.append(dict(src=src, dst=dst, kind=kind, script=None, line=0, func="", detail=detail))
        funcs_of, parsed = {}, []
        for sc in self.scripts:
            if sc["top"] is None:
                continue
            refs, calls, fnames = extract_refs(sc["code"])
            parsed.append((sc, refs, calls))
            us = extract_usage(sc["code"], sc["top"][1] if sc["top"][0] == "BUSINESS_COMPONENT" else None)
            self._uf += [(sc["id"], sc["top"]) + f for f in us["fields"]]
            self._ul += [(sc["id"], sc["top"]) + l for l in us["lovs"]]
            self.dynamic += [dict(script=sc["id"], owner=sc["top"][1], owner_type=pretty(sc["top"][0]), call=c, expr=x, func=fn, line=ln)
                             for c, x, fn, ln in us["dynamic"]]
            funcs_of.setdefault(sc["top"], {}).update({n: sc["id"] for n in fnames if n != "(script)"})
        for sc, refs, calls in parsed:
            for dtype, dname, kind, func, line, detail in refs:
                if (dtype, dname) == sc["top"]:
                    continue
                node(sc["top"]); node((dtype, dname))
                self.edges.append(dict(src=sc["top"], dst=(dtype, dname), kind=kind, script=sc["id"], line=line, func=func, detail=detail))
            fo = funcs_of[sc["top"]]
            for func, ident, line in calls:
                if ident in fo and ident != func:
                    self.internal.append(dict(owner=sc["top"], caller=func, callee=ident, script=sc["id"], line=line, callee_script=fo[ident]))
        self.out_e, self.in_e = {}, {}
        for e in self.edges:
            self.out_e.setdefault(e["src"], []).append(e)
            self.in_e.setdefault(e["dst"], []).append(e)
        self.cycles = self._find_cycles()
        self._build_gaps()

    def _build_gaps(self):
        """One record per object that scripts or configuration refer to but that is not defined in this SIF,
        ranked by how much you need it. Scoring (all of it is shown to the user as 'reasons'):
          +1 per distinct referencing object (max 5)   +2 name carries this SIF's own prefix (custom, not in the standard repository)
          +2 referenced inside a loop or from a function with complexity over 15 (its behaviour decides whether the finding is real)
          +2 name is a near-match of a defined object (likely typo)   -3 looks like a standard Siebel service.
          HIGH >= 5, MEDIUM >= 3, otherwise LOW."""
        prefixes = custom_prefixes(self.defined)
        by_type, lower = {}, {}
        for t, n in self.defined:
            by_type.setdefault(t, []).append(n)
            lower[(t, _norm(n))] = n
        loops = {(f["script"], f["line"]) for f in self.findings if f["rule"] == "Heavy call inside loop"}
        cc = {(mt["script"], mt["name"]): mt["cc"] for mt in self.metrics}

        def hot_reasons(sites):
            r = []
            if any((x["script"], x["line"]) in loops for x in sites if x["script"] is not None):
                r.append("It is referenced inside a loop (see the 'Heavy call inside loop' finding); what it does decides how costly that is.")
            worst = max((cc.get((x["script"], x["func"]), 0) for x in sites if x["script"] is not None), default=0)
            if worst > 15:
                r.append("It is referenced from a very complex function (complexity %d)." % worst)
            return r
        fields = {}                                       # BC name -> {field: {"ops": set, "n": count}}
        for _sid, _top, bc, fld, op, _fn, _ln in self._uf:
            d = fields.setdefault(bc, {}).setdefault(fld, {"ops": set(), "n": 0})
            d["ops"].add(op); d["n"] += 1
        out = []

        def finish(rec):
            sc = min(rec["n_users"], 5) + (2 if rec["origin"] == "custom" else 0) + (2 if rec["hot"] else 0) \
                + (2 if rec["near"] else 0) - (3 if rec["origin"] == "standard" else 0)
            rec["score"] = sc
            rec["priority"] = "HIGH" if sc >= 5 else "MEDIUM" if sc >= 3 else "LOW"
            r = rec["reasons"]
            r.insert(0, "Referenced by %d object(s) in %d place(s)." % (rec["n_users"], rec["n_sites"]))
            if rec["origin"] == "custom":
                r.append("The name carries this SIF's own prefix (%s), so it is custom and will not be in the standard repository." % rec["prefix"])
            if rec["origin"] == "standard":
                r.append("Looks like a standard Siebel object, so you can usually skip it.")
            r.extend(rec["hot"])
            if rec["near"]:
                r.append("Possible misspelling: a similar object IS defined here (%s). Check the name in the script." % ", ".join("'%s'" % n for n in rec["near"]))
            out.append(rec)

        for k, nd in self.nodes.items():
            if nd["defined"]:
                continue
            ins = [e for e in self.in_e.get(k, ()) if e["src"] != k]
            sites = [dict(script=e["script"], line=e["line"], func=e["func"], kind=e["kind"], detail=e["detail"], src=e["src"]) for e in ins]
            users = sorted({e["src"] for e in ins})
            methods = sorted({e["detail"][7:] for e in ins if e["detail"].startswith("method ")})
            fl = sorted(fields.get(k[1], {}).items()) if k[0] == "BUSINESS_COMPONENT" else []
            near = []
            cand = by_type.get(k[0], [])
            if (k[0], _norm(k[1])) in lower:
                near = [lower[(k[0], _norm(k[1]))]]
            elif cand:
                near = difflib.get_close_matches(k[1], [c for c in cand if abs(len(c) - len(k[1])) <= 3], n=2, cutoff=0.88)
            first = re.match(r"([A-Za-z][A-Za-z0-9]+)[\s_\-]", k[1])
            origin = "standard" if (k[0] == "BUSINESS_SERVICE" and _norm(k[1]) in STANDARD_SERVICES) else \
                     "custom" if (first and first.group(1) in prefixes) else "unknown"
            rec = dict(key=k, type=k[0], name=k[1], origin=origin, prefix=first.group(1) if first else "", users=users, n_users=len(users),
                       n_sites=len(sites), sites=sites, methods=methods, near=near, hot=hot_reasons(sites),
                       fields=[(f, sorted(d["ops"]), d["n"]) for f, d in fl], reasons=[], how=GAP_HOW.get(k[0], "Export it from Siebel Tools."))
            finish(rec)
        # List-of-Values types: data, never part of a SIF
        lov = {}
        for sid, top, name, fn, ln in self._ul:
            lov.setdefault(name, []).append(dict(script=sid, line=ln, func=fn, kind="looks up LOV type", detail="", src=top))
        for name, sites in lov.items():
            users = sorted({x["src"] for x in sites})
            rec = dict(key=("LOV_TYPE", name), type="LOV_TYPE", name=name, origin="data", prefix="", users=users, n_users=len(users), n_sites=len(sites),
                       sites=sites, methods=[], near=[], hot=hot_reasons(sites), fields=[], reasons=[], how=GAP_HOW["LOV_TYPE"])
            finish(rec)
        out.sort(key=lambda g: (SEV_ORDER[g["priority"]], -g["score"], short_type(g["type"]), g["name"].lower()))
        self.gaps = out

    SYSTEM_FIELDS = {"id", "created", "created by", "updated", "updated by", "conflict id", "mod id", "created by name", "updated by name"}

    def _field_findings(self):
        """Fields a script uses on a BC that IS defined in this SIF but has no such field (usually a typo)."""
        defs = {}
        for (t, n), el in self.top_el.items():
            if t == "BUSINESS_COMPONENT":
                names = {_norm(c.get("NAME", "")) for c in el if c.tag == "FIELD" or c.tag.endswith("_FIELD")}
                if names:                                  # skip BCs exported without fields
                    defs[n] = names
        seen = set()
        for sid, _top, bc, fld, op, fn, ln in self._uf:
            names = defs.get(bc)
            if names is None or _norm(fld) in names or _norm(fld) in self.SYSTEM_FIELDS or (sid, fn, bc, _norm(fld)) in seen:
                continue
            seen.add((sid, fn, bc, _norm(fld)))
            s = self.scripts[sid]
            f = dict(sev="MEDIUM", rule="Field not found on business component", project=s["project"], owner_type=s["owner_type"], owner=s["owner"],
                     method=s["name"] if fn in ("(script)", s["name"]) else "%s > %s" % (s["name"], fn), line=ln, script=sid,
                     tip="Field '%s' (%s) is not defined on business component '%s' in this SIF. Check the spelling, or re-export the BC if it is out of date." % (fld, op, bc))
            s["findings"].append(f); self.findings.append(f)

    def _find_cycles(self):
        adj = {}
        for e in self.edges:
            if e["kind"] == "calls service" and e["src"][0] == "BUSINESS_SERVICE":
                adj.setdefault(e["src"], set()).add(e["dst"])
        reach = {}
        for n in adj:
            seen, stack = set(), list(adj[n])
            while stack:
                x = stack.pop()
                if x not in seen:
                    seen.add(x); stack.extend(adj.get(x, ()))
            reach[n] = seen
        groups, done = [], set()
        for n in sorted(reach):
            if n in reach[n] and n not in done:
                grp = {x for x in reach[n] if x in reach and n in reach[x]} | {n}
                done |= grp
                groups.append(sorted(grp))
        return groups

    def callers(self, key):
        return {e["src"] for e in self.in_e.get(key, ()) if e["src"] != key}

    def callees(self, key):
        return {e["dst"] for e in self.out_e.get(key, ()) if e["dst"] != key}

    def reach(self, key, forward=True):
        step = self.callees if forward else self.callers
        seen, stack = set(), [key]
        while stack:
            for n in step(stack.pop()):
                if n != key and n not in seen:
                    seen.add(n); stack.append(n)
        return seen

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
        w.writerow(["Severity", "Rule", "Project", "Object Type", "Object", "Script", "Line", "Suggestion", "How to fix"])
        for f in model.findings:
            w.writerow([f[c] for c in COLS] + [RULE_HELP.get(f["rule"], {}).get("fix", "")])


def write_html(model, path, src=""):
    c = Counter(f["sev"] for f in model.findings)
    rows = "".join(
        "<tr class='%s'>%s<td>%s</td></tr>" % (f["sev"], "".join("<td>%s</td>" % html.escape(str(f[k])) for k in COLS),
                                          html.escape(RULE_HELP.get(f["rule"], {}).get("fix", "")))
        for f in model.findings)
    doc = """<!doctype html><meta charset="utf-8"><title>SIF Analysis</title>
<style>body{font-family:Segoe UI,Arial,sans-serif;margin:24px}table{border-collapse:collapse;width:100%%;font-size:13px}
td,th{border:1px solid #ddd;padding:5px 8px;text-align:left;vertical-align:top}th{background:#f3f4f6}
.HIGH{background:%s}.MEDIUM{background:%s}.LOW{background:%s}</style>
<h2>Siebel SIF analysis</h2><p>%s<br>Scripts analysed: %d &middot; High: %d &middot; Medium: %d &middot; Low: %d</p>
<table><tr><th>Severity</th><th>Rule</th><th>Project</th><th>Type</th><th>Object</th><th>Script</th><th>Line</th><th>Suggestion</th><th>How to fix</th></tr>%s</table>""" % (
        SEV_BG["HIGH"], SEV_BG["MEDIUM"], SEV_BG["LOW"], html.escape(src), len(model.scripts),
        c["HIGH"], c["MEDIUM"], c["LOW"], rows)
    m_rows = "".join("<tr class='%s'><td>%s</td><td>%s</td><td>%s</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%s</td><td>%s</td></tr>" % (
        {"Poor": "HIGH", "Moderate": "MEDIUM"}.get(m["grade"], ""), html.escape(m["owner"]), html.escape(m["sname"]),
        html.escape(m["name"]), m["loc"], m["cc"], m["nest"], m["params"], m["mi"], m["grade"])
        for m in sorted(model.metrics, key=lambda m: -m["cc"]))
    e_rows = "".join("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
        html.escape("%s: %s" % (pretty(e["src"][0]), e["src"][1])), html.escape(e["kind"]),
        html.escape("%s: %s" % (pretty(e["dst"][0]), e["dst"][1])),
        html.escape(model.scripts[e["script"]]["name"] if e["script"] is not None else ""), e["line"] or "")
        for e in model.edges)
    g_rows = "".join("<tr class='%s'><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%d</td><td>%s</td><td>%s</td></tr>" % (
        g["priority"], g["priority"], html.escape(pretty(g["type"])), html.escape(g["name"]), g["origin"], g["n_users"],
        html.escape(gap_what(g, 12)), html.escape(" ".join(g["reasons"]))) for g in model.gaps)
    doc += ("<h3>Objects used but not in this SIF (export these next)</h3><table><tr><th>Priority</th><th>Type</th><th>Name</th><th>Origin</th>"
            "<th>Used by</th><th>What the scripts use</th><th>Why</th></tr>%s</table>" % g_rows)
    doc += ("<h3>Complexity and maintainability</h3><table><tr><th>Object</th><th>Script</th><th>Function</th><th>LOC</th>"
            "<th>CC</th><th>Nesting</th><th>Params</th><th>MI</th><th>Grade</th></tr>%s</table>"
            "<h3>Dependencies</h3><table><tr><th>From</th><th>Kind</th><th>To</th><th>Script</th><th>Line</th></tr>%s</table>" % (m_rows, e_rows))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)


def write_graph(model, path):
    """Export dependencies as CSV edge list, Graphviz DOT or Mermaid."""
    ext = os.path.splitext(path)[1].lower()
    pairs = {}
    for e in model.edges:
        if e["src"] != e["dst"]:
            pairs.setdefault((e["src"], e["dst"]), set()).add(e["kind"])
    if ext == ".csv":
        with open(path, "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.writer(fh)
            w.writerow(["From type", "From", "To type", "To", "Kind", "Script", "Function", "Line", "Detail"])
            for e in model.edges:
                w.writerow([e["src"][0], e["src"][1], e["dst"][0], e["dst"][1], e["kind"],
                            model.scripts[e["script"]]["name"] if e["script"] is not None else "", e["func"], e["line"] or "", e["detail"]])
        return
    used = sorted({k for p in pairs for k in p}, key=lambda k: (k[0], k[1]))
    ids = {k: "n%d" % i for i, k in enumerate(used)}
    q = lambda t: t.replace("\\", "/").replace('"', "'")
    if ext == ".dot":
        lines = ["digraph SIF {", "  rankdir=LR;", "  node [shape=box, fontname=Helvetica];"]
        for k in used:
            lines.append('  %s [label="%s\\n%s"%s];' % (ids[k], q(pretty(k[0])), q(k[1]), "" if model.nodes[k]["defined"] else ", style=dashed"))
        lines += ['  %s -> %s [label="%s"];' % (ids[a], ids[b], q(", ".join(sorted(kinds)))) for (a, b), kinds in pairs.items()]
        lines.append("}")
    else:
        lines = ["graph LR"]
        lines += ['  %s["%s: %s"]' % (ids[k], q(pretty(k[0])), q(k[1])) for k in used]
        lines += ['  %s -->|%s| %s' % (ids[a], q(", ".join(sorted(kinds))), ids[b]) for (a, b), kinds in pairs.items()]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def gap_groups(model, gaps=None):
    """{type: [names]} in priority order, for the missing-object request list."""
    out = {}
    for g in (model.gaps if gaps is None else gaps):
        out.setdefault(g["type"], []).append(g["name"])
    return out


def gap_site_text(model, x):
    if x["script"] is None:
        return "%s (config)" % (x["detail"] or short_kind(x["kind"]))
    s = model.scripts[x["script"]]
    return "%s > %s, line %d%s" % (s["owner"], s["name"], x["line"], " (%s)" % x["detail"] if x["detail"] else "")


def gap_what(g, limit=6):
    """One-line 'what the scripts do with it' for tables."""
    bits = []
    if g["methods"]:
        bits.append("Methods: " + ", ".join(g["methods"][:limit]) + (" +%d" % (len(g["methods"]) - limit) if len(g["methods"]) > limit else ""))
    if g["fields"]:
        bits.append("Fields: " + ", ".join(f for f, _o, _n in g["fields"][:limit]) + (" +%d" % (len(g["fields"]) - limit) if len(g["fields"]) > limit else ""))
    return "; ".join(bits)


def gap_request_text(model, src="", gaps=None):
    """Plain-text list of what to export next, with a ready-to-paste Siebel Tools query per object type."""
    gaps = model.gaps if gaps is None else gaps
    out = ["OBJECTS NEEDED THAT ARE NOT IN %s" % (os.path.basename(src) if src else "THIS SIF"), "",
           "%d object(s) are referenced by the scripts or configuration but are not defined here." % len(gaps),
           "Export them from Siebel Tools to another .sif. In Tools, query the Name column with the text below (query-by-example syntax).", ""]
    std = [g for g in gaps if g["origin"] == "standard" and not g["near"]]
    typo = [g for g in gaps if g["near"]]
    grp = gap_groups(model, [g for g in gaps if g not in std and g not in typo])
    for t, names in sorted(grp.items(), key=lambda kv: short_type(kv[0])):
        if t == "LOV_TYPE":
            out += ["List of Values types (%d), data to check in Administration - Data > List of Values:" % len(names), "  " + ", ".join(names), ""]
        else:
            out += ["%s (%d):" % (pretty(t), len(names)), "  " + gap_query(names), ""]
    if typo:
        out += ["Probably misspelled (a similar object IS defined here). Fix the name in the script before exporting anything:"]
        out += ["  %s: '%s'  ->  did you mean '%s'?" % (pretty(g["type"]), g["name"], g["near"][0]) for g in typo] + [""]
    if std:
        out += ["Likely standard Siebel objects, left out of the queries above (usually no need to export): " + ", ".join(g["name"] for g in std), ""]
    out.append("DETAILS (highest priority first)")
    for g in gaps:
        out.append("")
        out.append("[%s] %s: %s    (%s)" % (g["priority"], pretty(g["type"]), g["name"], {"custom": "custom", "standard": "likely standard", "data": "data", "unknown": "unknown origin"}[g["origin"]]))
        for r in g["reasons"]:
            out.append("   - " + r)
        w = gap_what(g, 12)
        if w:
            out.append("   - What the scripts use: " + w)
        for x in g["sites"][:5]:
            out.append("   - Referenced at: " + gap_site_text(model, x))
        if len(g["sites"]) > 5:
            out.append("   - ... and %d more place(s)" % (len(g["sites"]) - 5))
    if model.dynamic:
        out += ["", "UNRESOLVED DYNAMIC REFERENCES (%d). The target names are built at run time, so more objects may be needed:" % len(model.dynamic)]
        for d in model.dynamic:
            out.append("   - %s > %s, line %d: %s(%s)" % (d["owner"], model.scripts[d["script"]]["name"], d["line"], d["call"], d["expr"]))
    return "\n".join(out)


def write_gaps(model, path, src=""):
    """Write the missing-object list as .csv, .json or text/markdown (by extension)."""
    ext = os.path.splitext(path)[1].lower()
    if ext == ".csv":
        with open(path, "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.writer(fh)
            w.writerow(["Priority", "Type", "Name", "Origin", "Used by objects", "References", "Methods used", "Fields used", "Possible misspelling of",
                        "Why it matters", "Used by", "How to get it"])
            for g in model.gaps:
                w.writerow([g["priority"], pretty(g["type"]), g["name"], g["origin"], g["n_users"], g["n_sites"], ", ".join(g["methods"]),
                            ", ".join("%s (%s)" % (f, "/".join(o)) for f, o, _n in g["fields"]), ", ".join(g["near"]), " ".join(g["reasons"]),
                            "; ".join("%s: %s" % (pretty(u[0]), u[1]) for u in g["users"]), g["how"]])
            for d in model.dynamic:
                w.writerow(["REVIEW", "Dynamic reference", d["expr"], "", "", 1, "", "", "", "Object name built at run time; cannot be resolved.",
                            "%s: %s > %s line %d" % (d["owner_type"], d["owner"], model.scripts[d["script"]]["name"], d["line"]), ""])
    elif ext == ".json":
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(dict(source=os.path.basename(src), missing=[dict(
                priority=g["priority"], type=g["type"], name=g["name"], origin=g["origin"], used_by=["%s: %s" % u for u in g["users"]], references=g["n_sites"],
                methods=g["methods"], fields=[dict(field=f, ops=o, count=n) for f, o, n in g["fields"]], possible_misspelling_of=g["near"],
                reasons=g["reasons"], how_to_get=g["how"], where=[gap_site_text(model, x) for x in g["sites"]]) for g in model.gaps],
                dynamic_references=[dict(owner=d["owner"], script=model.scripts[d["script"]]["name"], function=d["func"], line=d["line"],
                                         call=d["call"], expression=d["expr"]) for d in model.dynamic],
                tools_queries={t: gap_query(n) for t, n in gap_groups(model).items() if t != "LOV_TYPE"}), fh, indent=1, ensure_ascii=False)
    else:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(gap_request_text(model, src) + "\n")


def gap_summary_lines(model, limit=10):
    c = Counter(g["priority"] for g in model.gaps)
    out = ["", "INFORMATION GAPS (objects used here but not defined in this SIF)",
           "  Missing objects : %d  (High %d, Medium %d, Low %d)" % (len(model.gaps), c["HIGH"], c["MEDIUM"], c["LOW"]),
           "  Unresolved dynamic references : %d" % len(model.dynamic)]
    if model.gaps:
        out.append("  Export these first (see the Missing objects tab or --gaps for the full list):")
        for g in model.gaps[:limit]:
            out.append("    [%-6s] %s: %s%s" % (g["priority"], pretty(g["type"]), g["name"], "   <- possible typo of '%s'" % g["near"][0] if g["near"] else ""))
        if len(model.gaps) > limit:
            out.append("    ... and %d more" % (len(model.gaps) - limit))
    return out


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
    ms = model.metrics
    if ms:
        gc = Counter(m["grade"] for m in ms)
        out += ["", "COMPLEXITY / MAINTAINABILITY",
                "  Functions analysed     : %d" % len(ms),
                "  Average MI / CC        : %.1f / %.1f" % (sum(m["mi"] for m in ms) / len(ms), sum(m["cc"] for m in ms) / len(ms)),
                "  Poor / Moderate / Good : %d / %d / %d" % (gc["Poor"], gc["Moderate"], gc["Good"]),
                "  Most complex functions:"]
        out += ["    CC %-3d LOC %-4d %s > %s" % (m["cc"], m["loc"], m["owner"], m["name"] if m["name"] != "(script)" else m["sname"])
                for m in sorted(ms, key=lambda m: -m["cc"])[:8]]
    if model.nodes:
        ext = sum(1 for n in model.nodes.values() if not n["defined"])
        unref = [k for k, n in model.nodes.items() if k[0] == "BUSINESS_SERVICE" and n["defined"] and not model.callers(k)]
        top = [k for k in sorted(model.nodes, key=lambda k: -len(model.callers(k)))[:5] if model.callers(k)]
        out += ["", "DEPENDENCIES",
                "  Objects: %d (%d defined here, %d external)    Dependencies: %d" % (
                    len(model.nodes), len(model.nodes) - ext, ext, len(model.edges)),
                "  Circular service dependencies  : %d" % len(model.cycles),
                "  Unreferenced business services : %d" % len(unref),
                "  Most depended-on objects:"]
        out += ["    %3d  %s: %s" % (len(model.callers(k)), pretty(k[0]), k[1]) for k in top] or ["    none"]
    out += gap_summary_lines(model)
    out += ["", "ELEMENT TYPES IN FILE"]
    out += ["  %5d  %s" % (n, t) for t, n in model.tag_counts.most_common(12)]
    return "\n".join(out)


# --------------------------------------------------------------------------
# Desktop UI
# --------------------------------------------------------------------------
# --------------------------------------------------------------------------
# AI integration: prompts, providers, validation of AI-written code
# --------------------------------------------------------------------------
AI_CONFIG_PATH = os.path.join(os.path.expanduser("~"), ".sif_analyzer_ai.json")


def load_ai_config():
    try:
        with open(AI_CONFIG_PATH, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:  # noqa
        return {}


def save_ai_config(cfg):
    """Settings only. API keys are never written to disk."""
    try:
        with open(AI_CONFIG_PATH, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh, indent=2)
    except Exception:  # noqa
        pass


AI_PROVIDERS = {
    "Claude (Anthropic API)": dict(
        kind="anthropic", base="https://api.anthropic.com", extra="", env="ANTHROPIC_API_KEY",
        models=["claude-sonnet-5-5", "claude-opus-5-5", "claude-haiku-5-5"], site="https://claude.ai/new",
        note="Key from the Claude Console. Model names change over time; type the one you want."),
    "ChatGPT (OpenAI API)": dict(
        kind="openai", base="https://api.openai.com/v1", extra="", env="OPENAI_API_KEY",
        models=["gpt-5", "gpt-4.1", "gpt-4o"], site="https://chatgpt.com/",
        note="Key from the OpenAI platform. Type the model name your account has."),
    "Copilot (Azure OpenAI deployment)": dict(
        kind="azure", base="", extra="2024-06-01", env="AZURE_OPENAI_API_KEY",
        models=[], site="https://copilot.microsoft.com/",
        note="Base URL = your resource endpoint (https://NAME.openai.azure.com). Model = your DEPLOYMENT name."),
    "Microsoft 365 Copilot (Graph API, beta)": dict(
        kind="m365", base="https://graph.microsoft.com/beta", extra="", env="GRAPH_ACCESS_TOKEN",
        models=[], site="https://m365.cloud.microsoft/chat",
        note="Beta API. Needs a delegated Microsoft Graph access token (work/school account) with Copilot permissions."),
    "Custom (OpenAI-compatible: local / gateway)": dict(
        kind="openai", base="http://localhost:11434/v1", extra="", env="", models=[], site="",
        note="Any OpenAI-compatible server (for example a local model or a company gateway). Key optional."),
}

AI_SYSTEM = """You are an expert Siebel CRM developer (Siebel eScript, Siebel Tools, repository objects) acting as a careful code reviewer.

Facts about the code you will see:
- Server scripts are Siebel eScript, an ECMAScript 3 style language. Do not use let, const, arrow functions, template strings, classes or other ES5/ES6 features, and do not assume Array.forEach/map/filter exist.
- Typical interfaces: TheApplication(), BusObject, BusComp, Service, PropertySet (GetBusObject, GetBusComp, GetService, NewPropertySet, SetSearchSpec, SetSearchExpr, ClearToQuery, ActivateField, ExecuteQuery, FirstRecord, NextRecord, GetFieldValue, SetFieldValue, WriteRecord, InvokeMethod, SetProperty, GetProperty, ...).
- Event handlers (BusComp_PreWriteRecord, WebApplet_PreInvokeMethod, Service_PreInvokeMethod, ...) must keep their exact names and signatures and normally return ContinueOperation or CancelOperation.
- Good practice: ActivateField before ExecuteQuery; ClearToQuery before setting search specs; ForwardOnly unless moving backward; no queries or object creation inside loops; release objects (set to null) in a finally block; handle errors with try/catch/finally; no hard-coded Row IDs or credentials.

Rules for your answers:
- Only use Siebel methods you are sure exist. If unsure, say so instead of inventing an API.
- Base statements on the provided code and context. When the context is not enough, say exactly what is missing.
- Objects listed as "NOT in this export" are unknown to you. Say what you would need to see instead of guessing what they do.
- Reference code as [Object > Script, line N].
- Be concise and concrete. Use Markdown."""

AI_TASKS = {
    "Explain this script": "Explain the target script for a developer who has not seen it before: its purpose, when it fires, the logic step by step, "
                           "the objects and fields it touches, side effects and risks. Use short headings.",
    "Review this script": "Review the target script. Treat the automated findings as leads: for each one say whether it is a real problem or a "
                          "false positive and why. Then list any additional problems (correctness, performance, security, maintainability). "
                          "Order everything by severity. Do not rewrite the whole script; use short snippets only where they clarify.",
    "Suggest a fix (rewrite)": "Produce a corrected version of the target script. Fix the real problems from the automated findings and anything else "
                               "clearly wrong, keep the behaviour, keep every function name and signature, and do not add features. "
                               "First give a short bullet list of what you changed and why. Then give the COMPLETE corrected script, with nothing "
                               "omitted and no placeholder comments, in a single ```javascript code block.",
    "Document this script": "Write documentation for the target script in Markdown with these sections: Purpose, Trigger/event, Inputs, "
                            "Logic summary, Objects and fields used, Dependencies, Error handling, Known issues, Suggested tests.",
    "Ask the repository": "Answer the question using only the repository context below. Cite sources as [Object > Script, line N]. "
                          "If the context is not sufficient, say what is missing.",
    "Custom instruction": "Follow the instruction below using the context provided.",
}
AI_NEEDS_TARGET = {"Explain this script", "Review this script", "Suggest a fix (rewrite)", "Document this script"}

_SECRET_RX = re.compile(r"""(?i)(\b(?:password|passwd|pwd|secret|api[_-]?key|token)\w*["']?\s*[=:]\s*)(["'])[^"'\n]+\2""")


def redact_text(t):
    """Replace string values assigned to password/secret/token-like names."""
    return _SECRET_RX.sub(lambda m: m.group(1) + m.group(2) + "<REDACTED>" + m.group(2), t)


def est_tokens(text):
    return max(1, len(text) // 4)


def script_findings(s, code):
    """Findings computed on exactly `code`, so line numbers match what is shown/exported."""
    out = [dict(sev=sev, rule=rule, line=line, func=func, tip=tip) for sev, rule, func, line, tip in analyze_script(code, s["browser"])]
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


def extract_code_block(text):
    """The longest fenced code block in an AI answer (the full rewrite), or None."""
    blocks = [m.group(2) for m in re.finditer(r"```[ \t]*([\w+#-]*)[ \t]*\r?\n(.*?)```", text, re.S)]
    if blocks:
        return max(blocks, key=len).strip("\n")
    t = text.strip()
    return t if re.match(r"^(?:function\b|var\b|//|/\*)", t) else None


def validate_ai_code(base, new, browser=False):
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
    res["before"], res["after"] = len(analyze_script(base, browser)), len(analyze_script(out, browser))
    res["cc_before"] = max((m["cc"] for m in compute_metrics(base)), default=0)
    res["cc_after"] = max((m["cc"] for m in compute_metrics(out)), default=0)
    if res["after"] > res["before"]:
        res["warnings"].append("The new code triggers more rule findings (%d) than the original (%d)." % (res["after"], res["before"]))
    res["ok"] = not res["errors"]
    res["code"] = out
    return res


# ---- provider calls (standard library only) ----
class AIError(Exception):
    pass


def _err_text(body):
    try:
        j = json.loads(body)
        e = j.get("error", j)
        if isinstance(e, dict):
            return str(e.get("message") or e)
        return str(e)
    except Exception:  # noqa
        return body[:400]


def _post_json(url, headers, body, timeout):
    req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), method="POST",
                                 headers=dict({"Content-Type": "application/json", "Accept": "application/json"}, **headers))
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raise AIError("HTTP %d from %s: %s" % (e.code, urllib.parse.urlsplit(url).netloc, _err_text(e.read().decode("utf-8", "replace"))))
    except urllib.error.URLError as e:
        raise AIError("Could not reach %s: %s" % (urllib.parse.urlsplit(url).netloc or url, e.reason))
    except (socket.timeout, TimeoutError):
        raise AIError("The request timed out after %d seconds." % timeout)
    except ValueError as e:
        raise AIError("The server did not return valid JSON: %s" % e)


def ai_call(kind, base, key, model, system, user, max_tokens=8000, extra="", timeout=300):
    """Returns (text, note). Raises AIError."""
    base = (base or "").rstrip("/")
    if not base:
        raise AIError("Set the endpoint / base URL first.")
    if kind == "anthropic":
        r = _post_json(base + "/v1/messages", {"x-api-key": key, "anthropic-version": "2023-06-01"},
                       {"model": model, "max_tokens": int(max_tokens), "system": system,
                        "messages": [{"role": "user", "content": user}]}, timeout)
        text = "".join(b.get("text", "") for b in r.get("content", []) if b.get("type") == "text")
        u = r.get("usage", {})
        note = "tokens in/out: %s/%s" % (u.get("input_tokens", "?"), u.get("output_tokens", "?"))
        if r.get("stop_reason") == "max_tokens":
            note += "  (answer was cut off: raise 'Max output tokens')"
        return text, note
    msgs = [{"role": "system", "content": system}, {"role": "user", "content": user}]
    if kind in ("openai", "azure"):
        if kind == "azure":
            url = "%s/openai/deployments/%s/chat/completions?api-version=%s" % (base, urllib.parse.quote(model, safe=""), extra or "2024-06-01")
            hdr = {"Authorization": key} if key.lower().startswith("bearer ") else {"api-key": key}
            body = {"messages": msgs}
        else:
            url, hdr = base + "/chat/completions", ({"Authorization": "Bearer " + key} if key else {})
            body = {"model": model, "messages": msgs}
        r = _post_json(url, hdr, body, timeout)
        try:
            ch = r["choices"][0]
            text = ch["message"]["content"] or ""
        except (KeyError, IndexError, TypeError):
            raise AIError("Unexpected response format: %s" % json.dumps(r)[:300])
        u = r.get("usage", {})
        note = "tokens in/out: %s/%s" % (u.get("prompt_tokens", "?"), u.get("completion_tokens", "?"))
        if ch.get("finish_reason") == "length":
            note += "  (answer was cut off)"
        return text, note
    if kind == "m365":
        hdr = {"Authorization": "Bearer " + key}
        conv = _post_json(base + "/copilot/conversations", hdr, {}, timeout)
        cid = conv.get("id")
        if not cid:
            raise AIError("Could not create a Copilot conversation: %s" % json.dumps(conv)[:300])
        prompt = "INSTRUCTIONS:\n%s\n\nTASK:\n%s" % (system, user)
        r = _post_json("%s/copilot/conversations/%s/chat" % (base, cid), hdr,
                       {"message": {"text": prompt}, "locationHint": {"timeZone": "UTC"}}, timeout)
        msgs_in = r.get("messages", [])
        for m in reversed(msgs_in):
            if "Response" in str(m.get("@odata.type", "")) and m.get("text"):
                return m["text"], "Microsoft 365 Copilot (beta)"
        for m in reversed(msgs_in):
            if m.get("text") and m.get("text") != prompt:
                return m["text"], "Microsoft 365 Copilot (beta)"
        raise AIError("No answer text found in the response: %s" % json.dumps(r)[:300])
    raise AIError("Unknown provider type: %s" % kind)


# --------------------------------------------------------------------------
# AI-ready bundle export
# --------------------------------------------------------------------------
def _safe(t, n=60):
    return re.sub(r"[^\w.-]+", "_", t or "").strip("_")[:n] or "x"


BUNDLE_INSTRUCTIONS = """# Working with this Siebel repository export

This folder was generated by SIF Analyzer from `{src}`. It contains the eScript of every object in a clean, formatted form plus the analysis around it, so you can answer questions and propose changes without reading raw XML.

## Layout
- `scripts/<project>/<ObjectType>__<Object>/<Script>.js` - one file per script, formatted, line numbers match `findings/`.
- `manifest.json` - every script and object with project, type, kind (server/browser), file, size and counts.
- `scripts_index.csv` - the same index as a table.
- `chunks.jsonl` - one JSON record per function (text, object, line range, services called, findings). Best input for search/embeddings.
- `findings/findings.json|csv` - automated findings with severity, rule, line, message and how to fix.
- `metrics/functions.csv` - lines of code, cyclomatic complexity, nesting, maintainability index per function.
- `graph/dependencies.csv|json|mmd` - which object uses which (services, business objects, components, applets, workflows).
- `objects/*.json` - object definitions (attributes and child elements such as fields).
- `gaps/missing_objects.md|csv|json` - objects the scripts use that are NOT in this export (with priority, what is used from them and where), plus run-time-built names that could not be resolved.
- `ALL_SCRIPTS_part*.md` - every script in a few large Markdown files, for tools that accept only a few attachments.

## Siebel conventions you must respect
- Server scripts are Siebel eScript (ECMAScript 3 style). No let/const, arrow functions, template strings or classes.
- Keep event handler names and signatures exactly; return ContinueOperation / CancelOperation as the original does.
- Use only Siebel methods you are sure exist. If unsure, say so.
- Good practice: ActivateField before ExecuteQuery; ClearToQuery before search specs; ForwardOnly unless moving backward; no queries or object creation inside loops; release objects (set to null) in a finally block; try/catch/finally for error handling; no hard-coded Row IDs or credentials.

## How to answer
- Cite code as [Object > Script, line N].
- When proposing a change, return the COMPLETE corrected script in one code block, never a fragment, and list what changed and why.
- Prefer the existing findings and dependency graph over guessing; say what is missing when the data is not enough.
- Never invent object names, fields or methods that are not in the export.
- Anything listed in `gaps/` is NOT in the export. Do not guess what those objects do; say what you would need to see (their export) before drawing a conclusion that depends on them.
{standards}"""


def build_bundle(model, xml_root, src_name, out_dir, redact=True, make_zip=True, with_objects=True, standards=""):
    red = redact_text if redact else (lambda t: t)
    written = []

    def put(rel, text):
        path = os.path.join(out_dir, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(red(text))
        written.append(rel)

    os.makedirs(out_dir, exist_ok=True)
    used, man_scripts, chunks, sections, all_findings, metric_rows = set(), [], [], [], [], []
    for s in model.scripts:
        code = red((s["base"] or s["raw"]).replace("\r\n", "\n").replace("\r", "\n"))
        rel = "scripts/%s/%s__%s/%s.js" % (_safe(s["project"] or "project"), _safe(s["owner_type"] or "object"), _safe(s["owner"]), _safe(s["name"]))
        if rel in used:
            rel = rel[:-3] + "__%d.js" % s["id"]
        used.add(rel)
        put(rel, code + "\n")
        fl, mts = script_findings(s, code), compute_metrics(code)
        calls = sorted("%s: %s" % (short_type(k[0]), k[1]) for k in model.callees(s["top"])) if s["top"] else []
        lines = code.split("\n")
        man_scripts.append(dict(id=s["id"], file=rel, project=s["project"], object_type=s["owner_type"], object=s["owner"], script=s["name"],
                                kind="browser" if s["browser"] else "server", lines=len(lines), findings=len(fl),
                                max_cc=max((m["cc"] for m in mts), default=0)))
        for f in fl:
            all_findings.append(dict(file=rel, project=s["project"], object_type=s["owner_type"], object=s["owner"], script=s["name"],
                                     function=f["func"], line=f["line"], severity=f["sev"], rule=f["rule"], message=f["tip"],
                                     how_to_fix=RULE_HELP.get(f["rule"], {}).get("fix", "")))
        _nc, mk = scan(code)
        funcs = find_functions(mk) or [("(script)", 0, 0, len(mk) - 1)]
        for mt in mts:
            metric_rows.append([s["project"], s["owner_type"], s["owner"], s["name"], mt["name"], mt["line"], mt["loc"], mt["cc"], mt["nest"],
                                mt["params"], mt["mi"], mt["grade"]])
        for name, st, _b, en in funcs:
            a, b = _nc.count("\n", 0, st) + 1, _nc.count("\n", 0, en) + 1
            chunks.append(dict(id="%d:%s" % (s["id"], name), file=rel, project=s["project"], object_type=s["owner_type"], object=s["owner"],
                               script=s["name"], kind="browser" if s["browser"] else "server", function=name, start_line=a, end_line=b,
                               uses=calls, findings=[dict(rule=f["rule"], severity=f["sev"], line=f["line"]) for f in fl if a <= f["line"] <= b],
                               text="\n".join(lines[a - 1:b])))
        sections.append("## %s / %s \"%s\" / %s  (%s, %d lines)\nFile: `%s`\n\n```javascript\n%s\n```\n" % (
            s["project"], s["owner_type"], s["owner"], s["name"], "browser" if s["browser"] else "server", len(lines), rel, code))

    # object definitions
    objects = []
    for key, el in sorted(model.top_el.items()):
        kids = {}
        for c in el:
            if c.tag.endswith("SCRIPT"):
                kids.setdefault(c.tag, []).append({"NAME": c.get("NAME", ""), "script_lines": (c.get("SCRIPT") or "").count("\n") + 1})
            else:
                kids.setdefault(c.tag, []).append({k: v for k, v in c.attrib.items() if k != "SCRIPT"})
        d = {"type": key[0], "name": key[1], "attributes": {k: v for k, v in el.attrib.items() if k != "SCRIPT"},
             "children": {t: v[:400] for t, v in kids.items()}, "children_counts": {t: len(v) for t, v in kids.items()}}
        objects.append(dict(type=key[0], name=key[1], children=d["children_counts"]))
        if with_objects:
            put("objects/%s__%s.json" % (_safe(key[0]), _safe(key[1])), json.dumps(d, indent=1, ensure_ascii=False))

    put("manifest.json", json.dumps(dict(
        source_file=src_name, generated_by="SIF Analyzer", scripts=man_scripts, objects=objects,
        counts=dict(scripts=len(man_scripts), objects=len(objects), findings=len(all_findings), edges=len(model.edges),
                    missing_objects=len(model.gaps), dynamic_references=len(model.dynamic))), indent=1, ensure_ascii=False))
    put("scripts_index.csv", "id,file,project,object_type,object,script,kind,lines,findings,max_cc\n" + "".join(
        '%d,"%s","%s","%s","%s","%s",%s,%d,%d,%d\n' % (m["id"], m["file"], m["project"].replace('"', "'"), m["object_type"], m["object"].replace('"', "'"),
                                                      m["script"].replace('"', "'"), m["kind"], m["lines"], m["findings"], m["max_cc"]) for m in man_scripts))
    put("chunks.jsonl", "".join(json.dumps(c, ensure_ascii=False) + "\n" for c in chunks))
    put("findings/findings.json", json.dumps(all_findings, indent=1, ensure_ascii=False))
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["file", "project", "object_type", "object", "script", "function", "line", "severity", "rule", "message", "how_to_fix"])
    for f in all_findings:
        w.writerow([f[k] for k in ("file", "project", "object_type", "object", "script", "function", "line", "severity", "rule", "message", "how_to_fix")])
    put("findings/findings.csv", buf.getvalue())
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["project", "object_type", "object", "script", "function", "line", "loc", "cyclomatic_complexity", "nesting", "params", "maintainability_index", "grade"])
    w.writerows(metric_rows)
    put("metrics/functions.csv", buf.getvalue())

    # dependency graph
    nodes = [dict(type=k[0], name=k[1], defined=n["defined"], uses=sorted("%s: %s" % (x[0], x[1]) for x in model.callees(k)),
                  used_by=sorted("%s: %s" % (x[0], x[1]) for x in model.callers(k))) for k, n in sorted(model.nodes.items())]
    edges = [dict(src_type=e["src"][0], src=e["src"][1], dst_type=e["dst"][0], dst=e["dst"][1], kind=e["kind"], line=e["line"], detail=e["detail"],
                  script=model.scripts[e["script"]]["name"] if e["script"] is not None else "") for e in model.edges]
    put("graph/dependencies.json", json.dumps(dict(nodes=nodes, edges=edges, circular_services=[[k[1] for k in c] for c in model.cycles]), indent=1, ensure_ascii=False))
    if model.edges:
        write_graph(model, os.path.join(out_dir, "graph", "dependencies.csv"))
        write_graph(model, os.path.join(out_dir, "graph", "dependencies.mmd"))
        written += ["graph/dependencies.csv", "graph/dependencies.mmd"]

    # information gaps: what the export does NOT contain
    put("gaps/missing_objects.md", gap_request_text(model, src_name))
    write_gaps(model, os.path.join(out_dir, "gaps", "missing_objects.csv"), src_name)
    write_gaps(model, os.path.join(out_dir, "gaps", "missing_objects.json"), src_name)
    written += ["gaps/missing_objects.csv", "gaps/missing_objects.json"]

    # all scripts in a few Markdown files
    part, size, n = [], 0, 1
    for sec in sections + [None]:
        if sec is None or (size + len(sec) > 300000 and part):
            put("ALL_SCRIPTS_part%d.md" % n, "# Scripts (part %d)\n\n" % n + "\n".join(part))
            part, size, n = [], 0, n + 1
        if sec is not None:
            part.append(sec); size += len(sec)

    instr = BUNDLE_INSTRUCTIONS.format(src=src_name, standards=("\n## Team standards\n" + standards.strip() + "\n") if standards.strip() else "")
    for rel in ("AI_INSTRUCTIONS.md", "CLAUDE.md", "AGENTS.md", ".github/copilot-instructions.md"):
        put(rel, instr)
    sev = Counter(f["severity"] for f in all_findings)
    put("README.md", "# AI-ready export of %s\n\n- Scripts: %d\n- Objects: %d\n- Findings: %d (High %d, Medium %d, Low %d)\n- Dependencies: %d\n- Credentials redacted: %s\n- Objects used but missing from the export: %d (see `gaps/`)\n\n"
        "## How to use it\n"
        "- **Claude Code / Claude.ai:** open or attach this folder (or the .zip). `CLAUDE.md` is read automatically by Claude Code.\n"
        "- **ChatGPT / Codex:** attach `ALL_SCRIPTS_part*.md`, `findings/findings.csv` and `graph/dependencies.csv`, or point an agent at this folder (it reads `AGENTS.md`).\n"
        "- **Microsoft Copilot / GitHub Copilot:** open this folder in VS Code (Copilot reads `.github/copilot-instructions.md`), or attach the same files in Copilot chat.\n"
        "- **Your own RAG pipeline:** index `chunks.jsonl` (one record per function, with metadata).\n\n"
        "See `AI_INSTRUCTIONS.md` for the layout and the rules the AI should follow. Review any AI-written change before importing it, and test in a non-production repository.\n" % (
            src_name, len(man_scripts), len(objects), len(all_findings), sev["HIGH"], sev["MEDIUM"], sev["LOW"], len(model.edges), "yes" if redact else "no", len(model.gaps)))

    zip_path = None
    if make_zip:
        zip_path = out_dir.rstrip("/\\") + ".zip"
        base = os.path.basename(out_dir.rstrip("/\\"))
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
            for root_dir, _dirs, files in os.walk(out_dir):
                for fn in files:
                    full = os.path.join(root_dir, fn)
                    z.write(full, os.path.join(base, os.path.relpath(full, out_dir)))
    return {"dir": out_dir, "zip": zip_path, "files": len(written), "scripts": len(man_scripts), "findings": len(all_findings)}


def enable_dpi_awareness():
    """Tell Windows this app handles high-DPI itself; otherwise it is bitmap-scaled and looks blurry."""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)      # system DPI aware
        except Exception:  # noqa  (older Windows)
            ctypes.windll.user32.SetProcessDPIAware()
    except Exception:  # noqa
        pass


class App:
    def __init__(self, root):
        self.root, self.model, self.path = root, None, ""
        self.sc = max(1.0, root.winfo_fpixels("1i") / 96.0)   # UI scale factor (1.0 = 96 dpi)
        root.tk.call("tk", "scaling", root.winfo_fpixels("1i") / 72.0)
        self.node_of, self.cur_lines, self.cur_script = {}, {}, None
        self.xml_root, self.cur_findings = None, []
        self.fix_rows, self.ai_fixes, self.fix_state, self.ai_sid = [], {}, {}, None
        self.ai_cfg, self._ai_confirmed = load_ai_config(), set()
        self.iid_of, self.dep_cur, self.search_rx, self.srows, self.dep_keys, self.dep_iid, self._cw = {}, None, None, {}, {}, {}, 0
        self.fmt_var = tk.BooleanVar(value=True)
        self.dark = tk.BooleanVar(value=self.ai_cfg.get("theme", "dark") == "dark")
        self.gutter = None
        root.title("Siebel SIF Analyzer")
        root.geometry("%dx%d" % (self.px(1300), self.px(780))); root.minsize(self.px(950), self.px(520))

        st = ttk.Style()
        try:
            st.theme_use("clam")
        except tk.TclError:
            pass
        # Work around Tk 8.6.9 treeview tag-colour bug
        for opt in ("foreground", "background"):
            st.map("Treeview", **{opt: [e for e in st.map("Treeview", query_opt=opt) if e[:2] != ("!disabled", "!selected")]})
        st.configure("Treeview", rowheight=self.px(22))

        self._toolbar(); self._body(); self._statusbar()
        self._init_theme()
        root.bind("<Control-o>", lambda e: self.open_file())
        root.bind("<Control-f>", self.focus_search)
        root.protocol("WM_DELETE_WINDOW", self.on_close)

    def px(self, n):
        return int(n * self.sc)

    # ---- theme ----
    def _rgb(self, color):
        c = str(color).strip()
        try:
            if c.startswith("#") and len(c) == 4:
                c = "#" + "".join(ch * 2 for ch in c[1:])
            if c.startswith("#") and len(c) == 7:
                return tuple(int(c[i:i + 2], 16) for i in (1, 3, 5))
            return tuple(v // 257 for v in self.root.winfo_rgb(c))
        except (ValueError, tk.TclError):
            return None

    def tc(self, color, kind="fg"):
        """Theme-aware colour: unchanged in light mode, re-toned for dark mode."""
        if not color or not self.dark.get():
            return color
        rgb = self._rgb(color)
        return color if rgb is None else dark_color(rgb, kind)

    def _init_theme(self):
        D, st = DARK, ttk.Style()
        flat = lambda bg: dict(background=bg, lightcolor=bg, darkcolor=bg)
        if "sifdark" not in st.theme_names():
            st.theme_create("sifdark", parent="clam", settings={
                ".": {"configure": dict(background=D["bg"], foreground=D["fg"], fieldbackground=D["field"], troughcolor=D["trough"],
                                        bordercolor=D["border"], darkcolor=D["bg"], lightcolor=D["bg"], selectbackground=D["sel"],
                                        selectforeground=D["selfg"], insertcolor=D["fg"], focuscolor=D["bg"]),
                      "map": {"foreground": [("disabled", D["muted"])]}},
                "TButton": {"configure": dict(foreground=D["fg"], bordercolor=D["border"], **flat(D["btn"])),
                            "map": {"background": [("pressed", D["btn_active"]), ("active", D["btn_hover"])],
                                    "lightcolor": [("pressed", D["btn_active"]), ("active", D["btn_hover"])],
                                    "darkcolor": [("pressed", D["btn_active"]), ("active", D["btn_hover"])]}},
                "TEntry": {"configure": dict(fieldbackground=D["field"], foreground=D["fg"], insertcolor=D["fg"],
                                             bordercolor=D["border"], lightcolor=D["border"], darkcolor=D["border"]),
                           "map": {"fieldbackground": [("disabled", D["bg"])]}},
                "TCombobox": {"configure": dict(fieldbackground=D["field"], foreground=D["fg"], arrowcolor=D["fg"], insertcolor=D["fg"],
                                                bordercolor=D["border"], **flat(D["btn"])),
                              "map": {"fieldbackground": [("readonly", D["field"]), ("disabled", D["bg"])],
                                      "foreground": [("readonly", D["fg"]), ("disabled", D["muted"])],
                                      "selectbackground": [("readonly", D["field"])], "selectforeground": [("readonly", D["fg"])],
                                      "background": [("active", D["btn_hover"]), ("pressed", D["btn_active"])]}},
                "Treeview": {"configure": dict(background=D["field"], fieldbackground=D["field"], foreground=D["fg"],
                                               bordercolor=D["border"], lightcolor=D["field"], darkcolor=D["field"],
                                               rowheight=self.px(22)),
                             "map": {"background": [("selected", D["sel"])], "foreground": [("selected", D["selfg"])]}},
                "Treeview.Heading": {"configure": dict(foreground=D["fg"], bordercolor=D["border"], **flat(D["bg2"])),
                                     "map": {"background": [("active", D["btn_hover"])]}},
                "TNotebook": {"configure": dict(background=D["bg"], bordercolor=D["border"], lightcolor=D["bg"], darkcolor=D["bg"])},
                "TNotebook.Tab": {"configure": dict(foreground=D["muted"], bordercolor=D["border"], **flat(D["bg2"])),
                                  "map": {"background": [("selected", D["bg"]), ("active", D["btn_hover"])],
                                          "lightcolor": [("selected", D["bg"])], "darkcolor": [("selected", D["bg"])],
                                          "foreground": [("selected", D["fg"])]}},
                "TScrollbar": {"configure": dict(troughcolor=D["trough"], bordercolor=D["bg"], arrowcolor=D["fg"], **flat(D["btn"])),
                               "map": {"background": [("pressed", D["btn_active"]), ("active", D["btn_hover"])]}},
                "TCheckbutton": {"configure": dict(background=D["bg"], foreground=D["fg"], indicatorbackground=D["field"],
                                                   indicatorforeground=D["fg"], upperbordercolor=D["border"], lowerbordercolor=D["border"]),
                                 "map": {"background": [("active", D["bg"])], "indicatorbackground": [("pressed", D["field"])]}},
                "TRadiobutton": {"configure": dict(background=D["bg"], foreground=D["fg"], indicatorbackground=D["field"],
                                                   indicatorforeground=D["fg"], upperbordercolor=D["border"], lowerbordercolor=D["border"]),
                                 "map": {"background": [("active", D["bg"])], "indicatorbackground": [("pressed", D["field"])]}},
                "TLabelframe": {"configure": dict(background=D["bg"], bordercolor=D["border"], lightcolor=D["border"], darkcolor=D["border"])},
                "TLabelframe.Label": {"configure": dict(background=D["bg"], foreground=D["fg"])},
                "TPanedwindow": {"configure": dict(background=D["bg"])},
                "TProgressbar": {"configure": dict(troughcolor=D["trough"], bordercolor=D["border"], **flat(D["accent"]))},
                "TSeparator": {"configure": dict(background=D["border"])},
            })
        self.apply_theme()

    def toggle_theme(self):
        self.apply_theme()
        self.ai_cfg["theme"] = "dark" if self.dark.get() else "light"
        save_ai_config(self.ai_cfg)

    def apply_theme(self, top=None):
        """Switch ttk theme and re-tone every classic Tk widget. With `top`, only that popup window is themed."""
        dark = self.dark.get()
        if top is None:
            ttk.Style().theme_use("sifdark" if dark else "clam")
            lb = dict(background=DARK["field"], foreground=DARK["fg"], selectBackground=DARK["sel"], selectForeground=DARK["selfg"]) if dark \
                else dict(background="white", foreground="black", selectBackground="#3399ff", selectForeground="white")
            for k, v in lb.items():
                self.root.option_add("*TCombobox*Listbox." + k, v)
            top = self.root
        self._theme_tree(top)
        self._titlebar(top, dark)
        if top is self.root and self.model and self.dep_cur:
            self.draw_graph(self.dep_cur)

    def _tc_opt(self, w, opt, kind, dark_value=None):
        orig = w.__dict__.setdefault("_sif_orig", {})
        if opt not in orig:
            try:
                orig[opt] = str(w.cget(opt))
            except tk.TclError:
                return
        val = (dark_value or self.tc(orig[opt], kind)) if self.dark.get() else orig[opt]
        try:
            w.configure(**{opt: val})
        except tk.TclError:
            pass

    def _theme_tree(self, w):
        cls, D = w.winfo_class(), DARK
        try:
            if cls in ("Tk", "Toplevel"):
                self._tc_opt(w, "bg", "bg", D["bg"])
            elif cls == "Canvas":
                self._tc_opt(w, "bg", "bg")
                self._tc_opt(w, "highlightbackground", "bg", D["border"])
            elif cls == "Menu":
                for opt, dv in (("bg", D["bg2"]), ("fg", D["fg"]), ("activebackground", D["sel"]), ("activeforeground", D["selfg"])):
                    self._tc_opt(w, opt, "bg", dv)
            elif cls == "Text":
                self._tc_opt(w, "bg", "bg", D["bg2"] if w is self.gutter else None)
                self._tc_opt(w, "fg", "fg")
                self._tc_opt(w, "highlightbackground", "bg", D["border"])
                self._tc_opt(w, "highlightcolor", "fg", D["accent"])
                self._tc_opt(w, "insertbackground", "fg", D["fg"])
                self._tc_opt(w, "selectbackground", "bg", D["sel"])
                self._tc_opt(w, "selectforeground", "fg", D["selfg"])
                self._tc_opt(w, "inactiveselectbackground", "bg", D["sel_off"])
                orig = w.__dict__.setdefault("_sif_tag_orig", {})
                for tag in w.tag_names():
                    if tag == "sel":
                        continue
                    for opt, kind in (("foreground", "fg"), ("background", "bg")):
                        key = (tag, opt)
                        if key not in orig:
                            orig[key] = str(w.tag_cget(tag, opt))
                        if orig[key]:
                            w.tag_configure(tag, **{opt: self.tc(orig[key], kind)})
            elif cls == "Treeview":
                for tag, kw in w.__dict__.get("_sif_tags", {}).items():
                    new = {k: (self.tc(v, "bg" if k == "background" else "fg") if k in ("background", "foreground") else v)
                           for k, v in kw.items()}
                    _tv_tag_configure(w, tag, **new)
            elif cls == "TLabel":
                orig = w.__dict__.setdefault("_sif_orig", {})
                if "foreground" not in orig:
                    orig["foreground"] = str(w.cget("foreground"))
                if orig["foreground"]:
                    w.configure(foreground=self.tc(orig["foreground"], "fg"))
        except tk.TclError:
            pass
        for ch in w.winfo_children():
            self._theme_tree(ch)

    def _titlebar(self, win, dark):
        """Best effort dark title bar on Windows 10/11 (other platforms keep the system title bar)."""
        if sys.platform != "win32" or win.winfo_class() not in ("Tk", "Toplevel"):
            return
        try:
            import ctypes
            win.update_idletasks()
            hwnd = ctypes.windll.user32.GetParent(win.winfo_id())
            v = ctypes.c_int(1 if dark else 0)
            for attr in (20, 19):
                if ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(v), ctypes.sizeof(v)) == 0:
                    break
        except Exception:  # noqa
            pass

    # ---- layout ----
    def _toolbar(self):
        bar = ttk.Frame(self.root, padding=6); bar.pack(fill="x")
        ttk.Button(bar, text="Open SIF file...", command=self.open_file).pack(side="left")
        ttk.Button(bar, text="Export report...", command=self.export).pack(side="left", padx=6)
        ttk.Button(bar, text="Export AI bundle...", command=self.export_bundle).pack(side="left")
        self.file_lbl = ttk.Label(bar, text="No file loaded", foreground="#555")
        self.file_lbl.pack(side="left", padx=10)
        ttk.Checkbutton(bar, text="Format code", variable=self.fmt_var, command=self.reanalyze).pack(side="left", padx=8)
        ttk.Checkbutton(bar, text="Dark mode", variable=self.dark, command=self.toggle_theme).pack(side="left", padx=8)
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
        self.tree.column("#0", width=self.px(380), minwidth=self.px(2000), stretch=False)
        for s, col in SEV_FG.items():
            self.tree.tag_configure(s, foreground=col)
        self.tree.bind("<<TreeviewSelect>>", self.on_select)

        self.nb = ttk.Notebook(pw); pw.add(self.nb, weight=3)
        (self.tab_sum, self.tab_find, self.tab_fix, self.tab_met, self.tab_dep, self.tab_gap, self.tab_srch, self.tab_ai, self.tab_script, self.tab_det) = (
            ttk.Frame(self.nb) for _ in range(10))
        for t, n in ((self.tab_sum, "Summary"), (self.tab_find, "Findings"), (self.tab_met, "Metrics"),
                     (self.tab_dep, "Dependencies"), (self.tab_gap, "Missing objects"), (self.tab_srch, "Search"), (self.tab_fix, "Fixes"), (self.tab_ai, "AI"), (self.tab_script, "Script"), (self.tab_det, "Details")):
            self.nb.add(t, text=n)

        self.sum_text = self._text(self.tab_sum, font=("Consolas", 10))
        self.det_text = self._text(self.tab_det, font=("Consolas", 10))

        # findings
        cols = ("sev", "rule", "owner", "method", "line")
        fpw = ttk.PanedWindow(self.tab_find, orient="vertical"); fpw.pack(fill="both", expand=True)
        ftop, fbot = ttk.Frame(fpw), ttk.Frame(fpw)
        fpw.add(ftop, weight=3); fpw.add(fbot, weight=2)
        self.ftree = ttk.Treeview(ftop, columns=cols, show="headings", selectmode="browse")
        for c, w in zip(cols, (70, 220, 220, 230, 50)):
            self.ftree.heading(c, text=c.title(), command=lambda c=c: self.sort_findings(c))
            self.ftree.column(c, width=self.px(w), anchor="e" if c == "line" else "w")
        fs = ttk.Scrollbar(ftop, command=self.ftree.yview); self.ftree.configure(yscrollcommand=fs.set)
        self.tip = self._text(fbot, wrap="word", font=("Consolas", 10), height=8)
        fs.pack(side="right", fill="y"); self.ftree.pack(fill="both", expand=True)
        for s, col in SEV_BG.items():
            self.ftree.tag_configure(s, background=col)
        self.ftree.bind("<<TreeviewSelect>>", self.on_finding)
        self.ftree.bind("<Double-1>", self.on_finding_open)

        # script viewer
        hdr = ttk.Frame(self.tab_script); hdr.pack(fill="x")
        ttk.Button(hdr, text="Ask AI about this script", command=self.ai_from_script).pack(side="right", padx=4, pady=2)
        self.script_hdr = ttk.Label(hdr, text="Select a script in the skeleton or double-click a finding.", padding=4)
        self.script_hdr.pack(side="left", fill="x", expand=True)
        self.line_info = ttk.Label(self.tab_script, text="", wraplength=self.px(1000), padding=4, foreground="#7c2d12")
        self.line_info.pack(side="bottom", fill="x")
        iss = ttk.Frame(self.tab_script); iss.pack(side="bottom", fill="x")
        self.sissues = ttk.Treeview(iss, columns=("sev", "line", "msg"), show="headings", height=5, selectmode="browse")
        for c, w, an, t in (("sev", 80, "w", "Severity"), ("line", 55, "e", "Line"), ("msg", 900, "w", "Issue and suggestion")):
            self.sissues.heading(c, text=t); self.sissues.column(c, width=self.px(w), anchor=an, stretch=(c == "msg"))
        isb = ttk.Scrollbar(iss, command=self.sissues.yview); self.sissues.configure(yscrollcommand=isb.set)
        isb.pack(side="right", fill="y"); self.sissues.pack(fill="x")
        for sv, col in SEV_BG.items():
            self.sissues.tag_configure(sv, background=col)
        self.sissues.bind("<<TreeviewSelect>>", self.on_issue)
        box = ttk.Frame(self.tab_script); box.pack(fill="both", expand=True)
        mono = ("Consolas", 10)
        self.gutter = tk.Text(box, width=6, font=mono, bg="#f3f4f6", fg="#6b7280", bd=0, state="disabled", takefocus=0, cursor="arrow")
        self.stext = tk.Text(box, font=mono, wrap="none", undo=False, state="disabled", tabs=str(self.px(32)))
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
        self.stext.tag_configure("match", background="#4f46e5", foreground="#ffffff")   # above focus so matches stay visible
        self.stext.bind("<ButtonRelease-1>", self.on_script_click)
        self.gutter.bind("<MouseWheel>", lambda e: (self.stext.yview_scroll(-1 * (e.delta // 120), "units"), "break")[1])
        self._metrics_tab(); self._deps_tab(); self._gaps_tab(); self._search_tab(); self._fixes_tab(); self._ai_tab(); self._tree_menu()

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
        self.progress = ttk.Progressbar(f, mode="indeterminate", length=self.px(120))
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
        self.tree.delete(*self.tree.get_children()); self.node_of.clear(); self.iid_of.clear()
        self._insert("", self.model.tree)
        self.dep_cur = None; self.canvas.delete("all")
        self.dep_info.config(text="Select an object on the left to see what it uses and what uses it. "
                                  "Grey/dashed = referenced but not defined in this SIF; red = in a circular dependency.")
        for t in (self.uses_tree, self.used_tree):
            t.delete(*t.get_children())
        self.stree.delete(*self.stree.get_children()); self.s_info.config(text="Search every script and/or object names and attributes.")
        self.refresh_metrics(); self.refresh_deps(); self.refresh_fixes(); self.refresh_gaps()
        self._set(self.sum_text, summary_text(self.model, path))
        self.refresh_findings()
        if keep_view and self.cur_script is not None and self.cur_script < len(self.model.scripts):
            if tab == str(self.tab_script):
                self.show_script(self.cur_script)
            else:
                self.nb.select(tab)
        else:
            self.cur_script = None
            self.ai_fixes.clear(); self.fix_state.clear(); self.ai_sid = None
            self.ai_target.config(text="Target: none selected")
            self.refresh_fixes()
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
        if node["el"] is not None:
            self.iid_of[id(node["el"])] = iid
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
            self._set(self.tip, explain_finding(self.model, f))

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

    def show_script(self, sid, line=None, hl=None):
        s = self.model.scripts[sid]
        self.cur_script = sid
        state = "formatted" if s["formatted"] else ("original (could not format)" if self.model.fmt else "original")
        self.script_hdr.config(text="%s  >  %s  >  %s    [%s script | %d lines | %s | %d findings]" % (
            s["project"], s["owner"], s["name"], "browser" if s["browser"] else "server",
            s["code"].count("\n") + 1, state, len(s["findings"])))
        code, t = s["code"], self.stext
        t.configure(state="normal"); t.delete("1.0", "end"); t.insert("1.0", code)
        for tag in ("HIGH", "MEDIUM", "LOW", "match", "focus", "com", "str", "kw", "sb", "num"):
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
        if hl is not None:
            for i, text_line in enumerate(code.split("\n"), 1):
                for mt in hl.finditer(text_line):
                    if mt.end() > mt.start():
                        t.tag_add("match", "%d.%d" % (i, mt.start()), "%d.%d" % (i, mt.end()))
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
            t.tag_raise("focus"); t.tag_raise("match"); t.see("%d.0" % line)
            fl = self.cur_lines.get(line, [])
        self.line_info.config(text="\n".join("[%s] %s: %s%s" % (f["sev"], f["rule"], f["tip"], "  [auto-fix available: Fixes tab]" if self._fixable(f) else "") for f in fl)
                              or ("No findings on line %d." % line if line else
                                  "Coloured lines have findings. Click a line or pick an issue below."))

    def _fixable(self, f):
        key = RULE_FIXKEY.get(f["rule"])
        sc = self.model.scripts[f["script"]] if (key and f["script"] is not None) else None
        return bool(sc and any(k == key for k, _l, _n in sc["fixes"]))

    def on_issue(self, _e=None):
        sel = self.sissues.selection()
        if sel:
            self.focus_line(self.cur_findings[int(sel[0])]["line"])

    def on_script_click(self, e):
        self.focus_line(int(self.stext.index("@%d,%d" % (e.x, e.y)).split(".")[0]))

    # ---- shared helper ----
    @staticmethod
    def sort_tree(tree, col, state):
        rev = state.get("col") == col and not state.get("rev", False)
        state["col"], state["rev"] = col, rev

        def key(i):
            v = tree.set(i, col)
            try:
                return (0, float(v), "")
            except ValueError:
                return (1, 0.0, v.lower())
        for pos, i in enumerate(sorted(tree.get_children(), key=key, reverse=rev)):
            tree.move(i, "", pos)

    # ---- metrics tab ----
    def _metrics_tab(self):
        self._sort_met = {}
        bar = ttk.Frame(self.tab_met, padding=(6, 4)); bar.pack(fill="x")
        self.met_info = ttk.Label(bar, text="Open a SIF file to see complexity and maintainability metrics.")
        self.met_info.pack(side="left")
        self.met_grade, self.met_q = tk.StringVar(value="All"), tk.StringVar()
        cb = ttk.Combobox(bar, textvariable=self.met_grade, values=["All", "Poor", "Moderate", "Good"], width=10, state="readonly")
        cb.pack(side="right"); ttk.Label(bar, text="Grade:").pack(side="right", padx=4)
        ttk.Entry(bar, textvariable=self.met_q, width=22).pack(side="right", padx=8)
        ttk.Label(bar, text="Filter:").pack(side="right")
        cb.bind("<<ComboboxSelected>>", lambda e: self.refresh_metrics())
        self.met_q.trace_add("write", lambda *a: self.refresh_metrics())
        ttk.Label(self.tab_met, padding=(6, 3), foreground="#555", wraplength=self.px(1000),
                  text="CC = cyclomatic complexity (decision points + 1). Nesting = deepest block level. "
                       "MI = maintainability index 0-100. Grade is the worst of: MI (Poor < 10, Moderate < 20), CC (Poor > 25, Moderate > 15), nesting (Moderate > 4). "
                       "Click a header to sort; double-click a row to open the function.").pack(side="bottom", fill="x")
        cols = ("owner", "script", "func", "loc", "cc", "nest", "params", "mi", "grade")
        heads = ("Object", "Script", "Function", "LOC", "CC", "Nesting", "Params", "MI", "Grade")
        self.mtree = ttk.Treeview(self.tab_met, columns=cols, show="headings", selectmode="browse")
        for c, h, w in zip(cols, heads, (200, 210, 210, 55, 50, 65, 60, 60, 80)):
            self.mtree.heading(c, text=h, command=lambda c=c: self.sort_tree(self.mtree, c, self._sort_met))
            self.mtree.column(c, width=self.px(w), anchor="w" if c in ("owner", "script", "func", "grade") else "e")
        sb = ttk.Scrollbar(self.tab_met, command=self.mtree.yview); self.mtree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y"); self.mtree.pack(fill="both", expand=True)
        self.mtree.tag_configure("Poor", background=SEV_BG["HIGH"])
        self.mtree.tag_configure("Moderate", background=SEV_BG["MEDIUM"])
        self.mtree.bind("<Double-1>", self.on_metric_open)

    def refresh_metrics(self):
        self.mtree.delete(*self.mtree.get_children())
        if not self.model:
            return
        g, q = self.met_grade.get(), self.met_q.get().lower().strip()
        ms = self.model.metrics
        for i, m in enumerate(ms):
            if g != "All" and m["grade"] != g:
                continue
            if q and q not in ("%s %s %s" % (m["owner"], m["sname"], m["name"])).lower():
                continue
            self.mtree.insert("", "end", iid=str(i), tags=(m["grade"],), values=(
                m["owner"], m["sname"], m["name"], m["loc"], m["cc"], m["nest"], m["params"], m["mi"], m["grade"]))
        if ms:
            gc = Counter(m["grade"] for m in ms)
            self.met_info.config(text="%d functions | avg MI %.1f | avg CC %.1f | max CC %d | Poor %d, Moderate %d, Good %d" % (
                len(ms), sum(m["mi"] for m in ms) / len(ms), sum(m["cc"] for m in ms) / len(ms),
                max(m["cc"] for m in ms), gc["Poor"], gc["Moderate"], gc["Good"]))
        else:
            self.met_info.config(text="No scripts found.")

    def on_metric_open(self, _e=None):
        sel = self.mtree.selection()
        if sel:
            m = self.model.metrics[int(sel[0])]
            self.show_script(m["script"], m["line"])

    # ---- dependencies tab ----
    def _deps_tab(self):
        pw = ttk.PanedWindow(self.tab_dep, orient="horizontal"); pw.pack(fill="both", expand=True)
        left = ttk.Frame(pw); pw.add(left, weight=1)
        bar = ttk.Frame(left, padding=4); bar.pack(fill="x")
        self.dep_q, self.dep_type, self.dep_unref = tk.StringVar(), tk.StringVar(value="All"), tk.BooleanVar(value=False)
        ttk.Entry(bar, textvariable=self.dep_q, width=14).pack(side="left")
        self.dep_cb = ttk.Combobox(bar, textvariable=self.dep_type, values=["All"], width=15, state="readonly")
        self.dep_cb.pack(side="left", padx=4)
        ttk.Checkbutton(bar, text="Unreferenced only", variable=self.dep_unref, command=self.refresh_deps).pack(side="left")
        self.dep_cb.bind("<<ComboboxSelected>>", lambda e: self.refresh_deps())
        self.dep_q.trace_add("write", lambda *a: self.refresh_deps())
        self._sort_dep = {}
        cols = ("type", "name", "out", "in", "def")
        self.dtree = ttk.Treeview(left, columns=cols, show="headings", selectmode="browse")
        for c, h, w in zip(cols, ("Type", "Name", "Uses", "Used by", "In SIF"), (70, 160, 42, 62, 52)):
            self.dtree.heading(c, text=h, command=lambda c=c: self.sort_tree(self.dtree, c, self._sort_dep))
            self.dtree.column(c, width=self.px(w), anchor="e" if c in ("out", "in") else "w", stretch=(c == "name"))
        sb = ttk.Scrollbar(left, command=self.dtree.yview); self.dtree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y"); self.dtree.pack(fill="both", expand=True)
        self.dtree.tag_configure("ext", foreground="#6b7280"); self.dtree.tag_configure("cyc", foreground="#b91c1c")
        self.dtree.bind("<<TreeviewSelect>>", self.on_dep_select)

        right = ttk.Frame(pw); pw.add(right, weight=3)
        head = ttk.Frame(right, padding=4); head.pack(fill="x")
        ttk.Button(head, text="Export graph...", command=self.export_graph).pack(side="right")
        ttk.Button(head, text="Find in scripts", command=self.dep_find).pack(side="right", padx=6)
        self.dep_info = ttk.Label(head, text="Select an object on the left to see what it uses and what uses it. "
                                  "Grey/dashed = referenced but not defined in this SIF; red = in a circular dependency.",
                                  justify="left", wraplength=self.px(620))
        self.dep_info.pack(side="left", fill="x", expand=True)
        vp = ttk.PanedWindow(right, orient="vertical"); vp.pack(fill="both", expand=True)
        cf = ttk.Frame(vp); vp.add(cf, weight=3)
        self.canvas = tk.Canvas(cf, bg="white", highlightthickness=0)
        csb = ttk.Scrollbar(cf, command=self.canvas.yview); self.canvas.configure(yscrollcommand=csb.set)
        csb.pack(side="right", fill="y"); self.canvas.pack(fill="both", expand=True)
        self.canvas.bind("<Configure>", self._on_canvas_resize)
        self.canvas.bind("<MouseWheel>", lambda e: self.canvas.yview_scroll(-1 * (e.delta // 120), "units"))
        lists = ttk.Frame(vp); vp.add(lists, weight=2)
        lists.columnconfigure(0, weight=1); lists.columnconfigure(1, weight=1); lists.rowconfigure(1, weight=1)
        self.uses_tree = self._dep_list(lists, 0, "Uses (depends on)")
        self.used_tree = self._dep_list(lists, 1, "Used by")

    def _dep_list(self, parent, col, title):
        ttk.Label(parent, text=title, font=("TkDefaultFont", 9, "bold"), padding=(4, 2)).grid(row=0, column=col, sticky="w")
        f = ttk.Frame(parent); f.grid(row=1, column=col, sticky="nsew")
        t = ttk.Treeview(f, columns=("kind", "obj", "where"), show="headings", selectmode="browse")
        for c, h, w in (("kind", "Kind", 90), ("obj", "Object", 125), ("where", "Where (double-click to open)", 170)):
            t.heading(c, text=h); t.column(c, width=self.px(w), stretch=(c == "where"))
        sb = ttk.Scrollbar(f, command=t.yview); t.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y"); t.pack(fill="both", expand=True)
        t.rows = {}
        t.bind("<Double-1>", lambda e, t=t: self.on_dep_row(t))
        return t

    def refresh_deps(self):
        self.dtree.delete(*self.dtree.get_children())
        self.dep_keys, self.dep_iid = {}, {}
        if not self.model:
            return
        m = self.model
        self.dep_cb.configure(values=["All"] + sorted({short_type(k[0]) for k in m.nodes}))
        q, ty, unref = self.dep_q.get().lower().strip(), self.dep_type.get(), self.dep_unref.get()
        cyc = {k for c in m.cycles for k in c}
        for i, (k, nd) in enumerate(sorted(m.nodes.items(), key=lambda kv: (short_type(kv[0][0]), kv[0][1].lower()))):
            outs, ins = m.callees(k), m.callers(k)
            if ty != "All" and short_type(k[0]) != ty:
                continue
            if q and q not in ("%s %s" % (short_type(k[0]), k[1])).lower():
                continue
            if unref and (ins or not nd["defined"]):
                continue
            tags = ("cyc",) if k in cyc else (() if nd["defined"] else ("ext",))
            iid = str(i)
            self.dtree.insert("", "end", iid=iid, tags=tags, values=(
                short_type(k[0]), k[1], len(outs), len(ins), "yes" if nd["defined"] else "no"))
            self.dep_keys[iid], self.dep_iid[k] = k, iid

    def on_dep_select(self, _e=None):
        sel = self.dtree.selection()
        if sel:
            self.show_dep(self.dep_keys[sel[0]])

    def select_dep(self, key):
        if key not in self.dep_iid:
            self.dep_q.set(""); self.dep_type.set("All"); self.dep_unref.set(False)
            self.refresh_deps()
        iid = self.dep_iid.get(key)
        if not iid:
            return
        self.dtree.see(iid)
        if self.dtree.selection() == (iid,):
            self.show_dep(key)
        else:
            self.dtree.selection_set(iid)

    def where_text(self, e):
        if e["script"] is None:
            return e["detail"]
        s = self.model.scripts[e["script"]]
        return "%s : line %d%s" % (s["name"], e["line"], " (%s)" % e["detail"] if e["detail"] else "")

    def show_dep(self, key):
        m = self.model
        if not m or key not in m.nodes:
            return
        self.dep_cur = key
        fwd, back = m.reach(key, True), m.reach(key, False)
        outs = sorted((e for e in m.out_e.get(key, ()) if e["dst"] != key), key=lambda e: (e["dst"][1].lower(), e["line"]))
        ins = sorted((e for e in m.in_e.get(key, ()) if e["src"] != key), key=lambda e: (e["src"][1].lower(), e["line"]))
        txt = "%s: %s%s\nUses %d object(s), %d transitively  |  Used by %d object(s); a change here can impact %d object(s) transitively." % (
            pretty(key[0]), key[1], "" if m.nodes[key]["defined"] else "   (not defined in this SIF)",
            len(m.callees(key)), len(fwd), len(m.callers(key)), len(back))
        cyc = next((c for c in m.cycles if key in c), None)
        if cyc:
            txt += "\nCircular dependency: %s -> %s" % (" -> ".join(k[1] for k in cyc), cyc[0][1])
        self.dep_info.config(text=txt)
        for t in (self.uses_tree, self.used_tree):
            t.delete(*t.get_children()); t.rows = {}
        for e in outs:
            iid = self.uses_tree.insert("", "end", values=(short_kind(e["kind"]), "%s: %s" % (short_type(e["dst"][0]), e["dst"][1]), self.where_text(e)))
            self.uses_tree.rows[iid] = (e["script"], e["line"], e["dst"])
        for it in m.internal:
            if it["owner"] == key:
                iid = self.uses_tree.insert("", "end", values=("calls function", it["callee"] + "()", "%s : line %d" % (it["caller"], it["line"])))
                self.uses_tree.rows[iid] = (it["script"], it["line"], None)
        for e in ins:
            iid = self.used_tree.insert("", "end", values=(short_kind(e["kind"]), "%s: %s" % (short_type(e["src"][0]), e["src"][1]), self.where_text(e)))
            self.used_tree.rows[iid] = (e["script"], e["line"], e["src"])
        self.draw_graph(key)

    def on_dep_row(self, t):
        sel = t.selection()
        if not sel:
            return
        script, line, other = t.rows.get(sel[0], (None, 0, None))
        if script is not None:
            self.show_script(script, line)
        elif other:
            self.select_dep(other)

    def _on_canvas_resize(self, e):
        if self.dep_cur and abs(e.width - self._cw) > 4:
            self._cw = e.width
            self.draw_graph(self.dep_cur)

    def draw_graph(self, key):
        c, m = self.canvas, self.model
        c.delete("all")
        W = max(c.winfo_width(), self.px(480))

        def uniq(edges, side):
            d = {}
            for e in edges:
                if e[side] != key:
                    d.setdefault(e[side], []).append(e["kind"])
            return sorted(d.items(), key=lambda kv: (kv[0][0], kv[0][1].lower()))
        ins, outs = uniq(m.in_e.get(key, ()), "src"), uniq(m.out_e.get(key, ()), "dst")
        cap = 14
        bh, gap, top = self.px(42), self.px(10), self.px(26)
        bw = max(self.px(110), min(self.px(230), (W - self.px(28) - 2 * self.px(110)) // 3))
        rows = max(min(len(ins), cap) + (len(ins) > cap), min(len(outs), cap) + (len(outs) > cap), 1)
        H = max(top + rows * (bh + gap) + gap, c.winfo_height())
        xl, xc, xr = self.px(14), (W - bw) // 2, W - bw - self.px(14)
        cy = top + (H - top) // 2
        f_norm, f_bold, f_small = ("TkDefaultFont", 9), ("TkDefaultFont", 9, "bold"), ("TkDefaultFont", 8)
        T = self.tc
        c.create_text(xl, self.px(10), anchor="w", text="USED BY", fill=T("#6b7280"), font=("TkDefaultFont", 8, "bold"))
        c.create_text(xr + bw, self.px(10), anchor="e", text="USES", fill=T("#6b7280"), font=("TkDefaultFont", 8, "bold"))

        def box(k, x, y, tag, center=False):
            nd = m.nodes[k]
            c.create_rectangle(x, y, x + bw, y + bh, fill=T(TYPE_COLORS.get(k[0], "#f3f4f6") if nd["defined"] else "#f3f4f6", "bg"),
                               outline=T("#1d4ed8" if center else "#6b7280"), width=3 if center else 1,
                               dash=() if nd["defined"] else (4, 3), tags=(tag,))
            lim = max(12, bw // self.px(7))
            name = k[1] if len(k[1]) <= lim else k[1][:lim - 1] + "..."
            c.create_text(x + bw // 2, y + bh // 2, text="%s\n%s" % (pretty(k[0]), name), font=f_bold if center else f_norm,
                          tags=(tag,), justify="center", fill=T("#000000"))

        def arrow(x1, y1, x2, y2, kinds):
            c.create_line(x1, y1, x2, y2, arrow="last", fill=T("#4b5563"), width=1.5)
            uk = sorted(set(kinds))
            c.create_text((x1 + x2) // 2, (y1 + y2) // 2 - self.px(7), text=short_kind(uk[0]) + (" +%d" % (len(uk) - 1) if len(uk) > 1 else ""),
                          fill=T("#6b7280"), font=f_small)

        def column(items, x, side):
            n = min(len(items), cap)
            total = n + (len(items) > cap)
            y0 = cy - (total * (bh + gap) - gap) // 2
            for i, (k, kinds) in enumerate(items[:cap]):
                y, tag = y0 + i * (bh + gap), "n%s%d" % (side, i)
                if side == "i":
                    arrow(x + bw, y + bh // 2, xc, cy, kinds)
                else:
                    arrow(xc + bw, cy, x, y + bh // 2, kinds)
                box(k, x, y, tag)
                c.tag_bind(tag, "<Button-1>", lambda e, k=k: self.select_dep(k))
                c.tag_bind(tag, "<Enter>", lambda e: c.configure(cursor="hand2"))
                c.tag_bind(tag, "<Leave>", lambda e: c.configure(cursor=""))
            if len(items) > cap:
                c.create_text(x + bw // 2, y0 + n * (bh + gap) + bh // 2, fill=T("#6b7280"), font=f_small,
                              text="+ %d more (see the lists below)" % (len(items) - cap))
        column(ins, xl, "i")
        column(outs, xr, "o")
        box(key, xc, cy - bh // 2, "center", True)
        c.configure(scrollregion=(0, 0, W, H))
        c.yview_moveto(0)

    def dep_find(self):
        if self.dep_cur:
            self.s_q.set(self.dep_cur[1]); self.s_word.set(True); self.s_re.set(False); self.s_scope.set("Scripts")
            self.nb.select(self.tab_srch); self.run_search()

    def export_graph(self):
        if not self.model or not self.model.edges:
            messagebox.showinfo("Nothing to export", "No dependencies were found in this file."); return
        p = filedialog.asksaveasfilename(defaultextension=".csv", initialfile="sif_dependencies",
                                         filetypes=[("CSV edge list", "*.csv"), ("Graphviz DOT", "*.dot"), ("Mermaid diagram", "*.mmd")])
        if p:
            write_graph(self.model, p)
            self.status.set("Graph saved: %s" % p)

    # ---- missing objects tab ----
    def _gaps_tab(self):
        bar = ttk.Frame(self.tab_gap, padding=4); bar.pack(fill="x")
        self.gap_q, self.gap_pri = tk.StringVar(), tk.StringVar(value="All")
        self.gap_type, self.gap_std = tk.StringVar(value="All"), tk.BooleanVar(value=False)
        ttk.Entry(bar, textvariable=self.gap_q, width=16).pack(side="left")
        cp = ttk.Combobox(bar, textvariable=self.gap_pri, values=["All", "HIGH", "MEDIUM", "LOW"], width=8, state="readonly"); cp.pack(side="left", padx=4)
        self.gap_cb = ttk.Combobox(bar, textvariable=self.gap_type, values=["All"], width=14, state="readonly"); self.gap_cb.pack(side="left")
        ttk.Checkbutton(bar, text="Hide likely-standard", variable=self.gap_std, command=self.refresh_gaps).pack(side="left", padx=6)
        for cb in (cp, self.gap_cb):
            cb.bind("<<ComboboxSelected>>", lambda e: self.refresh_gaps())
        self.gap_q.trace_add("write", lambda *a: self.refresh_gaps())
        ttk.Button(bar, text="Export list...", command=self.gap_export).pack(side="right")
        ttk.Button(bar, text="Copy Tools query", command=self.gap_copy_query).pack(side="right", padx=6)
        ttk.Button(bar, text="Show in Dependencies", command=self.gap_to_deps).pack(side="right")
        self.gap_head = ttk.Label(self.tab_gap, padding=(6, 0, 6, 4), foreground="#555", wraplength=self.px(1000), justify="left",
                                  text="Objects the scripts and configuration use that are not defined in this SIF, ranked by how much you need them. "
                                       "Export the High ones first, then load the new .sif and re-check: each level can reveal more.")
        self.gap_head.pack(fill="x")
        pw = ttk.PanedWindow(self.tab_gap, orient="vertical"); pw.pack(fill="both", expand=True)
        top = ttk.Frame(pw); pw.add(top, weight=3)
        cols = ("pri", "type", "name", "used", "refs", "origin", "what", "note")
        self.gtree = ttk.Treeview(top, columns=cols, show="headings", selectmode="browse")
        for c, h, w in zip(cols, ("Priority", "Type", "Name", "Used by", "Refs", "Origin", "What the scripts use", "Note"),
                           (70, 80, 200, 60, 45, 70, 230, 170)):
            self.gtree.heading(c, text=h, command=lambda c=c: self.sort_tree(self.gtree, c, self._sort_gap))
            self.gtree.column(c, width=self.px(w), anchor="e" if c in ("used", "refs") else "w", stretch=(c in ("what", "note")))
        self._sort_gap = {}
        gs = ttk.Scrollbar(top, command=self.gtree.yview); self.gtree.configure(yscrollcommand=gs.set)
        gs.pack(side="right", fill="y"); self.gtree.pack(fill="both", expand=True)
        for sv, col in SEV_BG.items():
            self.gtree.tag_configure(sv, background=col)
        self.gtree.bind("<<TreeviewSelect>>", self.on_gap_select)
        bot = ttk.Frame(pw); pw.add(bot, weight=2)
        bot.columnconfigure(0, weight=1); bot.columnconfigure(1, weight=1); bot.rowconfigure(2, weight=1)
        self.gap_info = ttk.Label(bot, padding=4, justify="left", wraplength=self.px(1000), text="Select a row to see why it matters and how to get it.")
        self.gap_info.grid(row=0, column=0, columnspan=2, sticky="we")
        ttk.Label(bot, text="Where it is referenced (double-click to open)", font=("TkDefaultFont", 9, "bold"), padding=(4, 2)).grid(row=1, column=0, sticky="w")
        ttk.Label(bot, text="Unresolved dynamic references (whole SIF)", font=("TkDefaultFont", 9, "bold"), padding=(4, 2)).grid(row=1, column=1, sticky="w")
        self.gsites = self._gap_list(bot, 0, ("obj", "where"), (("obj", "Object", 170), ("where", "Script : line", 230)))
        self.gdyn = self._gap_list(bot, 1, ("obj", "expr"), (("obj", "Where", 230), ("expr", "Call", 200)))

    def _gap_list(self, parent, col, cols, spec):
        f = ttk.Frame(parent); f.grid(row=2, column=col, sticky="nsew")
        t = ttk.Treeview(f, columns=cols, show="headings", selectmode="browse")
        for c, h, w in spec:
            t.heading(c, text=h); t.column(c, width=self.px(w), stretch=True)
        sb = ttk.Scrollbar(f, command=t.yview); t.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y"); t.pack(fill="both", expand=True)
        t.rows = {}
        t.bind("<Double-1>", lambda e, t=t: self.on_gap_row(t))
        return t

    def _gap_filtered(self):
        q, pri, ty, hide = self.gap_q.get().lower().strip(), self.gap_pri.get(), self.gap_type.get(), self.gap_std.get()
        return [g for g in self.model.gaps
                if (pri == "All" or g["priority"] == pri) and (ty == "All" or short_type(g["type"]) == ty)
                and not (hide and g["origin"] == "standard") and (not q or q in ("%s %s" % (short_type(g["type"]), g["name"])).lower())]

    def refresh_gaps(self):
        self.gtree.delete(*self.gtree.get_children()); self.gap_rows = {}
        for t in (self.gsites, self.gdyn):
            t.delete(*t.get_children()); t.rows = {}
        if not self.model:
            return
        m = self.model
        self.gap_cb.configure(values=["All"] + sorted({short_type(g["type"]) for g in m.gaps}))
        c = Counter(g["priority"] for g in m.gaps)
        self.gap_head.config(text="%d missing object(s): High %d, Medium %d, Low %d. %d unresolved dynamic reference(s). "
                                  "Export the High ones first, then open the new .sif and re-check: each level can reveal more." % (
                                      len(m.gaps), c["HIGH"], c["MEDIUM"], c["LOW"], len(m.dynamic)))
        for i, g in enumerate(self._gap_filtered()):
            note = ("Typo? '%s'" % g["near"][0]) if g["near"] else ""
            iid = str(i)
            self.gtree.insert("", "end", iid=iid, tags=(g["priority"],), values=(
                g["priority"], short_type(g["type"]), g["name"], g["n_users"], g["n_sites"],
                {"custom": "custom", "standard": "standard?", "data": "data", "unknown": "unknown"}[g["origin"]], gap_what(g), note))
            self.gap_rows[iid] = g
        for d in m.dynamic:
            sc = m.scripts[d["script"]]
            iid = self.gdyn.insert("", "end", values=("%s > %s : %d" % (d["owner"], sc["name"], d["line"]), "%s(%s)" % (d["call"], d["expr"])))
            self.gdyn.rows[iid] = (d["script"], d["line"])

    def _gap_current(self):
        sel = self.gtree.selection()
        return self.gap_rows.get(sel[0]) if sel else None

    def on_gap_select(self, _e=None):
        g = self._gap_current()
        self.gsites.delete(*self.gsites.get_children()); self.gsites.rows = {}
        if not g:
            return
        w = gap_what(g, 20)
        self.gap_info.config(text="%s: %s\n%s%s\nHow to get it: %s" % (pretty(g["type"]), g["name"], "\n".join("- " + r for r in g["reasons"]),
                                                                   ("\n- What the scripts use: " + w) if w else "", g["how"]))
        for x in g["sites"]:
            sc = self.model.scripts[x["script"]] if x["script"] is not None else None
            iid = self.gsites.insert("", "end", values=("%s: %s" % (pretty(x["src"][0]), x["src"][1]),
                                                       ("%s : %d%s" % (sc["name"], x["line"], " (%s)" % x["detail"] if x["detail"] else "")) if sc else (x["detail"] or "config")))
            self.gsites.rows[iid] = (x["script"], x["line"])

    def on_gap_row(self, t):
        sel = t.selection()
        script, line = t.rows.get(sel[0], (None, 0)) if sel else (None, 0)
        if script is not None:
            self.show_script(script, line)

    def gap_to_deps(self):
        g = self._gap_current()
        if g and g["key"] in self.model.nodes:
            self.nb.select(self.tab_dep); self.select_dep(g["key"])
        else:
            self.status.set("Select an object that is a node in the dependency graph (LOV types are not).")

    def gap_copy_query(self):
        if not self.model:
            return
        g = self._gap_current()
        rows = [x for x in self._gap_filtered() if x["origin"] != "standard" and not x["near"] and x["type"] != "LOV_TYPE"]
        ty = g["type"] if g and g["type"] != "LOV_TYPE" else None
        names = [x["name"] for x in rows if ty is None or x["type"] == ty]
        if not names:
            self.status.set("Nothing to copy (LOV types, likely-standard objects and probable typos are left out)."); return
        self.root.clipboard_clear(); self.root.clipboard_append(gap_query(names))
        self.status.set("Copied a Siebel Tools query for %d %s name(s). Paste it into the Name column in query mode." % (
            len(names), pretty(ty) if ty else "object"))

    def gap_export(self):
        if not self.model:
            messagebox.showinfo("Nothing to export", "Open a SIF file first."); return
        p = filedialog.asksaveasfilename(defaultextension=".md", initialfile="missing_objects",
                                         filetypes=[("Markdown / text", "*.md"), ("CSV (Excel)", "*.csv"), ("JSON", "*.json")])
        if p:
            write_gaps(self.model, p, self.path); self.status.set("Missing-object list saved: %s" % p)

    # ---- search tab ----
    def _search_tab(self):
        self._sort_srch = {}
        bar = ttk.Frame(self.tab_srch, padding=6); bar.pack(fill="x")
        self.s_q, self.s_scope = tk.StringVar(), tk.StringVar(value="Scripts")
        self.s_case, self.s_word, self.s_re, self.s_nocom = (tk.BooleanVar(value=False) for _ in range(4))
        self.s_entry = ttk.Entry(bar, textvariable=self.s_q, width=38)
        self.s_entry.pack(side="left")
        self.s_entry.bind("<Return>", lambda e: self.run_search())
        ttk.Button(bar, text="Search", command=self.run_search).pack(side="left", padx=6)
        for text, var in (("Match case", self.s_case), ("Whole word", self.s_word), ("Regex", self.s_re), ("Skip comments", self.s_nocom)):
            ttk.Checkbutton(bar, text=text, variable=var).pack(side="left", padx=4)
        ttk.Combobox(bar, textvariable=self.s_scope, values=["Scripts", "Names & attributes", "Both"], width=18, state="readonly").pack(side="left", padx=6)
        self.s_info = ttk.Label(self.tab_srch, padding=(8, 0, 8, 4), foreground="#555",
                                text="Search every script (as displayed) and/or object names and attributes. Ctrl+F jumps here. "
                                     "Double-click a result to open it.")
        self.s_info.pack(fill="x")
        cols = ("kind", "where", "line", "text")
        self.stree = ttk.Treeview(self.tab_srch, columns=cols, show="headings", selectmode="browse")
        for c, h, w in zip(cols, ("Kind", "Where", "Line", "Match"), (70, 330, 55, 700)):
            self.stree.heading(c, text=h, command=lambda c=c: self.sort_tree(self.stree, c, self._sort_srch))
            self.stree.column(c, width=self.px(w), anchor="e" if c == "line" else "w", stretch=(c == "text"))
        sb = ttk.Scrollbar(self.tab_srch, command=self.stree.yview); self.stree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y"); self.stree.pack(fill="both", expand=True)
        self.stree.bind("<Double-1>", self.on_search_open)

    def focus_search(self, _e=None):
        self.nb.select(self.tab_srch)
        self.s_entry.focus_set(); self.s_entry.select_range(0, "end")

    def run_search(self):
        self.stree.delete(*self.stree.get_children()); self.srows = {}
        if not self.model:
            self.s_info.config(text="Open a SIF file first."); return
        q = self.s_q.get()
        if not q:
            return
        pat = q if self.s_re.get() else re.escape(q)
        if self.s_word.get():
            pat = r"(?<![\w$])(?:%s)(?![\w$])" % pat
        try:
            rx = re.compile(pat, 0 if self.s_case.get() else re.I)
        except re.error as ex:
            self.s_info.config(text="Invalid regular expression: %s" % ex); return
        self.search_rx = rx
        scope, cap, n, hit_scripts, trunc = self.s_scope.get(), 5000, 0, set(), False
        if scope in ("Scripts", "Both"):
            for s in self.model.scripts:
                orig = s["code"].split("\n")
                hay = scan(s["code"])[0].split("\n") if self.s_nocom.get() else orig
                for ln, (h, o) in enumerate(zip(hay, orig), 1):
                    if rx.search(h):
                        if n >= cap:
                            trunc = True; break
                        iid = self.stree.insert("", "end", values=("Script", "%s > %s" % (s["owner"], s["name"]), ln, o.strip()[:300]))
                        self.srows[iid] = ("script", s["id"], ln); n += 1; hit_scripts.add(s["id"])
                if trunc:
                    break
        if scope in ("Names & attributes", "Both") and not trunc:
            for el in self.xml_root.iter():
                for k, v in el.attrib.items():
                    if k != "SCRIPT" and rx.search(v):
                        if n >= cap:
                            trunc = True; break
                        iid = self.stree.insert("", "end", values=("Object", "%s: %s" % (pretty(el.tag), el.get("NAME", "")), "", "%s = %s" % (k, v[:200])))
                        self.srows[iid] = ("el", el, 0); n += 1
                if trunc:
                    break
        self.s_info.config(text="%d match%s%s%s" % (
            n, "" if n == 1 else "es", " in %d script%s" % (len(hit_scripts), "" if len(hit_scripts) == 1 else "s") if hit_scripts else "",
            "  (stopped at %d results; refine the search)" % cap if trunc else ""))
        self.status.set("Search: %d matches" % n)

    def on_search_open(self, _e=None):
        sel = self.stree.selection()
        if not sel:
            return
        kind, ref, ln = self.srows[sel[0]]
        if kind == "script":
            self.show_script(ref, ln, hl=self.search_rx)
        else:
            self.goto_element(ref)

    def goto_element(self, el):
        iid = self.iid_of.get(id(el))
        if iid:
            self.tree.selection_set(iid); self.tree.see(iid); self.tree.focus(iid)

    # ---- skeleton context menu ----
    def _tree_menu(self):
        self.ctx = tk.Menu(self.root, tearoff=0)
        self.ctx.add_command(label="Find usages in scripts", command=self.ctx_find)
        self.ctx.add_command(label="Show in Dependencies", command=self.ctx_deps)
        self.ctx.add_command(label="Ask AI about this script", command=self.ctx_ai)
        self.ctx_node = None
        self.tree.bind("<Button-3>", self.on_tree_menu)

    def on_tree_menu(self, e):
        iid = self.tree.identify_row(e.y)
        node = self.node_of.get(iid)
        if node and node["el"] is not None:
            self.tree.selection_set(iid)
            self.ctx_node = node
            self.ctx.tk_popup(e.x_root, e.y_root)

    def ctx_find(self):
        name = self.ctx_node["el"].get("NAME", "") if self.ctx_node else ""
        if name:
            self.s_q.set(name); self.s_word.set(True); self.s_re.set(False); self.s_scope.set("Both")
            self.nb.select(self.tab_srch); self.run_search()

    def ctx_deps(self):
        el = self.ctx_node["el"] if self.ctx_node else None
        key = (el.tag, el.get("NAME", "")) if el is not None else None
        if key and self.model and key in self.model.nodes:
            self.nb.select(self.tab_dep); self.select_dep(key)
        else:
            self.status.set("No dependencies recorded for this element (only top-level objects are tracked).")

    # ---- fixes tab ----
    def _fixes_tab(self):
        self.fix_on = {}
        bar = ttk.Frame(self.tab_fix, padding=6); bar.pack(fill="x")
        self.fix_info = ttk.Label(bar, text="Open a SIF file to see suggested automatic fixes.")
        self.fix_info.pack(side="left")
        ttk.Button(bar, text="Export fixed SIF...", command=self.export_fixed_sif).pack(side="right")
        ttk.Button(bar, text="Export fixed scripts...", command=self.export_fixed_scripts).pack(side="right", padx=6)
        ttk.Button(bar, text="Select none", command=lambda: self.fix_select(False)).pack(side="right")
        ttk.Button(bar, text="Select all", command=lambda: self.fix_select(True)).pack(side="right", padx=6)
        self.fix_fmt_all = tk.BooleanVar(value=False)
        ttk.Checkbutton(self.tab_fix, text="Also write formatted code for scripts that have no fixes",
                        variable=self.fix_fmt_all).pack(anchor="w", padx=8)
        ttk.Label(self.tab_fix, foreground="#555", padding=(8, 0, 8, 4), wraplength=self.px(1000),
                  text="Only safe, mechanical fixes are offered. Tick the ones to apply (click the Apply column or press Space); "
                       "click a row to preview its diff. Fixes are never applied to your open file: they are written to a NEW file. "
                       "Review the diff and test in a non-production repository before importing.").pack(fill="x")
        pw = ttk.PanedWindow(self.tab_fix, orient="vertical"); pw.pack(fill="both", expand=True)
        top = ttk.Frame(pw); pw.add(top, weight=1)
        cols = ("on", "owner", "script", "fix", "count")
        self.fxtree = ttk.Treeview(top, columns=cols, show="headings", selectmode="browse")
        for c, h, w in zip(cols, ("Apply", "Object", "Script", "Fix", "Count"), (55, 200, 200, 330, 55)):
            self.fxtree.heading(c, text=h)
            self.fxtree.column(c, width=self.px(w), anchor="center" if c in ("on", "count") else "w", stretch=(c == "fix"))
        sb = ttk.Scrollbar(top, command=self.fxtree.yview); self.fxtree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y"); self.fxtree.pack(fill="both", expand=True)
        self.fxtree.bind("<Button-1>", self.on_fix_click)
        self.fxtree.bind("<space>", lambda e: self._toggle_fix(self.fxtree.focus()))
        self.fxtree.bind("<<TreeviewSelect>>", self.on_fix_select)
        bot = ttk.Frame(pw); pw.add(bot, weight=2)
        self.diff = tk.Text(bot, font=("Consolas", 10), wrap="none", state="disabled")
        dsb = ttk.Scrollbar(bot, command=self.diff.yview); dsx = ttk.Scrollbar(bot, orient="horizontal", command=self.diff.xview)
        self.diff.configure(yscrollcommand=dsb.set, xscrollcommand=dsx.set)
        dsx.pack(side="bottom", fill="x"); dsb.pack(side="right", fill="y"); self.diff.pack(fill="both", expand=True)
        self.diff.tag_configure("add", background="#dcfce7"); self.diff.tag_configure("del", background="#fee2e2")
        self.diff.tag_configure("hdr", foreground="#6b7280")

    def refresh_fixes(self):
        self.fxtree.delete(*self.fxtree.get_children()); self.fix_on = {}
        self._set(self.diff, "")
        if not self.model:
            self.fix_rows = []
            return
        self.fix_rows = list(self.model.fix_rows) + [(sid, "ai", "AI-suggested rewrite (replaces the whole script)", 1) for sid in sorted(self.ai_fixes)]
        for i, (sid, key, label, n) in enumerate(self.fix_rows):
            s = self.model.scripts[sid]
            on = self.fix_state.get((sid, key), key != "ai")
            self.fix_on[str(i)] = on
            self.fxtree.insert("", "end", iid=str(i), values=("[x]" if on else "[ ]", s["owner"], s["name"], label, n))
        self._fix_summary()

    def _fix_summary(self):
        rows = self.fix_rows
        sel = sum(1 for v in self.fix_on.values() if v)
        scripts = len({r[0] for r in rows})
        self.fix_info.config(text="%d fixes available in %d scripts | %d selected" % (len(rows), scripts, sel) if rows
                             else "No automatic fixes available for this file.")

    def _toggle_fix(self, iid):
        if iid in self.fix_on:
            self.fix_on[iid] = not self.fix_on[iid]
            self.fxtree.set(iid, "on", "[x]" if self.fix_on[iid] else "[ ]")
            sid, key = self.fix_rows[int(iid)][:2]
            self.fix_state[(sid, key)] = self.fix_on[iid]
            self._fix_summary()

    def fix_select(self, flag):
        for iid in self.fix_on:
            self.fix_on[iid] = flag
            self.fxtree.set(iid, "on", "[x]" if flag else "[ ]")
            sid, key = self.fix_rows[int(iid)][:2]
            self.fix_state[(sid, key)] = flag
        self._fix_summary()

    def on_fix_click(self, e):
        if self.fxtree.identify_region(e.x, e.y) == "cell" and self.fxtree.identify_column(e.x) == "#1":
            self._toggle_fix(self.fxtree.identify_row(e.y))

    def on_fix_select(self, _e=None):
        sel = self.fxtree.selection()
        if not sel:
            return
        sid, key, label, n = self.fix_rows[int(sel[0])]
        s = self.model.scripts[sid]
        fixed = self.ai_fixes[sid] if key == "ai" else apply_fixes(s["base"], {key})
        d = self.diff
        d.configure(state="normal"); d.delete("1.0", "end")
        if fixed is None:
            d.insert("end", "This fix could not be applied safely to this script.")
        else:
            d.insert("end", "%s > %s : %s\n\n" % (s["owner"], s["name"], label), "hdr")
            for line in make_diff(s["base"] or s["raw"], fixed).split("\n"):
                tag = "add" if line.startswith("+") and not line.startswith("+++") else \
                      "del" if line.startswith("-") and not line.startswith("---") else \
                      "hdr" if line.startswith(("@@", "+++", "---")) else ""
                d.insert("end", line + "\n", tag)
        d.configure(state="disabled")

    def _selected_fixes(self):
        plan = {}
        for iid, on in self.fix_on.items():
            if on:
                sid, key, _l, _n = self.fix_rows[int(iid)]
                plan.setdefault(sid, set()).add(key)
        return plan

    def _build_fixed(self):
        """{script id: fixed code} for selected fixes (plus formatted code if requested)."""
        out, skipped = {}, []
        plan = self._selected_fixes()
        for s in self.model.scripts:
            code = None
            if s["id"] in plan:
                keys = plan[s["id"]]
                if "ai" in keys:
                    code = self.ai_fixes[s["id"]]
                    if keys - {"ai"}:
                        code = apply_fixes(code, keys - {"ai"})
                else:
                    code = apply_fixes(s["base"], keys)
                if code is None:
                    skipped.append("%s > %s" % (s["owner"], s["name"]))
            elif self.fix_fmt_all.get() and s["base"]:
                code = format_escript(s["base"])
            if code is not None:
                out[s["id"]] = code
        return out, skipped

    def _result_text(self, fixed, skipped, dest):
        before = after = 0
        for sid, code in fixed.items():
            s = self.model.scripts[sid]
            if s["id"] in self._selected_fixes():
                before += len(analyze_script(s["base"] or s["raw"], s["browser"])); after += len(analyze_script(code, s["browser"]))
        msg = "Saved: %s\n\n%d script(s) written." % (dest, len(fixed))
        if before:
            msg += "\nRule findings in fixed scripts: %d before, %d after." % (before, after)
        if skipped:
            msg += "\n\nSkipped (could not be fixed safely):\n  " + "\n  ".join(skipped)
        return msg

    def export_fixed_sif(self):
        if not self.model:
            return
        fixed, skipped = self._build_fixed()
        if not fixed:
            messagebox.showinfo("Nothing to export", "Select at least one fix first."); return
        base = os.path.splitext(os.path.basename(self.path))[0]
        p = filedialog.asksaveasfilename(defaultextension=".sif", initialfile=base + "_fixed.sif",
                                         filetypes=[("Siebel SIF", "*.sif"), ("XML", "*.xml")])
        if not p:
            return
        if os.path.abspath(p) == os.path.abspath(self.path):
            messagebox.showerror("Choose a new file", "Fixes are never written over the file you opened."); return
        try:
            info = export_fixed_sif_file(self.path, self.xml_root, self.model.scripts, fixed, p)
        except ExportError as ex:
            messagebox.showerror("Export failed", "%s\n\nNo file was written." % ex); return
        self.status.set("Fixed SIF saved: %s" % p)
        st = info["style"]
        nl = {"&#10;": "&#10;", "\n": "raw LF", "\r\n": "raw CRLF"}.get(st["nl"], st["nl"])
        messagebox.showinfo("Fixed SIF saved", self._result_text(fixed, skipped + info["skipped"], p) +
                            "\n\nOnly the SCRIPT values of the changed scripts were replaced; every other byte of the file is "
                            "identical to the original (declaration, comments, quoting and escaping are preserved). "
                            "New script values use this file's own style: line breaks as %s, encoding %s. "
                            "The result was re-parsed and checked against the original before saving.\n\n"
                            "Test the import in a non-production repository first." % (nl, info["encoding"]))

    def export_fixed_scripts(self):
        if not self.model:
            return
        fixed, skipped = self._build_fixed()
        if not fixed:
            messagebox.showinfo("Nothing to export", "Select at least one fix first."); return
        d = filedialog.askdirectory(title="Choose a folder for the fixed scripts")
        if not d:
            return
        safe = lambda t: re.sub(r"[^\w.-]+", "_", t).strip("_") or "x"
        for sid, code in fixed.items():
            s = self.model.scripts[sid]
            with open(os.path.join(d, "%s__%s__%d.js" % (safe(s["owner"]), safe(s["name"]), sid)), "w", encoding="utf-8") as fh:
                fh.write(code + "\n")
        self.status.set("Fixed scripts saved to %s" % d)
        messagebox.showinfo("Fixed scripts saved", self._result_text(fixed, skipped, d))

    # ---- AI tab ----
    def _ai_tab(self):
        cfg = self.ai_cfg
        ppw = ttk.PanedWindow(self.tab_ai, orient="vertical"); ppw.pack(fill="both", expand=True)
        P, bottom = ttk.Frame(ppw), ttk.Frame(ppw)          # settings on top, prompt/response below (drag the divider)
        ppw.add(P, weight=0); ppw.add(bottom, weight=1)
        names = list(AI_PROVIDERS)
        self.ai_provider = tk.StringVar(value=cfg.get("provider") if cfg.get("provider") in AI_PROVIDERS else names[0])
        self.ai_model, self.ai_base, self.ai_extra, self.ai_maxtok, self.ai_key = (tk.StringVar() for _ in range(5))
        self.ai_mode = tk.StringVar(value=cfg.get("mode", "api"))
        self.ai_task = tk.StringVar(value=cfg.get("task", "Review this script"))
        self.ai_instr = tk.StringVar()
        self._ai_prev = self.ai_provider.get()

        box = ttk.LabelFrame(P, text=" AI provider ", padding=6); box.pack(fill="x", padx=6, pady=(6, 2))
        ttk.Label(box, text="Provider").grid(row=0, column=0, sticky="w")
        pcb = ttk.Combobox(box, textvariable=self.ai_provider, values=names, width=34, state="readonly")
        pcb.grid(row=0, column=1, sticky="w", padx=4)
        pcb.bind("<<ComboboxSelected>>", self._ai_provider_changed)
        ttk.Label(box, text="Model / deployment").grid(row=0, column=2, sticky="e", padx=(12, 4))
        self.ai_model_cb = ttk.Combobox(box, textvariable=self.ai_model, width=22); self.ai_model_cb.grid(row=0, column=3, sticky="w")
        ttk.Label(box, text="Endpoint / base URL").grid(row=1, column=0, sticky="w", pady=3)
        ttk.Entry(box, textvariable=self.ai_base, width=40).grid(row=1, column=1, sticky="w", padx=4)
        ttk.Label(box, text="API version").grid(row=1, column=2, sticky="e", padx=(12, 4))
        self.ai_extra_entry = ttk.Entry(box, textvariable=self.ai_extra, width=12); self.ai_extra_entry.grid(row=1, column=3, sticky="w")
        ttk.Label(box, text="Max output tokens").grid(row=2, column=2, sticky="e", padx=(12, 4))
        ttk.Entry(box, textvariable=self.ai_maxtok, width=8).grid(row=2, column=3, sticky="w")
        ttk.Label(box, text="API key / token").grid(row=2, column=0, sticky="w")
        ttk.Entry(box, textvariable=self.ai_key, show="*", width=40).grid(row=2, column=1, sticky="w", padx=4)
        self.ai_hint = ttk.Label(box, foreground="#555", wraplength=self.px(760), justify="left")
        self.ai_hint.grid(row=3, column=0, columnspan=4, sticky="w", pady=(2, 0))
        mf = ttk.Frame(box); mf.grid(row=4, column=0, columnspan=4, sticky="w", pady=(4, 0))
        ttk.Radiobutton(mf, text="Call the API from this tool", variable=self.ai_mode, value="api").pack(side="left")
        ttk.Radiobutton(mf, text="Copy the prompt and use the chat website (no key needed)", variable=self.ai_mode, value="copy").pack(side="left", padx=16)
        ttk.Label(box, text="Keys are used for this session only and are never saved.", foreground="#555").grid(row=5, column=0, columnspan=4, sticky="w")

        tf = ttk.LabelFrame(P, text=" Task ", padding=6); tf.pack(fill="x", padx=6, pady=2)
        ttk.Label(tf, text="Task").grid(row=0, column=0, sticky="w")
        ttk.Combobox(tf, textvariable=self.ai_task, values=list(AI_TASKS), width=26, state="readonly").grid(row=0, column=1, sticky="w", padx=4)
        self.ai_target = ttk.Label(tf, text="Target: none selected", foreground="#1d4ed8")
        self.ai_target.grid(row=0, column=2, sticky="w", padx=12)
        ttk.Button(tf, text="Use current script", command=self.ai_use_current).grid(row=0, column=3, sticky="w")
        ttk.Label(tf, text="Extra instruction / question").grid(row=1, column=0, sticky="w", pady=3)
        ttk.Entry(tf, textvariable=self.ai_instr).grid(row=1, column=1, columnspan=4, sticky="we", padx=4)
        tf.columnconfigure(4, weight=1)
        of = ttk.Frame(tf); of.grid(row=2, column=0, columnspan=5, sticky="w")
        self.ai_opt = {}
        for key, text, default in (("findings", "Findings", True), ("metrics", "Metrics", False), ("deps", "Dependencies", True),
                                   ("fields", "Object fields", False), ("related", "Related service scripts", False),
                                   ("redact", "Redact credentials", True)):
            self.ai_opt[key] = tk.BooleanVar(value=cfg.get("opts", {}).get(key, default))
            ttk.Checkbutton(of, text=text, variable=self.ai_opt[key]).pack(side="left", padx=(0, 10))
        ttk.Label(tf, text="Team standards (optional, saved)").grid(row=3, column=0, sticky="nw", pady=(4, 0))
        self.ai_standards = tk.Text(tf, height=2, width=90, wrap="word", font=("TkDefaultFont", 9))
        self.ai_standards.grid(row=3, column=1, columnspan=4, sticky="we", padx=4, pady=(4, 0))
        self.ai_standards.insert("1.0", cfg.get("standards", ""))

        bf = ttk.Frame(P, padding=(6, 4)); bf.pack(fill="x")
        for text, cmd in (("Build prompt", self.ai_build), ("Send to AI", self.ai_send), ("Copy prompt", self.ai_copy),
                          ("Open chat site", self.ai_open_site), ("Save prompt...", self.ai_save_prompt)):
            b = ttk.Button(bf, text=text, command=cmd); b.pack(side="left", padx=(0, 6))
            if text == "Send to AI":
                self.ai_send_btn = b
        ttk.Button(bf, text="Export AI bundle...", command=self.export_bundle).pack(side="right")
        self.ai_progress = ttk.Progressbar(bf, mode="indeterminate", length=self.px(110)); self.ai_progress.pack(side="right", padx=8)
        self.ai_status = tk.StringVar(value="Pick a script, choose a task, then Build prompt. Nothing is sent until you press Send.")
        ttk.Label(P, textvariable=self.ai_status, foreground="#555", padding=(8, 0), wraplength=self.px(1000)).pack(fill="x")

        self.ai_nb = ttk.Notebook(bottom); self.ai_nb.pack(fill="both", expand=True, padx=6, pady=4)
        self.ai_tabs = {}
        for name in ("Prompt", "System instructions", "Response"):
            f = ttk.Frame(self.ai_nb); self.ai_nb.add(f, text=name)
            if name == "Response":
                rb = ttk.Frame(f, padding=(0, 3)); rb.pack(side="bottom", fill="x")
                ttk.Button(rb, text="Validate code & preview fix", command=self.ai_validate).pack(side="left")
                ttk.Button(rb, text="Copy response", command=self.ai_copy_response).pack(side="left", padx=6)
                ttk.Button(rb, text="Clear", command=lambda: self._put(self.ai_resp, "")).pack(side="left")
                ttk.Label(rb, foreground="#555", text="  Using a chat website? Paste its answer here, then validate.").pack(side="left")
            t = tk.Text(f, wrap="word", font=("Consolas", 10), undo=True)
            sb = ttk.Scrollbar(f, command=t.yview); t.configure(yscrollcommand=sb.set)
            sb.pack(side="right", fill="y"); t.pack(fill="both", expand=True)
            self.ai_tabs[name] = (f, t)
        self.ai_prompt, self.ai_system, self.ai_resp = (self.ai_tabs[n][1] for n in ("Prompt", "System instructions", "Response"))
        self.nb.bind("<<NotebookTabChanged>>", self._on_tab_changed)
        self._ai_load_provider()

    def _put(self, widget, text):
        widget.delete("1.0", "end"); widget.insert("1.0", text)

    def _on_tab_changed(self, _e=None):
        if self.model and self.nb.select() == str(self.tab_ai) and self.ai_sid is None and self.cur_script is not None:
            self.ai_set_target(self.cur_script)

    def _ai_store(self, name):
        self.ai_cfg.setdefault("providers", {})[name] = dict(
            model=self.ai_model.get(), base=self.ai_base.get(), extra=self.ai_extra.get(), maxtok=self.ai_maxtok.get())

    def _ai_load_provider(self):
        name = self.ai_provider.get()
        pr, sv = AI_PROVIDERS[name], self.ai_cfg.get("providers", {}).get(name, {})
        self.ai_model_cb.configure(values=pr["models"])
        self.ai_model.set(sv.get("model", pr["models"][0] if pr["models"] else ""))
        base = sv.get("base", pr["base"])
        if pr["kind"] == "azure" and not base:
            base = os.environ.get("AZURE_OPENAI_ENDPOINT", "")
        self.ai_base.set(base); self.ai_extra.set(sv.get("extra", pr["extra"])); self.ai_maxtok.set(str(sv.get("maxtok", 8000)))
        self.ai_key.set("")
        self.ai_hint.config(text=pr["note"] + ("  The key can also come from the environment variable %s." % pr["env"] if pr["env"] else ""))
        self.ai_extra_entry.configure(state="normal" if pr["kind"] == "azure" else "disabled")
        self._ai_prev = name

    def _ai_provider_changed(self, _e=None):
        self._ai_store(self._ai_prev)
        self._ai_load_provider()

    def _ai_save(self):
        self._ai_store(self.ai_provider.get())
        self.ai_cfg.update(provider=self.ai_provider.get(), mode=self.ai_mode.get(), task=self.ai_task.get(),
                           standards=self.ai_standards.get("1.0", "end").strip(),
                           opts={k: v.get() for k, v in self.ai_opt.items()})
        save_ai_config(self.ai_cfg)

    def on_close(self):
        self._ai_save()
        self.root.destroy()

    def ai_set_target(self, sid, switch=False):
        self.ai_sid = sid
        s = self.model.scripts[sid]
        self.ai_target.config(text="Target: %s > %s" % (s["owner"], s["name"]))
        if switch:
            self.nb.select(self.tab_ai)

    def ai_use_current(self):
        if not self.model or self.cur_script is None:
            messagebox.showinfo("No script selected", "Open a script first: click one in the Skeleton, or double-click a finding."); return
        self.ai_set_target(self.cur_script)

    def ai_from_script(self):
        self.ai_use_current()
        if self.ai_sid is not None:
            self.nb.select(self.tab_ai)

    def _ai_opts(self):
        return {k: v.get() for k, v in self.ai_opt.items()}

    def ai_build(self):
        if not self.model:
            self.ai_status.set("Open a SIF file first."); return False
        try:
            system, user = build_prompt(self.model, self.ai_task.get(), self.ai_sid, self.ai_instr.get(), self._ai_opts(),
                                        self.ai_standards.get("1.0", "end"))
        except ValueError as ex:
            messagebox.showinfo("Cannot build the prompt", str(ex)); return False
        self._put(self.ai_system, system); self._put(self.ai_prompt, user)
        self.ai_nb.select(self.ai_tabs["Prompt"][0])
        self.ai_status.set("Prompt ready: %s characters (about %s tokens). Edit it if you like, then Send, or Copy it for a chat website."
                           % (format(len(system) + len(user), ","), format(est_tokens(system + user), ",")))
        self._ai_save()
        return True

    def _ai_texts(self):
        if not self.ai_prompt.get("1.0", "end").strip() and not self.ai_build():
            return None
        return self.ai_system.get("1.0", "end").strip(), self.ai_prompt.get("1.0", "end").strip()

    def ai_copy(self):
        t = self._ai_texts()
        if not t:
            return
        combined = "[INSTRUCTIONS]\n%s\n\n[TASK]\n%s" % t
        self.root.clipboard_clear(); self.root.clipboard_append(combined)
        msg = "Copied %s characters. Paste it into the chat, then paste the answer into the Response tab." % format(len(combined), ",")
        if len(combined) > 30000:
            msg += " The prompt is long: if the chat box rejects it, untick some context options or attach the AI bundle zip instead."
        self.ai_status.set(msg)
        self._ai_save()

    def ai_open_site(self):
        site = AI_PROVIDERS[self.ai_provider.get()]["site"]
        if site:
            webbrowser.open(site)
        else:
            self.ai_status.set("This provider has no website to open.")

    def ai_save_prompt(self):
        t = self._ai_texts()
        if not t:
            return
        p = filedialog.asksaveasfilename(defaultextension=".md", initialfile="sif_prompt.md", filetypes=[("Markdown", "*.md"), ("Text", "*.txt")])
        if p:
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("[INSTRUCTIONS]\n%s\n\n[TASK]\n%s\n" % t)
            self.ai_status.set("Prompt saved: %s" % p)

    def ai_send(self):
        if self.ai_mode.get() == "copy":
            self.ai_copy(); return
        t = self._ai_texts()
        if not t:
            return
        system, user = t
        name = self.ai_provider.get()
        pr = AI_PROVIDERS[name]
        key = self.ai_key.get().strip() or (os.environ.get(pr["env"], "") if pr["env"] else "")
        model, base = self.ai_model.get().strip(), self.ai_base.get().strip()
        if pr["kind"] != "m365" and not model:
            messagebox.showinfo("Model missing", "Enter the model name (or the deployment name for Azure)."); return
        if pr["env"] and not key:
            messagebox.showinfo("API key missing", "Paste your key into the API key field, or set the environment variable %s." % pr["env"]); return
        try:
            maxtok = int(self.ai_maxtok.get())
        except ValueError:
            maxtok = 8000
        if name not in self._ai_confirmed:
            host = urllib.parse.urlsplit(base).netloc or base
            if not messagebox.askokcancel("Send code to an AI service?", "This sends about %s characters of your repository code to:\n\n%s\n\n"
                                          "Check that your company policy allows it. Credentials are redacted only if 'Redact credentials' is ticked."
                                          "\n\nContinue?" % (format(len(system) + len(user), ","), host)):
                return
            self._ai_confirmed.add(name)
        self._ai_save()
        self.ai_send_btn.state(["disabled"]); self.ai_progress.start(12)
        self.ai_status.set("Waiting for %s ..." % name)
        extra, q, t0 = self.ai_extra.get().strip(), queue.Queue(), time.time()

        def work():
            try:
                q.put(("ok", ai_call(pr["kind"], base, key, model, system, user, maxtok, extra)))
            except AIError as ex:
                q.put(("err", str(ex)))
            except Exception as ex:  # noqa
                q.put(("err", "%s: %s" % (type(ex).__name__, ex)))
        threading.Thread(target=work, daemon=True).start()
        self.root.after(150, lambda: self._ai_poll(q, t0))

    def _ai_poll(self, q, t0):
        try:
            kind, val = q.get_nowait()
        except queue.Empty:
            self.root.after(150, lambda: self._ai_poll(q, t0)); return
        self.ai_progress.stop(); self.ai_send_btn.state(["!disabled"])
        self.ai_nb.select(self.ai_tabs["Response"][0])
        if kind == "err":
            self._put(self.ai_resp, "ERROR\n\n" + val)
            self.ai_status.set("The request failed. See the Response tab."); return
        text, note = val
        self._put(self.ai_resp, text)
        has_code = extract_code_block(text) is not None and self.ai_task.get() in ("Suggest a fix (rewrite)", "Custom instruction")
        self.ai_status.set("Answer received in %.1fs (%s)." % (time.time() - t0, note) +
                           ("  A code block was found: click 'Validate code & preview fix'." if has_code else ""))

    def ai_copy_response(self):
        self.root.clipboard_clear(); self.root.clipboard_append(self.ai_resp.get("1.0", "end").strip())
        self.ai_status.set("Response copied.")

    def ai_validate(self):
        if not self.model:
            return
        code = extract_code_block(self.ai_resp.get("1.0", "end"))
        if not code:
            messagebox.showinfo("No code found", "The response has no code block. Ask for a rewrite (task 'Suggest a fix') or paste the code block into the Response tab."); return
        if self.ai_sid is None:
            messagebox.showinfo("Pick the target script", "Choose which script this code replaces (click 'Use current script')."); return
        s = self.model.scripts[self.ai_sid]
        self.show_ai_diff(self.ai_sid, validate_ai_code(s["base"] or s["raw"], code, s["browser"]))

    def show_ai_diff(self, sid, res):
        s = self.model.scripts[sid]
        base = s["base"] or s["raw"]
        win = tk.Toplevel(self.root)
        win.title("AI suggestion: %s > %s" % (s["owner"], s["name"]))
        win.geometry("%dx%d" % (self.px(1000), self.px(680))); win.transient(self.root)
        lines = ["Rule findings: %d before, %d after     Max complexity: %d before, %d after" % (res["before"], res["after"], res["cc_before"], res["cc_after"])]
        lines += ["ERROR: " + e for e in res["errors"]] + ["Warning: " + w for w in res["warnings"]]
        if res["ok"] and not res["warnings"]:
            lines.append("The automatic checks found no problems. Still review the diff carefully.")
        ttk.Label(win, text="\n".join(lines), justify="left", wraplength=self.px(960), padding=8,
                  foreground="#b91c1c" if res["errors"] else ("#92400e" if res["warnings"] else "#14532d")).pack(fill="x")
        bar = ttk.Frame(win, padding=8); bar.pack(side="bottom", fill="x")

        def add():
            self.ai_fixes[sid] = res["code"]
            self.fix_state[(sid, "ai")] = True
            self.refresh_fixes()
            win.destroy()
            self.nb.select(self.tab_fix)
        ttk.Button(bar, text="Add to Fixes tab", command=add, state="normal" if res["ok"] else "disabled").pack(side="left")
        ttk.Button(bar, text="Close", command=win.destroy).pack(side="left", padx=8)
        ttk.Label(bar, foreground="#555", text="Adding it only queues it; nothing is written until you export from the Fixes tab.").pack(side="left")
        txt = tk.Text(win, font=("Consolas", 10), wrap="none")
        sy = ttk.Scrollbar(win, command=txt.yview); sx = ttk.Scrollbar(win, orient="horizontal", command=txt.xview)
        txt.configure(yscrollcommand=sy.set, xscrollcommand=sx.set)
        sx.pack(side="bottom", fill="x"); sy.pack(side="right", fill="y"); txt.pack(fill="both", expand=True)
        txt.tag_configure("add", background="#dcfce7"); txt.tag_configure("del", background="#fee2e2"); txt.tag_configure("hdr", foreground="#6b7280")
        for line in (make_diff(base, res["code"]) if res["code"] else "No code to compare.").split("\n"):
            tag = "add" if line.startswith("+") and not line.startswith("+++") else "del" if line.startswith("-") and not line.startswith("---") \
                else "hdr" if line.startswith(("@@", "+++", "---")) else ""
            txt.insert("end", line + "\n", tag)
        txt.configure(state="disabled")
        self.apply_theme(win)

    def ctx_ai(self):
        node = self.ctx_node
        if node and node["script"] is not None:
            self.ai_set_target(node["script"], switch=True)
        else:
            self.status.set("Select a script node (marked with >) to ask AI about it.")

    # ---- AI-ready bundle ----
    def export_bundle(self):
        if not self.model:
            messagebox.showinfo("Nothing to export", "Open a SIF file first."); return
        win = tk.Toplevel(self.root)
        win.title("Export AI-ready bundle"); win.transient(self.root); win.resizable(False, False)
        v_red, v_zip, v_obj = tk.BooleanVar(value=True), tk.BooleanVar(value=True), tk.BooleanVar(value=True)
        ttk.Label(win, justify="left", wraplength=self.px(520), padding=10,
                  text="Creates a folder with every script as a clean .js file, a manifest, per-function chunks for search/RAG, findings, "
                       "metrics, the dependency graph, object definitions and ready-made instruction files for Claude (CLAUDE.md), ChatGPT/Codex "
                       "(AGENTS.md) and GitHub Copilot (.github/copilot-instructions.md).").pack(fill="x")
        ttk.Checkbutton(win, text="Redact passwords / secrets / tokens (recommended)", variable=v_red).pack(anchor="w", padx=14)
        ttk.Checkbutton(win, text="Also create a .zip (easy to upload)", variable=v_zip).pack(anchor="w", padx=14)
        ttk.Checkbutton(win, text="Include object definitions (fields and other child elements)", variable=v_obj).pack(anchor="w", padx=14)

        def go():
            opts = (v_red.get(), v_zip.get(), v_obj.get())
            win.destroy()
            parent = filedialog.askdirectory(title="Choose where to create the bundle folder")
            if not parent:
                return
            name = os.path.splitext(os.path.basename(self.path))[0] + "_ai_bundle"
            out, n = os.path.join(parent, name), 1
            while os.path.exists(out) or os.path.exists(out + ".zip"):
                n += 1; out = os.path.join(parent, "%s_%d" % (name, n))
            self.root.configure(cursor="watch"); self.root.update_idletasks()
            try:
                info = build_bundle(self.model, self.xml_root, os.path.basename(self.path), out, redact=opts[0], make_zip=opts[1],
                                    with_objects=opts[2], standards=self.ai_standards.get("1.0", "end"))
            except Exception as ex:  # noqa
                self.root.configure(cursor="")
                messagebox.showerror("Export failed", "%s: %s" % (type(ex).__name__, ex)); return
            self.root.configure(cursor="")
            self.status.set("AI bundle created: %s" % out)
            messagebox.showinfo("AI bundle created", "%s\n\n%d files, %d scripts, %d findings.%s\n\nSee README.md inside for how to use it with Claude, ChatGPT and Copilot." % (
                out, info["files"], info["scripts"], info["findings"], "\nZip: %s" % info["zip"] if info["zip"] else ""))
        bar = ttk.Frame(win, padding=10); bar.pack(fill="x")
        ttk.Button(bar, text="Choose folder and export", command=go).pack(side="left")
        ttk.Button(bar, text="Cancel", command=win.destroy).pack(side="left", padx=8)
        self.apply_theme(win)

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
    if "--bundle" in sys.argv:
        i = sys.argv.index("--bundle")
        if i + 1 < len(sys.argv) and not sys.argv[i + 1].startswith("--") and sys.argv[i + 1] in args:
            args.remove(sys.argv[i + 1])
    if "--gaps" in sys.argv:
        i = sys.argv.index("--gaps")
        nxt = sys.argv[i + 1] if i + 1 < len(sys.argv) else ""
        outp = nxt if nxt.lower().endswith((".csv", ".json", ".md", ".txt")) else ""
        if outp and outp in args:
            args.remove(outp)
        if not args:
            sys.exit("usage: sif_analyzer.py file.sif --gaps [report.csv|.md|.json]")
        m = Model(load_xml(args[0]), fmt="--raw" not in sys.argv)
        if outp:
            write_gaps(m, outp, args[0])
            print("Missing-object list written to %s (%d objects, %d dynamic references)" % (outp, len(m.gaps), len(m.dynamic)))
        else:
            print(gap_request_text(m, args[0]))
        return
    if "--cli" in sys.argv:
        if not args:
            sys.exit("usage: sif_analyzer.py file.sif --cli")
        m = Model(load_xml(args[0]), fmt="--raw" not in sys.argv)
        print(summary_text(m, args[0]), "\n")
        for f in m.findings:
            print("[%-6s] %s > %s | line %s | %s: %s" % (f["sev"], f["owner"], f["method"], f["line"], f["rule"], f["tip"]))
        return
    if "--bundle" in sys.argv:
        if not args:
            sys.exit("usage: sif_analyzer.py file.sif --bundle OUTPUT_DIR [--no-redact] [--no-zip]")
        i = sys.argv.index("--bundle")
        out = sys.argv[i + 1] if i + 1 < len(sys.argv) and not sys.argv[i + 1].startswith("--") else os.path.splitext(args[0])[0] + "_ai_bundle"
        if out == args[0]:
            sys.exit("choose an output folder")
        m = Model(load_xml(args[0]), fmt="--raw" not in sys.argv)
        info = build_bundle(m, None, os.path.basename(args[0]), out, redact="--no-redact" not in sys.argv, make_zip="--no-zip" not in sys.argv)
        print("AI bundle written to %s (%d files, %d scripts, %d findings)%s" % (out, info["files"], info["scripts"], info["findings"], "\nZip: " + info["zip"] if info["zip"] else ""))
        return
    if tk is None:
        sys.exit("Tkinter is not available in this Python install.")
    enable_dpi_awareness()      # must come before the Tk window is created
    root = tk.Tk()
    app = App(root)
    if "--raw" in sys.argv:
        app.fmt_var.set(False)
    if args:
        root.after(200, lambda: app.open_file(args[0]))
    root.mainloop()


if __name__ == "__main__":
    main()
