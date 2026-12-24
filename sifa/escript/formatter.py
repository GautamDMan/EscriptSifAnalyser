"""Token-based eScript formatter."""
import re
from functools import lru_cache


# eScript formatter (dependency-free, token based)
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


@lru_cache(maxsize=64)
def _tokenize(code):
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
    return tuple(toks)


def tokenize(code):
    return list(_tokenize(code))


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


@lru_cache(maxsize=64)
def _sig(code):
    return [re.sub(r"\s+", "", t[1]) for t in tokenize(code)]


@lru_cache(maxsize=64)
def try_format(code):
    """Return (code, formatted_ok). Falls back to the original if the token stream would change."""
    try:
        out = format_escript(code)
        if out and _sig(out) == _sig(code):
            return out, True
    except Exception:  # noqa
        pass
    return code, False
