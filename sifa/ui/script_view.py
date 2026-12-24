"""Script viewer."""
import bisect
import re

from ..analysis.fixes import RULE_FIXKEY
from ..escript.formatter import JS_KEYWORDS, SIEBEL_WORDS, tokenize
from ..palette import SEV_ORDER


class ScriptViewMixin:
    """Part of App."""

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
