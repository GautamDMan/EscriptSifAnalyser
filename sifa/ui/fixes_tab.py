"""Fixes tab."""
import os
import re
import tkinter as tk
from tkinter import filedialog
from tkinter import messagebox
from tkinter import ttk

from ..analysis.fixes import apply_fixes, make_diff
from ..analysis.rules import analyze_script
from ..escript.formatter import format_escript
from ..sif.exporter import ExportError, export_fixed_sif_file


class FixesMixin:
    """Part of App."""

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
        fixed = self.ai_fixes[sid] if key == "ai" else apply_fixes(s["base"], {key}, **s["scope"])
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
                        code = apply_fixes(code, keys - {"ai"}, **s["scope"])
                else:
                    code = apply_fixes(s["base"], keys, **s["scope"])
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
                before += len(analyze_script(s["base"] or s["raw"], s["browser"], **s["scope"])); after += len(analyze_script(code, s["browser"], **s["scope"]))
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
