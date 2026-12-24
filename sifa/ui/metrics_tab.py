"""Metrics tab."""
import tkinter as tk
from collections import Counter
from tkinter import ttk

from ..palette import SEV_BG


class MetricsMixin:
    """Part of App."""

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
