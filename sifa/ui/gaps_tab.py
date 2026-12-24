"""Missing objects tab."""
import tkinter as tk
from collections import Counter
from tkinter import filedialog
from tkinter import messagebox
from tkinter import ttk

from ..model.gap_helpers import gap_query
from ..palette import SEV_BG
from ..reports.gaps import gap_what, write_gaps
from ..util import pretty, short_type


class GapsTabMixin:
    """Part of App."""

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
