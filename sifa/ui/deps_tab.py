"""Dependencies tab."""
import tkinter as tk
from tkinter import filedialog
from tkinter import messagebox
from tkinter import ttk

from ..palette import TYPE_COLORS
from ..reports.graph import write_graph
from ..util import pretty, short_kind, short_type


class DepsMixin:
    """Part of App."""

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
