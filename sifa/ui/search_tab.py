"""Search tab and skeleton context menu."""
import re
import tkinter as tk
from tkinter import ttk

from ..escript.parser import scan
from ..util import pretty


class SearchMixin:
    """Part of App."""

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
