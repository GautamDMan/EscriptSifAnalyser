"""Toolbar, tabs and status bar."""
import tkinter as tk
from tkinter import font as tkfont, ttk

from ..palette import SEV_BG, SEV_BG2, SEV_FG, SEV_SOLID


class LayoutMixin:
    """Part of App."""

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
        self.tree.column("#0", width=self.px(380), stretch=False)
        self.tree_need = 0                    # width of the longest name, set after loading
        self.tree.bind("<Configure>", self.fit_tree)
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

    def measure_tree(self):
        """Find the width needed to show the longest name, including its indent."""
        font = tkfont.nametofont("TkDefaultFont")

        def widest(parent, depth):
            return max((max(depth * 20 + 40 + font.measure(self.tree.item(i, "text")), widest(i, depth + 1))
                        for i in self.tree.get_children(parent)), default=0)
        self.tree_need = widest("", 0)
        self.fit_tree()

    def fit_tree(self, _event=None):
        """Fill the panel, or go wider (and scroll sideways) when a name needs it."""
        width = max(self.tree_need, self.tree.winfo_width() - 4)
        if width > 1 and width != self.tree.column("#0", "width"):
            self.tree.column("#0", width=width)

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
