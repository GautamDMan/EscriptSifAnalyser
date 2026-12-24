"""Report and AI bundle export."""
import os
import tkinter as tk
from tkinter import filedialog
from tkinter import messagebox
from tkinter import ttk

from ..reports.bundle import build_bundle
from ..reports.findings import write_csv, write_html


class ExportMixin:
    """Part of App."""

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
