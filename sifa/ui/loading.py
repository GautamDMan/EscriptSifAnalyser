"""Open and re-analyse files."""
import os
import queue
import threading
from collections import Counter
from tkinter import filedialog
from tkinter import messagebox

from ..model.core import Model
from ..reports.findings import summary_text
from ..sif.loader import load_xml


class LoadingMixin:
    """Part of App."""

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
        self.measure_tree()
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
