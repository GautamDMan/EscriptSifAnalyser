"""Findings list and skeleton selection."""
from collections import Counter

from ..analysis.rule_help import explain_finding
from ..palette import SEV_ORDER
from ..reports.findings import COLS


class FindingsMixin:
    """Part of App."""

    # ---- findings ----
    def refresh_findings(self):
        self.ftree.delete(*self.ftree.get_children())
        if not self.model:
            return
        sev, q = self.sev_var.get(), self.q_var.get().lower().strip()
        for i, f in enumerate(self.model.findings):
            if sev != "All" and f["sev"] != sev:
                continue
            if q and q not in " ".join(str(f[k]) for k in COLS).lower():
                continue
            self.ftree.insert("", "end", iid=str(i), tags=(f["sev"],),
                              values=(f["sev"], f["rule"], f["owner"], f["method"], f["line"] or ""))

    def sort_findings(self, col):
        rev = getattr(self, "_rev", False) and getattr(self, "_col", "") == col
        self._col, self._rev = col, not rev
        key = (lambda i: SEV_ORDER[self.ftree.set(i, col)]) if col == "sev" else \
              (lambda i: int(self.ftree.set(i, col) or 0)) if col == "line" else (lambda i: self.ftree.set(i, col).lower())
        for pos, i in enumerate(sorted(self.ftree.get_children(), key=key, reverse=rev)):
            self.ftree.move(i, "", pos)

    def _current_finding(self):
        sel = self.ftree.selection()
        return self.model.findings[int(sel[0])] if sel and self.model else None

    def on_finding(self, _e=None):
        f = self._current_finding()
        if f:
            self._set(self.tip, explain_finding(self.model, f))

    def on_finding_open(self, _e=None):
        f = self._current_finding()
        if f and f["script"] is not None:
            self.show_script(f["script"], f["line"])

    # ---- skeleton selection ----
    def on_select(self, _e=None):
        sel = self.tree.selection()
        node = self.node_of.get(sel[0]) if sel else None
        if not node:
            return
        if node["script"] is not None:
            self.show_script(node["script"])
        el, lines = node["el"], []
        if el is not None:
            lines.append(node["label"]); lines.append("=" * len(node["label"]))
            for k, v in el.attrib.items():
                v = "<%d chars>" % len(v) if k == "SCRIPT" else v
                lines.append("%-28s %s" % (k, v[:300]))
            kinds = Counter(c.tag for c in el)
            if kinds:
                lines += ["", "Children:"] + ["  %-34s %d" % (t, n) for t, n in kinds.items()]
        else:
            lines.append(node["label"])
        n = sum(node["c"].values())
        lines += ["", "Findings in this subtree: %d" % n]
        self._set(self.det_text, "\n".join(lines))
        if node["script"] is None:
            self.nb.select(self.tab_det)
