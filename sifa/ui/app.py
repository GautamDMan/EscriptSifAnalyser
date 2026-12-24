"""Main window."""
import tkinter as tk
from tkinter import ttk

from ..ai.settings import load_ai_config
from .ai_tab import AITabMixin
from .deps_tab import DepsMixin
from .exports import ExportMixin
from .findings import FindingsMixin
from .fixes_tab import FixesMixin
from .gaps_tab import GapsTabMixin
from .layout import LayoutMixin
from .loading import LoadingMixin
from .metrics_tab import MetricsMixin
from .script_view import ScriptViewMixin
from .search_tab import SearchMixin
from .theming import ThemeMixin


class App(ThemeMixin, LayoutMixin, LoadingMixin, FindingsMixin, ScriptViewMixin, MetricsMixin, DepsMixin, GapsTabMixin, SearchMixin, FixesMixin, AITabMixin, ExportMixin):
    def __init__(self, root):
        self.root, self.model, self.path = root, None, ""
        self.sc = max(1.0, root.winfo_fpixels("1i") / 96.0)   # UI scale factor (1.0 = 96 dpi)
        root.tk.call("tk", "scaling", root.winfo_fpixels("1i") / 72.0)
        self.node_of, self.cur_lines, self.cur_script = {}, {}, None
        self.xml_root, self.cur_findings = None, []
        self.fix_rows, self.ai_fixes, self.fix_state, self.ai_sid = [], {}, {}, None
        self.ai_cfg, self._ai_confirmed = load_ai_config(), set()
        self.iid_of, self.dep_cur, self.search_rx, self.srows, self.dep_keys, self.dep_iid, self._cw = {}, None, None, {}, {}, {}, 0
        self.fmt_var = tk.BooleanVar(value=True)
        self.dark = tk.BooleanVar(value=self.ai_cfg.get("theme", "dark") == "dark")
        self.gutter = None
        root.title("Siebel SIF Analyzer")
        root.geometry("%dx%d" % (self.px(1300), self.px(780))); root.minsize(self.px(950), self.px(520))

        st = ttk.Style()
        try:
            st.theme_use("clam")
        except tk.TclError:
            pass
        # Work around Tk 8.6.9 treeview tag-colour bug
        for opt in ("foreground", "background"):
            st.map("Treeview", **{opt: [e for e in st.map("Treeview", query_opt=opt) if e[:2] != ("!disabled", "!selected")]})
        st.configure("Treeview", rowheight=self.px(22))

        self._toolbar(); self._body(); self._statusbar()
        self._init_theme()
        root.bind("<Control-o>", lambda e: self.open_file())
        root.bind("<Control-f>", self.focus_search)
        root.protocol("WM_DELETE_WINDOW", self.on_close)

    def px(self, n):
        return int(n * self.sc)
