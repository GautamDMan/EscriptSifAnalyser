"""Light/dark theme."""
import sys
import tkinter as tk
from tkinter import ttk

from ..ai.settings import save_ai_config
from ..palette import DARK, dark_color
from .treeview_patch import _tv_tag_configure


class ThemeMixin:
    """Part of App."""

    # ---- theme ----
    def _rgb(self, color):
        c = str(color).strip()
        try:
            if c.startswith("#") and len(c) == 4:
                c = "#" + "".join(ch * 2 for ch in c[1:])
            if c.startswith("#") and len(c) == 7:
                return tuple(int(c[i:i + 2], 16) for i in (1, 3, 5))
            return tuple(v // 257 for v in self.root.winfo_rgb(c))
        except (ValueError, tk.TclError):
            return None

    def tc(self, color, kind="fg"):
        """Theme-aware colour: unchanged in light mode, re-toned for dark mode."""
        if not color or not self.dark.get():
            return color
        rgb = self._rgb(color)
        return color if rgb is None else dark_color(rgb, kind)

    def _init_theme(self):
        D, st = DARK, ttk.Style()
        flat = lambda bg: dict(background=bg, lightcolor=bg, darkcolor=bg)
        if "sifdark" not in st.theme_names():
            st.theme_create("sifdark", parent="clam", settings={
                ".": {"configure": dict(background=D["bg"], foreground=D["fg"], fieldbackground=D["field"], troughcolor=D["trough"],
                                        bordercolor=D["border"], darkcolor=D["bg"], lightcolor=D["bg"], selectbackground=D["sel"],
                                        selectforeground=D["selfg"], insertcolor=D["fg"], focuscolor=D["bg"]),
                      "map": {"foreground": [("disabled", D["muted"])]}},
                "TButton": {"configure": dict(foreground=D["fg"], bordercolor=D["border"], **flat(D["btn"])),
                            "map": {"background": [("pressed", D["btn_active"]), ("active", D["btn_hover"])],
                                    "lightcolor": [("pressed", D["btn_active"]), ("active", D["btn_hover"])],
                                    "darkcolor": [("pressed", D["btn_active"]), ("active", D["btn_hover"])]}},
                "TEntry": {"configure": dict(fieldbackground=D["field"], foreground=D["fg"], insertcolor=D["fg"],
                                             bordercolor=D["border"], lightcolor=D["border"], darkcolor=D["border"]),
                           "map": {"fieldbackground": [("disabled", D["bg"])]}},
                "TCombobox": {"configure": dict(fieldbackground=D["field"], foreground=D["fg"], arrowcolor=D["fg"], insertcolor=D["fg"],
                                                bordercolor=D["border"], **flat(D["btn"])),
                              "map": {"fieldbackground": [("readonly", D["field"]), ("disabled", D["bg"])],
                                      "foreground": [("readonly", D["fg"]), ("disabled", D["muted"])],
                                      "selectbackground": [("readonly", D["field"])], "selectforeground": [("readonly", D["fg"])],
                                      "background": [("active", D["btn_hover"]), ("pressed", D["btn_active"])]}},
                "Treeview": {"configure": dict(background=D["field"], fieldbackground=D["field"], foreground=D["fg"],
                                               bordercolor=D["border"], lightcolor=D["field"], darkcolor=D["field"],
                                               rowheight=self.px(22)),
                             "map": {"background": [("selected", D["sel"])], "foreground": [("selected", D["selfg"])]}},
                "Treeview.Heading": {"configure": dict(foreground=D["fg"], bordercolor=D["border"], **flat(D["bg2"])),
                                     "map": {"background": [("active", D["btn_hover"])]}},
                "TNotebook": {"configure": dict(background=D["bg"], bordercolor=D["border"], lightcolor=D["bg"], darkcolor=D["bg"])},
                "TNotebook.Tab": {"configure": dict(foreground=D["muted"], bordercolor=D["border"], **flat(D["bg2"])),
                                  "map": {"background": [("selected", D["bg"]), ("active", D["btn_hover"])],
                                          "lightcolor": [("selected", D["bg"])], "darkcolor": [("selected", D["bg"])],
                                          "foreground": [("selected", D["fg"])]}},
                "TScrollbar": {"configure": dict(troughcolor=D["trough"], bordercolor=D["bg"], arrowcolor=D["fg"], **flat(D["btn"])),
                               "map": {"background": [("pressed", D["btn_active"]), ("active", D["btn_hover"])]}},
                "TCheckbutton": {"configure": dict(background=D["bg"], foreground=D["fg"], indicatorbackground=D["field"],
                                                   indicatorforeground=D["fg"], upperbordercolor=D["border"], lowerbordercolor=D["border"]),
                                 "map": {"background": [("active", D["bg"])], "indicatorbackground": [("pressed", D["field"])]}},
                "TRadiobutton": {"configure": dict(background=D["bg"], foreground=D["fg"], indicatorbackground=D["field"],
                                                   indicatorforeground=D["fg"], upperbordercolor=D["border"], lowerbordercolor=D["border"]),
                                 "map": {"background": [("active", D["bg"])], "indicatorbackground": [("pressed", D["field"])]}},
                "TLabelframe": {"configure": dict(background=D["bg"], bordercolor=D["border"], lightcolor=D["border"], darkcolor=D["border"])},
                "TLabelframe.Label": {"configure": dict(background=D["bg"], foreground=D["fg"])},
                "TPanedwindow": {"configure": dict(background=D["bg"])},
                "TProgressbar": {"configure": dict(troughcolor=D["trough"], bordercolor=D["border"], **flat(D["accent"]))},
                "TSeparator": {"configure": dict(background=D["border"])},
            })
            self._copy_geometry("clam", "sifdark")
        self.apply_theme()

    # Spacing and size options. A new ttk theme does not pick these up from its parent.
    GEOMETRY = ("padding", "width", "anchor", "relief", "expand", "tabmargins", "indicatormargin",
                "indicatorsize", "arrowsize", "gripcount", "sliderlength", "rowheight")

    def _copy_geometry(self, source, target):
        """Give `target` the same padding, margins and sizes as `source`, leaving its colours alone."""
        st = ttk.Style()
        styles = (".", "TButton", "TCheckbutton", "TRadiobutton", "TEntry", "TCombobox", "TNotebook",
                  "TNotebook.Tab", "Treeview", "Heading", "Item", "TScrollbar", "Vertical.TScrollbar",
                  "Horizontal.TScrollbar", "TLabelframe", "TProgressbar", "TPanedwindow", "Sash")
        previous = st.theme_use()
        st.theme_use(source)
        copied = {}
        for name in styles:
            conf = st.configure(name) or {}
            maps = st.map(name) or {}
            copied[name] = ({k: v for k, v in conf.items() if k in self.GEOMETRY},
                            {k: v for k, v in maps.items() if k in self.GEOMETRY})
        st.theme_use(target)
        for name, (conf, maps) in copied.items():
            if conf:
                st.configure(name, **conf)
            if maps:
                st.map(name, **maps)
        st.theme_use(previous)

    def toggle_theme(self):
        self.apply_theme()
        self.ai_cfg["theme"] = "dark" if self.dark.get() else "light"
        save_ai_config(self.ai_cfg)

    def apply_theme(self, top=None):
        """Switch ttk theme and re-tone every classic Tk widget. With `top`, only that popup window is themed."""
        dark = self.dark.get()
        if top is None:
            ttk.Style().theme_use("sifdark" if dark else "clam")
            lb = dict(background=DARK["field"], foreground=DARK["fg"], selectBackground=DARK["sel"], selectForeground=DARK["selfg"]) if dark \
                else dict(background="white", foreground="black", selectBackground="#3399ff", selectForeground="white")
            for k, v in lb.items():
                self.root.option_add("*TCombobox*Listbox." + k, v)
            top = self.root
        self._theme_tree(top)
        self._titlebar(top, dark)
        if top is self.root and self.model and self.dep_cur:
            self.draw_graph(self.dep_cur)

    def _tc_opt(self, w, opt, kind, dark_value=None):
        orig = w.__dict__.setdefault("_sif_orig", {})
        if opt not in orig:
            try:
                orig[opt] = str(w.cget(opt))
            except tk.TclError:
                return
        val = (dark_value or self.tc(orig[opt], kind)) if self.dark.get() else orig[opt]
        try:
            w.configure(**{opt: val})
        except tk.TclError:
            pass

    def _theme_tree(self, w):
        cls, D = w.winfo_class(), DARK
        try:
            if cls in ("Tk", "Toplevel"):
                self._tc_opt(w, "bg", "bg", D["bg"])
            elif cls == "Canvas":
                self._tc_opt(w, "bg", "bg")
                self._tc_opt(w, "highlightbackground", "bg", D["border"])
            elif cls == "Menu":
                for opt, dv in (("bg", D["bg2"]), ("fg", D["fg"]), ("activebackground", D["sel"]), ("activeforeground", D["selfg"])):
                    self._tc_opt(w, opt, "bg", dv)
            elif cls == "Text":
                self._tc_opt(w, "bg", "bg", D["bg2"] if w is self.gutter else None)
                self._tc_opt(w, "fg", "fg")
                self._tc_opt(w, "highlightbackground", "bg", D["border"])
                self._tc_opt(w, "highlightcolor", "fg", D["accent"])
                self._tc_opt(w, "insertbackground", "fg", D["fg"])
                self._tc_opt(w, "selectbackground", "bg", D["sel"])
                self._tc_opt(w, "selectforeground", "fg", D["selfg"])
                self._tc_opt(w, "inactiveselectbackground", "bg", D["sel_off"])
                orig = w.__dict__.setdefault("_sif_tag_orig", {})
                for tag in w.tag_names():
                    if tag == "sel":
                        continue
                    for opt, kind in (("foreground", "fg"), ("background", "bg")):
                        key = (tag, opt)
                        if key not in orig:
                            orig[key] = str(w.tag_cget(tag, opt))
                        if orig[key]:
                            w.tag_configure(tag, **{opt: self.tc(orig[key], kind)})
            elif cls == "Treeview":
                for tag, kw in w.__dict__.get("_sif_tags", {}).items():
                    new = {k: (self.tc(v, "bg" if k == "background" else "fg") if k in ("background", "foreground") else v)
                           for k, v in kw.items()}
                    _tv_tag_configure(w, tag, **new)
            elif cls == "TLabel":
                orig = w.__dict__.setdefault("_sif_orig", {})
                if "foreground" not in orig:
                    orig["foreground"] = str(w.cget("foreground"))
                if orig["foreground"]:
                    w.configure(foreground=self.tc(orig["foreground"], "fg"))
        except tk.TclError:
            pass
        for ch in w.winfo_children():
            self._theme_tree(ch)

    def _titlebar(self, win, dark):
        """Best effort dark title bar on Windows 10/11 (other platforms keep the system title bar)."""
        if sys.platform != "win32" or win.winfo_class() not in ("Tk", "Toplevel"):
            return
        try:
            import ctypes
            win.update_idletasks()
            hwnd = ctypes.windll.user32.GetParent(win.winfo_id())
            v = ctypes.c_int(1 if dark else 0)
            for attr in (20, 19):
                if ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(v), ctypes.sizeof(v)) == 0:
                    break
        except Exception:  # noqa
            pass
