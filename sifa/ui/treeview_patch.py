"""Record Treeview tag colours."""
import tkinter.ttk as ttk

# ttk.Treeview cannot list its tags, so remember what was configured. The theme switcher re-tones them.
_tv_tag_configure = ttk.Treeview.tag_configure


def _tv_tag_configure_rec(self, tagname, option=None, **kw):
    if kw:
        self.__dict__.setdefault("_sif_tags", {}).setdefault(tagname, {}).update(kw)
    return _tv_tag_configure(self, tagname, option, **kw)


ttk.Treeview.tag_configure = _tv_tag_configure_rec
