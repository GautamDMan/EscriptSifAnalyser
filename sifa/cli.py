"""Command-line entry point."""
import os
import sys

try:
    import tkinter as tk
except ImportError:  # headless environment (--cli still works)
    tk = None

from .model.core import Model
from .reports.bundle import build_bundle
from .reports.findings import summary_text
from .reports.gaps import gap_request_text, write_gaps
from .sif.loader import load_xml
from .ui.dpi import enable_dpi_awareness


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if "--bundle" in sys.argv:
        i = sys.argv.index("--bundle")
        if i + 1 < len(sys.argv) and not sys.argv[i + 1].startswith("--") and sys.argv[i + 1] in args:
            args.remove(sys.argv[i + 1])
    if "--gaps" in sys.argv:
        i = sys.argv.index("--gaps")
        nxt = sys.argv[i + 1] if i + 1 < len(sys.argv) else ""
        outp = nxt if nxt.lower().endswith((".csv", ".json", ".md", ".txt")) else ""
        if outp and outp in args:
            args.remove(outp)
        if not args:
            sys.exit("usage: sif_analyzer.py file.sif --gaps [report.csv|.md|.json]")
        m = Model(load_xml(args[0]), fmt="--raw" not in sys.argv)
        if outp:
            write_gaps(m, outp, args[0])
            print("Missing-object list written to %s (%d objects, %d dynamic references)" % (outp, len(m.gaps), len(m.dynamic)))
        else:
            print(gap_request_text(m, args[0]))
        return
    if "--cli" in sys.argv:
        if not args:
            sys.exit("usage: sif_analyzer.py file.sif --cli")
        m = Model(load_xml(args[0]), fmt="--raw" not in sys.argv)
        print(summary_text(m, args[0]), "\n")
        for f in m.findings:
            print("[%-6s] %s > %s | line %s | %s: %s" % (f["sev"], f["owner"], f["method"], f["line"], f["rule"], f["tip"]))
        return
    if "--bundle" in sys.argv:
        if not args:
            sys.exit("usage: sif_analyzer.py file.sif --bundle OUTPUT_DIR [--no-redact] [--no-zip]")
        i = sys.argv.index("--bundle")
        out = sys.argv[i + 1] if i + 1 < len(sys.argv) and not sys.argv[i + 1].startswith("--") else os.path.splitext(args[0])[0] + "_ai_bundle"
        if out == args[0]:
            sys.exit("choose an output folder")
        m = Model(load_xml(args[0]), fmt="--raw" not in sys.argv)
        info = build_bundle(m, None, os.path.basename(args[0]), out, redact="--no-redact" not in sys.argv, make_zip="--no-zip" not in sys.argv)
        print("AI bundle written to %s (%d files, %d scripts, %d findings)%s" % (out, info["files"], info["scripts"], info["findings"], "\nZip: " + info["zip"] if info["zip"] else ""))
        return
    if tk is None:
        sys.exit("Tkinter is not available in this Python install.")
    from .ui.app import App     # imported here so headless modes work without Tkinter
    enable_dpi_awareness()      # must come before the Tk window is created
    root = tk.Tk()
    app = App(root)
    if "--raw" in sys.argv:
        app.fmt_var.set(False)
    if args:
        root.after(200, lambda: app.open_file(args[0]))
    root.mainloop()
