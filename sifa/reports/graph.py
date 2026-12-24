"""Dependency graph export (CSV, DOT, Mermaid)."""
import csv
import os

from ..util import pretty


def write_graph(model, path):
    """Export dependencies as CSV edge list, Graphviz DOT or Mermaid."""
    ext = os.path.splitext(path)[1].lower()
    pairs = {}
    for e in model.edges:
        if e["src"] != e["dst"]:
            pairs.setdefault((e["src"], e["dst"]), set()).add(e["kind"])
    if ext == ".csv":
        with open(path, "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.writer(fh)
            w.writerow(["From type", "From", "To type", "To", "Kind", "Script", "Function", "Line", "Detail"])
            for e in model.edges:
                w.writerow([e["src"][0], e["src"][1], e["dst"][0], e["dst"][1], e["kind"],
                            model.scripts[e["script"]]["name"] if e["script"] is not None else "", e["func"], e["line"] or "", e["detail"]])
        return
    used = sorted({k for p in pairs for k in p}, key=lambda k: (k[0], k[1]))
    ids = {k: "n%d" % i for i, k in enumerate(used)}
    q = lambda t: t.replace("\\", "/").replace('"', "'")
    if ext == ".dot":
        lines = ["digraph SIF {", "  rankdir=LR;", "  node [shape=box, fontname=Helvetica];"]
        for k in used:
            lines.append('  %s [label="%s\\n%s"%s];' % (ids[k], q(pretty(k[0])), q(k[1]), "" if model.nodes[k]["defined"] else ", style=dashed"))
        lines += ['  %s -> %s [label="%s"];' % (ids[a], ids[b], q(", ".join(sorted(kinds)))) for (a, b), kinds in pairs.items()]
        lines.append("}")
    else:
        lines = ["graph LR"]
        lines += ['  %s["%s: %s"]' % (ids[k], q(pretty(k[0])), q(k[1])) for k in used]
        lines += ['  %s -->|%s| %s' % (ids[a], q(", ".join(sorted(kinds))), ids[b]) for (a, b), kinds in pairs.items()]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
