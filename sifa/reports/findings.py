"""CSV, HTML and text-summary reports."""
import csv
import html
from collections import Counter

from ..analysis.rule_help import RULE_HELP
from ..palette import SEV_BG
from .gaps import gap_summary_lines, gap_what
from ..util import pretty


# Reports
COLS = ["sev", "rule", "project", "owner_type", "owner", "method", "line", "tip"]


def write_csv(model, path):
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(["Severity", "Rule", "Project", "Object Type", "Object", "Script", "Line", "Suggestion", "How to fix"])
        for f in model.findings:
            w.writerow([f[c] for c in COLS] + [RULE_HELP.get(f["rule"], {}).get("fix", "")])


def write_html(model, path, src=""):
    c = Counter(f["sev"] for f in model.findings)
    rows = "".join(
        "<tr class='%s'>%s<td>%s</td></tr>" % (f["sev"], "".join("<td>%s</td>" % html.escape(str(f[k])) for k in COLS),
                                          html.escape(RULE_HELP.get(f["rule"], {}).get("fix", "")))
        for f in model.findings)
    doc = """<!doctype html><meta charset="utf-8"><title>SIF Analysis</title>
<style>body{font-family:Segoe UI,Arial,sans-serif;margin:24px}table{border-collapse:collapse;width:100%%;font-size:13px}
td,th{border:1px solid #ddd;padding:5px 8px;text-align:left;vertical-align:top}th{background:#f3f4f6}
.HIGH{background:%s}.MEDIUM{background:%s}.LOW{background:%s}</style>
<h2>Siebel SIF analysis</h2><p>%s<br>Scripts analysed: %d &middot; High: %d &middot; Medium: %d &middot; Low: %d</p>
<table><tr><th>Severity</th><th>Rule</th><th>Project</th><th>Type</th><th>Object</th><th>Script</th><th>Line</th><th>Suggestion</th><th>How to fix</th></tr>%s</table>""" % (
        SEV_BG["HIGH"], SEV_BG["MEDIUM"], SEV_BG["LOW"], html.escape(src), len(model.scripts),
        c["HIGH"], c["MEDIUM"], c["LOW"], rows)
    m_rows = "".join("<tr class='%s'><td>%s</td><td>%s</td><td>%s</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%s</td><td>%s</td></tr>" % (
        {"Poor": "HIGH", "Moderate": "MEDIUM"}.get(m["grade"], ""), html.escape(m["owner"]), html.escape(m["sname"]),
        html.escape(m["name"]), m["loc"], m["cc"], m["nest"], m["params"], m["mi"], m["grade"])
        for m in sorted(model.metrics, key=lambda m: -m["cc"]))
    e_rows = "".join("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
        html.escape("%s: %s" % (pretty(e["src"][0]), e["src"][1])), html.escape(e["kind"]),
        html.escape("%s: %s" % (pretty(e["dst"][0]), e["dst"][1])),
        html.escape(model.scripts[e["script"]]["name"] if e["script"] is not None else ""), e["line"] or "")
        for e in model.edges)
    g_rows = "".join("<tr class='%s'><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%d</td><td>%s</td><td>%s</td></tr>" % (
        g["priority"], g["priority"], html.escape(pretty(g["type"])), html.escape(g["name"]), g["origin"], g["n_users"],
        html.escape(gap_what(g, 12)), html.escape(" ".join(g["reasons"]))) for g in model.gaps)
    doc += ("<h3>Objects used but not in this SIF (export these next)</h3><table><tr><th>Priority</th><th>Type</th><th>Name</th><th>Origin</th>"
            "<th>Used by</th><th>What the scripts use</th><th>Why</th></tr>%s</table>" % g_rows)
    doc += ("<h3>Complexity and maintainability</h3><table><tr><th>Object</th><th>Script</th><th>Function</th><th>LOC</th>"
            "<th>CC</th><th>Nesting</th><th>Params</th><th>MI</th><th>Grade</th></tr>%s</table>"
            "<h3>Dependencies</h3><table><tr><th>From</th><th>Kind</th><th>To</th><th>Script</th><th>Line</th></tr>%s</table>" % (m_rows, e_rows))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)


def summary_text(model, path):
    c = Counter(f["sev"] for f in model.findings)
    loc = sum(s["code"].count("\n") + 1 for s in model.scripts)
    out = ["FILE: %s" % path, "",
           "Scripts analysed : %d (%d server, %d browser)" % (
               len(model.scripts), sum(1 for s in model.scripts if not s["browser"]),
               sum(1 for s in model.scripts if s["browser"])),
           "Lines of script  : {:,}".format(loc), "",
           "FINDINGS  (total %d)" % len(model.findings),
           "  High   : %d" % c["HIGH"], "  Medium : %d" % c["MEDIUM"], "  Low    : %d" % c["LOW"], "",
           "TOP RULES"]
    out += ["  %4d  %s" % (n, r) for r, n in Counter(f["rule"] for f in model.findings).most_common(10)] or ["  none"]
    out += ["", "MOST AFFECTED OBJECTS"]
    out += ["  %4d  %s: %s" % (n, t, o) for (t, o), n in
            Counter((f["owner_type"], f["owner"]) for f in model.findings).most_common(10)] or ["  none"]
    out += ["", "LARGEST SCRIPTS"]
    big = sorted(model.scripts, key=lambda s: -s["code"].count("\n"))[:10]
    out += ["  %5d lines  %s > %s" % (s["code"].count("\n") + 1, s["owner"], s["name"]) for s in big] or ["  none"]
    ms = model.metrics
    if ms:
        gc = Counter(m["grade"] for m in ms)
        out += ["", "COMPLEXITY / MAINTAINABILITY",
                "  Functions analysed     : %d" % len(ms),
                "  Average MI / CC        : %.1f / %.1f" % (sum(m["mi"] for m in ms) / len(ms), sum(m["cc"] for m in ms) / len(ms)),
                "  Poor / Moderate / Good : %d / %d / %d" % (gc["Poor"], gc["Moderate"], gc["Good"]),
                "  Most complex functions:"]
        out += ["    CC %-3d LOC %-4d %s > %s" % (m["cc"], m["loc"], m["owner"], m["name"] if m["name"] != "(script)" else m["sname"])
                for m in sorted(ms, key=lambda m: -m["cc"])[:8]]
    if model.nodes:
        ext = sum(1 for n in model.nodes.values() if not n["defined"])
        unref = [k for k, n in model.nodes.items() if k[0] == "BUSINESS_SERVICE" and n["defined"] and not model.callers(k)]
        top = [k for k in sorted(model.nodes, key=lambda k: -len(model.callers(k)))[:5] if model.callers(k)]
        out += ["", "DEPENDENCIES",
                "  Objects: %d (%d defined here, %d external)    Dependencies: %d" % (
                    len(model.nodes), len(model.nodes) - ext, ext, len(model.edges)),
                "  Circular service dependencies  : %d" % len(model.cycles),
                "  Unreferenced business services : %d" % len(unref),
                "  Most depended-on objects:"]
        out += ["    %3d  %s: %s" % (len(model.callers(k)), pretty(k[0]), k[1]) for k in top] or ["    none"]
    out += gap_summary_lines(model)
    out += ["", "ELEMENT TYPES IN FILE"]
    out += ["  %5d  %s" % (n, t) for t, n in model.tag_counts.most_common(12)]
    return "\n".join(out)
