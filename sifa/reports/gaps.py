"""Missing-object reports."""
import csv
import json
import os
from collections import Counter

from ..model.gap_helpers import gap_query
from ..util import pretty, short_kind, short_type


def gap_groups(model, gaps=None):
    """{type: [names]} in priority order, for the missing-object request list."""
    out = {}
    for g in (model.gaps if gaps is None else gaps):
        out.setdefault(g["type"], []).append(g["name"])
    return out


def gap_site_text(model, x):
    if x["script"] is None:
        return "%s (config)" % (x["detail"] or short_kind(x["kind"]))
    s = model.scripts[x["script"]]
    return "%s > %s, line %d%s" % (s["owner"], s["name"], x["line"], " (%s)" % x["detail"] if x["detail"] else "")


def gap_what(g, limit=6):
    """One-line 'what the scripts do with it' for tables."""
    bits = []
    if g["methods"]:
        bits.append("Methods: " + ", ".join(g["methods"][:limit]) + (" +%d" % (len(g["methods"]) - limit) if len(g["methods"]) > limit else ""))
    if g["fields"]:
        bits.append("Fields: " + ", ".join(f for f, _o, _n in g["fields"][:limit]) + (" +%d" % (len(g["fields"]) - limit) if len(g["fields"]) > limit else ""))
    return "; ".join(bits)


def gap_request_text(model, src="", gaps=None):
    """Plain-text list of what to export next, with a ready-to-paste Siebel Tools query per object type."""
    gaps = model.gaps if gaps is None else gaps
    out = ["OBJECTS NEEDED THAT ARE NOT IN %s" % (os.path.basename(src) if src else "THIS SIF"), "",
           "%d object(s) are referenced by the scripts or configuration but are not defined here." % len(gaps),
           "Export them from Siebel Tools to another .sif. In Tools, query the Name column with the text below (query-by-example syntax).", ""]
    std = [g for g in gaps if g["origin"] == "standard" and not g["near"]]
    typo = [g for g in gaps if g["near"]]
    grp = gap_groups(model, [g for g in gaps if g not in std and g not in typo])
    for t, names in sorted(grp.items(), key=lambda kv: short_type(kv[0])):
        if t == "LOV_TYPE":
            out += ["List of Values types (%d), data to check in Administration - Data > List of Values:" % len(names), "  " + ", ".join(names), ""]
        else:
            out += ["%s (%d):" % (pretty(t), len(names)), "  " + gap_query(names), ""]
    if typo:
        out += ["Probably misspelled (a similar object IS defined here). Fix the name in the script before exporting anything:"]
        out += ["  %s: '%s'  ->  did you mean '%s'?" % (pretty(g["type"]), g["name"], g["near"][0]) for g in typo] + [""]
    if std:
        out += ["Likely standard Siebel objects, left out of the queries above (usually no need to export): " + ", ".join(g["name"] for g in std), ""]
    out.append("DETAILS (highest priority first)")
    for g in gaps:
        out.append("")
        out.append("[%s] %s: %s    (%s)" % (g["priority"], pretty(g["type"]), g["name"], {"custom": "custom", "standard": "likely standard", "data": "data", "unknown": "unknown origin"}[g["origin"]]))
        for r in g["reasons"]:
            out.append("   - " + r)
        w = gap_what(g, 12)
        if w:
            out.append("   - What the scripts use: " + w)
        for x in g["sites"][:5]:
            out.append("   - Referenced at: " + gap_site_text(model, x))
        if len(g["sites"]) > 5:
            out.append("   - ... and %d more place(s)" % (len(g["sites"]) - 5))
    if model.dynamic:
        out += ["", "UNRESOLVED DYNAMIC REFERENCES (%d). The target names are built at run time, so more objects may be needed:" % len(model.dynamic)]
        for d in model.dynamic:
            out.append("   - %s > %s, line %d: %s(%s)" % (d["owner"], model.scripts[d["script"]]["name"], d["line"], d["call"], d["expr"]))
    return "\n".join(out)


def write_gaps(model, path, src=""):
    """Write the missing-object list as .csv, .json or text/markdown (by extension)."""
    ext = os.path.splitext(path)[1].lower()
    if ext == ".csv":
        with open(path, "w", newline="", encoding="utf-8-sig") as fh:
            w = csv.writer(fh)
            w.writerow(["Priority", "Type", "Name", "Origin", "Used by objects", "References", "Methods used", "Fields used", "Possible misspelling of",
                        "Why it matters", "Used by", "How to get it"])
            for g in model.gaps:
                w.writerow([g["priority"], pretty(g["type"]), g["name"], g["origin"], g["n_users"], g["n_sites"], ", ".join(g["methods"]),
                            ", ".join("%s (%s)" % (f, "/".join(o)) for f, o, _n in g["fields"]), ", ".join(g["near"]), " ".join(g["reasons"]),
                            "; ".join("%s: %s" % (pretty(u[0]), u[1]) for u in g["users"]), g["how"]])
            for d in model.dynamic:
                w.writerow(["REVIEW", "Dynamic reference", d["expr"], "", "", 1, "", "", "", "Object name built at run time; cannot be resolved.",
                            "%s: %s > %s line %d" % (d["owner_type"], d["owner"], model.scripts[d["script"]]["name"], d["line"]), ""])
    elif ext == ".json":
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(dict(source=os.path.basename(src), missing=[dict(
                priority=g["priority"], type=g["type"], name=g["name"], origin=g["origin"], used_by=["%s: %s" % u for u in g["users"]], references=g["n_sites"],
                methods=g["methods"], fields=[dict(field=f, ops=o, count=n) for f, o, n in g["fields"]], possible_misspelling_of=g["near"],
                reasons=g["reasons"], how_to_get=g["how"], where=[gap_site_text(model, x) for x in g["sites"]]) for g in model.gaps],
                dynamic_references=[dict(owner=d["owner"], script=model.scripts[d["script"]]["name"], function=d["func"], line=d["line"],
                                         call=d["call"], expression=d["expr"]) for d in model.dynamic],
                tools_queries={t: gap_query(n) for t, n in gap_groups(model).items() if t != "LOV_TYPE"}), fh, indent=1, ensure_ascii=False)
    else:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(gap_request_text(model, src) + "\n")


def gap_summary_lines(model, limit=10):
    c = Counter(g["priority"] for g in model.gaps)
    out = ["", "INFORMATION GAPS (objects used here but not defined in this SIF)",
           "  Missing objects : %d  (High %d, Medium %d, Low %d)" % (len(model.gaps), c["HIGH"], c["MEDIUM"], c["LOW"]),
           "  Unresolved dynamic references : %d" % len(model.dynamic)]
    if model.gaps:
        out.append("  Export these first (see the Missing objects tab or --gaps for the full list):")
        for g in model.gaps[:limit]:
            out.append("    [%-6s] %s: %s%s" % (g["priority"], pretty(g["type"]), g["name"], "   <- possible typo of '%s'" % g["near"][0] if g["near"] else ""))
        if len(model.gaps) > limit:
            out.append("    ... and %d more" % (len(model.gaps) - limit))
    return out
