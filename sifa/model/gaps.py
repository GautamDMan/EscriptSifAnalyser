"""Missing objects and unknown fields."""
import difflib
import re

from .gap_helpers import GAP_HOW, STANDARD_SERVICES, _norm, custom_prefixes
from ..palette import SEV_ORDER
from ..util import short_type


class GapsMixin:
    """Part of Model."""

    def _build_gaps(self):
        """One record per object that scripts or configuration refer to but that is not defined in this SIF,
        ranked by how much you need it. Scoring (all of it is shown to the user as 'reasons'):
          +1 per distinct referencing object (max 5)   +2 name carries this SIF's own prefix (custom, not in the standard repository)
          +2 referenced inside a loop or from a function with complexity over 15 (its behaviour decides whether the finding is real)
          +2 name is a near-match of a defined object (likely typo)   -3 looks like a standard Siebel service.
          HIGH >= 5, MEDIUM >= 3, otherwise LOW."""
        prefixes = custom_prefixes(self.defined)
        by_type, lower = {}, {}
        for t, n in self.defined:
            by_type.setdefault(t, []).append(n)
            lower[(t, _norm(n))] = n
        loops = {(f["script"], f["line"]) for f in self.findings if f["rule"] == "Heavy call inside loop"}
        cc = {(mt["script"], mt["name"]): mt["cc"] for mt in self.metrics}

        def hot_reasons(sites):
            r = []
            if any((x["script"], x["line"]) in loops for x in sites if x["script"] is not None):
                r.append("It is referenced inside a loop (see the 'Heavy call inside loop' finding); what it does decides how costly that is.")
            worst = max((cc.get((x["script"], x["func"]), 0) for x in sites if x["script"] is not None), default=0)
            if worst > 15:
                r.append("It is referenced from a very complex function (complexity %d)." % worst)
            return r
        fields = {}                                       # BC name -> {field: {"ops": set, "n": count}}
        for _sid, _top, bc, fld, op, _fn, _ln in self._uf:
            d = fields.setdefault(bc, {}).setdefault(fld, {"ops": set(), "n": 0})
            d["ops"].add(op); d["n"] += 1
        out = []

        def finish(rec):
            sc = min(rec["n_users"], 5) + (2 if rec["origin"] == "custom" else 0) + (2 if rec["hot"] else 0) \
                + (2 if rec["near"] else 0) - (3 if rec["origin"] == "standard" else 0)
            rec["score"] = sc
            rec["priority"] = "HIGH" if sc >= 5 else "MEDIUM" if sc >= 3 else "LOW"
            r = rec["reasons"]
            r.insert(0, "Referenced by %d object(s) in %d place(s)." % (rec["n_users"], rec["n_sites"]))
            if rec["origin"] == "custom":
                r.append("The name carries this SIF's own prefix (%s), so it is custom and will not be in the standard repository." % rec["prefix"])
            if rec["origin"] == "standard":
                r.append("Looks like a standard Siebel object, so you can usually skip it.")
            r.extend(rec["hot"])
            if rec["near"]:
                r.append("Possible misspelling: a similar object IS defined here (%s). Check the name in the script." % ", ".join("'%s'" % n for n in rec["near"]))
            out.append(rec)

        for k, nd in self.nodes.items():
            if nd["defined"]:
                continue
            ins = [e for e in self.in_e.get(k, ()) if e["src"] != k]
            sites = [dict(script=e["script"], line=e["line"], func=e["func"], kind=e["kind"], detail=e["detail"], src=e["src"]) for e in ins]
            users = sorted({e["src"] for e in ins})
            methods = sorted({e["detail"][7:] for e in ins if e["detail"].startswith("method ")})
            fl = sorted(fields.get(k[1], {}).items()) if k[0] == "BUSINESS_COMPONENT" else []
            near = []
            cand = by_type.get(k[0], [])
            if (k[0], _norm(k[1])) in lower:
                near = [lower[(k[0], _norm(k[1]))]]
            elif cand:
                near = difflib.get_close_matches(k[1], [c for c in cand if abs(len(c) - len(k[1])) <= 3], n=2, cutoff=0.88)
            first = re.match(r"([A-Za-z][A-Za-z0-9]+)[\s_\-]", k[1])
            origin = "standard" if (k[0] == "BUSINESS_SERVICE" and _norm(k[1]) in STANDARD_SERVICES) else \
                     "custom" if (first and first.group(1) in prefixes) else "unknown"
            rec = dict(key=k, type=k[0], name=k[1], origin=origin, prefix=first.group(1) if first else "", users=users, n_users=len(users),
                       n_sites=len(sites), sites=sites, methods=methods, near=near, hot=hot_reasons(sites),
                       fields=[(f, sorted(d["ops"]), d["n"]) for f, d in fl], reasons=[], how=GAP_HOW.get(k[0], "Export it from Siebel Tools."))
            finish(rec)
        # List-of-Values types: data, never part of a SIF
        lov = {}
        for sid, top, name, fn, ln in self._ul:
            lov.setdefault(name, []).append(dict(script=sid, line=ln, func=fn, kind="looks up LOV type", detail="", src=top))
        for name, sites in lov.items():
            users = sorted({x["src"] for x in sites})
            rec = dict(key=("LOV_TYPE", name), type="LOV_TYPE", name=name, origin="data", prefix="", users=users, n_users=len(users), n_sites=len(sites),
                       sites=sites, methods=[], near=[], hot=hot_reasons(sites), fields=[], reasons=[], how=GAP_HOW["LOV_TYPE"])
            finish(rec)
        out.sort(key=lambda g: (SEV_ORDER[g["priority"]], -g["score"], short_type(g["type"]), g["name"].lower()))
        self.gaps = out

    SYSTEM_FIELDS = {"id", "created", "created by", "updated", "updated by", "conflict id", "mod id", "created by name", "updated by name"}

    def _field_findings(self):
        """Fields a script uses on a BC that IS defined in this SIF but has no such field (usually a typo)."""
        defs = {}
        for (t, n), el in self.top_el.items():
            if t == "BUSINESS_COMPONENT":
                names = {_norm(c.get("NAME", "")) for c in el if c.tag == "FIELD" or c.tag.endswith("_FIELD")}
                if names:                                  # skip BCs exported without fields
                    defs[n] = names
        seen = set()
        for sid, _top, bc, fld, op, fn, ln in self._uf:
            names = defs.get(bc)
            if names is None or _norm(fld) in names or _norm(fld) in self.SYSTEM_FIELDS or (sid, fn, bc, _norm(fld)) in seen:
                continue
            seen.add((sid, fn, bc, _norm(fld)))
            s = self.scripts[sid]
            f = dict(sev="MEDIUM", rule="Field not found on business component", project=s["project"], owner_type=s["owner_type"], owner=s["owner"],
                     method=s["name"] if fn in ("(script)", s["name"]) else "%s > %s" % (s["name"], fn), line=ln, script=sid,
                     tip="Field '%s' (%s) is not defined on business component '%s' in this SIF. Check the spelling, or re-export the BC if it is out of date." % (fld, op, bc))
            s["findings"].append(f); self.findings.append(f)
