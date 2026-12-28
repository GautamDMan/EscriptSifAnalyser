"""The SIF model: parses objects and runs the analysis."""
from collections import Counter

from ..analysis.dependencies import REF_ATTRS
from ..analysis.fixes import plan_fixes
from ..analysis.metrics import compute_metrics
from ..analysis.rules import analyze_script
from ..analysis.scope import build_scopes
from ..analysis.workflow import analyze_workflow
from ..escript.formatter import try_format
from .gaps import GapsMixin
from .graph import GraphMixin
from ..palette import SEV_ORDER
from ..sif.loader import script_of
from ..util import pretty


class Model(GraphMixin, GapsMixin):
    def __init__(self, root, fmt=True):
        self.root, self.fmt = root, fmt
        self.scripts, self.findings, self._objf = [], [], []
        self.defined, self._cfg, self.metrics, self.top_el = set(), [], [], {}
        self.gaps, self.dynamic, self._uf, self._ul = [], [], [], []
        self.tag_counts = Counter(e.tag for e in root.iter())
        self.el_index = {id(e): i for i, e in enumerate(root.iter())}
        self.tree = self._node(root, None, "")
        self._analyze()
        self._roll(self.tree)

    def _node(self, el, owner, project, top=None):
        name = el.get("NAME", "")
        if el.tag == "PROJECT":
            project = name
        if top is None and owner is not None and name and el.tag != "PROJECT" and (
                owner is self.root or owner.tag in ("PROJECT", "REPOSITORY")):
            top = el                                   # a top-level repository object
        if top is not None:
            tkey = (top.tag, top.get("NAME", ""))
            if top is el:
                self.defined.add(tkey)
                self.top_el[tkey] = el
            for attr, (dtype, kind) in REF_ATTRS.items():
                v = el.get(attr)
                if v and (dtype, v) != tkey:
                    self._cfg.append((tkey, (dtype, v), kind, ("%s %s" % (pretty(el.tag), name)).strip()))
        node = {"label": "%s: %s" % (pretty(el.tag), name) if name else pretty(el.tag),
                "el": el, "kids": [], "script": None, "objf": []}
        code = script_of(el)
        if code is not None:
            raw = code.replace("\r\n", "\n").replace("\r", "\n")
            text, ok = try_format(raw) if self.fmt else (raw, False)
            self.scripts.append(dict(
                id=len(self.scripts), tag=el.tag, name=name or pretty(el.tag),
                browser="BROWSER" in el.tag.upper(),
                owner_type=pretty(owner.tag) if owner is not None else "",
                owner=owner.get("NAME", "") if owner is not None else "",
                project=project, parent=id(owner), code=text, raw=raw, formatted=ok, findings=[], base=None, fixes=[], el=el, eidx=self.el_index[id(el)],
                src="attr" if (el.get("SCRIPT") or "").strip() else "text",
                top=(top.tag, top.get("NAME", "")) if top is not None else None))
            node["script"] = len(self.scripts) - 1
        groups = {}
        for ch in el:
            groups.setdefault(ch.tag, []).append(ch)
        n_scripts = sum(1 for ch in el if script_of(ch))
        if n_scripts > 15:
            f = dict(sev="MEDIUM", rule="Heavily scripted object", project=project,
                     owner_type=pretty(el.tag), owner=name, method="", line=0, script=None,
                     tip="%d scripts on one object. Replace simple ones with declarative config "
                         "(calculated fields, user properties, run-time events, workflows)." % n_scripts)
            node["objf"].append(f); self._objf.append(f)
        if el.tag == "WORKFLOW_PROCESS":
            for sev, rule, step, tip in analyze_workflow(el):
                f = dict(sev=sev, rule=rule, project=project or el.get("PROJECT_NAME", ""),
                         owner_type=pretty(el.tag), owner=name, method=step, line=0, script=None, tip=tip)
                node["objf"].append(f); self._objf.append(f)
        for tag, items in groups.items():
            kids = [self._node(c, el, project, top) for c in items]
            if len(kids) > 1:
                node["kids"].append({"label": "%s (%d)" % (pretty(tag), len(kids)), "el": None,
                                     "kids": kids, "script": None, "objf": []})
            else:
                node["kids"] += kids
        return node

    def _analyze(self):
        self.findings = list(self._objf)
        build_scopes(self.scripts)
        for s in self.scripts:
            for sev, rule, func, line, tip in analyze_script(s["code"], s["browser"], **s["scope"]):
                method = s["name"] if func in ("(script)", s["name"]) else "%s > %s" % (s["name"], func)
                f = dict(sev=sev, rule=rule, project=s["project"], owner_type=s["owner_type"],
                         owner=s["owner"], method=method, line=line, tip=tip, script=s["id"])
                s["findings"].append(f); self.findings.append(f)
        for s in self.scripts:
            for mt in compute_metrics(s["code"]):
                mt.update(script=s["id"], owner=s["owner"], owner_type=s["owner_type"], project=s["project"], sname=s["name"])
                self.metrics.append(mt)
                method = s["name"] if mt["name"] in ("(script)", s["name"]) else "%s > %s" % (s["name"], mt["name"])
                for sev, rule, tip in self._metric_findings(mt):
                    f = dict(sev=sev, rule=rule, project=s["project"], owner_type=s["owner_type"], owner=s["owner"],
                             method=method, line=mt["line"], tip=tip, script=s["id"])
                    s["findings"].append(f); self.findings.append(f)
        self._build_graph()
        self._field_findings()
        self.fix_rows = []
        for sc in self.scripts:
            if self.fmt and sc["formatted"]:
                base = sc["code"]
            else:
                b, ok = try_format(sc["raw"])
                base = b if ok else None
            sc["base"] = base
            sc["fixes"] = plan_fixes(base, sc["browser"], **sc["scope"]) if base else []
            self.fix_rows += [(sc["id"], key, label, n) for key, label, n in sc["fixes"]]
        for cyc in self.cycles:
            names = [k[1] for k in cyc]
            self.findings.append(dict(
                sev="MEDIUM", rule="Circular service dependency", project="", owner_type="Business Service", owner=names[0],
                method="", line=0, script=None,
                tip="Business Services call each other in a cycle: %s -> %s. Break the cycle, for example by moving "
                    "shared logic into a third service." % (" -> ".join(names), names[0])))
        self.findings.sort(key=lambda f: (SEV_ORDER[f["sev"]], f["owner"], f["method"], f["line"]))

    @staticmethod
    def _metric_findings(mt):
        out = []
        if mt["cc"] > 25:
            out.append(("HIGH", "Very high cyclomatic complexity", "Complexity %d (over 25): hard to test and maintain. Split into smaller functions or move logic to a Business Service or workflow." % mt["cc"]))
        elif mt["cc"] > 15:
            out.append(("MEDIUM", "High cyclomatic complexity", "Complexity %d (over 15). Consider splitting into smaller functions." % mt["cc"]))
        if mt["nest"] > 4:
            out.append(("MEDIUM", "Deep nesting", "Nesting depth %d. Use early returns or guard clauses, or extract inner blocks into functions." % mt["nest"]))
        if mt["params"] > 5:
            out.append(("LOW", "Too many parameters", "%d parameters. Group related values into a PropertySet." % mt["params"]))
        if mt["mi"] < 10 and mt["loc"] > 30:
            out.append(("MEDIUM", "Low maintainability index", "Maintainability index %.1f (below 10 is Poor). Reduce size and complexity." % mt["mi"]))
        return out

    def _roll(self, node):
        c = Counter()
        if node["script"] is not None:
            c.update(f["sev"] for f in self.scripts[node["script"]]["findings"])
        c.update(f["sev"] for f in node["objf"])
        for k in node["kids"]:
            c.update(self._roll(k))
        node["c"] = c
        return c
