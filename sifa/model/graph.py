"""Dependency graph."""

from ..analysis.dependencies import extract_refs, extract_usage
from ..util import pretty


class GraphMixin:
    """Part of Model."""

    # ---- dependency graph ----
    def _build_graph(self):
        self.nodes, self.edges, self.internal = {}, [], []
        self._uf, self._ul, self.dynamic = [], [], []

        def node(k):
            self.nodes.setdefault(k, {"type": k[0], "name": k[1], "defined": k in self.defined})
        for k in self.defined:
            node(k)
        for src, dst, kind, detail in self._cfg:
            node(src); node(dst)
            self.edges.append(dict(src=src, dst=dst, kind=kind, script=None, line=0, func="", detail=detail))
        funcs_of, parsed = {}, []
        for sc in self.scripts:
            if sc["top"] is None:
                continue
            refs, calls, fnames = extract_refs(sc["code"])
            parsed.append((sc, refs, calls))
            us = extract_usage(sc["code"], sc["top"][1] if sc["top"][0] == "BUSINESS_COMPONENT" else None)
            self._uf += [(sc["id"], sc["top"]) + f for f in us["fields"]]
            self._ul += [(sc["id"], sc["top"]) + l for l in us["lovs"]]
            self.dynamic += [dict(script=sc["id"], owner=sc["top"][1], owner_type=pretty(sc["top"][0]), call=c, expr=x, func=fn, line=ln)
                             for c, x, fn, ln in us["dynamic"]]
            funcs_of.setdefault(sc["top"], {}).update({n: sc["id"] for n in fnames if n != "(script)"})
        for sc, refs, calls in parsed:
            for dtype, dname, kind, func, line, detail in refs:
                if (dtype, dname) == sc["top"]:
                    continue
                node(sc["top"]); node((dtype, dname))
                self.edges.append(dict(src=sc["top"], dst=(dtype, dname), kind=kind, script=sc["id"], line=line, func=func, detail=detail))
            fo = funcs_of[sc["top"]]
            for func, ident, line in calls:
                if ident in fo and ident != func:
                    self.internal.append(dict(owner=sc["top"], caller=func, callee=ident, script=sc["id"], line=line, callee_script=fo[ident]))
        self.out_e, self.in_e = {}, {}
        for e in self.edges:
            self.out_e.setdefault(e["src"], []).append(e)
            self.in_e.setdefault(e["dst"], []).append(e)
        self.cycles = self._find_cycles()
        self._build_gaps()

    def _find_cycles(self):
        adj = {}
        for e in self.edges:
            if e["kind"] == "calls service" and e["src"][0] == "BUSINESS_SERVICE":
                adj.setdefault(e["src"], set()).add(e["dst"])
        reach = {}
        for n in adj:
            seen, stack = set(), list(adj[n])
            while stack:
                x = stack.pop()
                if x not in seen:
                    seen.add(x); stack.extend(adj.get(x, ()))
            reach[n] = seen
        groups, done = [], set()
        for n in sorted(reach):
            if n in reach[n] and n not in done:
                grp = {x for x in reach[n] if x in reach and n in reach[x]} | {n}
                done |= grp
                groups.append(sorted(grp))
        return groups

    def callers(self, key):
        return {e["src"] for e in self.in_e.get(key, ()) if e["src"] != key}

    def callees(self, key):
        return {e["dst"] for e in self.out_e.get(key, ()) if e["dst"] != key}

    def reach(self, key, forward=True):
        step = self.callees if forward else self.callers
        seen, stack = set(), [key]
        while stack:
            for n in step(stack.pop()):
                if n != key and n not in seen:
                    seen.add(n); stack.append(n)
        return seen
