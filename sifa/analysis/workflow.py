"""Design-time checks for Siebel workflow processes (WORKFLOW_PROCESS objects).

Tag and attribute names can differ between Siebel versions, so lookups accept
several spellings, and graph checks are skipped when branches cannot be resolved.
"""

_FROM = ("PARENT_STEP", "FROM_STEP", "SOURCE_STEP")
_TO = ("CHILD_STEP", "NEXT_STEP", "TO_STEP", "TARGET_STEP", "CHILD")


def _attr(el, *names):
    for n in names:
        v = (el.get(n) or "").strip()
        if v:
            return v
    return ""


def _graph(wf, steps):
    """Return ({step: set(next steps)}, complete)."""
    edges = {n: set() for n in steps}
    complete, seen = True, False
    for parent in wf.iter():
        for el in parent:
            if "BRANCH" not in el.tag or "CRITERIA" in el.tag:
                continue
            seen = True
            src = _attr(el, *_FROM) or (parent.get("NAME", "") if "STEP" in parent.tag else "")
            dst = _attr(el, *_TO)
            if src in edges and dst in edges:
                edges[src].add(dst)
            else:
                complete = False
    return edges, complete and seen


def _reach(edges, start):
    seen, todo = set(), list(edges.get(start, ()))
    while todo:
        n = todo.pop()
        if n not in seen:
            seen.add(n)
            todo.extend(edges.get(n, ()))
    return seen


def analyze_workflow(wf):
    """Return a list of (severity, rule, step name, tip)."""
    out = []
    steps = {e.get("NAME"): e for e in wf.iter() if e.tag == "WF_STEP" and e.get("NAME")}
    kind = {n: _attr(e, "TYPE", "TYPE_CD").lower() for n, e in steps.items()}
    if _attr(wf, "AUTO_PERSIST").upper() == "Y":
        out.append(("MEDIUM", "Workflow auto persist", "",
                    "Auto Persist adds database writes. Turn it off if the process never needs to resume or recover."))
    if not steps:
        return out

    if not any("exception" in k or "error" in k for k in kind.values()):
        out.append(("LOW", "Workflow without error handling", "",
                    "No error or exception step found. Check that failures are handled here or by the caller."))
    if len(steps) > 30:
        out.append(("LOW", "Large workflow", "", "%d steps. Consider splitting into subprocesses." % len(steps)))

    edges, complete = _graph(wf, steps)
    starts = [n for n, k in kind.items() if k == "start"]
    heavy = ("siebel operation", "business service", "sub process", "subprocess")
    for n in steps:
        if kind[n] in heavy and n in _reach(edges, n):
            out.append(("HIGH", "Data or service step inside loop", n,
                        "Runs on every iteration. Query or update in bulk, or move it out of the loop if possible."))
    if complete and len(starts) == 1:
        live = _reach(edges, starts[0]) | {starts[0]}
        for n in steps:
            if n not in live and "exception" not in kind[n] and "error" not in kind[n]:
                out.append(("LOW", "Unreachable workflow step", n, "No branch leads here from Start. Confirm and remove."))

    def update_bc(n):
        e = steps[n]
        op = _attr(e, "OPERATION", "SIEBEL_OPERATION").lower()
        return _attr(e, "BUSINESS_COMPONENT") if op == "update" else ""

    for n, nexts in edges.items():
        if len(nexts) == 1:
            m = next(iter(nexts))
            if update_bc(n) and update_bc(n) == update_bc(m):
                out.append(("MEDIUM", "Back-to-back updates", n,
                            "This step and '%s' update the same business component. Consider merging them." % m))

    used = [v for e in wf.iter() if "PROP" not in e.tag or "STEP" in e.tag
            for v in list(e.attrib.values()) + [e.text or ""]]
    for p in wf.iter():
        name = p.get("NAME", "")
        if p.tag in ("WF_PROCESS_PROP", "WF_PROCESS_PROPERTY") and name \
                and name not in ("Object Id", "Error Code", "Error Message", "Siebel Operation Object Id", "Process Instance Id") \
                and not any(name in v for v in used):
            out.append(("LOW", "Possibly unused process property", "",
                        "'%s' is not referenced in this process. Check callers before removing it." % name))
    return out
