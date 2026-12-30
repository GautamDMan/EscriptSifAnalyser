"""Why each rule matters and how to fix it."""

from .fixes import RULE_FIXKEY


RULE_HELP = {
    "Object not released": dict(
        why="BusObject, BusComp, Service and PropertySet variables hold memory and database cursors until they are released. "
            "Unreleased objects pile up for the life of the session and slow the Object Manager.",
        fix="Set each object variable to null when you are done, in reverse order of creation, inside a finally block so it "
            "also happens when an error is thrown.",
        before='var bo = TheApplication().GetBusObject("Contact");\nvar bc = bo.GetBusComp("Contact");\n// ... work ...',
        after='var bo = null, bc = null;\ntry {\n    bo = TheApplication().GetBusObject("Contact");\n    bc = bo.GetBusComp("Contact");\n'
              '    // ... work ...\n} finally {\n    bc = null;\n    bo = null;\n}'),
    "Heavy call inside loop": dict(
        why="A query or object creation inside a loop runs once per iteration, so a list of 500 items means 500 round trips.",
        fix="Create BusObjects and Services once before the loop and reuse them. Replace per-item queries with a single query "
            "(SetSearchExpr with OR conditions) or one query you walk with NextRecord.",
        before='while (bc.NextRecord()) {\n    var o = TheApplication().GetBusObject("Order");\n    var oc = o.GetBusComp("Order");\n    oc.ExecuteQuery(ForwardOnly);\n}',
        after='var o = TheApplication().GetBusObject("Order");\nvar oc = o.GetBusComp("Order");\nwhile (bc.NextRecord()) {\n    oc.ClearToQuery();\n    // set the spec for this record, then query\n}'),
    "Missing ClearToQuery": dict(
        why="A BusComp remembers earlier search and sort specs. Without ClearToQuery your new criteria silently combine with old ones.",
        fix="Call ClearToQuery() before setting search specs, then set specs, then ExecuteQuery.",
        before='bc.SetSearchSpec("Name", "Acme");\nbc.ExecuteQuery(ForwardOnly);',
        after='bc.ClearToQuery();\nbc.SetSearchSpec("Name", "Acme");\nbc.ExecuteQuery(ForwardOnly);'),
    "ClearToQuery after search spec": dict(
        why="ClearToQuery removes the search and sort specs already set, so the query runs without them.",
        fix="Call ClearToQuery() first, then set specs, then ExecuteQuery.",
        before='bc.SetSearchSpec("Name", "Acme");\nbc.ClearToQuery();\nbc.ExecuteQuery(ForwardOnly);',
        after='bc.ClearToQuery();\nbc.SetSearchSpec("Name", "Acme");\nbc.ExecuteQuery(ForwardOnly);'),
    "ForwardBackward cursor not needed": dict(
        why="A ForwardBackward cursor keeps extra state so you can move backward, costing memory and time on large result sets.",
        fix="Use ForwardOnly unless the code calls PreviousRecord() or LastRecord().",
        before="bc.ExecuteQuery(ForwardBackward);", after="bc.ExecuteQuery(ForwardOnly);"),
    "ActivateField after ExecuteQuery": dict(
        why="Only fields activated before the query are included in the SQL. Activating afterwards has no effect on the cursor, so reads "
            "return empty values or force an extra query.",
        fix="Move every ActivateField call above ExecuteQuery.",
        before='bc.ExecuteQuery(ForwardOnly);\nbc.ActivateField("Email");',
        after='bc.ActivateField("Email");\nbc.ExecuteQuery(ForwardOnly);'),
    "Leading wildcard in search": dict(
        why="A search like '*son' cannot use a database index, so the database scans the whole table.",
        fix="Search on a prefix ('Smi*'), an exact value, or an indexed field. If a contains-search is unavoidable, restrict it with "
            "another indexed condition so the scan is small.",
        before='bc.SetSearchSpec("Last Name", "*son");', after='bc.SetSearchSpec("Last Name", "Smi*");   // prefix search can use an index'),
    "Concatenated search spec": dict(
        why="A value containing a quote or special character breaks a concatenated expression and can change what the query matches.",
        fix="For a single field use SetSearchSpec(field, value). When you need SetSearchExpr, validate or escape the value first.",
        before='bc.SetSearchExpr("[Name] = \'" + name + "\'");', after='bc.SetSearchSpec("Name", name);'),
    "Many SetSearchSpec calls": dict(
        why="Several separate specs are harder to read and AND together implicitly.",
        fix="Use one SetSearchExpr so the full condition (including OR) is visible in one place.",
        before='bc.SetSearchSpec("Type", "A");\nbc.SetSearchSpec("Status", "Open");',
        after='bc.SetSearchExpr("[Type] = \'A\' AND [Status] = \'Open\'");'),
    "CountRecords usage": dict(
        why="CountRecords runs a count over the full result set, which is expensive on large tables.",
        fix="To test for existence use FirstRecord(); to loop use FirstRecord/NextRecord.",
        before="if (bc.CountRecords() > 0) { ... }", after="if (bc.FirstRecord()) { ... }"),
    "Debug trace left in code": dict(
        why="Trace calls cost time on every execution and can leak data into logs.",
        fix="Remove them, or guard them behind a system preference or log level. (Auto-fix available.)",
        before='TheApplication().Trace("x=" + x);', after="// removed"),
    "Hard-coded Row ID": dict(
        why="Row IDs differ between environments, so the script works in one and fails in another.",
        fix="Look the record up by a stable key (Name or an LOV value), or store the value in a system preference.",
        before='bc.SetSearchSpec("Id", "1-2ABC3");', after='bc.SetSearchSpec("Name", TheApplication().GetProfileAttr("DefaultAccountName"));'),
    "Hard-coded credential": dict(
        why="Passwords in repository scripts are visible to anyone with Tools access and end up in exports and source control.",
        fix="Use Siebel's encrypted data sources, a system preference with an encrypted value, or an external vault. Rotate any password that was exposed.",
        before='var pwd = "Secret123";', after="var pwd = TheApplication().GetSharedGlobal(\"SvcPwd\");   // populated from a secure source"),
    "OS command execution": dict(
        why="Clib.system and similar calls run operating-system commands on the Siebel server, a serious security and stability risk.",
        fix="Replace with a Business Service (EAI file or HTTP transport) or move the work outside the Object Manager. If unavoidable, never pass user input.",
        before='Clib.system("del " + path);', after="// use EAI File Transport or a dedicated service"),
    "Repeated TheApplication() calls": dict(
        why="Each TheApplication() call is a function call; repeating it clutters the code.",
        fix="Store it once in a local variable.",
        before="TheApplication().Trace(a);\nTheApplication().GetProfileAttr(b);", after="var app = TheApplication();\napp.GetProfileAttr(b);"),
    "Use of eval": dict(
        why="eval is slow, hard to debug, and dangerous when its input is not fully controlled.",
        fix="Replace with explicit logic, a lookup table or a switch statement.",
        before='eval("x = " + expr);', after='switch (op) { case "add": x = a + b; break; /* ... */ }'),
    "No error handling": dict(
        why="Unhandled errors leave objects unreleased and give users unhelpful messages.",
        fix="Wrap risky logic in try/catch/finally. Release objects in finally; in catch log or raise a meaningful message.",
        before="var bc = bo.GetBusComp(\"X\");\nbc.ExecuteQuery(ForwardOnly);",
        after='try {\n    var bc = bo.GetBusComp("X");\n    bc.ExecuteQuery(ForwardOnly);\n} catch (e) {\n    TheApplication().RaiseErrorText("X query failed: " + e.toString());\n} finally {\n    bc = null;\n}'),
    "Swallowed exception": dict(
        why="An empty catch hides failures, so problems surface later and are hard to trace.",
        fix="Log the error or raise a meaningful message; rethrow if the caller needs to know.",
        before="catch (e) { }", after='catch (e) {\n    TheApplication().RaiseErrorText("Operation failed: " + e.toString());\n}'),
    "Large function": dict(
        why="Long functions are hard to read, test and review.",
        fix="Split into smaller functions with one purpose each, or move shared logic into a Business Service.",
        before="function Big() { /* 150 lines */ }", after="function Big() { Validate(); Load(); Save(); }"),
    "Unused variable": dict(
        why="Dead variables add noise and may hide a logic mistake.",
        fix="Delete the declaration. (Auto-fix available for literal initialisers.)", before="var unused = 5;", after="// removed"),
    "Unused declaration": dict(
        why="No script on this object in this SIF uses the variable.",
        fix="Confirm nothing else relies on it, then remove it by hand.", before="", after=""),
    "Shared object not released": dict(
        why="A variable from (declarations) keeps its object after the function ends.",
        fix="Keep it if it is reused on purpose, otherwise set it to null when you are done.", before="", after=""),
    "Empty function": dict(
        why="The engine still invokes an empty script, costing a little time on every event.",
        fix="Delete the script from the object.", before="function BusComp_Click() { }", after="// delete the script"),
    "Commented-out code": dict(
        why="Dead code in comments confuses readers and is never maintained.",
        fix="Delete it; version control keeps the history.", before="// bc.SetSearchSpec(...);", after="// removed"),
    "Very large script": dict(
        why="One huge script is hard to maintain and loaded in full on each call.",
        fix="Move reusable logic into Business Services and keep event handlers thin.", before="", after=""),
    "Debug output left in browser script": dict(
        why="alert() and console.log interrupt users or expose internals.", fix="Remove them from production scripts.", before="alert(x);", after="// removed"),
    "Very high cyclomatic complexity": dict(
        why="Many decision paths mean many test cases and a high chance of bugs.",
        fix="Extract each branch into a named function, replace if/else chains with a switch or lookup, use early returns, and consider a "
            "workflow for orchestration.",
        before='if (t == "A") {...} else if (t == "B") {...} else if (t == "C") {...}',
        after='switch (t) {\n    case "A": HandleA(); break;\n    case "B": HandleB(); break;\n    case "C": HandleC(); break;\n}'),
    "High cyclomatic complexity": dict(
        why="Many decision paths make the function hard to test and change.",
        fix="Split into smaller functions, use early returns and a switch for multi-way branches.", before="", after=""),
    "Deep nesting": dict(
        why="Deeply nested blocks are hard to follow.",
        fix="Use guard clauses (return early) and extract inner blocks into functions.",
        before="if (a) {\n    if (b) {\n        if (c) { work(); }\n    }\n}",
        after="if (!a) { return; }\nif (!b) { return; }\nif (!c) { return; }\nwork();"),
    "Too many parameters": dict(
        why="Long parameter lists are easy to call wrongly.", fix="Pass a PropertySet holding the related values.",
        before="function F(a, b, c, d, e, f) { }", after="function F(ps) { var a = ps.GetProperty(\"A\"); /* ... */ }"),
    "Low maintainability index": dict(
        why="The function is large and complex enough to be costly to maintain.",
        fix="Reduce size and complexity: split it, remove duplication, add comments for the non-obvious parts.", before="", after=""),
    "Heavily scripted object": dict(
        why="Many scripts on one object slow every event and make behaviour hard to follow.",
        fix="Replace simple scripts with declarative configuration: calculated fields, user properties, run-time events, workflows.", before="", after=""),
    "Circular service dependency": dict(
        why="Services that call each other in a cycle can recurse endlessly and are hard to change.",
        fix="Move the shared logic into a third service that both call, or pass the needed data in as input.", before="", after=""),
}


def explain_finding(model, f):
    """Full guidance text for the Findings tab."""
    h = RULE_HELP.get(f["rule"], {})
    out = ["[%s] %s" % (f["sev"], f["rule"]),
           "%s > %s%s" % (f["owner"] or "-", f["method"] or "-", "   (line %d)" % f["line"] if f["line"] else ""),
           "", "FOUND", "  " + f["tip"]]
    if h.get("why"):
        out += ["", "WHY IT MATTERS", "  " + h["why"]]
    if h.get("fix"):
        out += ["", "HOW TO FIX", "  " + h["fix"]]
    if h.get("before"):
        out += ["", "EXAMPLE", "  Before:"] + ["      " + l for l in h["before"].split("\n")]
        out += ["  After:"] + ["      " + l for l in h["after"].split("\n")]
    key = RULE_FIXKEY.get(f["rule"])
    if key:
        sc = model.scripts[f["script"]] if f["script"] is not None else None
        ok = bool(sc and any(k == key for k, _l, _n in sc.get("fixes", [])))
        out += ["", "AUTO-FIX: " + ("available - see the Fixes tab" if ok else "not available for this occurrence; apply the change manually")]
    else:
        out += ["", "AUTO-FIX: not available (needs a human decision)"]
    return "\n".join(out)


RULE_HELP["Field not found on business component"] = dict(
    why="Script calls GetFieldValue, SetFieldValue, ActivateField or SetSearchSpec with a field name that the business component in this SIF does not define. "
        "At run time Siebel raises an error (or the value is silently empty after ActivateField), and typos here are easy to miss because the name is only a string.",
    fix="Check the spelling and case against the business component's field list (the Details tab or the object definition in the AI bundle). If the field really "
        "exists in the target repository, the BC export in this SIF is out of date: re-export it.",
    before='bc.GetFieldValue("Region Code");   // BC has "Region" only',
    after='bc.GetFieldValue("Region");')

RULE_HELP["Variable used before declaration"] = dict(
    why="The variable has no value yet at that point, which can cause runtime errors or wrong results.",
    fix="Move the var statement above the first use.",
    before="total = total + 1;\nvar total = 0;", after="var total = 0;\ntotal = total + 1;")

for _name in ['Return inside finally', 'Hard-coded environment value', 'Undeclared variable', 'Record loop without NextRecord', 'No record check after query', 'Field not activated', 'Missing WriteRecord', 'Recursive write event', 'PreInvoke return value', 'Query on UI business component', 'AllView visibility', 'Untyped Siebel object', 'Release order']:
    RULE_HELP[_name] = dict(why="Heuristic check: review the flagged line in context.",
                            fix="Follow the suggestion on the finding.", before="", after="")
