import unittest

from sifa.analysis.rules import analyze_script


def rules(body, name="f"):
    return {r[1] for r in analyze_script("function %s()\n{\n%s\n}" % (name, body))}


class ExtraRulesTest(unittest.TestCase):
    def test_each_rule(self):
        cases = {
            "Return inside finally": "try {} finally { return; }",
            "Hard-coded environment value": 'var u = "http://host/x";',
            "Undeclared variable": "zz = 1;",
            "Record loop without NextRecord": "var r = bc.FirstRecord();\nwhile (r) { x(); }",
            "No record check after query": 'bc.ExecuteQuery();\nbc.GetFieldValue("A");',
            "Field not activated": 'bc.ExecuteQuery();\nbc.GetFieldValue("A");',
            "Missing WriteRecord": "bc.NewRecord(NewAfter);",
            "AllView visibility": "bc.SetViewMode(AllView);",
            "Untyped Siebel object": 'var s = TheApplication().GetService("x");',
            "Query on UI business component": "var b = this.BusComp();\nb.ExecuteQuery();",
            "Release order": 'var c = o.GetBusComp("x");\no = null;\nc = null;',
        }
        for rule, body in cases.items():
            self.assertIn(rule, rules(body), rule)
        self.assertIn("Recursive write event", rules("this.WriteRecord();", "BusComp_WriteRecord"))
        self.assertIn("PreInvoke return value", rules("return 1;", "Service_PreInvokeMethod"))

    def test_clean_code(self):
        body = ('var bc : BusComp = o.GetBusComp("x");\nbc.ActivateField("A");\nbc.ExecuteQuery();\n'
                'var r = bc.FirstRecord();\nwhile (r) { bc.GetFieldValue("A"); r = bc.NextRecord(); }\nbc = null;')
        found = rules(body)
        for rule in ("Field not activated", "No record check after query", "Undeclared variable",
                     "Record loop without NextRecord", "Untyped Siebel object"):
            self.assertNotIn(rule, found)
