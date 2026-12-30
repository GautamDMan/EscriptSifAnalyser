import unittest

from sifa.analysis.dependencies import extract_usage
from sifa.analysis.fixes import apply_fixes
from sifa.analysis.rules import analyze_script


def fn(body):
    return "function a(bo, bc, x, y)\n{\n%s\n}" % body


def rules(body):
    return [r[1] for r in analyze_script(fn(body))]


class TypedDeclarations(unittest.TestCase):
    code = fn('var c : BusComp = bo.GetBusComp("Account");\nc.ActivateField("Name");')

    def test_release_uses_variable_name(self):
        out = apply_fixes(self.code, ["release"])
        self.assertIn("c = null;", out)
        self.assertNotIn("BusComp = null", out)

    def test_released_object_not_reported(self):
        self.assertNotIn("Object not released", rules('var c : BusComp = bo.GetBusComp("A");\nc = null;'))

    def test_field_usage(self):
        self.assertEqual(extract_usage(self.code)["fields"][0][:2], ("Account", "Name"))


class ExistingFinally(unittest.TestCase):
    start = 'var ps = TheApplication().NewPropertySet();\ntry {\nps.Reset();\n} finally {\n'

    def test_release_goes_last(self):
        out = apply_fixes(fn(self.start + "ps.Reset();\n}"), ["release"])
        self.assertGreater(out.index("ps = null"), out.rindex("ps.Reset"))

    def test_skips_finally_with_return(self):
        out = apply_fixes(fn(self.start + "return 1;\n}"), ["release"])
        self.assertNotIn("ps = null", out)


class Detections(unittest.TestCase):
    def test_clear_after_spec(self):
        self.assertIn("ClearToQuery after search spec",
                      rules('bc.SetSearchSpec("Id", x);\nbc.ClearToQuery();'))

    def test_clear_before_spec_and_reuse(self):
        self.assertNotIn("ClearToQuery after search spec", rules(
            'bc.ClearToQuery();\nbc.SetSearchSpec("Id", x);\nbc.ExecuteQuery(ForwardOnly);\nbc.ClearToQuery();'))

    def test_wildcards(self):
        for call in ('bc.SetSearchExpr("[S] = \'A\' AND [N] LIKE \'*x\'");', 'bc.SetSearchSpec("N", "*x");'):
            self.assertIn("Leading wildcard in search", rules(call), call)
        self.assertNotIn("Leading wildcard in search", rules('bc.SetSearchSpec("N", "x*");'))

    def test_do_while(self):
        self.assertIn("Heavy call inside loop", rules('do {\nbc.ExecuteQuery(ForwardOnly);\n} while (x);'))

    def test_outer_loop_without_next(self):
        self.assertIn("Record loop without NextRecord", rules(
            'var r = x.FirstRecord();\nwhile (r) {\nvar s = y.FirstRecord();\nwhile (s) { s = y.NextRecord(); }\n}'))


if __name__ == "__main__":
    unittest.main()
