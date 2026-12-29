import unittest

from sifa.analysis.rules import analyze_script
from sifa.analysis.scope import var_names


class MultiLineVarTest(unittest.TestCase):
    def test_names(self):
        for code in ("var a,\n b;", "var a\n , b;", "var\n a,\n\n b : BusComp;",
                     "var a = f(1,\n 2),\n b;"):
            self.assertEqual(var_names(code), ["a", "b"], code)

    def test_stops_without_semicolon(self):
        self.assertEqual(var_names("var a = 1\nb = 2"), ["a"])

    def test_not_reported_undeclared(self):
        code = "function f()\n{\n  var a,\n      b;\n  a = 1;\n  b = 2;\n}"
        self.assertNotIn("Undeclared variable", {r[1] for r in analyze_script(code)})
