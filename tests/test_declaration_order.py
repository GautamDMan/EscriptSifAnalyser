import unittest

from sifa.analysis.rules import analyze_script

RULE = "Variable used before declaration"


def hits(code, **kw):
    return [r for r in analyze_script(code, **kw) if r[1] == RULE]


class DeclarationOrderTest(unittest.TestCase):
    def test_inside_function(self):
        found = hits("function f()\n{\n  x = 1;\n  var x;\n}")
        self.assertEqual([(r[2], r[3]) for r in found], [("f", 3)])

    def test_declarations_section(self):
        found = hits("var a = b + 1;\nvar b = 2;", is_decl=True)
        self.assertEqual([r[3] for r in found], [1])

    def test_no_false_positive(self):
        code = 'function f(p)\n{\n  o.x = "y"; // y\n  var y = p;\n  var x = {y: 1};\n}'
        self.assertEqual(hits(code), [])
