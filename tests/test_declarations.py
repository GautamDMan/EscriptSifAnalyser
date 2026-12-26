import html
import unittest

from sifa.analysis.fixes import apply_fixes
from sifa.model.core import Model
from sifa.sif.loader import parse_bytes


def model(decl, body):
    tag = '<BUSINESS_SERVICE_SERVER_SCRIPT NAME="%s" SCRIPT="%s"/>'
    scripts = "".join(tag % (n, html.escape(c).replace("\n", "&#10;"))
                      for n, c in (("(declarations)", decl), ("Run", "function Run()\n{\n" + body + "\n}")))
    return Model(parse_bytes(('<R><PROJECT NAME="P"><BUSINESS_SERVICE NAME="S">%s</BUSINESS_SERVICE></PROJECT></R>' % scripts).encode()))


def rules(m):
    return [f["rule"] for f in m.findings]


def fixed(s):
    return apply_fixes(s["base"], {k for k, _l, _n in s["fixes"]}, **s["scope"])


class DeclarationsTest(unittest.TestCase):
    def test_used_and_shared_are_left_alone(self):
        m = model("var gsName = 1;\nvar goBC, goBO;", 'goBO = TheApplication().GetBusObject("A");\ngoBC = goBO.GetBusComp("A");\nreturn gsName;')
        self.assertNotIn("Unused variable", rules(m))
        self.assertNotIn("Unused declaration", rules(m))
        self.assertNotIn("Object not released", rules(m))
        self.assertIn("Shared object not released", rules(m))
        self.assertEqual([s["fixes"] for s in m.scripts], [[], []])

    def test_unused_declaration_is_reported_not_deleted(self):
        m = model("var gsOld = 1;", "return 1;")
        self.assertIn("Unused declaration", rules(m))
        self.assertEqual(m.scripts[0]["fixes"], [])

    def test_local_variable_hides_shared_one(self):
        m = model("var oBO;", 'var oBO = TheApplication().GetBusObject("A");')
        self.assertIn("Object not released", rules(m))
        self.assertIn("oBO = null", fixed(m.scripts[1]))


if __name__ == "__main__":
    unittest.main()
