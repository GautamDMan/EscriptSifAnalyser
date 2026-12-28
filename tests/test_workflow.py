import unittest
import xml.etree.ElementTree as ET

from sifa.model.core import Model

SIF = """<REPOSITORY><PROJECT NAME="P"><WORKFLOW_PROCESS NAME="W" AUTO_PERSIST="Y">
<WF_STEP NAME="Start" TYPE="Start"><WF_STEP_BRANCH NAME="a" CHILD_STEP="Upd"/></WF_STEP>
<WF_STEP NAME="Upd" TYPE="Siebel Operation"><WF_STEP_BRANCH NAME="b" CHILD_STEP="Upd"/></WF_STEP>
<WF_STEP NAME="Orphan" TYPE="Business Service"/>
<WF_PROCESS_PROP NAME="Spare"/>
</WORKFLOW_PROCESS></PROJECT></REPOSITORY>"""


class WorkflowTest(unittest.TestCase):
    def test_findings(self):
        rules = {f["rule"] for f in Model(ET.fromstring(SIF)).findings}
        for r in ("Workflow auto persist", "Workflow without error handling",
                  "Data or service step inside loop", "Unreachable workflow step",
                  "Possibly unused process property"):
            self.assertIn(r, rules)
