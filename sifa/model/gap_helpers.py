"""Constants and helpers for missing-object detection."""
import re
from collections import Counter


# Information gaps: which objects does this SIF refer to that it does not contain?
# Business Services that ship with Siebel. Used only to LOWER the priority of a gap; edit freely.
STANDARD_SERVICES = {x.lower() for x in (
    "Workflow Process Manager", "Workflow Utilities", "EAI Siebel Adapter", "EAI XML Converter", "EAI XML Read from File",
    "EAI XML Write to File", "EAI Data Transformation Engine", "EAI Dispatch Service", "EAI HTTP Transport", "EAI JMS Transport",
    "EAI MQSeries Server Transport", "Outbound Communications Manager", "Communications Client", "Server Requests",
    "Data Validation Manager", "Message Bar")}


GAP_HOW = {
    "BUSINESS_SERVICE": "In Siebel Tools query Business Service by Name and export it to an archive (.sif): you get its scripts, methods and user properties.",
    "BUSINESS_COMPONENT": "In Siebel Tools query Business Component by Name and export it: fields, joins, multi-value links, picklists and scripts come with it. The underlying table does not.",
    "BUSINESS_OBJECT": "In Siebel Tools query Business Object by Name and export it: it lists the business components and links that make it up.",
    "WORKFLOW_PROCESS": "Export the workflow process (the version you actually run) from Siebel Tools, or read its steps in Administration - Business Process.",
    "VIEW": "Export the view from Siebel Tools; its applets and business object explain what the script is navigating to.",
    "APPLET": "Export the applet from Siebel Tools to see its business component, controls and scripts.",
    "INTEGRATION_OBJECT": "Export the integration object from Siebel Tools to see its components and fields.",
    "LOV_TYPE": "Not a repository object, so it will never be in a SIF. Query it in Administration - Data > List of Values (Type = this value) or export the LOV data.",
}


def custom_prefixes(defined):
    """Naming prefixes that dominate this SIF's own objects (for example 'ABC'), so a missing object with the
    same prefix can be recognised as custom work rather than a standard object."""
    firsts = Counter()
    for _t, name in defined:
        m = re.match(r"([A-Za-z][A-Za-z0-9]+)[\s_\-]", name)
        if m:
            firsts[m.group(1)] += 1
    need = max(3, int(0.2 * max(1, len(defined))))
    return {w for w, n in firsts.most_common(3) if n >= need}


def _norm(name):
    return re.sub(r"\s+", " ", name.strip()).lower()


def gap_query(names):
    """Siebel Tools query-by-example text for a list of names: 'A' OR 'B'."""
    return " OR ".join(('"%s"' % n) if "'" in n else ("'%s'" % n) for n in names)
