"""Small naming helpers shared across the package."""


def pretty(tag):
    return "LOV Type" if tag == "LOV_TYPE" else tag.replace("_", " ").title()


_SHORT = {"BUSINESS_COMPONENT": "BC", "BUSINESS_OBJECT": "BO", "BUSINESS_SERVICE": "Service", "WORKFLOW_PROCESS": "Workflow",
          "INTEGRATION_OBJECT": "Int Object", "LOV_TYPE": "LOV type"}


def short_type(tag):
    return _SHORT.get(tag, pretty(tag))


def short_kind(kind):
    return (kind.replace("config: ", "cfg: ").replace("business component", "BC")
            .replace("business object", "BO").replace("business service", "service"))
