"""AI providers, task prompts and saved settings."""
import json
import os


AI_CONFIG_PATH = os.path.join(os.path.expanduser("~"), ".sif_analyzer_ai.json")


def load_ai_config():
    try:
        with open(AI_CONFIG_PATH, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:  # noqa
        return {}


def save_ai_config(cfg):
    """Settings only. API keys are never written to disk."""
    try:
        with open(AI_CONFIG_PATH, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh, indent=2)
    except Exception:  # noqa
        pass


AI_PROVIDERS = {
    "Claude (Anthropic API)": dict(
        kind="anthropic", base="https://api.anthropic.com", extra="", env="ANTHROPIC_API_KEY",
        models=["claude-sonnet-5-5", "claude-opus-5-5", "claude-haiku-5-5"], site="https://claude.ai/new",
        note="Key from the Claude Console. Model names change over time; type the one you want."),
    "ChatGPT (OpenAI API)": dict(
        kind="openai", base="https://api.openai.com/v1", extra="", env="OPENAI_API_KEY",
        models=["gpt-5", "gpt-4.1", "gpt-4o"], site="https://chatgpt.com/",
        note="Key from the OpenAI platform. Type the model name your account has."),
    "Copilot (Azure OpenAI deployment)": dict(
        kind="azure", base="", extra="2024-06-01", env="AZURE_OPENAI_API_KEY",
        models=[], site="https://copilot.microsoft.com/",
        note="Base URL = your resource endpoint (https://NAME.openai.azure.com). Model = your DEPLOYMENT name."),
    "Microsoft 365 Copilot (Graph API, beta)": dict(
        kind="m365", base="https://graph.microsoft.com/beta", extra="", env="GRAPH_ACCESS_TOKEN",
        models=[], site="https://m365.cloud.microsoft/chat",
        note="Beta API. Needs a delegated Microsoft Graph access token (work/school account) with Copilot permissions."),
    "Custom (OpenAI-compatible: local / gateway)": dict(
        kind="openai", base="http://localhost:11434/v1", extra="", env="", models=[], site="",
        note="Any OpenAI-compatible server (for example a local model or a company gateway). Key optional."),
}


AI_SYSTEM = """You are an expert Siebel CRM developer (Siebel eScript, Siebel Tools, repository objects) acting as a careful code reviewer.

Facts about the code you will see:
- Server scripts are Siebel eScript, an ECMAScript 3 style language. Do not use let, const, arrow functions, template strings, classes or other ES5/ES6 features, and do not assume Array.forEach/map/filter exist.
- Typical interfaces: TheApplication(), BusObject, BusComp, Service, PropertySet (GetBusObject, GetBusComp, GetService, NewPropertySet, SetSearchSpec, SetSearchExpr, ClearToQuery, ActivateField, ExecuteQuery, FirstRecord, NextRecord, GetFieldValue, SetFieldValue, WriteRecord, InvokeMethod, SetProperty, GetProperty, ...).
- Event handlers (BusComp_PreWriteRecord, WebApplet_PreInvokeMethod, Service_PreInvokeMethod, ...) must keep their exact names and signatures and normally return ContinueOperation or CancelOperation.
- Good practice: ActivateField before ExecuteQuery; ClearToQuery before setting search specs; ForwardOnly unless moving backward; no queries or object creation inside loops; release objects (set to null) in a finally block; handle errors with try/catch/finally; no hard-coded Row IDs or credentials.

Rules for your answers:
- Only use Siebel methods you are sure exist. If unsure, say so instead of inventing an API.
- Base statements on the provided code and context. When the context is not enough, say exactly what is missing.
- Objects listed as "NOT in this export" are unknown to you. Say what you would need to see instead of guessing what they do.
- Reference code as [Object > Script, line N].
- Be concise and concrete. Use Markdown."""


AI_TASKS = {
    "Explain this script": "Explain the target script for a developer who has not seen it before: its purpose, when it fires, the logic step by step, "
                           "the objects and fields it touches, side effects and risks. Use short headings.",
    "Review this script": "Review the target script. Treat the automated findings as leads: for each one say whether it is a real problem or a "
                          "false positive and why. Then list any additional problems (correctness, performance, security, maintainability). "
                          "Order everything by severity. Do not rewrite the whole script; use short snippets only where they clarify.",
    "Suggest a fix (rewrite)": "Produce a corrected version of the target script. Fix the real problems from the automated findings and anything else "
                               "clearly wrong, keep the behaviour, keep every function name and signature, and do not add features. "
                               "First give a short bullet list of what you changed and why. Then give the COMPLETE corrected script, with nothing "
                               "omitted and no placeholder comments, in a single ```javascript code block.",
    "Document this script": "Write documentation for the target script in Markdown with these sections: Purpose, Trigger/event, Inputs, "
                            "Logic summary, Objects and fields used, Dependencies, Error handling, Known issues, Suggested tests.",
    "Ask the repository": "Answer the question using only the repository context below. Cite sources as [Object > Script, line N]. "
                          "If the context is not sufficient, say what is missing.",
    "Custom instruction": "Follow the instruction below using the context provided.",
}


AI_NEEDS_TARGET = {"Explain this script", "Review this script", "Suggest a fix (rewrite)", "Document this script"}
