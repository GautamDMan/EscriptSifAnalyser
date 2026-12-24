"""Calls to AI providers (standard library only)."""
import json
import socket
import urllib.error
import urllib.parse
import urllib.request


# ---- provider calls (standard library only) ----
class AIError(Exception):
    pass


def _err_text(body):
    try:
        j = json.loads(body)
        e = j.get("error", j)
        if isinstance(e, dict):
            return str(e.get("message") or e)
        return str(e)
    except Exception:  # noqa
        return body[:400]


def _post_json(url, headers, body, timeout):
    req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), method="POST",
                                 headers=dict({"Content-Type": "application/json", "Accept": "application/json"}, **headers))
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raise AIError("HTTP %d from %s: %s" % (e.code, urllib.parse.urlsplit(url).netloc, _err_text(e.read().decode("utf-8", "replace"))))
    except urllib.error.URLError as e:
        raise AIError("Could not reach %s: %s" % (urllib.parse.urlsplit(url).netloc or url, e.reason))
    except (socket.timeout, TimeoutError):
        raise AIError("The request timed out after %d seconds." % timeout)
    except ValueError as e:
        raise AIError("The server did not return valid JSON: %s" % e)


def ai_call(kind, base, key, model, system, user, max_tokens=8000, extra="", timeout=300):
    """Returns (text, note). Raises AIError."""
    base = (base or "").rstrip("/")
    if not base:
        raise AIError("Set the endpoint / base URL first.")
    if kind == "anthropic":
        r = _post_json(base + "/v1/messages", {"x-api-key": key, "anthropic-version": "2023-06-01"},
                       {"model": model, "max_tokens": int(max_tokens), "system": system,
                        "messages": [{"role": "user", "content": user}]}, timeout)
        text = "".join(b.get("text", "") for b in r.get("content", []) if b.get("type") == "text")
        u = r.get("usage", {})
        note = "tokens in/out: %s/%s" % (u.get("input_tokens", "?"), u.get("output_tokens", "?"))
        if r.get("stop_reason") == "max_tokens":
            note += "  (answer was cut off: raise 'Max output tokens')"
        return text, note
    msgs = [{"role": "system", "content": system}, {"role": "user", "content": user}]
    if kind in ("openai", "azure"):
        if kind == "azure":
            url = "%s/openai/deployments/%s/chat/completions?api-version=%s" % (base, urllib.parse.quote(model, safe=""), extra or "2024-06-01")
            hdr = {"Authorization": key} if key.lower().startswith("bearer ") else {"api-key": key}
            body = {"messages": msgs}
        else:
            url, hdr = base + "/chat/completions", ({"Authorization": "Bearer " + key} if key else {})
            body = {"model": model, "messages": msgs}
        r = _post_json(url, hdr, body, timeout)
        try:
            ch = r["choices"][0]
            text = ch["message"]["content"] or ""
        except (KeyError, IndexError, TypeError):
            raise AIError("Unexpected response format: %s" % json.dumps(r)[:300])
        u = r.get("usage", {})
        note = "tokens in/out: %s/%s" % (u.get("prompt_tokens", "?"), u.get("completion_tokens", "?"))
        if ch.get("finish_reason") == "length":
            note += "  (answer was cut off)"
        return text, note
    if kind == "m365":
        hdr = {"Authorization": "Bearer " + key}
        conv = _post_json(base + "/copilot/conversations", hdr, {}, timeout)
        cid = conv.get("id")
        if not cid:
            raise AIError("Could not create a Copilot conversation: %s" % json.dumps(conv)[:300])
        prompt = "INSTRUCTIONS:\n%s\n\nTASK:\n%s" % (system, user)
        r = _post_json("%s/copilot/conversations/%s/chat" % (base, cid), hdr,
                       {"message": {"text": prompt}, "locationHint": {"timeZone": "UTC"}}, timeout)
        msgs_in = r.get("messages", [])
        for m in reversed(msgs_in):
            if "Response" in str(m.get("@odata.type", "")) and m.get("text"):
                return m["text"], "Microsoft 365 Copilot (beta)"
        for m in reversed(msgs_in):
            if m.get("text") and m.get("text") != prompt:
                return m["text"], "Microsoft 365 Copilot (beta)"
        raise AIError("No answer text found in the response: %s" % json.dumps(r)[:300])
    raise AIError("Unknown provider type: %s" % kind)
