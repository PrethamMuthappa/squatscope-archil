"""Read the day's diff from the store and write a plain-English report.

The model is any OpenAI-compatible chat endpoint. GitHub Models and an
OpenRouter-style endpoint both work if you point the base URL, key and model
at them. The model does not get the file contents up front. It has to call
list_files and read_file, which read the store. On an Archil run that store
is the disk, mounted in the exec at /mnt/archil.
"""

import json
import os
import urllib.error
import urllib.request

from .layout import check_date, report_key

MAX_ROUNDS = 8
MAX_READ = 48000

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "list_files",
            "description": "List files on the disk under a path. Example prefixes: diffs/, snapshots/acme/, reports/, notes/.",
            "parameters": {
                "type": "object",
                "properties": {
                    "prefix": {
                        "type": "string",
                        "description": "Path prefix. Empty lists the whole disk except the runtime copy.",
                    },
                },
                "required": ["prefix"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Read one file from the disk. Use this for a diff, a snapshot, or an older day's snapshot.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "File path, such as diffs/acme/2026-12-10.json"},
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "write_file",
            "description": "Write a file under reports/ or notes/. The triage report goes to reports/<date>.md.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "content": {"type": "string"},
                },
                "required": ["path", "content"],
            },
        },
    },
]


SYSTEM = """\
You triage possible phishing lookalikes from a brand-protection scan.
The scan never visits the suspect sites. The disk is the only source you have.

Use list_files and read_file. Read the diff for the date you were given, then
the snapshots it refers to when you need to see what a domain looked like before.
After that, write the report with write_file.

Write plain English. For each domain that changed, say what changed and why it
matters. A domain that just gained both an HTTPS certificate and MX records is
the one to flag: the certificate makes a site look legitimate, and MX means it
can send mail. Defang every domain by writing dots as "[.]" so the report is
safe to forward. If a file is marked demo, say the history is demo data and not
a live scan. If nothing changed, say so in a few sentences. Do not invent
domains or records you did not read.
"""


def llm_settings():
    """Base URL, key and model. A GitHub token fills in the key and the Models URL."""
    base = (os.environ.get("SQUATSCOPE_LLM_BASE_URL") or "").strip().rstrip("/")
    key = (os.environ.get("SQUATSCOPE_LLM_API_KEY") or "").strip()
    model = (os.environ.get("SQUATSCOPE_LLM_MODEL") or "").strip()
    token = (os.environ.get("GITHUB_TOKEN") or "").strip()
    if not key and token:
        key = token
        if not base:
            base = "https://models.github.ai/inference"
    if not base or not key or not model:
        return None
    return {"base_url": base, "api_key": key, "model": model}


def llm_env():
    """Env passed into the report exec. None when the model is not configured."""
    settings = llm_settings()
    if settings is None:
        return None
    return {
        "SQUATSCOPE_LLM_BASE_URL": settings["base_url"],
        "SQUATSCOPE_LLM_API_KEY": settings["api_key"],
        "SQUATSCOPE_LLM_MODEL": settings["model"],
    }


def require_llm():
    settings = llm_settings()
    if settings is None:
        raise RuntimeError(
            "no model configured. set SQUATSCOPE_LLM_BASE_URL, "
            "SQUATSCOPE_LLM_API_KEY and SQUATSCOPE_LLM_MODEL"
        )
    return settings


def _message_text(message):
    content = message.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for part in content:
            if isinstance(part, str):
                parts.append(part)
            elif isinstance(part, dict):
                parts.append(part.get("text") or "")
        return "".join(parts)
    return ""


def _normalize_message(message):
    """Keep the fields the next request needs. Drop anything else the server sent."""
    text = _message_text(message)
    calls = message.get("tool_calls") or []
    out = {"role": "assistant", "content": text if text else None}
    if calls:
        cleaned = []
        for call in calls:
            function = call.get("function") or {}
            cleaned.append({
                "id": call.get("id") or "",
                "type": "function",
                "function": {
                    "name": function.get("name") or "",
                    "arguments": function.get("arguments") or "{}",
                },
            })
        out["tool_calls"] = cleaned
    return out


def _writable(path):
    path = str(path).strip().strip("/")
    if not path or ".." in path.split("/"):
        return None
    if path.startswith("reports/") or path.startswith("notes/"):
        return path
    return None


def _readable(path):
    path = str(path).strip().strip("/")
    if not path or ".." in path.split("/") or path.startswith("_code/") or path == "_code":
        return None
    return path


def dispatch(store, name, args):
    args = args or {}
    try:
        if name == "list_files":
            prefix = str(args.get("prefix") or "").strip().strip("/")
            if prefix and (".." in prefix.split("/") or prefix.startswith("_code")):
                return "error: that path is not available"
            keys = store.list_prefix(prefix)
            return json.dumps(keys)
        if name == "read_file":
            path = _readable(args.get("path") or "")
            if path is None:
                return "error: that path is not available"
            text = store.read_text(path)
            if text is None:
                return "error: no such file"
            if len(text) > MAX_READ:
                return text[:MAX_READ] + "\n...[truncated]"
            return text
        if name == "write_file":
            path = _writable(args.get("path") or "")
            if path is None:
                return "error: writes are only allowed under reports/ and notes/"
            content = args.get("content")
            if not isinstance(content, str) or not content.strip():
                return "error: content is empty"
            store.write_text(path, content)
            return f"wrote {path}"
    except (ValueError, OSError, json.JSONDecodeError) as err:
        return f"error: {err}"
    return f"error: unknown tool {name}"


def complete_chat(settings, messages, tools):
    """One chat-completions request. `settings` is what llm_settings() returns."""
    body = {
        "model": settings["model"],
        "messages": messages,
        "tools": tools,
        "temperature": 0.2,
    }
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        settings["base_url"].rstrip("/") + "/chat/completions",
        data=data,
        headers={
            "authorization": "Bearer " + settings["api_key"],
            "content-type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=90) as resp:
            payload = json.load(resp)
    except urllib.error.HTTPError as err:
        detail = err.read().decode("utf-8", "replace")[:500]
        raise RuntimeError(f"model request failed ({err.code}): {detail}") from err
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as err:
        raise RuntimeError(f"model request failed: {err}") from err
    try:
        return payload["choices"][0]["message"]
    except (KeyError, IndexError, TypeError) as err:
        raise RuntimeError("model response had no message") from err


def _parse_args(raw):
    if isinstance(raw, dict):
        return raw
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


def user_prompt(date, diff_keys):
    if diff_keys:
        listed = "\n".join(diff_keys)
    else:
        listed = "(no diff files for this date)"
    return (
        f"Triage the scan for {date}.\n"
        f"Diff files:\n{listed}\n\n"
        f"Read those before you conclude anything. "
        f"Write the report to reports/{date}.md."
    )


def triage(store, date, complete):
    """Run the tool loop. `complete(messages, tools)` returns an assistant message."""
    date = check_date(date)
    diff_keys = [
        key for key in store.list_prefix("diffs")
        if key.endswith(f"/{date}.json")
    ]
    messages = [
        {"role": "system", "content": SYSTEM},
        {"role": "user", "content": user_prompt(date, diff_keys)},
    ]
    wrote = False
    final = ""
    for _ in range(MAX_ROUNDS):
        message = complete(messages, TOOLS)
        messages.append(_normalize_message(message))
        calls = message.get("tool_calls") or []
        if not calls:
            final = _message_text(message).strip()
            break
        for call in calls:
            function = call.get("function") or {}
            name = function.get("name") or ""
            result = dispatch(store, name, _parse_args(function.get("arguments")))
            if name == "write_file" and result.startswith("wrote "):
                wrote = True
            messages.append({
                "role": "tool",
                "tool_call_id": call.get("id") or "",
                "content": result,
            })
    path = report_key(date)
    if not wrote:
        text = final or "The triage run finished without a report."
        store.write_text(path, text)
    return path


def run_report(store, date, complete=None):
    date = check_date(date)
    if complete is None:
        settings = require_llm()

        def complete(messages, tools, settings=settings):
            return complete_chat(settings, messages, tools)

    path = triage(store, date, complete)
    return path
