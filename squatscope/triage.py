"""Read the day's diff from the store and write a plain-English report.

The model is any OpenAI-compatible chat endpoint. GitHub Models and an
OpenRouter-style endpoint both work if you point the base URL, key and model
at them. The model does not get the file contents up front. It has to call
list_files and read_file, which read the store. On an Archil run that store
is the disk, mounted in the exec at /mnt/archil.
"""

import json
import os
import time
import urllib.error
import urllib.request

from .layout import check_date, report_key

MAX_ROUNDS = 6
MAX_READ = 12000
# One exec has five minutes. Stop asking the model after this many seconds and
# write a plain summary from the diff instead, so the step ends with a report.
TIME_BUDGET = 210
MIN_REQUEST = 15
SUMMARY_LIMIT = 8000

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

Use list_files and read_file when you need one snapshot or one changed domain.
The summary lists every new domain that has both a certificate and mail, with
its score and registration date. That list is complete, so you do not need to
read the whole diff file. Counts cover the rest: certificate only, mail only,
and neither. After that, write the report with write_file.

Write plain English. For each domain that changed, say what changed and why it
matters. A domain that just gained both an HTTPS certificate and MX records is
the one to flag: the certificate makes a site look legitimate, and MX means it
can send mail. Defang every domain by writing dots as "[.]" so the report is
safe to forward. Only call findings demo when that day's own snapshot is marked
demo. If only the baseline is demo, say the day-over-day comparison is against
seeded data, so most findings show as new. Do not call a live scan demo data.
If nothing changed, say so in a few sentences. Do not invent domains or records
you did not read.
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


def complete_chat(settings, messages, tools, timeout=90):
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
        with urllib.request.urlopen(req, timeout=timeout) as resp:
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


def _score(finding):
    try:
        return int(finding.get("score") or 0)
    except (TypeError, ValueError):
        return 0


def _armed_line(finding):
    when = finding.get("registered_at")
    registered = str(when)[:10] if when else "unknown"
    if not when and finding.get("rdap_error"):
        registered += f" (rdap {finding['rdap_error']})"
    return (
        f"  cert+mail {finding.get('domain')}: score {finding.get('score')}, "
        f"registered {registered}"
    )


def _candidate_names(cands):
    names = set()
    for row in cands.get("domains") or []:
        if isinstance(row, dict) and row.get("domain"):
            names.add(row["domain"])
        elif isinstance(row, str):
            names.add(row)
    return names


def _drop_reason(domain, cands, snapshot):
    """Why a domain from yesterday is absent today, when the files say."""
    if isinstance(domain, dict):
        if domain.get("reason"):
            return str(domain["reason"])
        domain = domain.get("domain") or ""
    domain = str(domain)
    if "domains" in cands and domain not in _candidate_names(cands):
        return "not in today's candidates"
    for err in snapshot.get("errors") or []:
        if isinstance(err, dict) and err.get("domain") == domain and err.get("error"):
            return str(err["error"])
    if "domains" in cands and domain in _candidate_names(cands):
        found = {item.get("domain") for item in snapshot.get("findings") or []}
        if domain not in found:
            return "NXDOMAIN"
    return "not seen in today's scan"


def _read_json(store, key):
    try:
        return store.read_json(key) or {}
    except ValueError:
        return {}


def _scan_kind(snap):
    """How a snapshot should be described. None when the file is missing."""
    if not snap:
        return None
    if snap.get("demo"):
        return "demo (seeded)"
    return "live scan"


def _fit_summary(blocks):
    """Stay under SUMMARY_LIMIT by dropping the lowest cert+mail scores first."""

    def render():
        lines = []
        for block in blocks:
            lines.extend(block["head"])
            lines.extend(line for _, line in block["armed"])
            if block["omitted"]:
                lines.append(f"  {block['omitted']} cert+mail findings left out, lowest scores")
            lines.extend(block["tail"])
            lines.extend(block["dropped"])
            if block["dropped_omitted"]:
                lines.append(f"  {block['dropped_omitted']} dropped domains left out")
        return "\n".join(lines)

    while len(render()) > SUMMARY_LIMIT:
        victim = None
        lowest = None
        for block in blocks:
            if not block["armed"]:
                continue
            score = block["armed"][-1][0]
            if lowest is None or score < lowest:
                lowest = score
                victim = block
        if victim is not None:
            victim["armed"].pop()
            victim["omitted"] += 1
            continue
        for block in reversed(blocks):
            if block["dropped"]:
                block["dropped"].pop()
                block["dropped_omitted"] += 1
                break
        else:
            break
    return render()


def compact_summary(store, date, diff_keys):
    """A short plain summary of the day's diffs, small enough to put in the prompt."""
    blocks = []
    for key in diff_keys:
        try:
            diff = store.read_json(key) or {}
        except ValueError:
            continue
        lines = []
        brand = diff.get("brand") or key.split("/")[1]
        new = diff.get("new") or []
        changed = diff.get("changed") or []
        dropped = diff.get("dropped") or []
        lines.append(
            f"{key}: brand {brand}, previous {diff.get('previous')}, "
            f"{len(new)} new, {len(changed)} changed, {len(dropped)} dropped, {diff.get('unchanged')} unchanged"
        )
        today_snap = _read_json(store, f"snapshots/{brand}/{date}.json")
        today_kind = _scan_kind(today_snap) or "missing"
        lines.append(f"  today's snapshot: {today_kind}")
        previous = diff.get("previous")
        if previous:
            prev_snap = _read_json(store, f"snapshots/{brand}/{previous}.json")
            prev_kind = _scan_kind(prev_snap) or "missing"
            lines.append(f"  previous snapshot: {prev_kind}")
        else:
            lines.append("  previous snapshot: none")
        cands = _read_json(store, f"candidates/{brand}/{date}.json")
        if cands.get("cert_error"):
            lines.append(f"  certificate log search failed: {cands['cert_error']}")
        for item in changed:
            lines.append(f"  changed {item.get('domain')}: " + ", ".join(item.get("changes") or []))
        armed, cert_only, mail_only, neither = [], 0, 0, 0
        for item in new:
            has_cert = bool(item.get("has_cert"))
            has_mail = bool(item.get("has_mail"))
            if has_cert and has_mail:
                armed.append(item)
            elif has_cert:
                cert_only += 1
            elif has_mail:
                mail_only += 1
            else:
                neither += 1
        armed.sort(key=_score, reverse=True)
        blocks.append({
            "head": lines,
            "armed": [(_score(item), _armed_line(item)) for item in armed],
            "omitted": 0,
            "tail": [
                f"  other new domains: {cert_only} cert only, {mail_only} mail only, {neither} neither",
            ],
            "dropped": [
                f"  dropped {name if isinstance(name, str) else name.get('domain')}: "
                f"{_drop_reason(name, cands, today_snap)}"
                for name in dropped
            ],
            "dropped_omitted": 0,
        })
        rdap_failed = [item for item in new if item.get("rdap_error")]
        if rdap_failed:
            blocks[-1]["tail"].append(
                f"  {len(rdap_failed)} of the new domains have no registration date because RDAP failed"
            )
    return _fit_summary(blocks)


def fallback_report(date, summary):
    return (
        f"# Triage summary for {date}\n\n"
        "The model did not write a report within the time limit, so this summary "
        "was written from the diff files directly.\n\n"
        + (summary or "No diff files for this date.") + "\n"
    )


def user_prompt(date, diff_keys, summary=""):
    if diff_keys:
        listed = "\n".join(diff_keys)
    else:
        listed = "(no diff files for this date)"
    return (
        f"Triage the scan for {date}.\n"
        f"Diff files:\n{listed}\n\n"
        f"The summary lists every new domain with both a certificate and mail. "
        f"You do not need to read the whole diff for those. "
        f"Write the report to reports/{date}.md."
        + (f"\n\nSummary of those diffs:\n{summary}" if summary else "")
    )


def triage(store, date, complete):
    """Run the tool loop. `complete(messages, tools)` returns an assistant message."""
    date = check_date(date)
    diff_keys = [
        key for key in store.list_prefix("diffs")
        if key.endswith(f"/{date}.json")
    ]
    summary = compact_summary(store, date, diff_keys)
    messages = [
        {"role": "system", "content": SYSTEM},
        {"role": "user", "content": user_prompt(date, diff_keys, summary)},
    ]
    wrote = False
    final = ""
    deadline = time.monotonic() + TIME_BUDGET
    timed_out = False
    for _ in range(MAX_ROUNDS):
        remaining = deadline - time.monotonic()
        if remaining < MIN_REQUEST:
            timed_out = True
            break
        try:
            message = complete(messages, TOOLS, remaining)
        except TypeError:
            # A test double that only takes (messages, tools).
            message = complete(messages, TOOLS)
        except RuntimeError:
            if wrote:
                break
            timed_out = True
            break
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
        if timed_out or not final:
            store.write_text(path, fallback_report(date, summary))
        else:
            store.write_text(path, final)
    return path


def run_report(store, date, complete=None):
    date = check_date(date)
    if complete is None:
        settings = require_llm()

        def complete(messages, tools, remaining=90, settings=settings):
            return complete_chat(settings, messages, tools, timeout=max(MIN_REQUEST, min(90, remaining)))

    path = triage(store, date, complete)
    return path
