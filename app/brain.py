"""Claude calls with model priority, fallback and daily budgets."""
import datetime
import json
import logging
import os
import threading
import time

import anthropic

import config
import targets

client = anthropic.Anthropic(max_retries=1)  # fail over to the next model quickly
_lock = threading.Lock()
USAGE_PATH = os.path.join(config.STATE_DIR, "usage.json")
usage: dict = {}        # {"2026-12-16": {"models": {name: {in, out, calls}}, "requests": {user: n}}}
last_model = None
cooldown: dict = {}     # model -> time until which it's skipped after failing
COOLDOWN_SECONDS = 120


class BudgetExceeded(Exception):
    pass


def _today():
    return datetime.date.today().isoformat()


def _day():
    return usage.setdefault(_today(), {"models": {}, "requests": {}})


def load_usage():
    global usage
    try:
        with open(USAGE_PATH) as f:
            usage = json.load(f)
    except (FileNotFoundError, ValueError):
        usage = {}


def _save():
    for old in sorted(usage)[:-7]:   # keep a week
        del usage[old]
    os.makedirs(config.STATE_DIR, exist_ok=True)
    with open(USAGE_PATH, "w") as f:
        json.dump(usage, f)


def _record(model, u):
    with _lock:
        m = _day()["models"].setdefault(model, {"in": 0, "out": 0, "calls": 0})
        m["in"] += (u.input_tokens + (getattr(u, "cache_read_input_tokens", 0) or 0)
                    + (getattr(u, "cache_creation_input_tokens", 0) or 0))
        m["out"] += u.output_tokens
        m["calls"] += 1
        _save()


def tokens_used(model=None) -> int:
    models = usage.get(_today(), {}).get("models", {})
    rows = [models.get(model, {})] if model else models.values()
    return sum(r.get("in", 0) + r.get("out", 0) for r in rows)


def count_request(user) -> int:
    with _lock:
        req = _day()["requests"]
        req[user] = req.get(user, 0) + 1
        _save()
        return req[user]


def requests_today(user) -> int:
    return usage.get(_today(), {}).get("requests", {}).get(user, 0)


def available_models():
    """Models in priority order that are enabled and under their daily budget."""
    daily = config.get("limits.daily_tokens")
    if daily and tokens_used() >= daily:
        return []
    out = []
    for m in config.get("models") or []:
        limit = m.get("daily_tokens")
        if (m.get("enabled", True) and (not limit or tokens_used(m["name"]) < limit)
                and cooldown.get(m["name"], 0) < time.time()):
            out.append(m["name"])
    return out


def _call(**kwargs):
    global last_model
    errors = []
    for name in available_models():
        try:
            r = client.messages.create(model=name, **kwargs)
        except anthropic.APIStatusError as e:
            if e.status_code in (404, 429) or e.status_code >= 500:   # missing, rate-limited, overloaded
                errors.append(f"{name}: HTTP {e.status_code}")
                cooldown[name] = time.time() + COOLDOWN_SECONDS
                continue
            raise
        except anthropic.APIConnectionError as e:
            errors.append(f"{name}: {e.__class__.__name__}")
            cooldown[name] = time.time() + COOLDOWN_SECONDS
            continue
        _record(name, r.usage)
        last_model = name
        return r
    if errors:
        raise RuntimeError("All models failed: " + "; ".join(errors))
    raise BudgetExceeded("Daily model budget is used up. See /status, or raise it with /limits or /models.")


def _tools():
    names = [t["name"] for t in targets.all_targets()]
    return [{
        "name": "run_command",
        "description": (
            "Run a shell command on a target and get the exit code and output. Read-only commands "
            "(df, ps, journalctl, systemctl status, docker logs, kubectl get/describe/logs/top...) run "
            "immediately. Anything else is shown to the user and runs only if they approve."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "enum": names},
                "command": {"type": "string"},
                "why": {"type": "string", "description": "One short line, shown if approval is needed."},
            },
            "required": ["target", "command", "why"],
        },
    }]


def _system():
    lines = "\n".join(f"- {targets.describe(t)}" + (f": {t['notes']}" if t.get("notes") else "")
                      for t in targets.all_targets())
    return f"""You are ops-agent. You look after these targets and talk with their admins in chat:
{lines}

- Use run_command to check the real state. Never guess command output.
- Investigate read-only first. To change something, just call the command: the user is asked to approve it.
- If a command is not approved, don't retry variations of it. Explain and suggest instead.
- Replies are chat messages: short, plain text, lead with the answer.
{config.get('notes') or ''}"""


def think(history, user_text, approve):
    """One request: loop Claude <-> commands until Claude answers. Returns the reply text."""
    msgs = list(history) + [{"role": "user", "content": user_text}]
    system, tools = _system(), _tools()
    for _ in range(config.get("limits.max_steps") or 15):
        r = _call(max_tokens=config.get("limits.max_output_tokens") or 2048,
                  system=system, tools=tools, messages=msgs)
        msgs.append({"role": "assistant", "content": r.content})
        calls = [b for b in r.content if b.type == "tool_use"]
        if not calls:
            return "\n".join(b.text for b in r.content if b.type == "text").strip() or "(done)"
        results = []
        for b in calls:
            results.append({"type": "tool_result", "tool_use_id": b.id,
                            "content": _run_tool(b.input, approve)})
        msgs.append({"role": "user", "content": results})
    return "I stopped after the step limit. Tell me to continue if you want."


def _run_tool(args, approve):
    cmd, why = args.get("command", ""), args.get("why", "")
    try:
        t = targets.get(args.get("target"))
    except KeyError as e:
        return str(e)
    if not (targets.is_safe(t, cmd) or approve(t["name"], cmd, why)):
        return "Not run: this command was not approved."
    code, out = targets.run(t, cmd)
    logging.getLogger("ops-agent").info("[%s] $ %s -> exit %s", t["name"], cmd, code)
    return f"exit {code}\n{out}"
