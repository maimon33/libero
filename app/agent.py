#!/usr/bin/env python3
"""ops-agent: a chat agent that watches and operates your servers and clusters."""
import copy
import datetime
import logging
import re
import shlex
import socket
import threading
import time
from collections import defaultdict, deque

import requests
import yaml

import brain
import chat as transports
import config
import targets

VERSION = "0.2.0"
STARTED = time.time()

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("ops-agent")

io = None                                          # Telegram() or Slack()
history = defaultdict(lambda: deque(maxlen=20))    # chat -> recent user/assistant turns
hist_lock = threading.Lock()
busy = set()                                       # chats with a request running
pending = {}                                       # chat -> approval waiting for yes/no
check_state = {}                                   # check name -> state


# ---------------------------------------------------------------- helpers

def allowed(user):
    return user in {str(u) for u in config.get("allowed_users") or []}


def is_admin(user):
    admins = {str(u) for u in config.get("admins") or []}
    return user in admins if admins else allowed(user)


def need_admin(user):
    if not is_admin(user):
        raise PermissionError("only admins can change this")


def num(n):
    if n is None or n == "":
        return "∞"
    if not isinstance(n, (int, float)):
        return str(n)
    for div, unit in ((1_000_000, "M"), (1_000, "k")):
        if abs(n) >= div:
            return f"{n / div:.1f}".rstrip("0").rstrip(".") + unit
    return str(n)


def parse_num(s):
    """'500k' -> 500000, '2M' -> 2000000, 'none' -> None."""
    s = str(s).strip().lower().replace("_", "").replace(",", "")
    if s in ("none", "off", "unlimited", "0"):
        return None
    mult = {"k": 1_000, "m": 1_000_000}.get(s[-1], 1)
    return int(float(s[:-1] if mult > 1 else s) * mult)


def ago(ts):
    s = int(time.time() - ts)
    d, h, m = s // 86400, s % 86400 // 3600, s % 3600 // 60
    return f"{d}d {h}h" if d else f"{h}h {m}m" if h else f"{m}m" if m else f"{s}s"


def remember(chat, user_text, reply):
    with hist_lock:
        history[chat].extend([{"role": "user", "content": user_text},
                              {"role": "assistant", "content": reply}])


# ---------------------------------------------------------------- messages

def on_message(chat, user, text, addressed=True):
    chat, user, text = str(chat), str(user), (text or "").strip()
    if not text:
        return
    if chat in pending:                       # answer to "Approve?"
        if allowed(user):
            slot = pending[chat]
            slot["ok"] = text.lower().strip("!. ") in ("yes", "y", "ok", "approve", "go", "👍")
            slot["event"].set()
        return
    if not addressed:
        return
    if not allowed(user):
        io.send(chat, f"You're not on my allow list. Your id is {user}")
        return
    if text[0] in "/!":
        threading.Thread(target=run_chat_command, args=(chat, user, text), daemon=True).start()
        return
    if chat in busy:
        io.send(chat, "Still working on your last request...")
        return
    limit = config.get("limits.user_daily_requests")
    if limit and brain.requests_today(user) >= limit:
        io.send(chat, f"⛔ You've reached today's limit of {limit} requests.")
        return
    busy.add(chat)
    brain.count_request(user)
    threading.Thread(target=handle, args=(chat, text), daemon=True).start()


def handle(chat, text):
    try:
        io.typing(chat)
        with hist_lock:
            past = list(history[chat])
        reply = brain.think(past, text, make_approver(chat))
        remember(chat, text, reply)
        io.send(chat, reply)
    except brain.BudgetExceeded as e:
        io.send(chat, f"⛔ {e}")
    except Exception as e:
        log.exception("request failed")
        io.send(chat, f"Something went wrong: {e}")
    finally:
        busy.discard(chat)


def make_approver(chat):
    def approve(target, cmd, why):
        slot = {"event": threading.Event(), "ok": False}
        pending[chat] = slot
        io.send(chat, f"⚠️ Approve on {target}?\n{why}\n\n$ {cmd}\n\nReply yes or no")
        answered = slot["event"].wait(config.get("limits.approval_timeout") or 300)
        pending.pop(chat, None)
        if not answered:
            io.send(chat, "No answer, so I skipped it.")
        return slot["ok"]
    return approve


def deny_all(target, cmd, why):
    return False


# ---------------------------------------------------------------- chat commands

COMMANDS = {}


def command(*names):
    def deco(fn):
        for n in names:
            COMMANDS[n] = fn
        return fn
    return deco


def run_chat_command(chat, user, text):
    word, _, raw = text[1:].partition(" ")
    fn = COMMANDS.get(word.lower())
    if not fn:
        io.send(chat, f"Unknown command {text.split()[0]}. Try /help")
        return
    try:
        io.send(chat, fn(chat, user, raw.split(), raw.strip()) or "OK")
    except Exception as e:
        io.send(chat, f"⚠️ {e}")


@command("help", "start")
def cmd_help(chat, user, args, raw):
    return """Talk to me normally, or use:
/status  health, model usage, failing checks
/info  version, targets, settings
/models  model priority and budgets
/limits  usage limits
/config  view or change settings
/targets  list targets (/targets test)
/checks  health checks (/checks run)
/reset  clear this conversation
In Slack use ! instead of / (e.g. !status)."""


@command("status")
def cmd_status(chat, user, args, raw):
    avail = brain.available_models()
    checks = config.get("checks") or []
    failing = [(n, s) for n, s in check_state.items() if s.get("down")]
    lines = [
        f"🟢 ops-agent {VERSION}, up {ago(STARTED)}",
        f"Model now: {avail[0] if avail else '⛔ none (budget used up)'}"
        + (f", last used {brain.last_model}" if brain.last_model else ""),
        f"Tokens today: {num(brain.tokens_used())} / {num(config.get('limits.daily_tokens'))}",
    ]
    for m in config.get("models") or []:
        state = ("off" if not m.get("enabled", True)
                 else "cooling down after errors" if brain.cooldown.get(m["name"], 0) > time.time() else "")
        lines.append(f"  {m['name']}: {num(brain.tokens_used(m['name']))} / {num(m.get('daily_tokens'))} {state}".rstrip())
    lines.append(f"Checks: {len(checks) - len(failing)}/{len(checks)} OK")
    lines += [f"  🚨 {n}: {s['problem']} ({ago(s['since'])})" for n, s in failing]
    lines.append(f"Running: {len(busy)} request(s)" if busy else "Running: nothing")
    lines.append(f"Your requests today: {brain.requests_today(user)} / {num(config.get('limits.user_daily_requests'))}")
    return "\n".join(lines)


@command("info")
def cmd_info(chat, user, args, raw):
    limits = ", ".join(f"{k}={num(v)}" for k, v in (config.get("limits") or {}).items())
    models = [f"  {i}. {m['name']}" + (f" (limit {num(m['daily_tokens'])}/day)" if m.get("daily_tokens") else "")
              + ("" if m.get("enabled", True) else " [off]")
              for i, m in enumerate(config.get("models") or [], 1)]
    over = list(_flat(config.overrides()))
    return "\n".join([
        f"ops-agent {VERSION} on {socket.gethostname()}",
        f"Chat: {io.name}, started {datetime.datetime.fromtimestamp(STARTED):%Y-%m-%d %H:%M}",
        "Targets:", *[f"  {targets.describe(t)}" for t in targets.all_targets()],
        "Models (priority):", *models,
        f"Limits: {limits}",
        f"Users: {len(config.get('allowed_users') or [])} allowed, "
        f"{len(config.get('admins') or []) or 'all'} admin(s). Alerts go to {config.get('alert_chat') or 'nowhere'}",
        f"Checks: {len(config.get('checks') or [])}, every {config.get('check_every')}s, alert after {config.get('fail_after')} fails",
        f"Changed from chat: {', '.join(over) if over else 'nothing'}",
    ])


def _flat(d, prefix=""):
    for k, v in d.items():
        if isinstance(v, dict):
            yield from _flat(v, f"{prefix}{k}.")
        else:
            yield f"{prefix}{k}"


@command("models")
def cmd_models(chat, user, args, raw):
    models = copy.deepcopy(config.get("models") or [])
    if not args:
        rows = [f"{i}. {m['name']}  {num(brain.tokens_used(m['name']))} / {num(m.get('daily_tokens'))} today"
                + ("" if m.get("enabled", True) else "  [off]") for i, m in enumerate(models, 1)]
        return "\n".join(["Models in priority order (first available is used):", *rows, "",
                          "Admins can change them:",
                          "/models use A,B   only these, in this order",
                          "/models add NAME [daily_tokens]",
                          "/models remove NAME",
                          "/models limit NAME 500k|none",
                          "/models on NAME  /  /models off NAME"])
    need_admin(user)
    action, rest = args[0].lower(), args[1:]
    by_name = {m["name"]: m for m in models}
    if action == "use":
        names = [n for n in re.split(r"[,\s]+", " ".join(rest)) if n]
        models = [by_name.get(n, {"name": n}) for n in names]
    elif action == "add":
        if rest[0] in by_name:
            raise ValueError(f"{rest[0]} is already in the list")
        models.append({"name": rest[0], **({"daily_tokens": parse_num(rest[1])} if len(rest) > 1 else {})})
    elif action in ("remove", "limit", "on", "off"):
        m = by_name.get(rest[0] if rest else "")
        if not m:
            raise ValueError(f"no model named {rest[0] if rest else '?'}")
        if action == "remove":
            models.remove(m)
        elif action == "limit":
            m["daily_tokens"] = parse_num(rest[1])
        else:
            m["enabled"] = action == "on"
    else:
        raise ValueError("unknown action. Send /models for help")
    if not models:
        raise ValueError("keep at least one model")
    config.set_value("models", models)
    return "✅ Saved.\n" + cmd_models(chat, user, [], "")


@command("limits")
def cmd_limits(chat, user, args, raw):
    if not args:
        rows = [f"{k}: {num(v)}" for k, v in (config.get("limits") or {}).items()]
        return "\n".join(["Limits:", *rows, "", "Admins: /limits set KEY VALUE  (e.g. /limits set daily_tokens 1M)",
                          "/limits reset KEY  back to config.yaml"])
    need_admin(user)
    if args[0] == "set" and len(args) == 3:
        if args[1] not in config.DEFAULTS["limits"]:
            raise ValueError(f"unknown limit. Known: {', '.join(config.DEFAULTS['limits'])}")
        config.set_value(f"limits.{args[1]}", parse_num(args[2]))
    elif args[0] == "reset" and len(args) == 2:
        config.unset(f"limits.{args[1]}")
    else:
        raise ValueError("use /limits set KEY VALUE or /limits reset KEY")
    return "✅ Saved.\n" + cmd_limits(chat, user, [], "")


@command("config")
def cmd_config(chat, user, args, raw):
    action = args[0].lower() if args else "show"
    if action == "show":
        path = args[1] if len(args) > 1 else ""
        text = yaml.safe_dump(config.get(path), sort_keys=False, allow_unicode=True)
        return (text[:3500] + "\n...(cut)" if len(text) > 3500 else text) + (
            "" if path else "\nAdmins: /config set PATH VALUE, /config unset PATH, /config overrides, /config reload")
    if action == "overrides":
        return yaml.safe_dump(config.overrides(), sort_keys=False) if config.overrides() else "No changes from chat."
    need_admin(user)
    if action == "set" and len(args) >= 3:
        value = yaml.safe_load(raw.split(None, 2)[2])      # numbers, lists and {json} work
        config.set_value(args[1], value)
        shown = value if isinstance(value, str) else yaml.safe_dump(value, default_flow_style=True).strip()
        return f"✅ {args[1]} = {shown}"
    if action in ("unset", "reset") and len(args) == 2:
        return "✅ Back to config.yaml value." if config.unset(args[1]) else "That wasn't changed from chat."
    if action == "reload":
        config.load()
        return f"✅ Reloaded {config.BASE_PATH}"
    raise ValueError("use /config [show PATH] | set PATH VALUE | unset PATH | overrides | reload")


@command("targets")
def cmd_targets(chat, user, args, raw):
    ts = targets.all_targets()
    if not args or args[0] != "test":
        return "Targets:\n" + "\n".join(f"  {targets.describe(t)}" for t in ts) + "\n\n/targets test [name]"
    if len(args) > 1:
        ts = [targets.get(args[1])]
    out = []
    for t in ts:
        probe = ("kubectl get --raw /readyz" if t.get("type") == "k8s"
                 else "Write-Output ok" if t.get("platform") == "windows" else "echo ok")
        start = time.time()
        code, text = targets.run(t, probe, 30)
        out.append(f"{'✅' if code == 0 else '❌'} {t['name']} ({time.time() - start:.1f}s)"
                   + ("" if code == 0 else f": {text[-200:]}"))
    return "\n".join(out)


@command("checks")
def cmd_checks(chat, user, args, raw):
    if args and args[0] == "run":
        run_checks()
    rows = []
    for c in config.get("checks") or []:
        s = check_state.get(c["name"], {})
        icon = "⏳" if "checked" not in s else "🚨" if s.get("down") else "⚠️" if s.get("problem") else "✅"
        rows.append(f"{icon} {c['name']}" + (f": {s['problem']}" if s.get("problem") else ""))
    return "\n".join(rows or ["No checks configured."]) + ("" if args else "\n\n/checks run  check now")


@command("reset")
def cmd_reset(chat, user, args, raw):
    with hist_lock:
        history.pop(chat, None)
    return "Conversation cleared."


# ---------------------------------------------------------------- health checks

def check(c):
    """Return None if healthy, otherwise a short description of the problem."""
    if "http" in c:
        try:
            r = requests.get(c["http"], timeout=c.get("timeout", 10))
            return None if r.status_code == c.get("expect", 200) else f"HTTP {r.status_code} from {c['http']}"
        except requests.RequestException as e:
            return f"{c['http']} unreachable ({e.__class__.__name__})"

    t = targets.get(c.get("target"))
    timeout = c.get("timeout", 30)

    def read(cmd):
        code, out = targets.run(t, cmd, timeout)
        if code != 0:
            raise RuntimeError(f"can't read from {t['name']}: {out[-200:] or f'exit {code}'}")
        return out

    if "disk" in c:
        pct = int(read(f"df -P {shlex.quote(str(c['disk']))}").splitlines()[-1].split()[4].rstrip("%"))
        return f"{c['disk']} on {t['name']} is {pct}% full" if pct > c.get("max_percent", 90) else None
    if "memory" in c:
        info = {l.split(":")[0]: int(l.split()[1]) for l in read("cat /proc/meminfo").splitlines()
                if len(l.split()) >= 2}
        pct = 100 * (1 - info["MemAvailable"] / info["MemTotal"])
        return f"memory on {t['name']} is {pct:.0f}% used" if pct > c["memory"] else None
    if "load" in c:
        load = float(read("cat /proc/loadavg").split()[0])
        return f"load on {t['name']} is {load:.1f}" if load > c["load"] else None
    if "service" in c:
        _, out = targets.run(t, f"systemctl is-active {shlex.quote(c['service'])}", timeout)
        state = (out.strip().splitlines() or ["unknown"])[-1]
        return None if state == "active" else f"service {c['service']} on {t['name']} is {state}"
    if "command" in c:
        code, out = targets.run(t, c["command"], timeout)
        return None if code == 0 else (out[-300:] or f"exit code {code}")
    return f"unknown check type: {c}"


def run_checks():
    alert_chat = str(config.get("alert_chat") or "")
    for c in config.get("checks") or []:
        s = check_state.setdefault(c["name"], {"fails": 0, "down": False, "problem": None})
        try:
            problem = check(c)
        except Exception as e:
            problem = f"check failed: {e}"
        s.update(problem=problem, checked=time.time())
        if problem:
            s["fails"] += 1
            if s["fails"] >= (config.get("fail_after") or 1) and not s["down"]:
                s.update(down=True, since=time.time())
                threading.Thread(target=alert, args=(alert_chat, c, problem), daemon=True).start()
        else:
            s["fails"] = 0
            if s["down"]:
                s["down"] = False
                io.send(alert_chat, f"✅ {c['name']} is OK again")


def alert(chat, c, problem):
    head = f"🚨 {c['name']}: {problem}"
    if not c.get("investigate", True):
        io.send(chat, head)
        return
    io.send(chat, head + "\nLooking into it...")
    prompt = (f"[monitor alert] Health check '{c['name']}' is failing: {problem}\n"
              "Investigate with read-only commands. Reply with the likely cause, the evidence "
              "(1-3 lines) and the fix you suggest. Change nothing; the admin can ask you to.")
    try:
        with hist_lock:
            past = list(history[chat])
        reply = brain.think(past, prompt, deny_all)
        remember(chat, prompt, reply)
        io.send(chat, reply)
    except brain.BudgetExceeded:
        io.send(chat, "(model budget is used up, so I couldn't investigate)")
    except Exception as e:
        log.exception("investigation failed")
        io.send(chat, f"(couldn't investigate: {e})")


def watcher():
    while True:
        try:
            run_checks()
        except Exception:
            log.exception("checks loop")
        time.sleep(config.get("check_every") or 60)


# ---------------------------------------------------------------- main

def main():
    global io
    config.load()
    brain.load_usage()
    io = transports.make(config.get("chat"))
    alert_chat = str(config.get("alert_chat") or "")
    if alert_chat:
        io.send(alert_chat, f"👋 ops-agent {VERSION} online, watching {len(targets.all_targets())} target(s). /help for commands")
    threading.Thread(target=watcher, daemon=True).start()
    io.run(on_message)


if __name__ == "__main__":
    main()
