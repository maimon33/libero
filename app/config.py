"""Config = defaults <- config.yaml <- state/overrides.yaml (changes made from chat)."""
import copy
import os
import threading

import yaml

BASE_PATH = os.environ.get("AGENT_CONFIG", "config.yaml")
STATE_DIR = os.environ.get("AGENT_STATE", "state")
OVERRIDES_PATH = os.path.join(STATE_DIR, "overrides.yaml")

DEFAULTS = {
    "chat": "telegram",              # telegram | slack
    "models": [                      # priority order: first available one is used
        {"name": "claude-sonnet-5-5"},
        {"name": "claude-haiku-5-5"},
    ],
    "limits": {
        "daily_tokens": 2_000_000,       # all models together
        "user_daily_requests": 200,      # per chat user
        "max_steps": 15,                 # tool calls per request
        "max_output_tokens": 2048,
        "command_timeout": 60,           # seconds
        "approval_timeout": 300,         # seconds
    },
    "targets": [{"name": "local", "type": "local"}],
    "allowed_users": [],
    "admins": [],                    # empty = every allowed user is an admin
    "alert_chat": "",
    "notes": "",
    "check_every": 60,
    "fail_after": 2,
    "checks": [],
}

_lock = threading.RLock()
_cfg: dict = {}
_overrides: dict = {}


def _merge(a, b):
    out = copy.deepcopy(a)
    for k, v in (b or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def load():
    global _cfg, _overrides
    with _lock:
        with open(BASE_PATH) as f:
            base = yaml.safe_load(f) or {}
        _overrides = {}
        if os.path.exists(OVERRIDES_PATH):
            with open(OVERRIDES_PATH) as f:
                _overrides = yaml.safe_load(f) or {}
        _cfg = _merge(_merge(DEFAULTS, base), _overrides)


def get(path: str = "", default=None):
    node = _cfg
    for key in filter(None, path.split(".")):
        if not isinstance(node, dict) or key not in node:
            return default
        node = node[key]
    return node


def _save():
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(OVERRIDES_PATH, "w") as f:
        yaml.safe_dump(_overrides, f, sort_keys=False)


def set_value(path: str, value):
    """Store a change in overrides.yaml (config.yaml itself is never rewritten)."""
    with _lock:
        node, keys = _overrides, path.split(".")
        for k in keys[:-1]:
            if not isinstance(node.get(k), dict):
                node[k] = {}
            node = node[k]
        node[keys[-1]] = value
        _save()
        load()


def unset(path: str) -> bool:
    """Drop a chat override so the config.yaml value applies again."""
    with _lock:
        node, keys = _overrides, path.split(".")
        for k in keys[:-1]:
            node = node.get(k)
            if not isinstance(node, dict):
                return False
        if keys[-1] not in node:
            return False
        del node[keys[-1]]
        _save()
        load()
        return True


def overrides() -> dict:
    return copy.deepcopy(_overrides)
