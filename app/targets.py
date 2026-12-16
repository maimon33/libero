"""Where commands run.

Target types (config.yaml -> targets):
  local  run inside the agent's own environment. With `host: true` (Linux Docker with
         docker-compose.host.yml) commands run on the host machine via nsenter.
  ssh    run on another machine over SSH:            host: user@1.2.3.4, key: /app/keys/id_ed25519
  ssm    run on an AWS instance via SSM Run Command:  instance_id: i-0abc..., region: eu-west-1,
         platform: linux | windows
  k8s    kubectl against a cluster. Inside the cluster it uses the pod's ServiceAccount;
         outside it uses `kubeconfig: /path`.
"""
import os
import re
import shutil
import subprocess
import time

import config

UNIX_SAFE = [
    "df", "du", "free", "uptime", "uname", "hostname", "whoami", "id", "ps", "top -bn1",
    "ls", "cat", "head", "tail", "grep", "wc", "stat", "lsblk", "ss", "ip a", "ip addr",
    "ip route", "journalctl", "systemctl status", "systemctl is-active", "systemctl is-failed",
    "systemctl list-units", "systemctl --failed", "docker ps", "docker logs",
    "docker stats --no-stream", "docker inspect", "nginx -t",
]
K8S_SAFE = [
    "kubectl get", "kubectl describe", "kubectl logs", "kubectl top", "kubectl events",
    "kubectl version", "kubectl cluster-info", "kubectl api-resources", "kubectl auth can-i",
    "kubectl rollout status", "kubectl rollout history", "kubectl explain",
    "grep", "head", "tail", "wc",
]
WINDOWS_SAFE = [
    "get-service", "get-process", "get-winevent", "get-eventlog", "get-volume", "get-psdrive",
    "get-ciminstance", "get-computerinfo", "get-nettcpconnection", "get-netipaddress",
    "get-content", "get-childitem", "get-hotfix", "select-string", "select-object",
    "sort-object", "format-table", "format-list", "measure-object",
]
# Anything matching these always needs approval, even if it starts with a safe command.
DENY = re.compile(r"[;&`<>\n]|\$\(|--vacuum|--rotate|--flush")
WINDOWS_DENY = re.compile(r"[;&`<>\n{}()]|\$\(")
K8S_DENY = re.compile(r"\bsecrets?\b")


def all_targets():
    return config.get("targets") or [{"name": "local", "type": "local"}]


def get(name=None):
    targets = all_targets()
    if not name:
        return targets[0]
    for t in targets:
        if t["name"] == name:
            return t
    raise KeyError(f"unknown target '{name}' (known: {', '.join(t['name'] for t in targets)})")


def describe(t) -> str:
    kind = t.get("type", "local")
    detail = {
        "local": "this host (via nsenter)" if t.get("host") else "inside the agent",
        "ssh": t.get("host", "?"),
        "ssm": f"{t.get('instance_id', '?')} {t.get('platform', 'linux')}",
        "k8s": t.get("kubeconfig", "in-cluster"),
    }.get(kind, "")
    return f"{t['name']} [{kind}] {detail}".strip()


def is_safe(t, cmd: str) -> bool:
    windows = t.get("platform") == "windows"
    if (WINDOWS_DENY if windows else DENY).search(cmd):
        return False
    if t.get("type") == "k8s" and K8S_DENY.search(cmd):
        return False
    safe = t.get("safe_commands") or (
        K8S_SAFE if t.get("type") == "k8s" else WINDOWS_SAFE if windows else UNIX_SAFE)
    safe = [s.lower() for s in safe]
    parts = [p.strip().lower() for p in cmd.split("|")]
    return all(any(p == s or p.startswith(s + " ") for s in safe) for p in parts)


def run(t, cmd: str, timeout=None):
    """Run a command on a target. Returns (exit_code, output)."""
    timeout = timeout or config.get("limits.command_timeout") or 60
    kind = t.get("type", "local")
    try:
        if kind == "local":
            argv = ["sh", "-c", cmd]
            if t.get("host"):
                argv = ["nsenter", "-t", "1", "-m", "-u", "-i", "-n", "-p", "--"] + argv
            return _proc(argv, timeout)
        if kind == "k8s":
            env = dict(os.environ, KUBECONFIG=t["kubeconfig"]) if t.get("kubeconfig") else None
            return _proc(["sh", "-c", cmd], timeout, env)
        if kind == "ssh":
            argv = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
                    "-o", "StrictHostKeyChecking=accept-new",
                    "-o", f"UserKnownHostsFile={config.STATE_DIR}/known_hosts"]
            if t.get("port"):
                argv += ["-p", str(t["port"])]
            if t.get("key"):
                argv += ["-i", _private_key(t)]
            return _proc(argv + [t["host"], cmd], timeout)
        if kind == "ssm":
            return _ssm(t, cmd, timeout)
        return 1, f"unknown target type '{kind}'"
    except Exception as e:
        return 1, f"{e.__class__.__name__}: {e}"


def _trim(out: str, limit=6000) -> str:
    out = out.strip()
    return out if len(out) <= limit else "...(truncated)...\n" + out[-limit:]


def _proc(argv, timeout, env=None):
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=env)
        return p.returncode, _trim(p.stdout + p.stderr)
    except subprocess.TimeoutExpired:
        return 124, f"timed out after {timeout}s"
    except FileNotFoundError as e:
        return 127, f"'{e.filename}' is not installed in this image"


def _private_key(t) -> str:
    """ssh refuses keys readable by others (common with Docker mounts), so use a 0600 copy."""
    dst = f"/tmp/ops-agent-keys/{t['name']}"
    if not os.path.exists(dst):
        os.makedirs(os.path.dirname(dst), mode=0o700, exist_ok=True)
        shutil.copyfile(t["key"], dst)
        os.chmod(dst, 0o600)
    return dst


def _ssm(t, cmd, timeout):
    try:
        import boto3
    except ImportError:
        return 127, "SSM needs boto3: use the 'full' image (TARGET=full ./deploy.sh up)"
    ssm = boto3.client("ssm", region_name=t.get("region"))
    instance = t["instance_id"]
    doc = "AWS-RunPowerShellScript" if t.get("platform") == "windows" else "AWS-RunShellScript"
    command_id = ssm.send_command(
        InstanceIds=[instance], DocumentName=doc,
        Parameters={"commands": [cmd], "executionTimeout": [str(timeout)]},
    )["Command"]["CommandId"]
    deadline = time.time() + timeout + 30
    while time.time() < deadline:
        time.sleep(2)
        try:
            r = ssm.get_command_invocation(CommandId=command_id, InstanceId=instance)
        except ssm.exceptions.InvocationDoesNotExist:
            continue
        if r["Status"] not in ("Pending", "InProgress", "Delayed"):
            out = r.get("StandardOutputContent", "") + r.get("StandardErrorContent", "")
            return r.get("ResponseCode", 1), _trim(out or r["Status"])
    return 124, f"SSM command {command_id} did not finish in time"
