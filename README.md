# libero (ops-agent)

A small chat agent that watches and operates your servers and clusters. You talk to it on **Telegram or Slack**. It works by running commands on its **targets**: the machine it runs on, other servers over SSH, AWS instances over SSM, or a Kubernetes cluster. It also messages you when a health check fails.

```
you:    why is the site slow?
agent:  Load is 7.8. php-fpm has 48 busy workers; /search takes 9s in the slow log...
you:    restart php-fpm
agent:  ⚠️ Approve on this-server?  Restart php-fpm to clear stuck workers
        $ systemctl restart php8.2-fpm        Reply yes or no
you:    yes
agent:  Done. Load is 1.2 and /search answers in 300ms.

agent:  🚨 unhealthy pods: web/api-7d9f  0/1  CrashLoopBackOff
        Likely cause: OOMKilled, memory limit 256Mi vs ~400Mi used at startup...
```

**Safety:** read-only commands (`df`, `ps`, `journalctl`, `systemctl status`, `kubectl get/logs/top`, `Get-Service`...) run right away. **Anything else waits for an allowed user to answer "yes" in chat.** Alert investigations are read-only.

**Also in this repo:** the [Libero hub](HUB.md), a central page for managing agents, and `liberod`, a small monitoring agent. They live in `hub/`, `agent/` and `deploy/`, and aren't connected to ops-agent yet.

## Layout

```
app/            the agent (agent.py, brain.py, targets.py, chat.py, config.py)
config.yaml     settings for Docker / server use
config.k8s.yaml settings for running inside a cluster
.env            secrets: ANTHROPIC_API_KEY + chat tokens (+ AWS keys for SSM)
deploy.sh       up | down | logs | remote | push | k8s
Dockerfile      images: core (~110 MB), k8s (+kubectl), full (+kubectl +AWS SSM)
k8s/            ServiceAccount, RBAC, Deployment
```

## Quick start (Docker, Linux or Mac)

1. Create the bot ([Telegram](#telegram) or [Slack](#slack)) and fill in `.env`:
   ```bash
   cp .env.example .env
   ```
2. Edit `config.yaml`: choose `chat:`, `targets:` and `checks:`.
3. Start it:
   ```bash
   ./deploy.sh up
   ```
4. Message the bot. It replies `Your id is ...`. Put that id in `allowed_users` and `alert_chat`, then run `./deploy.sh restart`.

On **Linux**, `deploy.sh` adds `docker-compose.host.yml`, so a `type: local, host: true` target runs commands on the host itself. On **Mac**, Docker runs inside a VM, so manage things through `ssh`, `ssm` or `k8s` targets instead (`HOST_ACCESS=0` also turns host access off on Linux).

## Targets

| type | runs on | needs |
|---|---|---|
| `local` | the agent's container. Add `host: true` for the host machine (Linux) | `core` image |
| `ssh` | another server: `host: user@ip`, `key: /app/keys/id_ed25519` | key in `./keys` |
| `ssm` | AWS instance: `instance_id`, `region`, `platform: linux\|windows` | `full` image + AWS credentials or an IAM role |
| `k8s` | a cluster through kubectl. In-cluster it uses its ServiceAccount; otherwise `kubeconfig:` | `k8s` or `full` image |

The first target is the default. Checks can pick one with `target:`. You can add `safe_commands:` to a target to change what runs without asking.

## Deploy

```bash
./deploy.sh up                              # this machine
TARGET=full ./deploy.sh up                  # with kubectl + SSM support
./deploy.sh remote ubuntu@10.0.0.5          # copy to a server over SSH and start it there
./deploy.sh logs | status | down

# Kubernetes: the agent runs inside the cluster
IMAGE=ghcr.io/you/ops-agent:0.2 TARGET=k8s ./deploy.sh push
IMAGE=ghcr.io/you/ops-agent:0.2 ./deploy.sh k8s          # uses config.k8s.yaml + .env
./deploy.sh k8s-delete
```

In the cluster it gets read access to workloads, logs, events and metrics (`kubectl top` needs metrics-server). **Secrets are not readable.** It may also `exec`, delete pods, `rollout restart` and `scale`, but only after a "yes" in chat. Edit `k8s/ops-agent.yaml` to narrow this down, for example to a Role in a few namespaces. Changes made from chat are lost when the pod is replaced; for permanent changes, edit `config.k8s.yaml` and redeploy.

## Models and limits

```yaml
models:                       # priority order
  - name: claude-sonnet-5-5
    daily_tokens: 1500000     # optional budget for this model
  - name: claude-haiku-5-5    # used when the first is over budget, overloaded or rate-limited
limits:
  daily_tokens: 2000000       # all models together
  user_daily_requests: 200
  max_steps: 15               # commands per request
```

When a model fails (overloaded, rate-limited, unavailable), the agent skips it for 2 minutes and uses the next one. When every budget is used up, it says so instead of calling the API. Counters reset at midnight and are stored in `state/usage.json`.

## Chat commands

In Slack, use `!` instead of `/` (Slack reserves `/` for its own commands).

| command | what it does |
|---|---|
| `/status` | uptime, current model, tokens used today per model, failing checks |
| `/info` | version, targets, model priority, limits, what was changed from chat |
| `/models` | list models. Admins: `use A,B` · `add NAME [tokens]` · `remove NAME` · `limit NAME 500k\|none` · `on/off NAME` |
| `/limits` | list limits. Admins: `set KEY VALUE` · `reset KEY` |
| `/config` | `show [path]` · `overrides`. Admins: `set PATH VALUE` · `unset PATH` · `reload` |
| `/targets` | list targets · `test [name]` checks each one is reachable |
| `/checks` | check status · `run` runs them now |
| `/reset` | clear this conversation |

Chat changes are saved to `state/overrides.yaml` on top of `config.yaml`; `/config unset` removes them. Admins are listed in `admins:`; if it's empty, every allowed user is an admin. Admins can add `command:` checks from chat, and those run without approval, so keep the admin list short.

## Health checks

```yaml
checks:
  - { name: disk, disk: /, max_percent: 90 }          # on the default target, or add target: web2
  - { name: memory, memory: 90 }
  - { name: load, load: 4.0 }
  - { name: site, http: https://example.com/health }
  - { name: nginx, service: nginx }
  - { name: errors, command: "! journalctl -u myapp --since '-2min' | grep -q ERROR" }
```
A check alerts after `fail_after` failures in a row. The agent looks into the cause and sends a diagnosis, then posts again when the check recovers. Add `investigate: false` to a check to get only the alert.

## Chat setup

### Telegram
Message [@BotFather](https://t.me/BotFather), send `/newbot`, and put the token in `TELEGRAM_TOKEN`. In groups, @mention the bot or reply to its messages.

### Slack
Go to https://api.slack.com/apps → *Create New App* → *From a manifest*:
```yaml
display_information: { name: Ops Agent }
features:
  bot_user: { display_name: ops-agent, always_online: true }
  app_home: { messages_tab_enabled: true, messages_tab_read_only_enabled: false }
oauth_config:
  scopes: { bot: [chat:write, im:history, channels:history, groups:history] }
settings:
  event_subscriptions: { bot_events: [message.im, message.channels, message.groups] }
  socket_mode_enabled: true
```
Install it, then put the `xoxb-` token in `SLACK_BOT_TOKEN`. Under *Basic Information → App-Level Tokens*, create one with `connections:write` and put it (`xapp-`) in `SLACK_APP_TOKEN`. DM the bot, or invite it to a channel and @mention it there.
