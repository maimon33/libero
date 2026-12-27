# Libero

Small agents that watch your servers and clusters, and one page to manage them all. The page runs on
Cloudflare's free plan, and the agents open no ports.

**1. Set up the hub** on your Cloudflare account. You need a domain there and Node 22 or later.

```bash
curl -fsSL https://raw.githubusercontent.com/maimon33/libero/main/setup-hub.sh | bash
```

Or [fork this repo](https://github.com/maimon33/libero/fork) and let GitHub run it on your own Cloudflare account,
with nothing to install: [how](docs/hub.md#from-your-own-fork).

**2. Add an agent.** On the page, choose **+** next to **Agents**, say where it runs, and on Linux tick what it may do. Then choose
**Create the command** and copy the line, because it holds your code and the address that agents use on your account. It
looks like this:

```bash
# Linux
curl -fsSL https://raw.githubusercontent.com/maimon33/libero/main/install.sh | sudo sh -s -- https://libero-hub.YOUR-ACCOUNT.workers.dev CODE

# Kubernetes
curl -fsSL https://raw.githubusercontent.com/maimon33/libero/main/install-k8s.sh | sh -s -- https://libero-hub.YOUR-ACCOUNT.workers.dev CODE

# AWS account (a Lambda function), in AWS CloudShell or with the AWS CLI. It asks for the region
curl -fsSL https://raw.githubusercontent.com/maimon33/libero/main/install-aws.sh | sh -s -- https://libero-hub.YOUR-ACCOUNT.workers.dev CODE
```

```powershell
# Windows, in PowerShell as administrator
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/maimon33/libero/main/install.ps1))) https://libero-hub.YOUR-ACCOUNT.workers.dev CODE
```

**3. Approve it** on the page if the fingerprints match, and give it one or more jobs: system monitor, website
monitor, log watcher, Docker watcher or Kubernetes watcher. Windows has only the first two for now. An AWS
agent watches live security and compute events, security settings, costs and unused resources. The **?** next to a job
shows what it needs, and one line that allows it.

These agents only watch and report. They change nothing. You see alerts and history on the page, and can also get
alerts by email, webhook, [Slack](docs/slack.md) or [Telegram](docs/telegram.md). In the last two you can answer them. Each report has its own page
with the facts behind it, where you can ask the AI about it. If a machine allows it, you can ask it for read-only checks, such as its
top processes.

**More:** [hub and agents](docs/hub.md) (security, policy files, GitHub deployment, development) ·
[AWS agent](docs/aws.md) · [Slack](docs/slack.md) · [Telegram](docs/telegram.md) ·
[ops-agent](docs/ops-agent.md), a separate Telegram and Slack agent in this repo that runs commands you approve
