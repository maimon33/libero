# Libero hub

A central place to run and watch your agents. The short version is in the [README](../README.md). The
chat-driven [ops-agent](ops-agent.md) in `app/` is separate, and the two aren't connected yet.

- `hub/`: the control plane. A Cloudflare Worker and one Durable Object, with nothing to keep running.
- `agent/`: `liberod`, a small Go daemon for each machine. It dials out and opens no ports.
- `deploy/`: the systemd service and install script.

**Works now:** enrolling with fingerprint approval, several jobs per agent (system monitor, website monitor, log
watcher, Docker watcher, Kubernetes watcher), read-only checks, 30 days of memory, disk and load history, issues, alerts by Slack, Telegram, email or webhook, a page for each agent, AI explanations with a daily credit for each agent, sealed secrets, and token, spend and latency counts.
**Not built yet:** actions that change something, schedules, chat. Agents watch and report. They change nothing.

## Try it locally

Needs Node 22+ and Go 1.26+.

```bash
cd hub && npm ci
cp .dev.vars.example .dev.vars
npm run dev                   # page at http://localhost:8787, login skipped
```

Create a code on the page, then in another terminal:

```bash
cd agent && go build -o liberod .
./liberod enroll --hub http://localhost:8787 --state /tmp/libero
./liberod run --state /tmp/libero
```

Approve it on the page, then open it to give it jobs. To try the AI model locally, add
`ANTHROPIC_API_KEY=...` to `hub/.dev.vars`, which git ignores. To add notification channels, it also needs the `VAULT_KEY`
line from `.dev.vars.example`.

Tests: `cd agent && go test ./...`, and `cd hub && npm run check && npm test`, which runs the real hub and
the real agent together with a fake model provider.

## Deploy the hub

### From your computer

`setup-hub.sh` asks for a Cloudflare token, a hostname and your email. It then adds the two Access login rules,
deploys the Worker and checks it from outside. In a clone, run `cd hub && npm ci && node setup.mjs`. Running it
again updates the hub and keeps the login rules you have. Delete the token afterwards.

The two rules, if you prefer to add them yourself in Cloudflare Zero Trust:

- your hostname: allow only your email. Turn on MFA too.
- your hostname with the path `agent`: a **Bypass** policy for everyone. This only matters if agents use your hostname
  instead of the address below. They can't use a login page, and the hub checks each agent's own key instead.

### From your own fork

Runs everything on GitHub, so you need nothing on your computer.

1. [Fork the repo](https://github.com/maimon33/libero/fork). In your fork, open **Actions** and turn workflows on.
2. In Cloudflare, add your domain, and open [Zero Trust](https://one.dash.cloudflare.com) once to pick a team name and
   the Free plan. Then [create a token](https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=%5B%7B%22key%22%3A%22workers_scripts%22%2C%22type%22%3A%22edit%22%7D%2C%7B%22key%22%3A%22workers_routes%22%2C%22type%22%3A%22edit%22%7D%2C%7B%22key%22%3A%22zone%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22access%22%2C%22type%22%3A%22edit%22%7D%2C%7B%22key%22%3A%22access_acct%22%2C%22type%22%3A%22edit%22%7D%5D&accountId=*&zoneId=all&name=Libero%20setup).
   The link fills in the permissions.
3. In your fork, open **Settings**, **Environments**, and create `production`. Under "Deployment branches and tags",
   allow only `main`. Add the secrets `CLOUDFLARE_API_TOKEN` and `ADMIN_EMAIL`, the one email that may open the page.
   Add `ANTHROPIC_API_KEY` too if you want AI explanations.
4. Open **Actions**, **Test and deploy**, **Run workflow**. Enter the hub's address, such as `libero.example.com`.

To also deploy on every push to `main`, for example after you sync your fork, add the variable `HUB_HOST`.

### Two addresses

People open the page at your hostname, behind the Cloudflare Access login. Agents connect to
`https://libero-hub.<account>.workers.dev`, which the install commands use. The reason is bot protection: on the Free
plan, Bot Fight Mode gives every program on your domain a browser puzzle, and no rule or token can skip it.

Only three requests work at the agents' address, and the hub checks each of them itself. Everything else is "not found",
the page included.

| Request | What it needs |
|---|---|
| `POST /agent/enroll` | a code from the page: works once, for 15 minutes, or for a set number of machines, for an hour. Each agent then waits for your approval. |
| `GET /agent/connect` | an approved agent that signs a fresh challenge with its own key |
| `POST /agent/model` | an approved agent's signature over that one request, and credit left |

This address is public, and has no bot protection. Knowing it gives nobody access. Someone could flood it, though, and use
up the day's requests on the Free plan. The hub then stops until midnight UTC. Agents keep watching and report afterwards.

### The workflow

`.github/workflows/deploy.yml` tests every push to `main`, deploys the hub, and checks that it answers and is locked.
Without settings it only runs the tests. The **Run workflow** form has three inputs:

| Input | What it does |
|---|---|
| Deploy the hub | On by default. Turn it off to only test or release. |
| Address of the hub | Overrides `HUB_HOST` for this run. |
| Release | Publishes the agents as this version, such as `v0.1.0`: Linux builds, and the Kubernetes image on GHCR. Pushing a tag does the same. |

Inputs can be seen in the log, so secrets are never inputs. These go in the `production` environment:

| Kind | Name | Needed | Value |
|---|---|---|---|
| Secret | `CLOUDFLARE_API_TOKEN` | yes | see below |
| Secret | `ADMIN_EMAIL` | for the first setup | the email that may open the page |
| Secret | `ANTHROPIC_API_KEY` | no | for AI explanations. A key you set earlier stays in place without it. |
| Variable | `HUB_HOST` | for pushes | such as `libero.example.com` |
| Variable | `CLOUDFLARE_ACCOUNT_ID`, `ACCESS_ISSUER`, `ACCESS_AUD` | no | printed by the first setup |

The first setup adds the login rules, so its token can also change who gets in. For regular use, add the three
printed variables, then replace the token with one from the **Edit Cloudflare Workers** template, limited to your
account and domain. The workflow then only deploys, and `ADMIN_EMAIL` can go.

Pull requests, including those from forks, only run the tests. They get no secrets and can't deploy. Keep secrets in
the environment, limited to `main`, and not in the repository's own secrets, because any branch can use those. GitHub
may have created the `production` environment already, without that limit.

The workflow never touches your servers, so GitHub holds no way into them. You update agents yourself.

## Add an agent

Run the installer from the [README](../README.md), and compare the fingerprint before you approve it. An agent that
isn't approved within 24 hours is removed. To update an agent, run the line shown on its page. It appears there when a
new version is out.

An agent can have several jobs, so one per machine is enough. The **website monitor** opens each address every 2
minutes. It reports a site that fails twice in a row or answers with an error, and a certificate that is about to end.
It never reads the page. It only opens public addresses, unless the machine's policy lists the host in `private_sites`.

The code can also be left out of the line. The installer then asks for it.

To remove an agent, delete it on its page, which cuts it off at once. Then clean up the machine, which is also needed
before you can add that machine again. On Linux:

```sh
sudo systemctl disable --now liberod
sudo rm -rf /usr/local/bin/liberod /etc/systemd/system/liberod.service /etc/libero /var/lib/libero
```

### Stored data

Under **Manage**, an agent's page shows what the agent itself uses on the machine, and what the hub keeps for it. There you can delete its
history, check answers, alerts and AI call records. Open issues stay, and today's AI calls too, because they count
towards the daily credit. **Settings** shows the size of the whole database, and what deleted agents left behind.

Nothing grows without end. On each agent's page you choose how much to keep: at most 5 to 500 MB, and for 1 to 90 days.
The start values are 20 MB and 90 days. The charts go back 30 days at most. Every 6 hours, the hub deletes what is too
old, and then the oldest data of agents above their size, alerts and past
issues first. On the machine, the agent keeps only its settings and at most 20 open issues, so nothing builds up there.

### Windows

The agent runs from Task Scheduler as Local Service, an account with few rights. The program and `policy.json` are in
`C:\Program Files\Libero`, and its key is in `C:\ProgramData\Libero`. It has only the system and website monitors for now. Windows
gives no load average, so it watches memory and disk. To remove it, run
`Unregister-ScheduledTask liberod`, delete both folders, and delete the agent on the page.

### AWS

A Lambda function watches a whole AWS account: live security and compute events, security settings, costs and unused
resources. See [docs/aws.md](aws.md).

### Kubernetes

One agent watches the whole cluster, or the namespaces you choose, for pods that crash, run out of memory, can't
pull an image, can't start or can't be scheduled, and for nodes in trouble. Copies of the same workload make one issue.

- It may only list pods and nodes. It can't read logs or your secrets, and it can't change anything.
- Its identity is in the Secret `libero/liberod-identity`, so it survives a new pod. Anyone who can read that Secret
  can act as the agent, so limit who can read Secrets in the `libero` namespace.
- To update, run the installer again and leave the code empty. That also resets the policy in the ConfigMap
  `liberod-policy`. To remove it, run `kubectl delete namespace libero`
  and `kubectl delete clusterrole,clusterrolebinding liberod`, then delete the agent on the page.

## Notifications

The hub raises an alert when there is a new issue, an issue is over, an agent goes silent for 3 minutes or comes back,
a new agent waits for approval, an agent has used up its AI credit, a machine restarted, or an agent is out of date. Alerts are always on the **Alerts** page, where
you can filter them by agent and type. Under **Settings** you can also send them somewhere. Each channel can be limited
to some agents and some types.

| Channel | You need |
|---|---|
| Slack app | your own Slack app: [step by step](slack.md). You can answer alerts and ask the AI in their threads |
| Slack webhook | an app with an incoming webhook |
| Telegram | your own bot: [step by step](telegram.md). You can answer alerts and ask the AI there |
| Email | Cloudflare Email Service: add the sender's domain and verify the receiving address. That is free. |
| Webhook | an https address |

**Steps.** With more than one channel, choose when each one hears. Those **At once** get every alert that you picked for
them. A later step, such as **After 15 minutes**, hears about a new issue or a silent agent only if nobody reacted by
then: no answer in Slack or Telegram, no question or check on its page, not dismissed and not closed. If a step can't be
reached at all, the next one hears right away. When the problem is over, everyone who heard about it is told.

**When someone reacts**, the other Slack apps and Telegram bots that got the alert are told under it, once: "Being handled in
Slack." What was said stays on the report's page and in the chat where it was asked. When someone closes the report,
the others hear that too, with the reason. Channels that can't have a conversation only hear how it ended, if they
also get "Issue over".

- With an AI model, a new issue waits up to 45 seconds so that the explanation can go with it. If the issue is over by
  then, nothing is sent.
- You can mute one agent for up to a week, for example during maintenance. Its alerts stay on the page. What is still
  wrong when the time is up is sent then. Restarts in that time are not sent.
- A failed message is tried 6 times over about an hour. The page shows the last error.
- At most 30 alerts an hour are sent for one agent. More are only kept on the page.
- The hub has to use a channel's address or token, so unlike agent secrets it can read them. It keeps them encrypted and
  never shows them again.

A webhook gets JSON with `kind`, `agent`, `title`, `detail`, `explanation`, `at` and `url`. The `kind` is one of those above, `closed` when someone closed the report, or `test`. To check that it came from
your hub, compute HMAC-SHA256 over `<X-Libero-Time>.<body>` with the secret you got when you added it, and compare
that with `X-Libero-Signature`. Refuse old times.

### What the machine allows

`/etc/libero/policy.json` belongs to root on each machine. The hub can only ask for what it lists:

```json
{
  "jobs": ["system", "websites", "logs", "docker"],
  "checks": ["disk", "processes", "ports", "network", "service", "logs"],
  "log_files": ["/var/log/nginx/*.log"],
  "log_units": ["nginx"],
  "private_sites": ["intranet.example.com"],
  "docker": "http://127.0.0.1:2375",
  "model": true
}
```

An update never changes this file by itself, so new checks and jobs stay off until someone with `sudo` allows them.

**Several at once.** Tick what you want when you add an agent, on its update card, or under **Jobs**, **Allow several at
once**. The hub builds one command that installs or updates the agent and allows all of it:

```sh
curl -fsSL https://raw.githubusercontent.com/maimon33/libero/main/install.sh | sudo sh -s -- \
  --allow 'checks disk processes ports' --allow docker --allow 'logs --unit nginx'
```

Each `--allow` holds what you would give `allow.sh`. If one can't be allowed, such as `docker` where Docker isn't running,
the others still are, and the command ends by naming it.

The same command can go through AWS Systems Manager (SSM) to one instance, to several, or to a tag such as `tag:Role=web`.
It needs the AWS CLI, signed in, and prints how each machine did.

The command only allows jobs. For a new agent, the jobs that you ticked start when you approve it. For one that you
already have, choose **Turn on the new jobs here**, once for each agent.

**One job.** The easiest way to allow a job is the **?** next to it on the agent's page. It shows
one line for that job, to run on the machine or to send through AWS Systems Manager (SSM):

```sh
curl -fsSL https://raw.githubusercontent.com/maimon33/libero/main/allow.sh | sudo sh -s -- logs --unit nginx --file '/var/log/nginx/*.log'
curl -fsSL https://raw.githubusercontent.com/maimon33/libero/main/allow.sh | sudo sh -s -- docker
curl -fsSL https://raw.githubusercontent.com/maimon33/libero/main/allow.sh | sudo sh -s -- checks disk processes ports
```

It adds to the file, gives the agent only the rights that the job needs, and restarts it. It needs an agent from
`v0.3.0` on. It never takes anything away: for that, edit the file and run `sudo systemctl restart liberod`.

What it does besides the file:

- **Logs:** adds the agent to the groups `adm` and `systemd-journal`, in a drop-in file of its service.
- **Docker:** access to Docker's socket is as good as root. So a second small service,
  `liberod-docker`, has that access and answers only two questions: which containers are there, and why did this one
  stop? For the second it passes on four fields: the out-of-memory flag, when it stopped, the restart policy and the
  number of restarts. A container's environment, which often holds secrets, never reaches the agent.

A stopped container is only reported if it stopped with an error in the last 24 hours, or while the agent was watching.
One that Docker would have started again, but that someone stopped, isn't reported. To hear about a container however
long ago it stopped, name it in the job's options.

A match in a log is reported with the 10 lines before it, so list only logs whose lines may go to your hub and, if the AI
is on, to the model. Passwords, tokens and keys are taken out on the machine first. That can't catch everything.

### Checks

You can ask a connected agent for a check on its page: disk use, top processes, open ports, network, and for each service in
`log_units` its status and last 100 log lines. All are off until you list them under `checks`.

They are not commands. The hub can only send a name from the list that the machine offers, and the agent compares it
with its own policy again. There is no free text, shell or root. The process list shows names without arguments,
because those often hold passwords. The last 10 answers of each agent are kept in the hub, together with who asked.

## Where an agent runs

Each agent's **Network** tab shows where it runs and what is around it. The AI gets the same, and `where` shows it in Slack
or Telegram. It needs an agent from `v0.6.0` on.

| What | When | From |
|---|---|---|
| Cloud, zone, type of instance, its ID and network (AWS, Google Cloud, Azure), or the kind of machine or container | always | the firmware's name, then the cloud's metadata service. It asks for these values only, never for credentials |
| Own addresses, gateway and DNS servers | always | the system |
| Public address | always | the hub sees it when the agent connects |
| Agents in the same network | always | the hub compares public addresses and cloud networks |
| Neighbors, and open connections with private addresses | once the machine allows the check `network` | the system's own lists. Nothing is scanned |

To allow the last one: `… allow.sh | sudo sh -s -- checks network`. If a neighbor is one of your agents, its name is shown.
The hub goes by the network card, or by the address if both are in the same network, because the same private address
exists in many places. Public addresses that connect to a machine are never reported.

In Kubernetes, the agent names its node. With `network` among the checks in the ConfigMap `liberod-policy`, its neighbors are
the cluster's nodes. Windows shows only its addresses for now. The agent looks every 10
minutes, and sends it only when something changed.

## What the hub uses of Cloudflare

**Settings**, **Cloudflare use** counts requests and database rows against the free plan's limits for a day, with a forecast
and the last 30 days. The overview warns from 80% on.

It is the hub's own count. The limits are for your whole Cloudflare account, so other Workers there use them too. Only
Cloudflare's dashboard shows the exact total. Messages from connected agents count as one request for 20, which is how
Cloudflare bills them. Its pages don't say whether the free limit counts them the same way, so their real number is on that
page as well.

## Reports, threads and memory

Click any report or alert to open its page. It shows the facts it rests on, the lines around it, how the machine was at
that time, what happened in the 24 hours before, and how often the same was reported before.

- **Ask the AI** there. It answers from that page and your notes, with the agent's model and daily credit. It can't run
  or change anything. It can offer one of the read-only checks that the machine allows, and you decide whether to run it.
- **Copy for AI** copies the whole case as text for the AI you use elsewhere.
- **How did it end?** Fixed, expected or a false alarm. The AI sees that the next time the same is reported.
- **Notes** are what you know about a machine, such as "`shop-old-*` are backups". A note can also stop the messages for
  some reports. Those stay on the agent's page. A pattern has to name a kind of report and more, such as
  `docker:shop-old-*`, so one note can't silence a whole machine.

The memory is in the hub and not on the machine. The AI may offer a note, but only a person saves one: otherwise a line that
someone plants in a log could teach it to look away. A thread is deleted together with its issue, 90 days after that is over
unless you keep less. Notes stay until you delete them or their agent.

## Security

- **Enrolling:** a code works once, for 15 minutes. A code for several machines (up to 25) works that many times, for an
  hour, and each machine still needs its own approval. The hub stores only the code's hash. The machine makes its own keys, which stay in `/var/lib/libero/agent.json`.
- **Approval:** the fingerprint covers both of the machine's public keys. Until an admin approves it, the hub
  refuses the connection. This stops someone who steals a code.
- **No token to steal:** the agent never sends a password or token. It signs a random challenge to connect, and
  signs each model call together with its text, time and a one-time number. A captured request can't be reused.
- **Model key:** stays in the hub as a Worker secret. The hub picks the model, sets aside the highest possible
  cost before each call, and refuses once the day's credit (UTC) is used up.
- **Secrets:** the browser encrypts each one to a single agent (X25519, HKDF-SHA256, AES-256-GCM). The hub stores
  only that. A hub that someone has taken over could still change the page itself, so check fingerprints.
  Agents hold opened secrets in memory only. No job uses one yet.
- **Channel tokens:** encrypted in the database (AES-256-GCM) with `VAULT_KEY`, a Worker secret that the setup makes once. A
  copy of the database alone opens nothing. If you replace that key, add the channels again. Tokens from before there was a
  key are encrypted by themselves within minutes, but Cloudflare can restore a database to any point in the last 30
  days, so replace a token if that matters to you.
- **Slack and Telegram:** a request must have Slack's signature or the secret that Telegram was given, and only the people
  you list can do anything. See [Slack](slack.md#security) and [Telegram](telegram.md#security).
- **Logs:** common secrets are removed before a line leaves the machine. That can't catch everything, so allow only
  logs you would share. The model gets no tools, so hostile log text can at worst cause a wrong explanation.
- **Websites:** the agent checks the address it really connects to, also after a redirect, so the hub can't use it to
  look around your private network or a cloud's metadata service.
- **Deleting:** closes the connection at once, deletes the agent's secrets, history and check answers, and refuses its key from then on.

## Messages

JSON over one WebSocket, at `/agent/connect` on the agents' address, with the header `X-Libero-Agent: <id>`.

| From | Message |
|---|---|
| Hub | `{"v":1,"type":"challenge","nonce":"…"}` |
| Agent | `{"v":1,"type":"auth","signature":"…"}` |
| Hub | `{"v":1,"type":"ready"}` |
| Hub | `{"v":1,"type":"config","version":3,"jobs":[{"job":"logs","options":{…}}],"model":"…","secrets":[…]}` on connecting and on each change |
| Agent | `{"v":1,"type":"status","job":"logs, system","checks":["disk"],"config_version":3,"load1":0.4,…}` every 60 seconds, with `"place":{…}` when where it runs changed |
| Agent | `{"v":1,"type":"issues","issues":[…]}`, all open issues, when they change |
| Hub | `{"v":1,"type":"check","id":7,"check":"disk"}` when you ask for one |
| Agent | `{"v":1,"type":"check_result","id":7,"ok":true,"output":"…"}` |

A config also repeats the first job as `job` and `options`, for agents older than `v0.2.0`.

The AWS agent has no WebSocket. It signs `POST /agent/report`, and `POST /agent/lookups` with
`{"v":1,"results":[{"id":"…","ok":true,"output":"…"}]}`. The hub answers that with what the AI wants to see next:
`{"v":1,"lookups":[{"id":"…","name":"costs","input":"…"}],"run":false}`, with an empty list when it is done. `run` means that someone wants all jobs to run now.

Model calls are `POST /agent/model` with `{"system":"…","prompt":"…"}` and the `X-Libero-*` signature headers.
Before the WebSocket opens, `423` means waiting for approval and `410` means revoked.

Close codes: `4000` replaced by a newer connection, `4001` login failed, `4002` bad message, `4003` revoked.
