# Libero hub

A central place to run and watch your agents. It is separate from the chat-driven ops-agent in `app/`, which
[README.md](README.md) covers. The two aren't connected yet.

- `hub/`: the control plane. A Cloudflare Worker and one Durable Object, with nothing to keep running.
- `agent/`: `liberod`, a small Go daemon for each machine. It dials out and opens no ports.
- `deploy/`: the systemd service and install script.

**Works now:** enrolling with fingerprint approval, jobs (system monitor, log watcher, Docker watcher), issues,
AI explanations with a daily credit for each agent, sealed secrets, and token, spend and latency counts.
**Not built yet:** running commands, schedules, chat. Agents watch and report. They change nothing.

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

Approve it on the page, then use **Manage** to give it a job. To try the AI model locally, add
`ANTHROPIC_API_KEY=...` to `hub/.dev.vars`, which git ignores.

Tests: `cd agent && go test ./...`, and `cd hub && npm run check && npm test`, which runs the real hub and
the real agent together with a fake model provider.

## Deploy

`.github/workflows/deploy.yml` does it: each push to `main` runs every test, deploys the hub and checks that it
answers and is locked. Pull requests only run the tests. A tag such as `v0.1.0` also publishes the agent as a
GitHub release.

Set it up once:

1. In Cloudflare Zero Trust, add two self-hosted Access applications:
   - your hostname, with a policy that allows only your email. Require a passkey or other MFA.
   - your hostname with the path `agent`, with a **Bypass** policy for everyone. Agents can't use a
     login page. They prove who they are with their own keys.
2. In Cloudflare, create an API token from the **Edit Cloudflare Workers** template, limited to your account and
   your domain.
3. In GitHub, open Settings, then Environments, and create `production`. Allow only the `main` branch, then add:

   | Kind | Name | Value |
   |---|---|---|
   | Secret | `CLOUDFLARE_API_TOKEN` | the token from step 2 |
   | Secret | `ANTHROPIC_API_KEY` | optional, for AI explanations. Set a spend limit on it at the provider too. |
   | Variable | `CLOUDFLARE_ACCOUNT_ID` | from the Cloudflare dashboard |
   | Variable | `HUB_HOST` | such as `libero.example.com`. The domain must be on Cloudflare. |
   | Variable | `ACCESS_ISSUER` | `https://<your-team>.cloudflareaccess.com` |
   | Variable | `ACCESS_AUD` | the audience tag of the first Access application |

4. Merge or push to `main`.

The workflow never touches your servers, so GitHub holds no way into them. You update agents yourself.

## Add a machine

Build it with `./deploy/build.sh`, or download `libero-agent-linux-amd64.tar.gz` from a release into `dist/` and
unpack it there. To check a download, run `sha256sum --check --ignore-missing SHA256SUMS`.

```bash
scp -r dist/linux-amd64 server:libero && ssh -t server sudo sh libero/install.sh
```

Create a code on the page and run the command it shows on the machine. It prints a fingerprint. Run
`sudo systemctl start liberod`, check that the page shows the same fingerprint, and approve it. An agent
that isn't approved within 24 hours is removed.

### What the machine allows

`/etc/libero/policy.json` belongs to root on each machine. The hub can only ask for what it lists:

```json
{
  "jobs": ["system", "logs", "docker"],
  "log_files": ["/var/log/nginx/*.log"],
  "log_units": ["nginx"],
  "docker": "http://127.0.0.1:2375",
  "model": true
}
```

Run `sudo systemctl restart liberod` after a change. The agent runs as its own user, so give it read access too:

- **Logs:** `sudo systemctl edit liberod`, then add `[Service]` and `SupplementaryGroups=adm systemd-journal`.
- **Docker:** access to Docker's socket is as good as root. Put a read-only proxy in front of it, such as
  `tecnativa/docker-socket-proxy` with only `CONTAINERS=1`, published on `127.0.0.1:2375`.

## Security

- **Enrolling:** a code works once, for 15 minutes, and the hub stores only its hash. The machine makes its
  own keys, which stay in `/var/lib/libero/agent.json`.
- **Approval:** the fingerprint covers both of the machine's public keys. Until an admin approves it, the hub
  refuses the connection. This stops someone who steals a code.
- **No token to steal:** the agent never sends a password or token. It signs a random challenge to connect, and
  signs each model call together with its text, time and a one-time number. A captured request can't be reused.
- **Model key:** stays in the hub as a Worker secret. The hub picks the model, sets aside the highest possible
  cost before each call, and refuses once the day's credit (UTC) is used up.
- **Secrets:** the browser encrypts each one to a single agent (X25519, HKDF-SHA256, AES-256-GCM). The hub stores
  only that. A hub that someone has taken over could still change the page itself, so check fingerprints.
  Agents hold opened secrets in memory only. No job uses one yet.
- **Logs:** common secrets are removed before a line leaves the machine. That can't catch everything, so allow only
  logs you would share. The model gets no tools, so hostile log text can at worst cause a wrong explanation.
- **Revoking:** closes the connection at once, deletes the agent's secrets and refuses its key from then on.

## Messages

JSON over one WebSocket, at `/agent/connect` with the header `X-Libero-Agent: <id>`.

| From | Message |
|---|---|
| Hub | `{"v":1,"type":"challenge","nonce":"…"}` |
| Agent | `{"v":1,"type":"auth","signature":"…"}` |
| Hub | `{"v":1,"type":"ready"}` |
| Hub | `{"v":1,"type":"config","version":3,"job":"logs","options":{…},"model":"…","secrets":[…]}` on connecting and on each change |
| Agent | `{"v":1,"type":"status","job":"logs","config_version":3,"load1":0.4,…}` every 60 seconds |
| Agent | `{"v":1,"type":"issues","issues":[…]}`, all open issues, when they change |

Model calls are `POST /agent/model` with `{"system":"…","prompt":"…"}` and the `X-Libero-*` signature headers.
Before the WebSocket opens, `423` means waiting for approval and `410` means revoked.

Close codes: `4000` replaced by a newer connection, `4001` login failed, `4002` bad message, `4003` revoked.
