# Libero in Slack

With your own Slack app, Libero posts its alerts in a channel and you answer in their threads: ask the AI, run a
read-only check, mute an agent, or say how it ended. It takes about ten minutes to set up.

You only want to read alerts? Then an incoming webhook is enough: press **Slack webhook** in the hub's **Settings**, and
skip this page.

## Before you start

- A hub that was deployed with `VAULT_KEY`, which encrypts the Slack tokens. `setup-hub.sh` and the GitHub workflow make
  one by themselves the next time they run. If the hub has none, it says so when you add the channel.
- A Slack workspace where you may install apps. In some, an admin has to approve it.
- For AI answers: a model and a daily credit, on each agent's page.

## 1. Create the app

In the hub, open **Settings**, press **Slack app**, and click **Create the app**. Slack opens with
everything filled in, your hub's address too. Pick your workspace and click **Create**.

To do it by hand, open [api.slack.com/apps](https://api.slack.com/apps?new_app=1), choose to create an app from a
manifest, and paste this. Replace the address with the one that agents use. The hub shows it when you add an agent.

```json
{
  "display_information": {
    "name": "Libero",
    "description": "Alerts from your Libero hub, and answers in their threads"
  },
  "features": {
    "bot_user": { "display_name": "Libero", "always_online": true }
  },
  "oauth_config": {
    "scopes": {
      "bot": ["app_mentions:read", "channels:history", "chat:write", "groups:history", "reactions:write"]
    }
  },
  "settings": {
    "event_subscriptions": {
      "request_url": "https://libero-hub.YOUR-ACCOUNT.workers.dev/agent/slack",
      "bot_events": ["app_mention", "message.channels", "message.groups"]
    },
    "org_deploy_enabled": false,
    "socket_mode_enabled": false,
    "token_rotation_enabled": false
  }
}
```

Use the `workers.dev` address and not your own hostname: Cloudflare's bot protection could stop Slack there.

## 2. Verify the address

In the app's settings, open **Event Subscriptions**. If the Request URL isn't marked as **Verified**, click **Retry** or
**Verify**. Slack then asks the hub to repeat a word. Save if Slack asks you to.

## 3. Install it and copy two secrets

| Copy | From | Looks like |
|---|---|---|
| Bot token | **Install App**, then **Install to Workspace**. It is also under **OAuth & Permissions**. | `xoxb-…` |
| Signing secret | **Basic Information**, **App Credentials**, **Show** | 32 letters and digits |

Paste them only into the hub's page. Whoever has the bot token can post as the bot and read the channels it is in.

## 4. Invite the bot and find two IDs

1. In your alerts channel, type `/invite @Libero`. A private channel works too. A channel of its own is best: the bot
   can read every channel that it is in.
2. **Channel ID:** click the channel's name. The ID is at the bottom of that window and starts with `C`.
3. **Member ID:** open your Slack profile, click the three dots, then **Copy member ID**. It starts with `U`.

## 5. Connect it to the hub

In **Settings**, fill in the four fields. For several people, put a comma between their member IDs. Choose when
it hears about alerts, and which ones, then click **Add and send a test**. The test message should be in the channel.

If you had a Slack webhook for the same channel, remove it, or each alert comes twice.

## Use it

Answer in the thread of an alert:

| Write | What happens |
|---|---|
| any question, such as `did it crash or did someone stop it?` | The AI answers from the report, the thread and your notes, within the agent's daily credit |
| `check disk` | Runs a read-only check that the machine allows, and posts the answer |
| `mute 2h`, `mute 30m`, `mute 1d`, `unmute` | Holds back that agent's messages |
| `fixed`, `expected, planned work`, `false alarm` | Closes the report, and tells the other channels that got the alert. The AI knows it next time |
| `note: web-old is a backup` | Remembers something lasting about the machine |
| `where` | Where it runs: cloud, addresses, and its [neighbors](hub.md#where-an-agent-runs) if the machine shares them |
| `wake` | Wakes an AWS agent now, and has it run all its jobs. The other agents are always awake while they are online |
| `who` | Which agents are online |
| `help` | Shows this list, with the checks that you can run |

### Call one agent

Write `@Libero who` in the channel. The bot lists every agent, and whether it is online, asleep or silent. Then call one in
that thread, with its name first: `@web-1 how are you?` You can also call it directly in the channel:
`@Libero @web-1 how are you?`

**One thread is one agent.** From the first call on, everything in that thread goes only to that agent, and each answer
starts with its name. If you call another agent there, or misspell a name, nobody gets the message and the bot says so.
If the agent is offline, the answer says that too, because it then rests on what the hub knew last.

A question without a name, such as `@Libero how is web-1 doing?`, works if it mentions one agent or if you have only one.

For an AWS account, the AI can look up costs, instances, metrics and more while it answers, such as
`@Libero prod-aws why did costs jump yesterday?` That is off until you allow it: [Questions](aws.md#questions).

The emoji tell you where things stand:

| | |
|---|---|
| 👀 | your message arrived, and the answer is on its way |
| 🔕 | nobody wrote here for 15 minutes, so the thread is closed. Write again to open it |
| ✅ | the problem is over |
| ⛔ | you are not on the list of people who may answer |

Slack sends your reply to the hub right away. Nothing polls the thread, so waiting for you costs nothing.

## Security

- **Only Slack gets in.** Each request must have Slack's signature, made with your signing secret in the last five
  minutes. The same message is never handled twice.
- **Only the people you list** can ask, mute or close anything. Others get ⛔, also when they are in the channel.
- **Nothing in Slack can change a machine.** The commands above are all there are. The AI can only answer and suggest.
- **The tokens are encrypted** in the hub's database (AES-256-GCM) with a key that isn't in the database. The page never
  shows them again. The hub itself can use them, so someone who controls your Cloudflare account could too.
- **What goes to Slack:** the alert, the AI's answers and the output of checks that you ask for there. It stays in Slack
  as long as your workspace keeps messages.

To replace the tokens, remove the channel in the hub and add it again. To cut Slack off at once, remove the channel, or
uninstall the app in Slack.

## If something doesn't work

| What you see | What to do |
|---|---|
| "The bot is not in that channel" | Type `/invite @Libero` in the channel |
| "Slack doesn't know that channel" | Use the ID and not the name. For a private channel, invite the bot first |
| "The app lacks a permission" | Compare **OAuth & Permissions**, **Bot Token Scopes** with the manifest, then install the app again |
| Alerts come, but replies do nothing | **Event Subscriptions** must be on and verified, with the three bot events above. After a change there, install the app again. Also check that the signing secret is this app's |
| Slack can't verify the address | It must be the agents' address and end with `/agent/slack`, and the hub must be up to date |
| ⛔ on your own message | Your member ID is missing or wrong. Remove the channel and add it again |
| "Choose an AI model" | On the agent's page, under **AI and memory**, pick a model and a daily credit |
| "VAULT_KEY changed" | The encryption key was replaced. Remove the channel and add it again |

The hub's **Settings** page shows the last error for each channel.
