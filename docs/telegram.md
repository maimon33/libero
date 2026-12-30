# Libero in Telegram

With your own Telegram bot, Libero sends its alerts to a chat and you answer them there: ask the AI, run a read-only
check, mute an agent, or say how it ended. It works in a private chat with the bot and in a group, and takes about five
minutes.

You only want to read alerts? Do the same, and leave the people empty in step 3. Nobody can then answer.

## Before you start

- Use a new bot, only for the hub. A bot can serve one program at a time, so don't share it with
  [ops-agent](ops-agent.md) or anything else.
- The hub needs a `VAULT_KEY`, which encrypts the bot's token. `setup-hub.sh` and the GitHub workflow make one by themselves
  the next time they run. If the hub has none, it says so when you add the channel.
- For AI answers: a model and a daily credit, on each agent's page.

## 1. Make the bot

1. In Telegram, open [@BotFather](https://t.me/BotFather) and send `/newbot`.
2. Give it a name, such as `Libero`, and a username that ends in `bot`.
3. BotFather answers with a **token**, such as `123456789:AAF…`. Whoever has it controls the bot, so paste it only into the
   hub's page.

Leave the bot's privacy mode on. It then sees only commands and answers to its own messages in a group, which is all that
Libero needs.

## 2. Write to it

- **Private chat:** open your bot, press **Start** and write anything.
- **Group:** add the bot to the group, and write `/help` there. Everyone who should be able to answer does the same.

The hub reads these messages once, to find the numbers of the chat and the people.

## 3. Connect it to the hub

1. In the hub, open **Settings** and press **Telegram**.
2. Paste the token and press **Find my chat**.
3. Pick yourself in the chat you want. In a group, pick each person who may answer.
4. Choose when it hears about alerts, and which ones, then click **Add and send a test**. The test should be in the chat.

The hub also tells Telegram to send it the bot's messages, and fills the bot's command menu.

If you added Telegram to the hub before it could hear answers, remove it and add it again with people.

## Use it

**Reply to an alert** (swipe it, or press it and choose Reply):

| Write | What happens |
|---|---|
| any question, such as `did it crash or did someone stop it?` | The AI answers from the report, what was said so far and your notes, within the agent's daily credit |
| `/check disk` | Runs a read-only check that the machine allows, and posts the answer |
| `/mute 2h`, `/mute 30m`, `/unmute` | Holds back that agent's messages |
| `/fixed`, `/expected planned work`, `/falsealarm` | Closes the report, and tells the other channels that got the alert. The AI knows it next time |
| `/note web-old is a backup` | Remembers something lasting about the machine |
| `/help` | What you can do here, with the checks you can run |

Each also works without the slash, as in [Slack](slack.md).

**See who is there** with `/who`. It lists every agent, and whether it is online, asleep or silent.

**Call one agent** by its name: `/ask @web-1 how are you?`, or answer the list with `@web-1 how are you?` From then on, that
conversation goes only to that agent, and each answer starts with its name. If a name is wrong, nobody gets the message
and the bot says so. `/wake` wakes an AWS agent, and `/where` says where an agent runs. Both work in an answer, or with a
name, such as `/where @web-1`. A bot that you connected before these existed shows them in its menu once you add it again, but they work
without that.

**Ask something new** with `/ask how is web-1 doing?` With more than one agent, name the one you mean. For an AWS
account, the AI can look up costs and more, once you [allow it](aws.md#questions).

**In a private chat** you can just write. What you write goes on with what you last asked about, for 15 minutes. After
that, with `/ask`, or when you call another agent, it is a new question. To talk about an alert, reply to it.

The bot's reactions tell you where things stand:

| | |
|---|---|
| 👀 | your message arrived, and the answer is on its way |
| 😴 | nobody wrote here for 15 minutes, so it is closed. Reply to open it again |
| 👌 | the problem is over |
| 🤷 | you are not on the list of people who may answer |

Telegram sends your answer to the hub right away. Nothing polls for it.

## Security

- **Only Telegram gets in.** Each message must carry a secret that the hub gave Telegram. The same message is never handled
  twice.
- **Only the people you list** can ask, mute or close anything, also in a group.
- **Nothing in Telegram can change a machine.** The commands above are all there are. The AI can only answer and suggest.
- **The token is encrypted** in the hub's database (AES-256-GCM) with a key that isn't in the database.
- **What goes to Telegram:** the alert, the AI's answers and the output of checks that you ask for there. Chats with bots
  are not end-to-end encrypted, so Telegram can read them.

If the token leaks, send `/revoke` to @BotFather. Then remove the channel in the hub and add it again with the new one.

## If something doesn't work

| What you see | What to do |
|---|---|
| "Nobody wrote to the bot yet" | Write to the bot, or `/help` in the group, and press **Find my chat** again |
| "This bot is connected already" | Another program or channel uses it. Make a new bot, or remove the channel first |
| "Telegram refused the bot token" | Copy it again from @BotFather |
| "Telegram doesn't know that chat" | Press **Start** in the bot's chat, or add the bot to the group |
| Alerts come, but answers do nothing | Reply to the alert itself, or use a command. The bot doesn't see other messages in a group |
| Answers stopped after another program used the bot | Remove the channel and add it again. That connects the bot to the hub again |
| "Telegram gave that group a new number" | This happens when a group grows or changes its settings. Remove the channel, then add it again with **Find my chat** |
| 🤷 on your own message | You are not on the list. Remove the channel and add it again with yourself |
| "Choose an AI model" | On the agent's page, under **AI and memory**, pick a model and a daily credit |

The hub's **Settings** page shows the last error for each channel.
