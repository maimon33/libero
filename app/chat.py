"""Chat transports. Each has send(chat, text), typing(chat) and run(on_message)."""
import html
import logging
import os
import time

import requests

log = logging.getLogger("ops-agent")


class Telegram:
    name = "telegram"

    def __init__(self):
        self.api = f"https://api.telegram.org/bot{os.environ['TELEGRAM_TOKEN']}/"
        self.username = requests.get(self.api + "getMe", timeout=30).json()["result"]["username"]

    def send(self, chat, text):
        if not chat:
            return
        for i in range(0, len(text), 4000):
            try:
                requests.post(self.api + "sendMessage",
                              json={"chat_id": chat, "text": text[i:i + 4000]}, timeout=30)
            except requests.RequestException as e:
                log.warning("telegram send failed: %s", e)

    def typing(self, chat):
        try:
            requests.post(self.api + "sendChatAction", json={"chat_id": chat, "action": "typing"}, timeout=10)
        except requests.RequestException:
            pass

    def run(self, on_message):
        log.info("Telegram bot @%s listening", self.username)
        offset = 0
        while True:
            try:
                updates = requests.get(self.api + "getUpdates", params={"timeout": 50, "offset": offset},
                                       timeout=60).json().get("result", [])
                for u in updates:
                    offset = u["update_id"] + 1
                    m = u.get("message") or {}
                    text = m.get("text")
                    if not text:
                        continue
                    replied_to = (m.get("reply_to_message") or {}).get("from", {}).get("username")
                    addressed = (m["chat"]["type"] == "private" or replied_to == self.username
                                 or f"@{self.username}" in text)
                    on_message(m["chat"]["id"], m["from"]["id"], text.replace(f"@{self.username}", ""), addressed)
            except Exception as e:
                log.warning("telegram polling: %s", e)
                time.sleep(5)


class Slack:
    name = "slack"

    def __init__(self):
        from slack_bolt import App
        self.app = App(token=os.environ["SLACK_BOT_TOKEN"])
        self.me = self.app.client.auth_test()["user_id"]

    def send(self, chat, text):
        if not chat:
            return
        try:
            self.app.client.chat_postMessage(channel=chat, text=text)
        except Exception as e:
            log.warning("slack send failed: %s", e)

    def typing(self, chat):
        pass

    def run(self, on_message):
        from slack_bolt.adapter.socket_mode import SocketModeHandler

        @self.app.event("message")
        def _message(event):
            if event.get("bot_id") or event.get("subtype") or "user" not in event:
                return
            text = html.unescape(event.get("text", ""))
            mention = f"<@{self.me}>"
            addressed = event.get("channel_type") == "im" or mention in text
            on_message(event["channel"], event["user"], text.replace(mention, ""), addressed)

        log.info("Slack bot %s listening", self.me)
        SocketModeHandler(self.app, os.environ["SLACK_APP_TOKEN"]).start()


def make(kind):
    return Slack() if kind == "slack" else Telegram()
