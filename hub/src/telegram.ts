import type { Env } from "./auth";
import { hex, sha256 } from "./crypto";
import { cut, type Heard, type Line } from "./talk";

// A Telegram bot that hears replies. docs/telegram.md explains how to make one.

const ERRORS: [RegExp, string][] = [
  [/^unauthorized|^not found/i, "Telegram refused the bot token. Copy it again from @BotFather."],
  [/chat not found/i, "Telegram doesn't know that chat. Write to the bot first, or add it to the group."],
  [/bot was blocked/i, "The bot is blocked in that chat. Unblock it in Telegram."],
  [/bot was kicked|not a member/i, "The bot is not in that group any more. Add it again."],
  [/upgraded to a supergroup/i, "Telegram gave that group a new number. Remove this and add it again with the new one."],
];
const EMOJI = { seen: "👀", closed: "😴", over: "👌", stranger: "🤷" }; // Telegram allows only some

export async function telegram(env: Env, token: string, method: string, body: Record<string, unknown>): Promise<{ error: string | null; data: unknown }> {
  const base = (env.DEV_ADMIN === "1" && env.TEST_NOTIFY_URL) || "https://api.telegram.org";
  try {
    const res = await fetch(`${base}/bot${token}/${method}`, {
      method: "POST", redirect: "manual", signal: AbortSignal.timeout(10_000), headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
    });
    const data = (await res.json().catch(() => null)) as { ok?: unknown; result?: unknown; description?: unknown } | null;
    if (data?.ok === true) return { error: null, data: data.result };
    const why = typeof data?.description === "string" ? data.description.replace(/^(Bad Request|Forbidden): /, "").slice(0, 150) : `HTTP ${res.status}`;
    return { error: ERRORS.find(([shape]) => shape.test(why))?.[1] ?? `Telegram refused it: ${why}`, data: null };
  } catch {
    return { error: "No answer from Telegram.", data: null };
  }
}

const escape = (text: string) => text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");

export function telegramLine(env: Env, config: Record<string, string>): Line {
  return {
    name: "telegram",
    escape,
    code: (text) => `<code>${escape(text)}</code>`,
    block: (text) => `<pre>${escape(cut(text))}</pre>`,
    // An answer hangs on the message that asked for it, because Telegram has no threads in ordinary chats.
    async post(text, root, to) {
      const at = Number(to ?? root);
      const { error, data } = await telegram(env, config.token!, "sendMessage", {
        chat_id: config.chat, text, parse_mode: "HTML", link_preview_options: { is_disabled: true }, ...(at && { reply_parameters: { message_id: at, allow_sending_without_reply: true } }),
      });
      return { error, id: error ? "" : String((data as { message_id?: unknown } | null)?.message_id ?? "") };
    },
    // A bot has one reaction on a message, so a new one takes the place of the old.
    react: (id, mark, remove) => telegram(env, config.token!, "setMessageReaction", { chat_id: config.chat, message_id: Number(id), reaction: remove ? [] : [{ type: "emoji", emoji: EMOJI[mark] }] }),
  };
}

/** Telegram repeats this with each message that it delivers. Whoever knows it could already act as the bot. */
export const hookSecret = async (token: string) => hex(await sha256(`libero-telegram-v1\n${token}`));

const COMMANDS = {
  who: "Which agents are online", ask: "Ask something new. To call one agent: @its-name first", wake: "Wake an agent now", where: "Where an agent runs, and its neighbors", check: "Run a check, such as: disk", mute: "Hold messages back, such as: 2h", unmute: "Send messages again",
  fixed: "Close a report: it is fixed", expected: "Close a report: it was expected", falsealarm: "Close a report: it was nothing", note: "Remember something about the machine", help: "What you can do here",
};

/** Makes Telegram send the bot's messages to the hub. Returns the bot's name, or what is wrong. */
export async function connect(env: Env, token: string, address: string): Promise<{ error: string } | { error: null; bot: string }> {
  const me = await telegram(env, token, "getMe", {});
  if (me.error) return { error: me.error };
  const hook = await telegram(env, token, "setWebhook", { url: `${address}/agent/telegram`, secret_token: await hookSecret(token), allowed_updates: ["message"], drop_pending_updates: true });
  if (hook.error) return { error: hook.error };
  await telegram(env, token, "setMyCommands", { commands: Object.entries(COMMANDS).map(([command, description]) => ({ command, description })) });
  return { error: null, bot: String((me.data as { username?: unknown }).username ?? "") };
}

type Chat = { id?: unknown; type?: unknown; title?: unknown };
type Person = { id?: unknown; is_bot?: unknown; first_name?: unknown };
type Message = { message_id?: unknown; chat?: Chat; from?: Person; text?: unknown; reply_to_message?: { message_id?: unknown } };

export function readUpdate(raw: string): { chat: string; heard: (bot: string) => Heard | null } | null {
  let m: Message | undefined;
  try {
    m = (JSON.parse(raw) as { message?: Message }).message;
  } catch {
    return null;
  }
  if (!m || typeof m.text !== "string" || !Number.isSafeInteger(m.message_id) || !Number.isSafeInteger(m.chat?.id) || !Number.isSafeInteger(m.from?.id) || m.from!.is_bot) return null;
  const { message_id: id, chat, from, reply_to_message: reply } = m, text = m.text as string;
  return {
    chat: String(chat!.id),
    heard(bot) {
      const said = readText(text, bot);
      return said && { id: String(id), user: String(from!.id), direct: chat!.type === "private", ...said, ...(Number.isSafeInteger(reply?.message_id) && { root: String(reply!.message_id) }) };
    },
  };
}

/** Undoes what is special about Telegram: /mute@my_bot 2h is the same as mute 2h. Null if it is for another bot. */
function readText(raw: string, bot: string): { text: string; toMe: boolean; fresh: boolean } | null {
  const mention = new RegExp(`@${bot.replace(/\W/g, "")}\\b`, "gi"), toMe = !!bot && mention.test(raw);
  const command = raw.match(/^\/([a-z_]{1,32})(?:@(\w+))?(?:\s+([\s\S]*))?$/i);
  if (command?.[2] && command[2].toLowerCase() !== bot.toLowerCase()) return null;
  if (!command) return { text: raw.replace(mention, " ").replace(/[ \t]+/g, " ").trim(), toMe, fresh: false };
  const name = command[1]!.toLowerCase(), rest = (command[3] ?? "").replace(mention, " ").trim();
  if (name === "ask") return { text: rest, toMe: true, fresh: true };
  const words = { start: "help", falsealarm: "false alarm", note: "note:" }[name] ?? name;
  const reason = ["fixed", "expected", "falsealarm"].includes(name) && rest ? "," : "";
  return { text: `${words}${reason} ${rest}`.trim(), toMe: true, fresh: false };
}

/** The chats and people that wrote to the bot lately, so that nobody has to look for their numbers. */
export async function findChats(env: Env, token: string): Promise<{ error: string } | { error: null; chats: { chat: string; name: string; user: string; person: string }[] }> {
  if (!/^\d{5,20}:[A-Za-z0-9_-]{30,60}$/.test(token)) return { error: "That is not a Telegram bot token." };
  const { error, data } = await telegram(env, token, "getUpdates", { allowed_updates: ["message"], limit: 100 });
  if (error) return { error: /webhook is active/i.test(error) ? "This bot is connected already. Use the chat and people it has, or make another bot." : error };
  const found = new Map<string, { chat: string; name: string; user: string; person: string }>();
  for (const { message: m } of (Array.isArray(data) ? data : []) as { message?: Message }[]) {
    if (!Number.isSafeInteger(m?.chat?.id) || !Number.isSafeInteger(m?.from?.id) || m!.from!.is_bot) continue;
    const chat = String(m!.chat!.id), user = String(m!.from!.id), name = (v: unknown) => (typeof v === "string" ? v.slice(0, 60) : "");
    found.set(`${chat} ${user}`, { chat, user, person: name(m!.from!.first_name), name: m!.chat!.type === "private" ? "private chat" : name(m!.chat!.title) });
  }
  return { error: null, chats: [...found.values()].slice(-20) };
}
