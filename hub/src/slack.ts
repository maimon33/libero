import type { Env } from "./auth";
import { hex } from "./crypto";
import { cut, type Heard, type Line } from "./talk";
import { OUTCOMES } from "./threads";

// The Slack app: unlike an incoming webhook, it can post in threads, add emoji and hear replies.
// docs/slack.md explains how to make one.

type SlackEvent = { type: string; channel: string; user: string; text: string; ts: string; thread_ts?: string };
const EMOJI = { seen: "eyes", closed: "no_bell", over: "white_check_mark", stranger: "no_entry" };

/** What Slack's error codes mean here, in words that say what to do. */
const ERRORS: Record<string, string> = {
  not_in_channel: "The bot is not in that channel. Type /invite @Libero there.",
  channel_not_found: "Slack doesn't know that channel. Check its ID. For a private one, type /invite @Libero there first.",
  invalid_auth: "Slack refused the bot token. Copy it again from OAuth & Permissions.",
  token_revoked: "The app was removed from the workspace. Install it again, and add the channel again with the new token.",
  account_inactive: "The app was removed from the workspace. Install it again, and add the channel again with the new token.",
  missing_scope: "The app lacks a permission. Compare its bot scopes with the manifest, then install it again.",
  is_archived: "That Slack channel is archived.",
};

/** Slack must not turn text into links, or ping people. */
const escape = (text: string) => text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");

export function slackLine(env: Env, config: Record<string, string>): Line {
  return {
    name: "slack",
    escape,
    code: (text) => `\`${escape(text.replaceAll("`", "'"))}\``,
    block: (text) => `\`\`\`\n${escape(cut(text).replaceAll("```", "'''"))}\n\`\`\``,
    async post(text, root) {
      const { error, data } = await slack(env, config.token!, "chat.postMessage", { channel: config.channel, text, unfurl_links: false, unfurl_media: false, ...(root && { thread_ts: root }) });
      return { error, id: typeof data.ts === "string" ? data.ts : "" };
    },
    react: (id, mark, remove) => slack(env, config.token!, remove ? "reactions.remove" : "reactions.add", { channel: config.channel, timestamp: id, name: EMOJI[mark] }),
  };
}

export type SlackAnswer = { error: string | null; code: string; data: Record<string, unknown> };

/** Calls one Slack method. The error holds no token. */
export async function slack(env: Env, token: string, method: string, body: Record<string, unknown>): Promise<SlackAnswer> {
  const base = (env.DEV_ADMIN === "1" && env.TEST_NOTIFY_URL && `${env.TEST_NOTIFY_URL}/slack-api`) || "https://slack.com/api";
  const fail = (code: string, error: string) => ({ error, code, data: {} });
  let res: Response;
  try {
    res = await fetch(`${base}/${method}`, {
      method: "POST", redirect: "manual", signal: AbortSignal.timeout(10_000), body: JSON.stringify(body),
      headers: { "Content-Type": "application/json; charset=utf-8", Authorization: `Bearer ${token}` },
    });
  } catch {
    return fail("no_answer", "No answer from Slack.");
  }
  const data = (await res.json().catch(() => null)) as Record<string, unknown> | null;
  if (!res.ok) return fail(`http_${res.status}`, `Refused with HTTP ${res.status}`);
  if (data?.ok === true) return { error: null, code: "", data };
  const code = typeof data?.error === "string" ? data.error.slice(0, 60) : "unknown";
  return fail(code, ERRORS[code] ?? `Slack refused it: ${code}`);
}

/** Whether Slack sent this, in the last 5 minutes. https://docs.slack.dev/authentication/verifying-requests-from-slack */
export async function fromSlack(secret: string, time: string, signature: string, raw: string): Promise<boolean> {
  if (!/^\d{1,12}$/.test(time) || Math.abs(Date.now() / 1000 - Number(time)) > 300 || !/^v0=[0-9a-f]{64}$/.test(signature)) return false;
  const text = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", text.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const want = `v0=${hex(new Uint8Array(await crypto.subtle.sign("HMAC", key, text.encode(`v0:${time}:${raw}`))))}`;
  let differs = 0;
  for (let i = 0; i < want.length; i++) differs |= want.charCodeAt(i) ^ signature.charCodeAt(i);
  return differs === 0;
}

/** A message that a person wrote. Null for edits, joins, bots and everything else. */
export function readEvent(raw: string): SlackEvent | null {
  let e: Record<string, unknown> | undefined;
  try {
    const body = JSON.parse(raw) as { type?: unknown; event?: Record<string, unknown> };
    if (body.type === "event_callback") e = body.event;
  } catch {
    return null;
  }
  if (!e || (e.type !== "message" && e.type !== "app_mention") || e.bot_id || (e.subtype && e.subtype !== "thread_broadcast")) return null;
  for (const key of ["channel", "user", "text", "ts"]) if (typeof e[key] !== "string") return null;
  return { type: e.type, channel: e.channel, user: e.user, text: e.text, ts: e.ts, ...(typeof e.thread_ts === "string" && { thread_ts: e.thread_ts }) } as SlackEvent;
}

/** What the person typed: without the bot's name, and with Slack's own marks undone. */
function plainText(text: string, bot: string): string {
  return text.replaceAll(`<@${bot}>`, " ")
    .replace(/<((?:https?|mailto):[^|>]+)(?:\|[^>]*)?>/g, "$1").replace(/<[#@!][^|>]*\|([^>]*)>/g, "$1")
    .replaceAll("&lt;", "<").replaceAll("&gt;", ">").replaceAll("&amp;", "&").replace(/[ \t]+/g, " ").trim();
}

/** The same message for every chat app. */
export const heardInSlack = (e: SlackEvent, bot: string): Heard =>
  ({ id: e.ts, user: e.user, text: plainText(e.text, bot), root: e.thread_ts ?? e.ts, toMe: !!bot && e.text.includes(`<@${bot}>`), direct: false, fresh: false });

/** Calls one agent: "@web-1 how are you?" The bot's own name is already gone here. Slack turns a name like web.example.com into a link. */
export function readTag(text: string): { tag: string; text: string } {
  const m = text.match(/^@(?:https?:\/\/)?([A-Za-z0-9][A-Za-z0-9._-]{0,62})(?:[:,]?\s+([\s\S]*)|[:,]?)$/);
  // The name may also come last, as in "wake @web-1".
  const last = text.match(/^(wake(?: up)?|where|neighbors) @([A-Za-z0-9][A-Za-z0-9._-]{0,62})$/i);
  if (last) return { tag: last[2]!, text: last[1]! };
  return m ? { tag: m[1]!, text: (m[2] ?? "").trim() } : { tag: "", text };
}

export type Command =
  | { do: "help" } | { do: "who" } | { do: "wake" } | { do: "where" } | { do: "mute"; minutes: number } | { do: "check"; what: string }
  | { do: "outcome"; outcome: string; note: string } | { do: "note"; text: string } | { do: "ask"; text: string };

/** Only these exact forms are commands. Everything else is a question for the AI. */
export function readCommand(text: string): Command {
  if (/^(help|\?)$/i.test(text)) return { do: "help" };
  if (/^(who|who'?s online|who is online|online|agents)\??$/i.test(text)) return { do: "who" };
  if (/^wake(?: up)?$/i.test(text)) return { do: "wake" };
  if (/^(where|neighbors)$/i.test(text)) return { do: "where" };
  if (/^unmute$/i.test(text)) return { do: "mute", minutes: 0 };
  const mute = text.match(/^mute(?: (?:for )?(\d{1,4}) ?(m|min|mins|minutes?|h|hours?|d|days?))?$/i);
  if (mute) {
    const each = { m: 1, h: 60, d: 1440 }[(mute[2] ?? "h")[0]!.toLowerCase()]!;
    return { do: "mute", minutes: Math.min(43_200, Math.max(1, Number(mute[1] ?? 1) * each)) };
  }
  const check = text.match(/^check (\S{1,140})(?: (\S{1,120}))?$/i);
  if (check) return { do: "check", what: check[2] ? `${check[1]}:${check[2]}` : check[1]! };
  const note = text.match(/^note: ?(.+)$/is);
  if (note) return { do: "note", text: note[1]!.trim() };
  const end = text.match(new RegExp(`^(${OUTCOMES.join("|")})(?:[:,] ?(.*))?$`, "is"));
  if (end) return { do: "outcome", outcome: end[1]!.toLowerCase(), note: (end[2] ?? "").trim().slice(0, 300) };
  return { do: "ask", text };
}

/** Fits the way people say it: 90 is "1 hour 30 minutes". */
export function lasts(minutes: number): string {
  const parts = ([["day", 1440], ["hour", 60], ["minute", 1]] as const).flatMap(([name, size]) => {
    const n = Math.floor(minutes / size);
    minutes -= n * size;
    return n ? [`${n} ${name}${n === 1 ? "" : "s"}`] : [];
  });
  return parts.join(" ");
}
