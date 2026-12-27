import type { Env } from "./auth";
import { hex } from "./crypto";

/** What can cause an alert. */
export const KINDS = ["issue", "resolved", "offline", "online", "approval", "credit", "restart", "outdated"] as const;
export type Kind = (typeof KINDS)[number];

export type Channel = {
  type: "slack" | "slackapp" | "telegram" | "email" | "webhook";
  config: Record<string, string>;
};

export type Message = {
  /** closed: someone said how it ended, though it may still be there. */
  kind: Kind | "closed" | "test";
  agent: string;
  title: string;
  detail: string;
  explanation: string;
  at: number;
  url: string;
};

/** Checks what the admin typed. Returns the channel and a hint that is safe to show, or what is wrong. */
export function parseChannel(body: Record<string, unknown>, dev: boolean): { channel: Channel; hint: string } | string {
  const text = (key: string) => (typeof body[key] === "string" ? (body[key] as string).trim() : "");
  const email = /^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/;
  switch (body.type) {
    case "slack": {
      const url = text("url");
      if (!/^https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/]{10,200}$/.test(url)) {
        return "Paste a Slack incoming webhook. It starts with https://hooks.slack.com/services/";
      }
      return { channel: { type: "slack", config: { url } }, hint: `webhook ending in ${url.slice(-4)}` };
    }
    case "slackapp": {
      const token = text("token"), secret = text("secret").toLowerCase(), channel = text("channel").toUpperCase();
      const users = [...new Set(text("users").toUpperCase().split(/[\s,]+/).filter(Boolean))];
      if (!/^xoxb-[A-Za-z0-9-]{20,250}$/.test(token)) return "The bot token starts with xoxb-. It is under OAuth & Permissions, after you install the app.";
      if (!/^[0-9a-f]{32}$/.test(secret)) return "The signing secret has 32 letters and digits. It is under Basic Information, App Credentials.";
      if (!/^[CG][A-Z0-9]{8,20}$/.test(channel)) return "The channel's ID starts with C, such as C0123456789. It is at the bottom of the channel's details.";
      if (!users.length || users.length > 20 || users.some((u) => !/^[UW][A-Z0-9]{8,20}$/.test(u))) return "Give the member ID of each person who may answer, 20 at most. An ID starts with U and is in the person's Slack profile, under the three dots.";
      return { channel: { type: "slackapp", config: { token, secret, channel, users: users.join(",") } }, hint: `channel ${channel}, ${users.length} ${users.length === 1 ? "person" : "people"}` };
    }
    case "telegram": {
      const token = text("token"), chat = text("chat");
      if (!/^\d{5,20}:[A-Za-z0-9_-]{30,60}$/.test(token)) return "That is not a Telegram bot token.";
      if (!/^(-?\d{3,20}|@[A-Za-z0-9_]{4,40})$/.test(chat)) return "The chat must be a number, or a channel name such as @alerts.";
      const users = [...new Set(text("users").split(/[\s,]+/).filter(Boolean))];
      if (users.length > 20 || users.some((u) => !/^\d{3,20}$/.test(u))) return "Each person who may answer is a number, 20 at most. Leave it empty if nobody should.";
      if (users.length && chat.startsWith("@")) return "Nobody can answer in a public channel. Use a group or a private chat, by its number, or list no people.";
      const people = users.length ? `, ${users.length} ${users.length === 1 ? "person" : "people"}` : "";
      return { channel: { type: "telegram", config: { token, chat, ...(users.length && { users: users.join(",") }) } }, hint: `chat ${chat}${people}` };
    }
    case "email": {
      const from = text("from"), to = text("to");
      if (!email.test(from) || !email.test(to)) return "Give both addresses.";
      return { channel: { type: "email", config: { from, to } }, hint: to };
    }
    case "webhook": {
      let url: URL;
      try {
        url = new URL(text("url"));
      } catch {
        return "That is not a web address.";
      }
      const local = dev && url.protocol === "http:" && url.hostname === "localhost";
      if ((url.protocol !== "https:" && !local) || url.username || url.password) return "The address must start with https:// and hold no password.";
      const secret = hex(crypto.getRandomValues(new Uint8Array(32)));
      return { channel: { type: "webhook", config: { url: url.href, secret } }, hint: url.host };
    }
    default:
      return "Unknown channel.";
  }
}

const ICONS: Record<Message["kind"], string> = {
  issue: "🔴", resolved: "🟢", offline: "⚫", online: "🟢", approval: "🔑", credit: "🟡", restart: "🔄", outdated: "⬆️", closed: "☑️", test: "👋",
};

export function plain(m: Message): string {
  return [`${ICONS[m.kind]} ${m.agent ? `${m.agent}: ` : ""}${m.title}`, m.detail, m.explanation && `AI: ${m.explanation}`, m.url]
    .filter(Boolean)
    .join("\n");
}

/** Sends one message. Returns null, or a reason that holds no address or token. */
export async function send(env: Env, channel: Channel, m: Message): Promise<string | null> {
  const { type, config } = channel;
  const post = async (url: string, body: string, headers: Record<string, string> = {}) => {
    let res: Response;
    try {
      res = await fetch(url, {
        method: "POST", body, redirect: "manual", signal: AbortSignal.timeout(10_000),
        headers: { "Content-Type": "application/json", ...headers },
      });
    } catch {
      return "No answer from the other side.";
    }
    if (res.ok) return null;
    const data = (await res.json().catch(() => null)) as { description?: unknown } | null;
    const why = typeof data?.description === "string" ? `: ${data.description.slice(0, 150)}` : "";
    return `Refused with HTTP ${res.status}${why}`;
  };
  // Tests point Slack and Telegram at a local stand-in. Ignored outside local development.
  const base = (env.DEV_ADMIN === "1" && env.TEST_NOTIFY_URL) || "";

  switch (type) {
    case "slack": {
      // Log text must not be able to ping people or hide links.
      const text = plain(m).replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
      return post(base ? `${base}/slack` : config.url!, JSON.stringify({ text, unfurl_links: false }));
    }
    case "telegram":
      return post(`${base || "https://api.telegram.org"}/bot${config.token}/sendMessage`,
        JSON.stringify({ chat_id: config.chat, text: plain(m), link_preview_options: { is_disabled: true } }));
    case "slackapp":
      return "Not sent."; // the hub does this itself, because it has to remember the thread
    case "email":
      if (!env.EMAIL) return "Email is not set up on this hub.";
      try {
        await env.EMAIL.send({
          from: { email: config.from!, name: "Libero" }, to: config.to!,
          subject: `${m.agent ? `${m.agent}: ` : ""}${m.title}`.replace(/\s+/g, " ").slice(0, 200), text: plain(m),
        });
        return null;
      } catch (e) {
        const code = (e as { code?: unknown }).code;
        return typeof code === "string" ? `Cloudflare refused it: ${code}` : "Cloudflare refused it. Check both addresses in Email Service.";
      }
    case "webhook": {
      const body = JSON.stringify(m), time = String(Math.floor(Date.now() / 1000));
      const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(config.secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
      const mac = hex(new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${time}.${body}`))));
      return post(config.url!, body, { "X-Libero-Time": time, "X-Libero-Signature": `sha256=${mac}` });
    }
  }
}
