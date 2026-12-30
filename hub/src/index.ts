import { requireAdmin, type Env } from "./auth";
import type { Hub } from "./hub";
import { parseAssignment, parseStart } from "./assignment";
import { lookupCall, modelCall, signedCall, threadCall } from "./gateway";
import { MODELS } from "./models";
import { LATEST } from "./version";
import { parseChannel } from "./notify";
import { findChats } from "./telegram";
import page from "./page.html";

export { Hub } from "./hub";

const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const MAX_BODY = 16_384;
const MAX_REPORT = 65_536;

let unseen = 0; // requests that never got to the hub, such as strangers at the door

export default {
  async fetch(request, env, ctx): Promise<Response> {
    // One hub object holds all agents. It is the single writer, so no locking is needed.
    const stub = env.HUB.get(env.HUB.idFromName("main"));
    let reached = false;
    const hub = new Proxy(stub, { get(target, key) { reached = true; return (...args: unknown[]) => (target as unknown as Record<PropertyKey, (...a: unknown[]) => unknown>)[key]!(...args); } });
    try {
      return await handle(request, env, ctx, hub);
    } finally {
      // The hub counts what it hears of. The rest it learns with the next look at the page, or once there are enough.
      if (!reached && ++unseen >= 25) ctx.waitUntil(stub.unseen(takeUnseen()));
    }
  },
} satisfies ExportedHandler<Env>;

function takeUnseen(): number {
  const n = unseen;
  unseen = 0;
  return n;
}

async function handle(request: Request, env: Env, ctx: ExecutionContext, hub: DurableObjectStub<Hub>): Promise<Response> {
  const url = new URL(request.url);

  // Agent routes: authenticated by enrollment code or by the agent's key. Requests that can't be
  // right are refused here, before they cost the hub anything.
  if (url.pathname === "/agent/connect" && request.method === "GET") {
    if (!UUID.test(request.headers.get("X-Libero-Agent") ?? "")) return json({ error: "unknown agent" }, 403);
    return hub.fetch(request);
  }
  if (url.pathname === "/agent/enroll" && request.method === "POST") {
    const body = await readJson(request);
    if (!body) return json({ error: "bad request" }, 400);
    if (!/^[A-Za-z0-9_-]{43}$/.test(str(body.code))) return json({ error: "enrollment refused" }, 403);
    const result = await hub.enroll(url.origin, str(body.code), {
      publicKey: str(body.public_key),
      boxKey: str(body.box_key),
      signature: str(body.signature),
      platform: str(body.platform),
    });
    return result.ok ? json({ agent_id: result.agent_id, name: result.name }) : json({ error: result.error }, 403);
  }

  if (url.pathname === "/agent/model" && request.method === "POST") {
    if (!UUID.test(request.headers.get("X-Libero-Agent") ?? "")) return json({ error: "unknown agent" }, 403);
    return modelCall(request, env, hub);
  }

  // Agents that only wake up now and then, such as the AWS Lambda, send a signed report instead of connecting.
  if (url.pathname === "/agent/report" && request.method === "POST") {
    if (!UUID.test(request.headers.get("X-Libero-Agent") ?? "")) return json({ error: "unknown agent" }, 403);
    const signed = await signedCall(request, MAX_REPORT);
    if (!signed) return json({ error: "bad size" }, 413);
    const { status, body } = await hub.report(signed.call, signed.text);
    return json(body, status);
  }

  // What the AI wants to know from an AWS account, and what the agent there found.
  if (url.pathname === "/agent/lookups" && request.method === "POST") {
    if (!UUID.test(request.headers.get("X-Libero-Agent") ?? "")) return json({ error: "unknown agent" }, 403);
    return lookupCall(request, env, hub, 2 * MAX_REPORT);
  }

  // Slack's messages. It is on the agents' address because Slack can't sign in either: the hub checks its signature.
  if (url.pathname === "/agent/slack" && request.method === "POST") {
    const length = Number(request.headers.get("Content-Length") ?? NaN);
    if (!(length > 0 && length <= MAX_REPORT)) return json({ error: "bad size" }, 413);
    const raw = await request.text();
    // Slack asks for this once, to see that the address answers. The reply only repeats what was sent.
    const challenge = challengeOf(raw);
    if (challenge) return json({ challenge });
    const known = await hub.slackEvent(request.headers.get("X-Slack-Request-Timestamp") ?? "", request.headers.get("X-Slack-Signature") ?? "", raw);
    return known ? json({ ok: true }) : json({ error: "bad signature" }, 401);
  }

  // Telegram's messages. It repeats a secret that only it and the hub know.
  if (url.pathname === "/agent/telegram" && request.method === "POST") {
    const length = Number(request.headers.get("Content-Length") ?? NaN);
    if (!(length > 0 && length <= MAX_REPORT)) return json({ error: "bad size" }, 413);
    const known = await hub.telegramUpdate(request.headers.get("X-Telegram-Bot-Api-Secret-Token") ?? "", await request.text());
    return known ? json({ ok: true }) : json({ error: "bad secret" }, 401);
  }

  // The agents' own address has no login page in front of it, so nothing else exists there.
  if (url.hostname.endsWith(".workers.dev") || url.origin === env.AGENT_URL) return json({ error: "not found" }, 404);

  // Everything else is for a signed-in admin.
  const admin = await requireAdmin(request, env);
  if (!admin) return json({ error: "sign in required" }, 403);

  if (request.method === "GET") {
    if (url.pathname === "/") return html();
    if (url.pathname === "/api/state") return json({ admin, agent_url: env.AGENT_URL || url.origin, latest: LATEST, models: Object.keys(MODELS), ...((await hub.state(takeUnseen())) as object) });
    const detail = url.pathname.match(/^\/api\/agents\/([0-9a-f-]{36})$/);
    if (detail) return json(await hub.history(detail[1]!, Number(url.searchParams.get("days"))));
    if (url.pathname === "/api/usage") return json(await hub.usage());
    if (url.pathname === "/api/storage") return json(await hub.storage());
    const report = url.pathname.match(/^\/api\/reports\/(\d{1,15})$/);
    if (report) {
      const thread = (await hub.thread(Number(report[1]), url.origin)) as object | null;
      return thread ? json(thread) : json({ error: "This report is gone." }, 404);
    }
    const check = url.pathname.match(/^\/api\/checks\/(\d{1,15})$/);
    if (check) return json({ check: (await hub.check(Number(check[1]))) as object | null });
    return json({ error: "not found" }, 404);
  }

  if (request.method === "POST") {
    // Stops another website from using the admin's login cookie.
    if (request.headers.get("Origin") !== url.origin) return json({ error: "bad origin" }, 403);
    const body = await readJson(request);
    if (!body) return json({ error: "bad request" }, 400);

    if (url.pathname === "/api/enrollments") {
      const name = str(body.name).trim();
      if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/.test(name)) {
        return json({ error: "Use letters, digits, dots, dashes or underscores (63 at most)." }, 400);
      }
      const machines = body.machines ?? 1, start = parseStart(body.jobs);
      if (typeof machines !== "number" || !Number.isInteger(machines) || machines < 1 || machines > 25) return json({ error: "A code works for 1 to 25 machines." }, 400);
      if (machines > 1 && name.length > 60) return json({ error: "Use a shorter name, because each machine gets a number after it." }, 400);
      if (typeof start === "string") return json({ error: start }, 400);
      const result = await hub.createEnrollment(name, machines, start, admin);
      return result.ok ? json(result, 201) : json({ error: result.error }, 409);
    }
    const done = (error: string | null) => (error ? json({ error }, 409) : json({ ok: true }));
    const issue = url.pathname.match(/^\/api\/issues\/(\d{1,15})\/dismiss$/);
    if (issue) return done(await hub.dismissIssue(Number(issue[1]), admin));

    const [, report, what] = url.pathname.match(/^\/api\/reports\/(\d{1,15})\/(ask|check|outcome)$/) ?? [];
    if (report && what === "ask") {
      const text = str(body.text).trim();
      if (text.length > 4000) return json({ error: "Write 4000 characters at most." }, 400);
      // Goes on when the browser leaves, so that a paid answer is not lost.
      const answer = threadCall(env, hub, Number(report), text, admin);
      ctx.waitUntil(answer);
      return done(await answer);
    }
    if (report && what === "check") {
      const result = await hub.threadCheck(Number(report), str(body.check), admin);
      return result.ok ? json(result, 201) : json({ error: result.error }, 409);
    }
    if (report && what === "outcome") return done(await hub.setOutcome(Number(report), str(body.outcome), str(body.note).trim().slice(0, 300), admin));
    const alert = url.pathname.match(/^\/api\/alerts\/(\d{1,15})\/thread$/);
    if (alert) {
      const result = await hub.threadOfAlert(Number(alert[1]));
      return result.ok ? json(result, 201) : json({ error: result.error }, 409);
    }
    const note = url.pathname.match(/^\/api\/notes\/(\d{1,15})\/delete$/);
    if (note) return done(await hub.deleteNote(Number(note[1]), admin));

    if (url.pathname === "/api/telegram/find") {
      const found = await findChats(env, str(body.token).trim());
      return found.error === null ? json({ chats: found.chats }) : json({ error: found.error }, 409);
    }
    if (url.pathname === "/api/channels") {
      const parsed = parseChannel(body, env.DEV_ADMIN === "1");
      if (typeof parsed === "string") return json({ error: parsed }, 400);
      const wait = waitOf(body.wait);
      if (wait === null) return json({ error: "A step can wait for a day at most." }, 400);
      const result = await hub.addChannel(parsed.channel, parsed.hint, list(body.kinds), list(body.agents), wait, url.origin, admin);
      // The webhook's signing secret is shown this once.
      return result.ok ? json({ ok: true, id: result.id, secret: parsed.channel.type === "webhook" ? parsed.channel.config.secret : undefined }, 201) : json({ error: result.error }, 409);
    }
    const [, channel, step] = url.pathname.match(/^\/api\/channels\/(\d{1,15})\/(filter|test|delete)$/) ?? [];
    if (channel && step === "filter") {
      const wait = waitOf(body.wait);
      return wait === null ? json({ error: "A step can wait for a day at most." }, 400) : done(await hub.filterChannel(Number(channel), list(body.kinds), list(body.agents), wait, admin));
    }
    if (channel && step === "test") return done(await hub.testChannel(Number(channel)));
    if (channel && step === "delete") return done(await hub.deleteChannel(Number(channel), admin));

    const [, id, action] = url.pathname.match(/^\/api\/agents\/([0-9a-f-]{36})\/([a-z-]+)$/) ?? [];
    if (id && action === "approve") return done(await hub.approve(id, str(body.fingerprint), admin));
    if (id && action === "note") return done(await hub.addNote(id, str(body.text).trim(), str(body.quiet).trim(), admin));
    if (id && action === "wake") {
      const woken = await hub.wakeNow(id, admin);
      return woken.error === null ? json({ ok: true, note: woken.note }) : json({ error: woken.error }, 409);
    }
    if (id && action === "revoke") return done(await hub.revoke(id, admin));
    if (id && action === "assignment") {
      const assignment = parseAssignment(body);
      return typeof assignment === "string" ? json({ error: assignment }, 400) : done(await hub.assign(id, assignment, admin));
    }
    if (id && action === "storage") {
      const whole = (v: unknown, max: number): v is number => typeof v === "number" && Number.isInteger(v) && v >= 1 && v <= max;
      if (!whole(body.limit_mb, 1000) || !whole(body.keep_days, 90)) return json({ error: "Keep 1 to 1000 MB, for 1 to 90 days." }, 400);
      return done(await hub.limitStorage(id, body.limit_mb, body.keep_days, admin));
    }
    if (id && action === "purge") return done(await hub.purge(id, str(body.what), admin));
    if (id && action === "mute") {
      const minutes = body.minutes;
      if (typeof minutes !== "number" || !(minutes >= 0 && minutes <= 43_200)) return json({ error: "Mute for 30 days at most." }, 400);
      return done(await hub.mute(id, minutes, admin));
    }
    if (id && action === "check") {
      const result = await hub.runCheck(id, str(body.check), admin);
      return result.ok ? json(result, 201) : json({ error: result.error }, 409);
    }
    if (id && action === "secret") return done(await hub.putSecret(id, str(body.name), str(body.sealed), admin));
    if (id && action === "secret-delete") return done(await hub.deleteSecret(id, str(body.name), admin));
    return json({ error: "not found" }, 404);
  }
  return json({ error: "method not allowed" }, 405);
}

/** Minutes before a channel hears about an alert that nobody reacted to. */
function waitOf(value: unknown): number | null {
  const n = value ?? 0;
  return typeof n === "number" && Number.isInteger(n) && n >= 0 && n <= 1440 ? n : null;
}

function challengeOf(raw: string): string | null {
  try {
    const v = JSON.parse(raw) as { type?: unknown; challenge?: unknown };
    return v.type === "url_verification" && typeof v.challenge === "string" && /^[A-Za-z0-9_-]{1,200}$/.test(v.challenge) ? v.challenge : null;
  } catch {
    return null;
  }
}

function str(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function list(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === "string").slice(0, 200) : [];
}

async function readJson(request: Request): Promise<Record<string, unknown> | null> {
  if (!request.headers.get("Content-Type")?.startsWith("application/json")) return null;
  if (Number(request.headers.get("Content-Length") ?? MAX_BODY + 1) > MAX_BODY) return null;
  try {
    const value = await request.json();
    return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

function json(value: unknown, status = 200): Response {
  return Response.json(value, {
    status,
    headers: { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" },
  });
}

function html(): Response {
  const nonce = crypto.randomUUID();
  return new Response(page.replaceAll("__NONCE__", nonce), {
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      "Strict-Transport-Security": "max-age=31536000",
      "Content-Security-Policy":
        `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; ` +
        "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    },
  });
}
