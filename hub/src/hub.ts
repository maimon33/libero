import { DurableObject } from "cloudflare:workers";
import type { Env } from "./auth";
import { EMPTY, type Assignment } from "./assignment";
import { b64url, fingerprint, isKey, sha256, verify } from "./crypto";
import { cost, MAX_OUTPUT_TOKENS } from "./models";

const CODE_TTL_MS = 15 * 60_000;
const PENDING_TTL_MS = 24 * 3_600_000;
const CLOCK_SKEW_MS = 120_000;
const MAX_ISSUES = 20;
const MAX_SECRETS = 10;
const AUTH_TIMEOUT_MS = 10_000;
const STALE_AFTER_MS = 150_000; // two and a half heartbeats
const DAY_MS = 86_400_000;
const MAX_MESSAGE = 65_536;

// Close codes the agent acts on.
const CLOSE_REPLACED = 4000;
const CLOSE_UNAUTHENTICATED = 4001;
const CLOSE_BAD_MESSAGE = 4002;
const CLOSE_REVOKED = 4003;

type Socket = { agentId: string; authed: boolean; nonce: string | null; origin: string; openedAt: number };

type AgentRow = {
  id: string;
  name: string;
  public_key: string;
  created_at: number;
  last_seen: number | null;
  status: string | null;
  revoked_at: number | null;
  box_key: string;
  approved_at: number | null;
  assignment: string | null;
  assignment_version: number;
};

export class Hub extends DurableObject<Env> {
  private sql: SqlStorage;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS agents (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, public_key TEXT NOT NULL UNIQUE,
        created_at INTEGER NOT NULL, last_seen INTEGER, status TEXT, revoked_at INTEGER);
      CREATE TABLE IF NOT EXISTS enrollments (
        code_hash TEXT PRIMARY KEY, name TEXT NOT NULL, expires_at INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL,
        actor TEXT NOT NULL, action TEXT NOT NULL, agent_name TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS secrets (
        agent_id TEXT NOT NULL, name TEXT NOT NULL, sealed TEXT NOT NULL, PRIMARY KEY (agent_id, name));
      CREATE TABLE IF NOT EXISTS issues (
        id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT NOT NULL, key TEXT NOT NULL,
        title TEXT NOT NULL, detail TEXT NOT NULL, explanation TEXT NOT NULL, count INTEGER NOT NULL,
        opened_at INTEGER NOT NULL, last_at INTEGER NOT NULL, dismissed_at INTEGER, resolved_at INTEGER);
      CREATE INDEX IF NOT EXISTS issues_open ON issues (agent_id, resolved_at);
      -- The page asks for these every 10 seconds, so it must not read the whole history.
      CREATE INDEX IF NOT EXISTS issues_live ON issues (id) WHERE resolved_at IS NULL AND dismissed_at IS NULL;
      CREATE TABLE IF NOT EXISTS calls (
        id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT NOT NULL, nonce TEXT NOT NULL,
        at INTEGER NOT NULL, model TEXT NOT NULL, cost_usd REAL NOT NULL,
        input_tokens INTEGER, output_tokens INTEGER, latency_ms INTEGER, UNIQUE (agent_id, nonce));
      CREATE INDEX IF NOT EXISTS calls_day ON calls (agent_id, at);
    `);
    // Agents table from the first version. Its agents become pending and must enroll again.
    const columns = this.sql.exec<{ name: string }>("PRAGMA table_info(agents)").toArray().map((c) => c.name);
    if (!columns.includes("box_key")) {
      this.sql.exec(`
        ALTER TABLE agents ADD COLUMN box_key TEXT NOT NULL DEFAULT '';
        ALTER TABLE agents ADD COLUMN approved_at INTEGER;
        ALTER TABLE agents ADD COLUMN assignment TEXT;
        ALTER TABLE agents ADD COLUMN assignment_version INTEGER NOT NULL DEFAULT 0;
      `);
    }
  }

  // ---- Admin ----

  async createEnrollment(name: string, actor: string) {
    // It becomes an argument of the install command, so it must not look like an option.
    let code: string;
    do code = b64url(crypto.getRandomValues(new Uint8Array(32)));
    while (code.startsWith("-"));
    const hash = b64url(await sha256(code));
    const now = Date.now();
    this.tidy(now);
    const taken =
      this.sql.exec("SELECT 1 FROM agents WHERE name = ? AND revoked_at IS NULL", name).toArray().length > 0;
    if (taken) return { ok: false as const, error: "An agent already has that name." };
    // A new code for the same name cancels the previous one.
    this.sql.exec("DELETE FROM enrollments WHERE name = ?", name);
    this.sql.exec("INSERT INTO enrollments VALUES (?, ?, ?)", hash, name, now + CODE_TTL_MS);
    this.log(actor, "enrollment.created", name);
    return { ok: true as const, code, expires_at: now + CODE_TTL_MS };
  }

  /** Lets a pending agent in. The admin sends the fingerprint they compared, so what is approved is what they saw. */
  async approve(id: string, seen: string, actor: string): Promise<string | null> {
    const row = this.live(id);
    if (!row) return "No such agent.";
    if (!row.box_key) return "This agent enrolled with an old version. Revoke it and enroll it again.";
    if ((await fingerprint(row.public_key, row.box_key)) !== seen) return "The fingerprint does not match.";
    const changed = this.sql.exec(
      "UPDATE agents SET approved_at = ? WHERE id = ? AND approved_at IS NULL AND revoked_at IS NULL", Date.now(), id);
    if (changed.rowsWritten) this.log(actor, "agent.approved", row.name);
    return null;
  }

  async revoke(id: string, actor: string): Promise<string | null> {
    const row = this.agent(id);
    if (!row) return "No such agent.";
    if (row.revoked_at === null) {
      const now = Date.now();
      this.sql.exec("UPDATE agents SET revoked_at = ? WHERE id = ?", now, id);
      this.sql.exec("DELETE FROM secrets WHERE agent_id = ?", id);
      this.sql.exec("UPDATE issues SET resolved_at = ? WHERE agent_id = ? AND resolved_at IS NULL", now, id);
      this.log(actor, row.approved_at === null ? "agent.rejected" : "agent.revoked", row.name);
    }
    for (const ws of this.ctx.getWebSockets(id)) close(ws, CLOSE_REVOKED, "revoked");
    return null;
  }

  async assign(id: string, assignment: Assignment, actor: string): Promise<string | null> {
    const row = this.approved(id);
    if (!row) return "Approve the agent first.";
    this.sql.exec("UPDATE agents SET assignment = ? WHERE id = ?", JSON.stringify(assignment), id);
    this.log(actor, "agent.assigned", row.name);
    this.pushConfig(id);
    return null;
  }

  /** `sealed` was encrypted in the admin's browser to this agent's key. The hub can't read it. */
  async putSecret(id: string, name: string, sealed: string, actor: string): Promise<string | null> {
    const row = this.approved(id);
    if (!row) return "Approve the agent first.";
    if (!/^[A-Z][A-Z0-9_]{0,63}$/.test(name)) return "Secret names use capital letters, digits and underscores.";
    if (!/^[A-Za-z0-9_-]{80,8000}$/.test(sealed)) return "The secret is empty or too long.";
    const names = this.sql.exec<{ name: string }>("SELECT name FROM secrets WHERE agent_id = ?", id).toArray();
    if (names.length >= MAX_SECRETS && !names.some((n) => n.name === name)) return `${MAX_SECRETS} secrets at most.`;
    this.sql.exec("INSERT OR REPLACE INTO secrets VALUES (?, ?, ?)", id, name, sealed);
    this.log(actor, "secret.set", row.name);
    this.pushConfig(id);
    return null;
  }

  async deleteSecret(id: string, name: string, actor: string): Promise<string | null> {
    const row = this.approved(id);
    if (!row) return "No such agent.";
    this.sql.exec("DELETE FROM secrets WHERE agent_id = ? AND name = ?", id, name);
    this.log(actor, "secret.deleted", row.name);
    this.pushConfig(id);
    return null;
  }

  /** Hides an issue. It stays hidden until it is resolved and happens again. */
  async dismissIssue(id: number, actor: string): Promise<string | null> {
    const row = this.sql.exec<{ name: string }>(
      "SELECT a.name FROM issues i JOIN agents a ON a.id = i.agent_id WHERE i.id = ? AND i.dismissed_at IS NULL", id).toArray()[0];
    if (!row) return "No such issue.";
    this.sql.exec("UPDATE issues SET dismissed_at = ? WHERE id = ?", Date.now(), id);
    this.log(actor, "issue.dismissed", row.name);
    return null;
  }

  async state() {
    const now = Date.now();
    this.tidy(now);
    const agents = this.sql
      .exec<AgentRow>("SELECT * FROM agents WHERE revoked_at IS NULL ORDER BY name")
      .toArray()
      .map((a) => {
        const connected = this.ctx.getWebSockets(a.id).some((ws) => attachment(ws)?.authed);
        const fresh = a.last_seen !== null && now - a.last_seen < STALE_AFTER_MS;
        const today = this.sql
          .exec<{ calls: number; input: number; output: number; spent: number; latency: number | null }>(
            `SELECT COUNT(*) AS calls, COALESCE(SUM(input_tokens), 0) AS input, COALESCE(SUM(output_tokens), 0) AS output,
             COALESCE(SUM(cost_usd), 0) AS spent, AVG(latency_ms) AS latency FROM calls WHERE agent_id = ? AND at >= ?`,
            a.id, startOfDay(now))
          .one();
        return {
          id: a.id,
          name: a.name,
          public_key: a.public_key,
          box_key: a.box_key,
          created_at: a.created_at,
          last_seen: a.last_seen,
          // A dead network can leave a socket looking open, so a late heartbeat overrides it.
          state: a.approved_at === null ? "pending" : !connected ? "offline" : fresh ? "online" : "not responding",
          status: a.status ? (JSON.parse(a.status) as Status) : null,
          assignment: assignmentOf(a),
          assignment_version: a.assignment_version,
          secrets: this.sql
            .exec<{ name: string }>("SELECT name FROM secrets WHERE agent_id = ? ORDER BY name", a.id)
            .toArray()
            .map((x) => x.name),
          today,
        };
      });
    const enrolling = this.sql
      .exec<{ name: string; expires_at: number }>("SELECT name, expires_at FROM enrollments ORDER BY expires_at")
      .toArray();
    const issues = this.sql
      .exec<{ id: number; agent_name: string; title: string; detail: string; explanation: string; count: number; opened_at: number; last_at: number }>(
        `SELECT i.id, a.name AS agent_name, i.title, i.detail, i.explanation, i.count, i.opened_at, i.last_at
         FROM issues i JOIN agents a ON a.id = i.agent_id
         WHERE i.resolved_at IS NULL AND i.dismissed_at IS NULL ORDER BY i.id DESC LIMIT 100`)
      .toArray();
    const events = this.sql
      .exec<{ at: number; actor: string; action: string; agent_name: string }>(
        "SELECT at, actor, action, agent_name FROM events ORDER BY id DESC LIMIT 50")
      .toArray();
    return { now, agents, enrolling, issues, events };
  }

  // ---- Agent ----

  async enroll(origin: string, code: string, agent: { publicKey: string; boxKey: string; signature: string }) {
    const { publicKey, boxKey, signature } = agent;
    const refused = { ok: false as const, error: "enrollment refused" };
    // The signature proves that the caller holds the private key it is registering.
    if (!isKey(boxKey)) return refused;
    if (!(await verify(publicKey, signature, `libero-enroll-v2\n${origin}\n${code}\n${publicKey}\n${boxKey}`))) return refused;
    const hash = b64url(await sha256(code));
    // No awaits from here on, so a code cannot be used twice at once.
    const row = this.sql
      .exec<{ name: string }>("SELECT name FROM enrollments WHERE code_hash = ? AND expires_at > ?", hash, Date.now())
      .toArray()[0];
    if (!row) return refused;
    if (this.sql.exec("SELECT 1 FROM agents WHERE public_key = ?", publicKey).toArray().length) return refused;
    const id = crypto.randomUUID();
    this.sql.exec("DELETE FROM enrollments WHERE code_hash = ?", hash);
    this.sql.exec(
      "INSERT INTO agents (id, name, public_key, box_key, created_at) VALUES (?, ?, ?, ?, ?)",
      id,
      row.name,
      publicKey,
      boxKey,
      Date.now(),
    );
    this.log(row.name, "agent.enrolled", row.name);
    return { ok: true as const, agent_id: id, name: row.name };
  }

  async fetch(request: Request): Promise<Response> {
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("expected a websocket", { status: 426 });
    }
    const row = this.agent(request.headers.get("X-Libero-Agent") ?? "");
    if (!row) return new Response("unknown agent", { status: 403 });
    if (row.revoked_at !== null) return new Response("revoked", { status: 410 });
    // Holding a valid key is not enough. An admin must have compared the fingerprint first.
    if (row.approved_at === null) return new Response("waiting for approval", { status: 423 });

    const [client, server] = Object.values(new WebSocketPair()) as [WebSocket, WebSocket];
    // acceptWebSocket lets the hub be unloaded while the socket stays open.
    this.ctx.acceptWebSocket(server, [row.id]);
    const nonce = b64url(crypto.getRandomValues(new Uint8Array(32)));
    const state: Socket = {
      agentId: row.id,
      authed: false,
      nonce,
      origin: new URL(request.url).origin,
      openedAt: Date.now(),
    };
    server.serializeAttachment(state);
    server.send(JSON.stringify({ v: 1, type: "challenge", nonce }));
    if ((await this.ctx.storage.getAlarm()) === null) {
      await this.ctx.storage.setAlarm(Date.now() + AUTH_TIMEOUT_MS);
    }
    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws: WebSocket, data: string | ArrayBuffer): Promise<void> {
    const state = attachment(ws);
    const msg = parse(data);
    if (!state || !msg) return close(ws, CLOSE_BAD_MESSAGE, "bad message");
    if (!state.authed) return this.authenticate(ws, state, msg);
    if (msg.type === "issues") return this.saveIssues(ws, state.agentId, msg.issues);
    if (msg.type !== "status") return close(ws, CLOSE_BAD_MESSAGE, "unknown message type");
    this.sql.exec(
      "UPDATE agents SET last_seen = ?, status = ? WHERE id = ? AND revoked_at IS NULL",
      Date.now(),
      JSON.stringify(cleanStatus(msg)),
      state.agentId,
    );
  }

  private async authenticate(ws: WebSocket, state: Socket, msg: Record<string, unknown>): Promise<void> {
    const { nonce } = state;
    // One attempt per challenge.
    ws.serializeAttachment({ ...state, nonce: null });
    const key = this.agent(state.agentId)?.public_key;
    const ok =
      nonce !== null &&
      key !== undefined &&
      msg.type === "auth" &&
      typeof msg.signature === "string" &&
      (await verify(key, msg.signature, `libero-auth-v1\n${state.origin}\n${state.agentId}\n${nonce}`));
    if (!ok) return close(ws, CLOSE_UNAUTHENTICATED, "authentication failed");

    // Read again: the agent may have been revoked while the signature was checked.
    const row = this.agent(state.agentId);
    if (!row || row.revoked_at !== null) return close(ws, CLOSE_REVOKED, "revoked");
    if (row.approved_at === null) return close(ws, CLOSE_UNAUTHENTICATED, "waiting for approval");

    for (const other of this.ctx.getWebSockets(row.id)) {
      if (other !== ws && attachment(other)?.authed) {
        other.serializeAttachment({ ...attachment(other)!, authed: false });
        close(other, CLOSE_REPLACED, "replaced by a newer connection");
      }
    }
    ws.serializeAttachment({ ...state, nonce: null, authed: true } satisfies Socket);
    this.log(row.name, "agent.connected", row.name);
    ws.send(JSON.stringify({ v: 1, type: "ready" }));
    ws.send(this.config(row));
  }

  /** The agent sends all its open issues each time. Any that are missing from the list are over. */
  private saveIssues(ws: WebSocket, agentId: string, value: unknown): void {
    if (!Array.isArray(value) || value.length > MAX_ISSUES) return close(ws, CLOSE_BAD_MESSAGE, "bad issues");
    const now = Date.now();
    type Row = { id: number; key: string; detail: string; explanation: string; count: number };
    const open = new Map(
      this.sql.exec<Row>("SELECT id, key, detail, explanation, count FROM issues WHERE agent_id = ? AND resolved_at IS NULL", agentId)
        .toArray().map((r) => [r.key, r]));
    for (const item of value) {
      const text = (k: string, max: number) => (typeof item?.[k] === "string" ? (item[k] as string).slice(0, max) : "");
      const key = text("key", 300), title = text("title", 200), detail = text("detail", 500);
      const explanation = text("explanation", 1500);
      const count = Number.isSafeInteger(item?.count) && item.count > 0 ? (item.count as number) : 1;
      if (!key || !title) continue;
      const old = open.get(key);
      open.delete(key);
      if (!old) {
        this.sql.exec(
          "INSERT INTO issues (agent_id, key, title, detail, explanation, count, opened_at, last_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
          agentId, key, title, detail, explanation, count, now, now);
      } else if (old.detail !== detail || old.explanation !== explanation || old.count !== count) {
        this.sql.exec("UPDATE issues SET detail = ?, explanation = ?, last_at = CASE WHEN count = ? THEN last_at ELSE ? END, count = ? WHERE id = ?",
          detail, explanation, count, now, count, old.id);
      }
    }
    for (const over of open.values()) this.sql.exec("UPDATE issues SET resolved_at = ? WHERE id = ?", now, over.id);
  }

  // ---- Model calls ----

  /** Checks the agent's signature, model and credit, and sets aside the most the call could cost. */
  async startCall(req: {
    origin: string; agentId: string; time: string; nonce: string; signature: string; bodyHash: string; bodyBytes: number;
  }) {
    const refuse = (status: number, error: string) => ({ ok: false as const, status, error });
    if (!/^[A-Za-z0-9_-]{22,64}$/.test(req.nonce)) return refuse(401, "bad signature");
    const key = this.agent(req.agentId)?.public_key ?? "";
    const text = `libero-model-v1\n${req.origin}\n${req.agentId}\n${req.time}\n${req.nonce}\n${req.bodyHash}`;
    if (!(await verify(key, req.signature, text))) return refuse(401, "bad signature");
    const now = Date.now();
    if (!(Math.abs(now - Number(req.time) * 1000) <= CLOCK_SKEW_MS)) return refuse(401, "the machine's clock is wrong");

    // No awaits from here on, so two calls can't both use the last of the credit.
    const row = this.approved(req.agentId);
    if (!row) return refuse(403, "not approved");
    if (this.sql.exec("SELECT 1 FROM calls WHERE agent_id = ? AND nonce = ?", row.id, req.nonce).toArray().length) {
      return refuse(401, "repeated request");
    }
    const { model, daily_budget_usd } = assignmentOf(row);
    if (!model) return refuse(403, "no model assigned");
    const { spent } = this.sql.exec<{ spent: number }>(
      "SELECT COALESCE(SUM(cost_usd), 0) AS spent FROM calls WHERE agent_id = ? AND at >= ?", row.id, startOfDay(now)).one();
    // A token is at least one byte of text, so the size in bytes is a safe upper limit.
    const most = cost(model, req.bodyBytes + 100, MAX_OUTPUT_TOKENS);
    if (spent + most > daily_budget_usd) return refuse(402, "not enough credit left today");
    const { id } = this.sql.exec<{ id: number }>(
      "INSERT INTO calls (agent_id, nonce, at, model, cost_usd) VALUES (?, ?, ?, ?, ?) RETURNING id",
      row.id, req.nonce, now, model, most).one();
    return { ok: true as const, id, model };
  }

  /** Replaces the amount set aside with the real cost. */
  async finishCall(id: number, r: { charged: boolean; input: number; output: number; latency: number }): Promise<void> {
    const row = this.sql.exec<{ model: string }>("SELECT model FROM calls WHERE id = ?", id).toArray()[0];
    if (!row) return;
    this.sql.exec("UPDATE calls SET cost_usd = ?, input_tokens = ?, output_tokens = ?, latency_ms = ? WHERE id = ?",
      r.charged ? cost(row.model, r.input, r.output) : 0, r.input, r.output, r.latency, id);
  }

  // ---- Shared ----

  private config(row: AgentRow): string {
    const { job, options, model } = assignmentOf(row);
    const secrets = this.sql
      .exec<{ name: string; sealed: string }>("SELECT name, sealed FROM secrets WHERE agent_id = ? ORDER BY name", row.id).toArray();
    return JSON.stringify({ v: 1, type: "config", version: row.assignment_version, job, options, model: model ?? "", secrets });
  }

  private pushConfig(id: string): void {
    this.sql.exec("UPDATE agents SET assignment_version = assignment_version + 1 WHERE id = ?", id);
    const message = this.config(this.agent(id)!);
    for (const ws of this.ctx.getWebSockets(id)) if (attachment(ws)?.authed) ws.send(message);
  }

  private tidy(now: number): void {
    this.sql.exec("DELETE FROM enrollments WHERE expires_at <= ?", now);
    this.sql.exec("DELETE FROM agents WHERE approved_at IS NULL AND revoked_at IS NULL AND created_at < ?", now - PENDING_TTL_MS);
  }

  async webSocketClose(ws: WebSocket): Promise<void> {
    const state = attachment(ws);
    if (!state?.authed) return;
    ws.serializeAttachment({ ...state, authed: false });
    const row = this.agent(state.agentId);
    if (row && row.revoked_at === null) this.log(row.name, "agent.disconnected", row.name);
  }

  async webSocketError(ws: WebSocket): Promise<void> {
    await this.webSocketClose(ws);
  }

  /** Drops sockets that never proved who they are, and tidies old rows. */
  async alarm(): Promise<void> {
    const now = Date.now();
    let next = Infinity;
    for (const ws of this.ctx.getWebSockets()) {
      const state = attachment(ws);
      if (state?.authed || ws.readyState !== WebSocket.OPEN) continue;
      if (!state || now - state.openedAt >= AUTH_TIMEOUT_MS) close(ws, CLOSE_UNAUTHENTICATED, "too slow");
      else next = Math.min(next, state.openedAt + AUTH_TIMEOUT_MS);
    }
    this.tidy(now);
    this.sql.exec("DELETE FROM calls WHERE at < ?", now - 90 * DAY_MS);
    this.sql.exec("DELETE FROM issues WHERE resolved_at < ?", now - 90 * DAY_MS);
    this.sql.exec(
      "DELETE FROM events WHERE action IN ('agent.connected', 'agent.disconnected') AND at < ?",
      now - 30 * DAY_MS,
    );
    if (next < Infinity) await this.ctx.storage.setAlarm(next);
  }

  private agent(id: string): AgentRow | undefined {
    return this.sql.exec<AgentRow>("SELECT * FROM agents WHERE id = ?", id).toArray()[0];
  }

  private live(id: string): AgentRow | undefined {
    const row = this.agent(id);
    return row?.revoked_at === null ? row : undefined;
  }

  private approved(id: string): AgentRow | undefined {
    const row = this.live(id);
    return row && row.approved_at !== null ? row : undefined;
  }

  private log(actor: string, action: string, agentName: string): void {
    this.sql.exec(
      "INSERT INTO events (at, actor, action, agent_name) VALUES (?, ?, ?, ?)",
      Date.now(),
      actor,
      action,
      agentName,
    );
  }
}

// ---- Helpers ----

function assignmentOf(row: AgentRow): Assignment {
  return row.assignment ? (JSON.parse(row.assignment) as Assignment) : EMPTY;
}

/** Credit renews at midnight UTC. */
function startOfDay(now: number): number {
  return now - (now % DAY_MS);
}

/** Keeps only known fields with sane values. An agent's report is never trusted as is. */
function cleanStatus(msg: Record<string, unknown>) {
  const text = (k: string) => (typeof msg[k] === "string" ? (msg[k] as string).slice(0, 100) : null);
  const num = (k: string) => {
    const n = msg[k];
    return typeof n === "number" && Number.isFinite(n) && n >= 0 ? n : null;
  };
  return {
    hostname: text("hostname"),
    os: text("os"),
    arch: text("arch"),
    version: text("version"),
    job: text("job"),
    config_version: num("config_version"),
    cpus: num("cpus"),
    uptime_s: num("uptime_s"),
    load1: num("load1"),
    mem_used: num("mem_used"),
    mem_total: num("mem_total"),
    disk_used: num("disk_used"),
    disk_total: num("disk_total"),
  };
}
type Status = ReturnType<typeof cleanStatus>;

function parse(data: string | ArrayBuffer): Record<string, unknown> | null {
  if (typeof data !== "string" || data.length > MAX_MESSAGE) return null;
  try {
    const v = JSON.parse(data);
    return v && typeof v === "object" && v.v === 1 ? v : null;
  } catch {
    return null;
  }
}

function attachment(ws: WebSocket): Socket | null {
  return ws.deserializeAttachment() as Socket | null;
}

function close(ws: WebSocket, code: number, reason: string): void {
  try {
    ws.close(code, reason);
  } catch {
    // Already closed.
  }
}
