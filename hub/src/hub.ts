import { DurableObject } from "cloudflare:workers";
import type { Env } from "./auth";
import { jobOf, readAssignment, type Assignment } from "./assignment";
import { threadCall, type Block, type Question, type SignedCall, type Turn } from "./gateway";
import { brief, isLookup, LOOKUPS, MAX_LOOKUPS, MAX_PAID, MAX_RESULT, MAX_ROUNDS, PAID, readWakeKey, wake, type WakeKey } from "./lookups";
import { b64url, fingerprint, isKey, sha256, verify } from "./crypto";
import { cost, MAX_OUTPUT_TOKENS } from "./models";
import { KINDS, plain, send, type Channel, type Kind, type Message } from "./notify";
import { cleanEvidence, copyText, isQuiet, OUTCOMES, question, quietError, readAnswer, type Before, type Case, type Earlier, type Evidence, type Said, type Snapshot } from "./threads";
import { fromSlack, heardInSlack, lasts, readCommand, readEvent, readTag, slack, slackLine } from "./slack";
import { cut, type Heard, type Line } from "./talk";
import { again, CountedSql, counted, Meter, request } from "./usage";
import { around, cleanPlace, placeLines, type Known, type Place } from "./place";
import { connect, hookSecret, readUpdate, telegram, telegramLine } from "./telegram";
import { hasVault, isSealed, NO_VAULT, seal, unseal } from "./vault";
import { isOld, LATEST } from "./version";

const CODE_TTL_MS = 15 * 60_000;
const CODE_TTL_MANY_MS = 3_600_000; // for several machines, which may take a while
const PENDING_TTL_MS = 24 * 3_600_000;
const CLOCK_SKEW_MS = 120_000;
const MAX_ISSUES = 20;
const MAX_SECRETS = 10;
const AUTH_TIMEOUT_MS = 10_000;
const STALE_AFTER_MS = 150_000; // two and a half heartbeats
const DOWN_AFTER_MS = 180_000;
const SWEEP_MS = 300_000;
const EXPLAIN_WAIT_MS = 45_000; // time for the AI explanation to arrive before an issue is sent
const ALERTS_PER_HOUR = 30; // sent per agent; more are only kept on the page
const SEND_TRIES = 6;
const MAX_CHANNELS = 10;
const DAY_MS = 86_400_000;
const BUCKET_MS = 600_000; // history keeps the highest value of each 10 minutes
const HISTORY_MS = 30 * DAY_MS;
const CHECK_WAIT_MS = 30_000;
const KEEP_CHECKS = 10;
const TRIM_EVERY_MS = 6 * 3_600_000; // adding up the sizes reads every row, so not at each alarm
const DEFAULT_LIMIT_MB = 20;
const DEFAULT_KEEP_DAYS = 90;
const MAX_MESSAGE = 65_536;
const MAX_SAID = 200; // messages in one thread
const MAX_NOTES = 50; // for one agent
const ANSWER_WAIT_MS = 90_000;
const CLOSE_AFTER_MS = 15 * 60_000; // a Slack thread that nobody wrote in is marked as closed
const LOOK_WAIT_MS = 15 * 60_000; // if the agent can't be woken, its next scheduled run brings the answer
const LOOK_AGAIN_MS = 120_000; // when a function that took a lookup didn't bring it back
const SAME_PAID_MS = 3_600_000; // the same paid lookup is not bought twice in this time
const MAX_JOB_ISSUES = 50; // for one job in a report
const MAX_NOTES_PER_HOUR = 100;
const LIVE = "aws-live:"; // events. They are over when nothing like them happened for a week.
const LIVE_DAYS = 7;
const EXPLAIN_TRIES = 3;
const EXPLAIN_AGAIN_MS = 300_000; // one run at a time asks the model about an issue

// Close codes the agent acts on.
const CLOSE_REPLACED = 4000;
const CLOSE_UNAUTHENTICATED = 4001;
const CLOSE_BAD_MESSAGE = 4002;
const CLOSE_REVOKED = 4003;

type Socket = { agentId: string; authed: boolean; nonce: string | null; origin: string; openedAt: number; ip: string | null };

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
  down_at: number | null;
  connected_at: number | null;
  ip: string | null;
  muted_until: number | null;
  told_version: string | null;
  limit_mb: number | null;
  keep_days: number | null;
  runs: string | null;
  facts: string | null;
  wake: string | null;
  wake_id: string | null;
  wake_at: number | null;
  wake_error: string | null;
  run_asked: number | null;
  place: string | null;
  place_at: number | null;
};

/** One thing the AI wants to see. */
type Want = { id: string; name: string; input: unknown; taken_at: number; ok: boolean; output: string | null };
/** A question that the AI is still looking things up for. `wants` is what it asked for last. */
type LookRow = { issue_id: number; agent_id: string; at: number; step_at: number; rounds: number; looked: number; paid: number; question: string; wants: string; offers: string; names: string };

/** What the hub keeps for each agent, and about how many bytes a row takes. */
const STORED = {
  history: [["metrics", "75"]],
  checks: [["checks", "70 + length(CAST(what || actor || output AS BLOB))"]],
  alerts: [["alerts", "110 + length(CAST(agent_name || title || detail AS BLOB))"], ["issues", "110 + length(CAST(key || title || detail || explanation || evidence AS BLOB))"], ["messages", "70 + length(CAST(actor || text AS BLOB))"]],
  usage: [["calls", "190"]],
} as const;
type Stored = keyof typeof STORED;

type IssueRow = {
  id: number; agent_id: string; key: string; title: string; detail: string; explanation: string; count: number;
  opened_at: number; last_at: number; dismissed_at: number | null; resolved_at: number | null;
  evidence: string; snapshot: string | null; outcome: string | null; outcome_note: string; asking_at: number; handled_at: number;
};
type NoteRow = { id: number; at: number; actor: string; text: string; quiet: string };

type CheckRow = { id: number; what: string; actor: string; at: number; done_at: number | null; ok: number | null; output: string };

type ChannelRow = {
  id: number; type: Channel["type"]; config: string; hint: string; kinds: string; agents: string; page: string;
  last_error: string | null; last_ok_at: number | null; wait: number;
};

/** A message in a chat app that people can answer. `issue_id` is set when someone did, or when it was about an issue from the start. `asked` is the last message that a person wrote. */
type TalkRow = { channel_id: number; root: string; alert_id: number | null; issue_id: number | null; last_at: number; closed: number; asked: string | null; asked_at: number };

export class Hub extends DurableObject<Env> {
  private sql: CountedSql;
  meter: Meter;
  private downAfter: number;
  private closeAfter: number;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql = new CountedSql(ctx.storage.sql);
    this.meter = new Meter(this.sql);
    this.downAfter = (env.DEV_ADMIN === "1" && Number(env.TEST_DOWN_AFTER_MS)) || DOWN_AFTER_MS;
    this.closeAfter = (env.DEV_ADMIN === "1" && Number(env.TEST_CLOSE_AFTER_MS)) || CLOSE_AFTER_MS;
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
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, kind TEXT NOT NULL,
        agent_id TEXT NOT NULL, agent_name TEXT NOT NULL, issue_id INTEGER, title TEXT NOT NULL, detail TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS alerts_agent ON alerts (agent_id, id);
      CREATE TABLE IF NOT EXISTS channels (
        id INTEGER PRIMARY KEY AUTOINCREMENT, type TEXT NOT NULL, config TEXT NOT NULL, hint TEXT NOT NULL,
        kinds TEXT NOT NULL, agents TEXT NOT NULL, page TEXT NOT NULL, last_error TEXT, last_ok_at INTEGER);
      CREATE TABLE IF NOT EXISTS deliveries (
        alert_id INTEGER NOT NULL, channel_id INTEGER NOT NULL, tries INTEGER NOT NULL, next_at INTEGER NOT NULL,
        PRIMARY KEY (alert_id, channel_id));
    `);
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS metrics (
        agent_id TEXT NOT NULL, at INTEGER NOT NULL, mem REAL, disk REAL, load REAL, PRIMARY KEY (agent_id, at)) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS checks (
        id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT NOT NULL, what TEXT NOT NULL, actor TEXT NOT NULL,
        at INTEGER NOT NULL, done_at INTEGER, ok INTEGER, output TEXT NOT NULL DEFAULT '');
      CREATE INDEX IF NOT EXISTS checks_agent ON checks (agent_id, id);
    `);
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS talks (
        channel_id INTEGER NOT NULL, root TEXT NOT NULL, alert_id INTEGER, issue_id INTEGER, last_at INTEGER NOT NULL, closed INTEGER NOT NULL DEFAULT 0,
        asked TEXT, asked_at INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (channel_id, root)) WITHOUT ROWID;
      CREATE INDEX IF NOT EXISTS talks_issue ON talks (issue_id);
      CREATE INDEX IF NOT EXISTS talks_open ON talks (last_at) WHERE closed = 0;
      -- Telegram has no threads, so the hub remembers which conversation each message belongs to.
      CREATE TABLE IF NOT EXISTS talk_messages (channel_id INTEGER NOT NULL, id TEXT NOT NULL, root TEXT NOT NULL, PRIMARY KEY (channel_id, id)) WITHOUT ROWID;
      -- Seen messages, so that nothing is answered twice.
      CREATE TABLE IF NOT EXISTS seen (key TEXT PRIMARY KEY, until INTEGER NOT NULL) WITHOUT ROWID;
    `);
    this.sql.exec(`
      -- Questions that are being looked up in AWS, and the paid lookups of the last days.
      CREATE TABLE IF NOT EXISTS looks (
        issue_id INTEGER PRIMARY KEY, agent_id TEXT NOT NULL, at INTEGER NOT NULL, step_at INTEGER NOT NULL, rounds INTEGER NOT NULL, looked INTEGER NOT NULL,
        paid INTEGER NOT NULL, question TEXT NOT NULL, wants TEXT NOT NULL, offers TEXT NOT NULL, names TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS paid_lookups (
        id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT NOT NULL, at INTEGER NOT NULL, what TEXT NOT NULL, output TEXT);
    `);
    if (this.sql.exec("SELECT 1 FROM sqlite_master WHERE name = 'slack_threads'").toArray().length) {
      this.sql.exec("INSERT OR IGNORE INTO talks (channel_id, root, alert_id, issue_id, last_at, closed) SELECT channel_id, ts, alert_id, issue_id, last_at, closed FROM slack_threads; DROP TABLE slack_threads");
    }
    if (!this.sql.exec<{ name: string }>("PRAGMA table_info(enrollments)").toArray().some((c) => c.name === "uses")) {
      // How many machines may still use the code, whether they are numbered, and the jobs they start with.
      this.sql.exec("ALTER TABLE enrollments ADD COLUMN uses INTEGER NOT NULL DEFAULT 1; ALTER TABLE enrollments ADD COLUMN numbered INTEGER NOT NULL DEFAULT 0; ALTER TABLE enrollments ADD COLUMN assignment TEXT");
    }
    if (!this.sql.exec<{ name: string }>("PRAGMA table_info(channels)").toArray().some((c) => c.name === "wait")) {
      // Steps: a channel with a wait (in minutes) hears about an alert only if nobody reacted to it by then.
      this.sql.exec(`
        ALTER TABLE channels ADD COLUMN wait INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE deliveries ADD COLUMN delay INTEGER NOT NULL DEFAULT 0;
        CREATE TABLE told (alert_id INTEGER NOT NULL, channel_id INTEGER NOT NULL, PRIMARY KEY (alert_id, channel_id)) WITHOUT ROWID;
      `);
    }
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
    if (!columns.includes("down_at")) this.sql.exec("ALTER TABLE agents ADD COLUMN down_at INTEGER");
    if (!columns.includes("ip")) {
      this.sql.exec("ALTER TABLE agents ADD COLUMN connected_at INTEGER; ALTER TABLE agents ADD COLUMN ip TEXT");
    }
    if (!columns.includes("limit_mb")) {
      this.sql.exec("ALTER TABLE agents ADD COLUMN limit_mb INTEGER; ALTER TABLE agents ADD COLUMN keep_days INTEGER");
    }
    if (!columns.includes("runs")) {
      // For agents that wake up on a schedule: when each job last ran, and what their page shows.
      this.sql.exec("ALTER TABLE agents ADD COLUMN runs TEXT; ALTER TABLE agents ADD COLUMN facts TEXT");
      this.sql.exec("ALTER TABLE issues ADD COLUMN explain_tries INTEGER NOT NULL DEFAULT 0; ALTER TABLE issues ADD COLUMN explain_at INTEGER NOT NULL DEFAULT 0");
      // Signed requests and AWS events that were already handled, until they can't come again.
      this.sql.exec("CREATE TABLE IF NOT EXISTS seen (key TEXT PRIMARY KEY, until INTEGER NOT NULL) WITHOUT ROWID");
    }
    if (!this.sql.exec("SELECT 1 FROM sqlite_master WHERE name = 'messages'").toArray().length) {
      // Threads: each issue keeps its evidence, what was said about it and how it ended.
      this.sql.exec(`
        ALTER TABLE issues ADD COLUMN evidence TEXT NOT NULL DEFAULT '';
        ALTER TABLE issues ADD COLUMN snapshot TEXT;
        ALTER TABLE issues ADD COLUMN outcome TEXT;
        ALTER TABLE issues ADD COLUMN outcome_note TEXT NOT NULL DEFAULT '';
        ALTER TABLE issues ADD COLUMN asking_at INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE checks ADD COLUMN issue_id INTEGER;
        CREATE TABLE notes (
          id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT NOT NULL, at INTEGER NOT NULL, actor TEXT NOT NULL, text TEXT NOT NULL, quiet TEXT NOT NULL);
        CREATE INDEX notes_agent ON notes (agent_id);
        CREATE TABLE messages (
          id INTEGER PRIMARY KEY AUTOINCREMENT, issue_id INTEGER NOT NULL, agent_id TEXT NOT NULL, at INTEGER NOT NULL,
          kind TEXT NOT NULL, actor TEXT NOT NULL, text TEXT NOT NULL, offers TEXT);
        CREATE INDEX messages_issue ON messages (issue_id);
        CREATE INDEX messages_agent ON messages (agent_id);
        CREATE INDEX issues_key ON issues (agent_id, key);
        CREATE TRIGGER messages_gone AFTER DELETE ON issues BEGIN DELETE FROM messages WHERE issue_id = OLD.id; END;
      `);
    }
    if (!this.sql.exec<{ name: string }>("PRAGMA table_info(issues)").toArray().some((c) => c.name === "handled_at")) {
      this.sql.exec("ALTER TABLE issues ADD COLUMN handled_at INTEGER NOT NULL DEFAULT 0"); // when the other channels were told that someone is on it
    }
    if (!columns.includes("wake")) {
      this.sql.exec("ALTER TABLE agents ADD COLUMN wake TEXT; ALTER TABLE agents ADD COLUMN wake_id TEXT; ALTER TABLE agents ADD COLUMN wake_at INTEGER; ALTER TABLE agents ADD COLUMN wake_error TEXT");
    }
    if (!columns.includes("place")) {
      // Where it runs, and when someone asked for a full run that it doesn't know of yet.
      this.sql.exec("ALTER TABLE agents ADD COLUMN place TEXT; ALTER TABLE agents ADD COLUMN place_at INTEGER; ALTER TABLE agents ADD COLUMN run_asked INTEGER");
    }
    if (!columns.includes("muted_until")) {
      this.sql.exec("ALTER TABLE agents ADD COLUMN muted_until INTEGER; ALTER TABLE agents ADD COLUMN told_version TEXT");
      // Channels that wanted every type of alert also want the two new ones.
      this.sql.exec("UPDATE channels SET kinds = ? WHERE kinds = ?", JSON.stringify(KINDS), JSON.stringify(KINDS.slice(0, 6)));
    }
  }

  // ---- Admin ----

  /** With several machines, the code works once for each, and they are called name-1, name-2 and so on. */
  @request async createEnrollment(name: string, machines: number, start: Assignment | null, actor: string) {
    // It becomes an argument of the install command, so it must not look like an option.
    let code: string;
    do code = b64url(crypto.getRandomValues(new Uint8Array(32)));
    while (code.startsWith("-"));
    const hash = b64url(await sha256(code));
    const now = Date.now();
    this.tidy(now);
    if (machines === 1 && this.nameTaken(name)) return { ok: false as const, error: "An agent already has that name." };
    // A new code for the same name cancels the previous one.
    this.sql.exec("DELETE FROM enrollments WHERE name = ?", name);
    const until = now + (machines > 1 ? CODE_TTL_MANY_MS : CODE_TTL_MS);
    this.sql.exec("INSERT INTO enrollments (code_hash, name, expires_at, uses, numbered, assignment) VALUES (?, ?, ?, ?, ?, ?)",
      hash, name, until, machines, machines > 1 ? 1 : 0, start && JSON.stringify(start));
    this.log(actor, "enrollment.created", name);
    return { ok: true as const, code, expires_at: until };
  }

  private nameTaken(name: string): boolean {
    return this.sql.exec("SELECT 1 FROM agents WHERE name = ? AND revoked_at IS NULL", name).toArray().length > 0;
  }

  /** Lets a pending agent in. The admin sends the fingerprint they compared, so what is approved is what they saw. */
  @request async approve(id: string, seen: string, actor: string): Promise<string | null> {
    const row = this.live(id);
    if (!row) return "No such agent.";
    if (!row.box_key) return "This agent enrolled with an old version. Revoke it and enroll it again.";
    if ((await fingerprint(row.public_key, row.box_key)) !== seen) return "The fingerprint does not match.";
    const changed = this.sql.exec(
      "UPDATE agents SET approved_at = ? WHERE id = ? AND approved_at IS NULL AND revoked_at IS NULL", Date.now(), id);
    if (changed.rowsWritten) {
      this.log(actor, "agent.approved", row.name);
      this.dropApprovalMessages(id);
    }
    await this.schedule(Date.now() + SWEEP_MS);
    return null;
  }

  /** A retry must not ask for an approval that was already decided. */
  private dropApprovalMessages(id: string): void {
    this.sql.exec("DELETE FROM deliveries WHERE alert_id IN (SELECT id FROM alerts WHERE agent_id = ? AND kind = 'approval')", id);
  }

  @request async revoke(id: string, actor: string): Promise<string | null> {
    const row = this.agent(id);
    if (!row) return "No such agent.";
    if (row.revoked_at === null) {
      const now = Date.now();
      this.sql.exec("UPDATE agents SET revoked_at = ?, assignment = NULL, wake = NULL, wake_id = NULL, place = NULL WHERE id = ?", now, id);
      for (const table of ["secrets", "metrics", "checks", "notes", "looks", "paid_lookups"]) this.sql.exec(`DELETE FROM ${table} WHERE agent_id = ?`, id);
      this.sql.exec("UPDATE issues SET resolved_at = ? WHERE agent_id = ? AND resolved_at IS NULL", now, id);
      this.dropApprovalMessages(id);
      this.log(actor, row.approved_at === null ? "agent.rejected" : "agent.revoked", row.name);
    }
    for (const ws of this.ctx.getWebSockets(id)) close(ws, CLOSE_REVOKED, "revoked");
    return null;
  }

  @request async assign(id: string, assignment: Assignment, actor: string): Promise<string | null> {
    const row = this.approved(id);
    if (!row) return "Approve the agent first.";
    // The agent starts over with a job that changed, so nothing was really resolved and nobody needs to hear about it.
    const old = new Set(readAssignment(row.assignment).jobs.map((j) => JSON.stringify(j)));
    const same = new Set<string>(assignment.jobs.filter((j) => old.has(JSON.stringify(j))).map((j) => j.job));
    for (const i of this.sql.exec<{ id: number; key: string }>("SELECT id, key FROM issues WHERE agent_id = ? AND resolved_at IS NULL", id).toArray()) {
      if (!same.has(jobOf(i.key))) this.sql.exec("UPDATE issues SET resolved_at = ? WHERE id = ?", Date.now(), i.id);
    }
    const runs = JSON.parse(row.runs ?? "{}") as Record<string, number>;
    for (const job of Object.keys(runs)) if (!same.has(job)) delete runs[job]; // a changed job runs at the next wake-up
    this.sql.exec("UPDATE agents SET assignment = ?, runs = ? WHERE id = ?", JSON.stringify(assignment), JSON.stringify(runs), id);
    this.log(actor, "agent.assigned", row.name);
    this.pushConfig(id);
    return null;
  }

  /**
   * Wakes an agent now, and has it run all its jobs. Only one that sleeps between its runs can be woken: the others
   * are awake as long as they are connected, and no hub can reach a machine that is off. Returns what happened.
   */
  @request async wakeNow(id: string, actor: string): Promise<{ error: string } | { error: null; note: string }> {
    const row = this.approved(id), now = Date.now();
    if (!row) return { error: "Approve the agent first." };
    const status = row.status ? (JSON.parse(row.status) as Status) : null;
    if (status?.platform !== "aws") {
      const seen = row.last_seen === null ? "It has never reported." : `It last reported ${since(now - row.last_seen)}.`;
      return this.stateOf(row, now) === "online" ? { error: null, note: `It is awake and connected. ${seen}` }
        : { error: `It can't be woken from here, because agents call the hub and not the other way around. ${seen} Its machine, network or service is down.` };
    }
    const every = `${Math.round((status.every_s ?? 600) / 60)} minutes`;
    if (row.run_asked && row.wake_at && now - row.wake_at < 60_000 && !row.wake_error) return { error: null, note: "It was woken a moment ago. Give it a minute." };
    this.sql.exec("UPDATE agents SET runs = NULL, run_asked = ? WHERE id = ?", now, id);
    this.log(actor, "agent.run", row.name);
    if (!this.allows(row, "aws-ask")) return { error: null, note: `It runs all its jobs at its next wake-up, within ${every}. To wake it at any time, allow AWS questions on its page, because that makes the key for it.` };
    const error = await this.callUp(row);
    if (error) return { error: null, note: `I can't wake it right now, so it runs all its jobs within ${every}. ${error}` };
    return { error: null, note: isOld(status.version) ? `It is awake, but this version only answers questions then. It runs all its jobs within ${every}. Update it to have them run at once.` : "It is awake, and runs all its jobs now." };
  }

  /** `sealed` was encrypted in the admin's browser to this agent's key. The hub can't read it. */
  @request async putSecret(id: string, name: string, sealed: string, actor: string): Promise<string | null> {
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

  @request async deleteSecret(id: string, name: string, actor: string): Promise<string | null> {
    const row = this.approved(id);
    if (!row) return "No such agent.";
    this.sql.exec("DELETE FROM secrets WHERE agent_id = ? AND name = ?", id, name);
    this.log(actor, "secret.deleted", row.name);
    this.pushConfig(id);
    return null;
  }

  /** Holds this agent's messages back. What is still true when the time is up is sent then. */
  @request async mute(id: string, minutes: number, actor: string): Promise<string | null> {
    const row = this.approved(id);
    if (!row) return "Approve the agent first.";
    const until = minutes ? Date.now() + minutes * 60_000 : null;
    this.sql.exec("UPDATE agents SET muted_until = ? WHERE id = ?", until, id);
    this.sql.exec("UPDATE deliveries SET next_at = ? + delay WHERE tries = 0 AND alert_id IN (SELECT id FROM alerts WHERE agent_id = ?)", until ?? Date.now(), id);
    this.log(actor, until ? "agent.muted" : "agent.unmuted", row.name);
    await this.schedule(until ?? Date.now());
    return null;
  }

  private stored(id: string) {
    return (Object.keys(STORED) as Stored[]).map((what) => {
      const sums = STORED[what].map(([table, bytes]) =>
        this.sql.exec<{ rows: number; bytes: number }>(`SELECT COUNT(*) AS rows, COALESCE(SUM(${bytes}), 0) AS bytes FROM ${table} WHERE agent_id = ?`, id).one());
      return { what, rows: sums.reduce((n, s) => n + s.rows, 0), bytes: sums.reduce((n, s) => n + s.bytes, 0) };
    });
  }

  /** How much is kept in all, and for each agent, including deleted ones that left something behind. */
  @request async storage() {
    const names = new Map<string, { name: string; gone: boolean }>();
    // A machine that was never approved has no row any more, only its alert.
    for (const a of this.sql.exec<{ id: string; name: string }>("SELECT DISTINCT agent_id AS id, agent_name AS name FROM alerts").toArray()) names.set(a.id, { name: a.name, gone: true });
    for (const a of this.sql.exec<AgentRow>("SELECT * FROM agents").toArray()) names.set(a.id, { name: a.name, gone: a.revoked_at !== null });
    const agents = [...names].map(([id, a]) => ({ id, ...a, bytes: this.stored(id).reduce((n, s) => n + s.bytes, 0) }))
      .filter((a) => a.bytes || !a.gone).sort((a, b) => b.bytes - a.bytes);
    return { total: this.sql.databaseSize, agents };
  }

  /** How much of an agent's data to keep: a size, a time, and whichever is reached first. */
  @request async limitStorage(id: string, mb: number, days: number, actor: string): Promise<string | null> {
    if (!this.approved(id)) return "No such agent.";
    this.sql.exec("UPDATE agents SET limit_mb = ?, keep_days = ? WHERE id = ?", mb, days, id);
    const row = this.approved(id)!;
    this.log(actor, "agent.storage", row.name);
    this.trim(row);
    return null;
  }

  private trimAll(): void {
    this.sql.exec("INSERT OR REPLACE INTO settings VALUES ('trimmed_at', ?)", Date.now());
    for (const row of this.sql.exec<AgentRow>("SELECT * FROM agents").toArray()) this.trim(row);
  }

  /** Deletes an agent's data that is too old, and then the oldest once it has more than its limit, down to 80% of it. */
  private trim({ id, name, limit_mb, keep_days }: AgentRow): void {
    const now = Date.now(), limit = (limit_mb ?? DEFAULT_LIMIT_MB) * 1e6;
    const kept = "id NOT IN (SELECT alert_id FROM deliveries)";
    const keepCalls = Math.min(startOfDay(now), now - 2 * CLOCK_SKEW_MS);
    // What can grow fast goes first. The same rows stay as when someone deletes the data by hand.
    const steps: [Stored, string, string, string][] = [
      ["alerts", "alerts", "id", kept], ["alerts", "issues", "id", "resolved_at IS NOT NULL"],
      ["usage", "calls", "id", `at < ${keepCalls}`], ["history", "metrics", "at", "1"], ["checks", "checks", "id", "1"],
    ];
    const oldest = now - (keep_days ?? DEFAULT_KEEP_DAYS) * DAY_MS;
    for (const [, table, , may] of steps) {
      this.sql.exec(`DELETE FROM ${table} WHERE agent_id = ? AND ${may} AND ${table === "issues" ? "resolved_at" : "at"} < ?`, id, oldest);
    }
    let over = this.stored(id).reduce((n, s) => n + s.bytes, 0) - limit;
    if (over <= 0) return;
    over += 0.2 * limit;
    for (const [what, table, order, may] of steps) {
      if (over <= 0) break;
      const bytes = STORED[what].find(([t]) => t === table)![1];
      const { rows, size } = this.sql.exec<{ rows: number; size: number }>(
        `SELECT COUNT(*) AS rows, COALESCE(SUM(${bytes}), 0) AS size FROM ${table} WHERE agent_id = ? AND ${may}`, id).one();
      if (!rows) continue;
      const n = Math.min(rows, Math.ceil((rows * over) / size));
      this.sql.exec(`DELETE FROM ${table} WHERE agent_id = ?1 AND ${may} AND ${order} <= (SELECT ${order} FROM ${table} WHERE agent_id = ?1 AND ${may} ORDER BY ${order} LIMIT 1 OFFSET ?2)`, id, n - 1);
      over -= (size * n) / rows;
    }
    this.log("hub", "agent.trimmed", name);
  }

  /** Deletes stored data. Issues that are open now stay, and so does what the hub needs to keep its limits. */
  @request async purge(id: string, what: string, actor: string): Promise<string | null> {
    if (what !== "all" && !Object.hasOwn(STORED, what)) return "Unknown data.";
    const row = this.agent(id), gone = !row || row.revoked_at !== null, now = Date.now();
    const name = row?.name ?? this.sql.exec<{ name: string }>("SELECT agent_name AS name FROM alerts WHERE agent_id = ? LIMIT 1", id).toArray()[0]?.name;
    if (!name) return "No such agent.";
    const wants = (w: Stored) => what === "all" || what === w;
    if (wants("history")) this.sql.exec("DELETE FROM metrics WHERE agent_id = ?", id);
    if (wants("checks")) this.sql.exec("DELETE FROM checks WHERE agent_id = ?", id);
    if (wants("alerts")) {
      // Not the ones that still have to be sent.
      this.sql.exec("DELETE FROM alerts WHERE agent_id = ? AND id NOT IN (SELECT alert_id FROM deliveries)", id);
      this.sql.exec("DELETE FROM issues WHERE agent_id = ? AND resolved_at IS NOT NULL", id);
    }
    if (wants("usage")) {
      // Today's calls count towards the daily credit, and recent ones stop a request from being used twice.
      const keep = Math.min(startOfDay(now), now - 2 * CLOCK_SKEW_MS);
      this.sql.exec("DELETE FROM calls WHERE agent_id = ? AND at < ?", id, gone ? now - 2 * CLOCK_SKEW_MS : keep);
    }
    // The row itself stays: it is how the hub tells a deleted agent to stop for good.
    if (gone && what === "all") this.sql.exec("UPDATE agents SET status = NULL, ip = NULL, facts = NULL, place = NULL WHERE id = ?", id);
    this.log(actor, "agent.purged", name);
    return null;
  }

  /** Asks a connected agent for one of the read-only checks it offers. The machine's own policy decides what those are. */
  @request async runCheck(id: string, what: string, actor: string, issue: number | null = null) {
    const refuse = (error: string) => ({ ok: false as const, error });
    const row = this.approved(id);
    if (!row) return refuse("No such agent.");
    const offered = row.status ? ((JSON.parse(row.status) as Status).checks ?? []) : [];
    if (!offered.includes(what)) return refuse("This machine doesn't allow that check.");
    const ws = this.ctx.getWebSockets(id).find((w) => attachment(w)?.authed);
    if (!ws) return refuse("The agent is not connected.");
    const now = Date.now();
    const { n } = this.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM checks WHERE agent_id = ? AND done_at IS NULL AND at > ?", id, now - CHECK_WAIT_MS).one();
    if (n >= 3) return refuse("Wait for the other checks to finish.");
    const { id: check } = this.sql.exec<{ id: number }>(
      "INSERT INTO checks (agent_id, what, actor, at, issue_id) VALUES (?, ?, ?, ?, ?) RETURNING id", id, what, actor, now, issue).one();
    // The output may be private, so only the last ones are kept.
    this.sql.exec("DELETE FROM checks WHERE agent_id = ?1 AND id <= (SELECT id FROM checks WHERE agent_id = ?1 ORDER BY id DESC LIMIT 1 OFFSET ?2)", id, KEEP_CHECKS);
    this.log(actor, "check.run", row.name);
    ws.send(JSON.stringify({ v: 1, type: "check", id: check, check: what }));
    return { ok: true as const, id: check };
  }

  @request async check(id: number) {
    const row = this.sql.exec<CheckRow>("SELECT id, what, actor, at, done_at, ok, output FROM checks WHERE id = ?", id).toArray()[0];
    return row ? showCheck(row) : null;
  }

  private saveCheck(ws: WebSocket, agentId: string, msg: Record<string, unknown>): void {
    if (!Number.isSafeInteger(msg.id) || typeof msg.output !== "string") return close(ws, CLOSE_BAD_MESSAGE, "bad check");
    // An agent can only answer what it was asked, and only once.
    const output = msg.output.slice(0, 17_000);
    const done = this.sql.exec<{ what: string; issue_id: number | null; actor: string }>(
      "UPDATE checks SET done_at = ?, ok = ?, output = ? WHERE id = ? AND agent_id = ? AND done_at IS NULL RETURNING what, issue_id, actor",
      Date.now(), msg.ok === true ? 1 : 0, output, msg.id as number, agentId).toArray()[0];
    // Asked for in a thread: the answer belongs there too, and stays when the check itself is no longer kept.
    if (!done?.issue_id || !this.issue(done.issue_id)) return;
    this.say(done.issue_id, agentId, "check", done.what, output || "No output.");
    if (fromChat(done.actor)) this.tell(done.issue_id, (l) => `${l.escape(done.what)}:\n${l.block(output || "No output.")}`);
  }

  /** Hides an issue. It stays hidden until it is resolved and happens again. */
  @request async dismissIssue(id: number, actor: string): Promise<string | null> {
    const row = this.sql.exec<{ name: string }>(
      "SELECT a.name FROM issues i JOIN agents a ON a.id = i.agent_id WHERE i.id = ? AND i.dismissed_at IS NULL", id).toArray()[0];
    if (!row) return "No such issue.";
    this.sql.exec("UPDATE issues SET dismissed_at = ? WHERE id = ?", Date.now(), id);
    this.sql.exec("DELETE FROM deliveries WHERE tries = 0 AND alert_id IN (SELECT id FROM alerts WHERE issue_id = ?)", id);
    this.log(actor, "issue.dismissed", row.name);
    return null;
  }

  // ---- Notifications ----

  @request async addChannel(channel: Channel, hint: string, kinds: string[], agents: string[], wait: number, page: string, actor: string) {
    const { n } = this.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM channels").one();
    if (n >= MAX_CHANNELS) return { ok: false as const, error: `${MAX_CHANNELS} channels at most.` };
    if (!hasVault(this.env)) return { ok: false as const, error: NO_VAULT };
    if (channel.type === "slackapp") {
      const me = await slack(this.env, channel.config.token!, "auth.test", {});
      if (me.error) return { ok: false as const, error: me.error };
      channel.config.bot = String(me.data.user_id ?? "");
    }
    if (channel.type === "telegram" && channel.config.users) {
      const hook = await connect(this.env, channel.config.token!, this.env.AGENT_URL || page);
      if (hook.error !== null) return { ok: false as const, error: hook.error };
      channel.config.bot = hook.bot;
    }
    const config = await seal(this.env, `channel:${channel.type}`, JSON.stringify(channel.config));
    const { id } = this.sql.exec<{ id: number }>(
      "INSERT INTO channels (type, config, hint, kinds, agents, wait, page) VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id",
      channel.type, config, hint, JSON.stringify(cleanKinds(kinds)), JSON.stringify(agents), wait, page).one();
    this.log(actor, "channel.added", channel.type);
    return { ok: true as const, id };
  }

  @request async filterChannel(id: number, kinds: string[], agents: string[], wait: number, actor: string): Promise<string | null> {
    const row = this.channel(id);
    if (!row) return "No such channel.";
    this.sql.exec("UPDATE channels SET kinds = ?, agents = ?, wait = ? WHERE id = ?", JSON.stringify(cleanKinds(kinds)), JSON.stringify(agents), wait, id);
    this.log(actor, "channel.changed", row.type);
    return null;
  }

  @request async deleteChannel(id: number, actor: string): Promise<string | null> {
    const row = this.channel(id);
    if (!row) return "No such channel.";
    this.sql.exec("DELETE FROM channels WHERE id = ?", id);
    this.sql.exec("DELETE FROM deliveries WHERE channel_id = ?", id);
    for (const table of ["talks", "talk_messages"]) this.sql.exec(`DELETE FROM ${table} WHERE channel_id = ?`, id);
    if (row.type === "telegram") await this.unhook(row);
    this.log(actor, "channel.deleted", row.type);
    return null;
  }

  @request async testChannel(id: number): Promise<string | null> {
    const row = this.channel(id);
    if (!row) return "No such channel.";
    return this.sendTo(row, {
      kind: "test", agent: "", title: "Libero can reach you here", detail: "This is a test.", explanation: "", at: Date.now(), url: row.page,
    });
  }

  private channel(id: number): ChannelRow | undefined {
    return this.sql.exec<ChannelRow>("SELECT * FROM channels WHERE id = ?", id).toArray()[0];
  }

  /** The channel's address or token. Null if it was sealed with a VAULT_KEY that is gone. */
  private async open(row: ChannelRow): Promise<Record<string, string> | null> {
    const text = isSealed(row.config) ? await unseal(this.env, `channel:${row.type}`, row.config) : row.config;
    return text === null ? null : (JSON.parse(text) as Record<string, string>);
  }

  /** Channels from before there was a VAULT_KEY. */
  private async sealOld(): Promise<void> {
    if (!hasVault(this.env)) return;
    for (const row of this.sql.exec<ChannelRow>("SELECT * FROM channels WHERE config LIKE '{%'").toArray()) {
      this.sql.exec("UPDATE channels SET config = ? WHERE id = ?", await seal(this.env, `channel:${row.type}`, row.config), row.id);
    }
  }

  private async sendTo(row: ChannelRow, message: Message, about?: { alert: number; issue: number | null }): Promise<string | null> {
    const config = await this.open(row);
    const error = !config ? "The hub's VAULT_KEY changed, so it can't read this any more. Remove the channel and add it again."
      : this.line(row, config) ? await this.sendTalk(row, this.line(row, config)!, message, about)
      : await send(this.env, { type: row.type, config }, message);
    if (error) this.sql.exec("UPDATE channels SET last_error = ? WHERE id = ?", error, row.id);
    else this.sql.exec("UPDATE channels SET last_error = NULL, last_ok_at = ? WHERE id = ?", Date.now(), row.id);
    return error;
  }

  /** Keeps an alert for the page, and queues it for each channel that wants it. */
  private alert(kind: Kind, agent: { id: string; name: string }, title: string, detail = "", more: { issue?: number; wait?: number; quiet?: boolean } = {}): void {
    const now = Date.now();
    const { n } = this.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM alerts WHERE agent_id = ? AND at > ? AND kind != 'activity'", agent.id, now - 3_600_000).one();
    if (n >= ALERTS_PER_HOUR * 5) return; // an agent gone wild must not fill the database
    const { id } = this.sql.exec<{ id: number }>(
      "INSERT INTO alerts (at, kind, agent_id, agent_name, issue_id, title, detail) VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id",
      now, kind, agent.id, agent.name, more.issue ?? null, title, detail).one();
    if (n >= ALERTS_PER_HOUR || more.quiet) return;
    const muted = this.sql.exec<{ muted_until: number | null }>("SELECT muted_until FROM agents WHERE id = ?", agent.id).toArray()[0]?.muted_until ?? 0;
    // A restart during maintenance is expected. Anything else waits, and goes out if it is still true.
    if (muted > now && kind === "restart") return;
    const at = Math.max(now + (more.wait ?? 0), muted);
    const channels = this.sql.exec<ChannelRow>("SELECT * FROM channels").toArray().filter((c) => {
      const agents = JSON.parse(c.agents) as string[];
      return (JSON.parse(c.kinds) as string[]).includes(kind) && (!agents.length || agents.includes(agent.id));
    });
    if (!channels.length) return;
    // The first step is the first one that wants this alert, whatever its wait says.
    const first = Math.min(...channels.map((c) => c.wait)), before = this.toldBefore(kind, agent.id, more.issue);
    for (const c of channels) {
      // Later steps are for what needs someone. That it is over goes only to those who heard about it.
      const later = c.wait > first, delay = later && !before.has(c.id) ? (c.wait - first) * 60_000 : 0;
      if (later && !before.has(c.id) && kind !== "issue" && kind !== "offline") continue;
      this.sql.exec("INSERT INTO deliveries (alert_id, channel_id, tries, next_at, delay) VALUES (?, ?, 0, ?, ?)", id, c.id, at + delay, delay);
    }
    this.ctx.waitUntil(this.schedule(at));
  }

  /** The channels that heard about a problem, when this alert says that it is over. */
  private toldBefore(kind: Kind, agent: string, issue?: number): Set<number> {
    const rows = kind === "resolved" && issue
      ? this.sql.exec<{ id: number }>("SELECT DISTINCT t.channel_id AS id FROM told t JOIN alerts a ON a.id = t.alert_id WHERE a.issue_id = ? AND a.kind = 'issue'", issue)
      : kind === "online"
        ? this.sql.exec<{ id: number }>("SELECT channel_id AS id FROM told WHERE alert_id = (SELECT MAX(id) FROM alerts WHERE agent_id = ? AND kind = 'offline')", agent) : null;
    return new Set(rows?.toArray().map((r) => r.id));
  }

  /** Someone saw it, so the later steps don't need to hear about it. */
  private reacted(issue: number): void {
    this.sql.exec("DELETE FROM deliveries WHERE tries = 0 AND delay > 0 AND alert_id IN (SELECT id FROM alerts WHERE issue_id = ?)", issue);
  }

  /** Takes back what was not sent yet. True if that means that nobody ever heard about it. */
  private takeBack(alerts: number[]): boolean {
    let unsent = false, heard = false;
    for (const id of alerts) {
      unsent = this.sql.exec("DELETE FROM deliveries WHERE tries = 0 AND alert_id = ?", id).rowsWritten > 0 || unsent;
      heard ||= this.sql.exec("SELECT 1 FROM told WHERE alert_id = ?1 UNION ALL SELECT 1 FROM deliveries WHERE alert_id = ?1", id).toArray().length > 0;
    }
    return unsent && !heard;
  }

  private alertIds(where: string, ...values: (string | number)[]): number[] {
    return this.sql.exec<{ id: number }>(`SELECT id FROM alerts WHERE ${where}`, ...values).toArray().map((a) => a.id);
  }

  private async deliver(): Promise<void> {
    type Due = { alert_id: number; channel_id: number; tries: number; delay: number };
    for (const d of this.sql.exec<Due>("SELECT * FROM deliveries WHERE next_at <= ? ORDER BY alert_id LIMIT 20", Date.now()).toArray()) {
      const channel = this.channel(d.channel_id);
      const a = this.sql.exec<{ at: number; kind: Kind; agent_id: string; issue_id: number | null; agent_name: string; title: string; detail: string; explanation: string | null }>(
        "SELECT a.*, CASE WHEN a.kind = 'issue' THEN i.explanation END AS explanation FROM alerts a LEFT JOIN issues i ON i.id = a.issue_id WHERE a.id = ?", d.alert_id).toArray()[0];
      const drop = () => this.sql.exec("DELETE FROM deliveries WHERE alert_id = ? AND channel_id = ?", d.alert_id, d.channel_id);
      if (!channel || !a) {
        drop();
        continue;
      }
      // Booked before sending: 1, 4, 9 and more minutes later, in case this try gets lost.
      this.sql.exec("UPDATE deliveries SET tries = tries + 1, next_at = ? WHERE alert_id = ? AND channel_id = ?",
        Date.now() + (d.tries + 1) ** 2 * 60_000, d.alert_id, d.channel_id);
      const heard = () => this.sql.exec("SELECT 1 FROM told WHERE alert_id = ? LIMIT 1", d.alert_id).toArray().length > 0;
      const why = !d.delay ? "" : heard() ? `Nobody reacted for ${lasts(d.delay / 60_000)}.` : "The first step could not be reached.";
      const error = await this.sendTo(channel, {
        kind: a.kind, agent: a.agent_name, title: a.title, detail: [why, a.detail].filter(Boolean).join("\n"), explanation: a.explanation ?? "", at: a.at,
        url: `${channel.page}/#/${a.kind === "approval" ? "" : a.issue_id ? `report/${a.issue_id}` : `agent/${a.agent_id}`}`,
      }, { alert: d.alert_id, issue: a.issue_id });
      if (!error) this.sql.exec("INSERT OR IGNORE INTO told VALUES (?, ?)", d.alert_id, d.channel_id);
      if (!error || d.tries + 1 >= SEND_TRIES) drop();
      if (error && !heard() && !this.sql.exec("SELECT 1 FROM deliveries WHERE alert_id = ? AND tries = 0 AND delay <= ?", d.alert_id, d.delay).toArray().length) {
        // This step reached nobody, so the next one doesn't wait.
        this.sql.exec("UPDATE deliveries SET next_at = ?1 WHERE alert_id = ?2 AND tries = 0 AND delay = (SELECT MIN(delay) FROM deliveries WHERE alert_id = ?2 AND tries = 0)", Date.now(), d.alert_id);
      }
    }
  }

  // ---- Conversations in Slack and Telegram ----

  /** How to talk in this channel. Null if nobody can answer there. */
  private line(row: ChannelRow, config: Record<string, string>): Line | null {
    if (row.type === "slackapp") return slackLine(this.env, config);
    return row.type === "telegram" && config.users ? telegramLine(this.env, config) : null;
  }

  private talk(channel: number, root: string): TalkRow | undefined {
    return this.sql.exec<TalkRow>("SELECT * FROM talks WHERE channel_id = ? AND root = ?", channel, root).toArray()[0];
  }

  private belongs(row: ChannelRow, id: string, root: string): void {
    if (row.type === "telegram" && id) this.sql.exec("INSERT OR REPLACE INTO talk_messages VALUES (?, ?, ?)", row.id, id, root);
  }

  /** An alert starts a conversation that people can answer. That it is over is said in the same one. */
  private async sendTalk(row: ChannelRow, line: Line, m: Message, about?: { alert: number; issue: number | null }): Promise<string | null> {
    const text = line.escape(plain(m));
    const old = m.kind === "resolved" && about?.issue
      ? this.sql.exec<TalkRow>("SELECT * FROM talks WHERE channel_id = ? AND issue_id = ? ORDER BY last_at DESC LIMIT 1", row.id, about.issue).toArray()[0] : undefined;
    const { error, id } = await line.post(text, old?.root);
    if (error) return error;
    if (old) {
      this.belongs(row, id, old.root);
      await line.react(old.root, "over");
    } else if (about && m.kind !== "approval" && id) {
      this.sql.exec("INSERT OR REPLACE INTO talks (channel_id, root, alert_id, issue_id, last_at) VALUES (?, ?, ?, ?, ?)", row.id, id, about.alert, about.issue, Date.now());
      await this.schedule(Date.now() + this.closeAfter);
    }
    return null;
  }

  /** Slack wants an answer within 3 seconds, so this only checks who sent it. False if it wasn't Slack. */
  @request async slackEvent(time: string, signature: string, raw: string): Promise<boolean> {
    for (const row of this.sql.exec<ChannelRow>("SELECT * FROM channels WHERE type = 'slackapp' ORDER BY id").toArray()) {
      const config = await this.open(row);
      if (!config || !(await fromSlack(config.secret!, time, signature, raw))) continue;
      // One app can serve several channels, so look for the one that this was written in.
      const e = readEvent(raw);
      if (e && e.channel !== config.channel) continue;
      if (e) this.listen(row, config, heardInSlack(e, config.bot ?? ""));
      return true;
    }
    return false;
  }

  /** False if it wasn't Telegram. */
  @request async telegramUpdate(secret: string, raw: string): Promise<boolean> {
    let known = false;
    // Compared as hashes, so that the time it takes says nothing about the secret.
    const given = await hookSecret(secret);
    for (const row of this.sql.exec<ChannelRow>("SELECT * FROM channels WHERE type = 'telegram' ORDER BY id").toArray()) {
      const config = await this.open(row);
      if (!config?.users || (await hookSecret(await hookSecret(config.token!))) !== given) continue;
      known = true;
      const update = readUpdate(raw);
      if (update?.chat !== config.chat) continue;
      const heard = update!.heard(config.bot ?? "");
      if (heard) this.listen(row, config, heard);
      break;
    }
    return known;
  }

  /** Telegram stops sending messages here, unless another channel uses the same bot. */
  private async unhook(row: ChannelRow): Promise<void> {
    const config = await this.open(row);
    if (!config?.users) return;
    for (const other of this.sql.exec<ChannelRow>("SELECT * FROM channels WHERE type = 'telegram'").toArray()) {
      const theirs = await this.open(other);
      if (theirs?.users && theirs.token === config.token) return;
    }
    await telegram(this.env, config.token!, "deleteWebhook", {});
  }

  private listen(row: ChannelRow, config: Record<string, string>, e: Heard): void {
    const line = this.line(row, config)!;
    this.ctx.waitUntil(this.heard(row, config, line, e).catch((x) => console.error(line.name, x)).finally(() => this.meter.done()));
  }

  /** Someone wrote in the channel. Only answers in a known conversation and messages to the bot are for the hub. */
  private async heard(row: ChannelRow, config: Record<string, string>, line: Line, e: Heard): Promise<void> {
    const belongs = e.root && this.sql.exec<{ root: string }>("SELECT root FROM talk_messages WHERE channel_id = ? AND id = ?", row.id, e.root).toArray()[0]?.root;
    let talk = e.root ? this.talk(row.id, belongs || e.root) : undefined;
    if (!talk && !e.toMe && !e.direct) return;
    // Slack repeats an event that it thinks got lost, and sends a mention twice: as a mention and as a message.
    if (!this.firstTime(`${line.name}:${row.id}:${e.id}`, Date.now() + DAY_MS)) return;
    if (!config.users!.split(",").includes(e.user)) return void (await line.react(e.id, "stranger"));
    // Under the list of agents, the conversation belongs to nobody until someone is called.
    if (talk && !talk.issue_id && !talk.alert_id) talk = undefined;
    const { tag, text } = readTag(e.text), only = JSON.parse(row.agents) as string[], called = tag ? this.called(tag, only) : undefined;
    // In a chat with only the bot, people just go on writing. That goes on with what they last asked about, for a while.
    if (!talk && !e.root && e.direct && !e.fresh) {
      talk = this.sql.exec<TalkRow>("SELECT * FROM talks WHERE channel_id = ? AND closed = 0 AND asked_at > ? ORDER BY asked_at DESC LIMIT 1", row.id, Date.now() - this.closeAfter).toArray()[0];
      // Calling someone else is a new conversation, and never goes on with the old one.
      if (talk && called && (typeof called === "string" || this.partner(talk)?.id !== called.id)) talk = undefined;
    }
    if (e.fresh) talk = undefined;

    const root = talk?.root ?? (line.name === "slack" ? e.root! : e.id), actor = `${line.name}:${e.user}`;
    let partner = talk && this.partner(talk);
    const say = async (what: string) => this.belongs(row, (await line.post((partner ? `${line.code(partner.name)}: ` : "") + what, root, e.id)).id, root);
    /** Says something that belongs to no agent yet. An answer to it may call one. */
    const lobby = (what: string) => {
      this.sql.exec("INSERT OR IGNORE INTO talks (channel_id, root, last_at, closed) VALUES (?, ?, ?, 1)", row.id, root, Date.now());
      return say(what);
    };
    const command = readCommand(text), c = line.code;
    if (command.do === "who") {
      partner = undefined;
      return (talk ? say : lobby)(this.who(line, only));
    }
    if (typeof called === "string") return partner ? say(line.escape(`This is a conversation with ${partner.name} only, and it did not get that. ${called}`)) : lobby(line.escape(called));
    if (talk && called && called.id !== partner?.id) {
      const how = line.name === "slack" ? `mention me in the channel: ${c(`@Libero @${called.name} …`)}` : `write ${c(`/ask @${called.name} …`)}`;
      return say(`This is a conversation with ${partner ? line.escape(partner.name) : "another agent"} only, so nobody got that. To call ${line.escape(called.name)}, ${how}`);
    }
    if (!talk && !called && (command.do === "help" || !text)) return this.help(row, line, undefined, lobby);
    if (!talk) {
      const agent = called ?? this.agentIn(text, only);
      if (typeof agent === "string") return lobby(line.escape(agent));
      const now = Date.now();
      // A question of its own: a thread that is about the agent and not about a report.
      const { id } = this.sql.exec<{ id: number }>(
        "INSERT INTO issues (agent_id, key, title, detail, explanation, count, opened_at, last_at, resolved_at) VALUES (?, ?, ?, '', '', 1, ?, ?, ?) RETURNING id",
        agent.id, `event:question:${row.id}:${e.id}`, text.slice(0, 120) || `A call to ${agent.name}`, now, now, now).one();
      this.sql.exec("INSERT OR REPLACE INTO talks (channel_id, root, issue_id, last_at) VALUES (?, ?, ?, ?)", row.id, root, id, now);
      talk = this.talk(row.id, root)!;
      partner = agent;
    }
    let issue = talk.issue_id;
    if (!issue) {
      const made = talk.alert_id ? await this.threadOfAlert(talk.alert_id) : { ok: false as const, error: "This alert is gone." };
      if (!made.ok) return say(made.error);
      issue = made.id;
    }
    this.reacted(issue);
    this.belongs(row, e.id, root);
    this.sql.exec("UPDATE talks SET issue_id = ?1, last_at = ?2, closed = 0, asked = ?3, asked_at = ?2 WHERE channel_id = ?4 AND root = ?5", issue, Date.now(), e.id, row.id, root);
    await this.schedule(Date.now() + this.closeAfter);
    if (talk.closed) await line.react(root, "closed", true);

    const about = this.issue(issue);
    if (!about) return say("This report was deleted.");
    if (!["help", "outcome", "where"].includes(command.do) && text) this.tellOthers(about, actor, row.id);
    switch (command.do) {
      case "help":
        return this.help(row, line, about, say);
      case "mute": {
        const error = await this.mute(about.agent_id, command.minutes, actor);
        return say(error ?? (command.minutes ? `Muted for ${lasts(command.minutes)}. What is still wrong then is sent then.` : "Not muted any more."));
      }
      case "outcome": {
        const error = await this.setOutcome(issue, command.outcome, command.note, actor, row.id);
        return say(error ?? `Closed as ${command.outcome}. The AI will know next time.`);
      }
      case "note": {
        const error = await this.addNote(about.agent_id, command.text, "", actor);
        return say(error ?? "Noted. The AI will know next time.");
      }
      case "wake": {
        const woken = await this.wakeNow(about.agent_id, actor);
        return say(line.escape(woken.error ?? woken.note));
      }
      case "where": {
        const agent = this.approved(about.agent_id), lines = agent ? placeLines(...this.neighborhood(agent)) : [];
        const hint = agent && agent.place && !(JSON.parse(agent.place) as Place).open ? ["The machine doesn't share its neighbors. Its page, under Network, shows how to allow that."] : [];
        return say(line.escape(lines.length ? ["", ...lines, ...hint].join("\n") : "It has not said yet where it runs."));
      }
      case "check": {
        const run = await this.threadCheck(issue, command.what, actor); // the answer comes through tell()
        return run.ok ? void (await line.react(e.id, "seen")) : say(line.escape(run.error));
      }
      case "ask": {
        if (!text) return say(`${line.escape(this.presence(this.approved(about.agent_id)!).text)} Only ${line.escape(partner!.name)} gets what you write here. Write a question, or ${c("help")}.`);
        if (text.length > 4000) return say("Write 4000 characters at most.");
        const seen = line.react(e.id, "seen");
        const error = await threadCall(this.env, this, issue, text, actor); // the answer comes through tell()
        await seen;
        if (error) await say(line.escape(error));
      }
    }
  }

  private help(row: ChannelRow, line: Line, about: IssueRow | undefined, say: (text: string) => Promise<void>): Promise<void> {
    const agent = about && this.approved(about.agent_id), checks = agent ? this.offered(agent) : [], c = line.code;
    const start = line.name === "slack" ? "Mention me with a question" : `Write ${c("/ask")} and a question`;
    return say([
      about ? "Only this agent gets what you write here. Ask anything, or write one of these:" : `Answer an alert to talk about it. Write ${c(line.name === "slack" ? "@Libero who" : "/who")} to see who is online. ${start} to start something new, and call one agent with ${c("@its-name")}. In an answer, you can also write:`,
      `• ${c("mute 2h")}, ${c("unmute")}: hold back this agent's messages`, `• ${c("fixed")}, ${c("expected")}, ${c("false alarm")}: how it ended. Add a reason after a comma.`,
      `• ${c("note: …")}: something lasting about the machine`,
      `• ${c("where")}: where it runs, and its neighbors`, `• ${c("wake")}: wake it now, if it sleeps between its runs`, `• ${c("who")}: which agents are online`,
      ...(checks.length ? [`• ${c("check …")}: ${checks.slice(0, 20).map(c).join(", ")}`] : about ? [] : [`• ${c("check disk")}: a check that the machine allows`]),
      line.escape(about ? `${row.page}/#/report/${about.id}` : row.page),
    ].join("\n"));
  }

  /** Whom a conversation is with. */
  private partner(talk: TalkRow): AgentRow | undefined {
    const [from, id] = talk.issue_id ? ["issues", talk.issue_id] : ["alerts", talk.alert_id];
    const about = this.sql.exec<{ agent_id: string }>(`SELECT agent_id FROM ${from} WHERE id = ?`, id).toArray()[0];
    return about && this.approved(about.agent_id);
  }

  /** The agents that people may talk to in a channel. */
  private callable(only: string[]): AgentRow[] {
    return this.sql.exec<AgentRow>("SELECT * FROM agents WHERE approved_at IS NOT NULL AND revoked_at IS NULL ORDER BY name").toArray().filter((a) => !only.length || only.includes(a.id));
  }

  /** The one agent with this name. Never a similar one: then it says what is wrong. */
  private called(name: string, only: string[]): AgentRow | string {
    const agents = this.callable(only), same = agents.filter((a) => a.name.toLowerCase() === name.toLowerCase());
    return same.find((a) => a.name === name) ?? (same.length === 1 ? same[0]! : same.length ? `Several agents are called that. Write it exactly: ${same.map((a) => a.name).join(", ")}`
      : agents.length ? `There is no agent called ${name}. You can call: ${agents.slice(0, 30).map((a) => a.name).join(", ")}` : "There is no agent to call yet.");
  }

  private presence(a: AgentRow): { online: boolean; icon: string; text: string } {
    const now = Date.now(), state = this.stateOf(a, now), status = a.status ? (JSON.parse(a.status) as Status) : null, seen = a.last_seen === null ? "never heard" : `last heard ${since(now - a.last_seen)}`;
    if (state !== "online") return { online: false, icon: "⚫", text: `${state === "offline" ? "Offline" : "Not responding"}, ${seen}.` };
    if (status?.every_s) return { online: true, icon: "💤", text: `Asleep between runs, every ${Math.round(status.every_s / 60)} minutes.${a.wake ? " It can be woken." : ""}` };
    return { online: true, icon: "🟢", text: `Online${status?.uptime_s != null ? `, up ${days(status.uptime_s)}` : ""}.` };
  }

  /** Who is there, and how to call one. */
  private who(line: Line, only: string[]): string {
    const agents = this.callable(only).map((a) => ({ a, ...this.presence(a) })).sort((x, y) => Number(y.online) - Number(x.online)), c = line.code, now = Date.now();
    if (!agents.length) return "There is no agent yet.";
    const first = c(`@${agents[0]!.a.name} how are you?`);
    return [
      `${agents.filter((x) => x.online).length} of ${agents.length} available:`,
      ...agents.slice(0, 40).map(({ a, icon, text }) => `${icon} ${c(`@${a.name}`)} ${text}${a.muted_until && a.muted_until > now ? " Muted." : ""}`),
      ...(agents.length > 40 ? [`and ${agents.length - 40} more`] : []),
      `To call one, answer here with its name first, such as ${first} Only that one gets it.`,
    ].join("\n");
  }

  /** Which agent a new question is about: the one it names, or the only one there is. Otherwise, what to ask back. */
  private agentIn(text: string, only: string[]): AgentRow | string {
    const agents = this.callable(only);
    if (!agents.length) return "There is no agent to ask yet.";
    const words = ` ${text.toLowerCase().replace(/[^a-z0-9._-]+/g, " ")} `.replace(/[.]+ /g, " ");
    const named = agents.filter((a) => words.includes(` ${a.name.toLowerCase()} `));
    if (named.length === 1) return named[0]!;
    if (agents.length === 1) return agents[0]!;
    return `Which one is this for? Nobody got it yet. Answer with @ and one name, and your question: ${(named.length ? named : agents).slice(0, 30).map((a) => a.name).join(", ")}`;
  }

  /** Brings an answer to the conversation where this was asked last. */
  private tell(issue: number, text: (line: Line) => string): void {
    const t = this.sql.exec<TalkRow>("SELECT * FROM talks WHERE issue_id = ? AND asked_at > 0 ORDER BY asked_at DESC LIMIT 1", issue).toArray()[0], row = t && this.channel(t.channel_id);
    if (!t || !row) return;
    this.ctx.waitUntil((async () => {
      const config = await this.open(row), line = config && this.line(row, config);
      if (!line) return;
      this.sql.exec("UPDATE talks SET last_at = ?, closed = 0 WHERE channel_id = ? AND root = ?", Date.now(), t.channel_id, t.root);
      if (t.closed) await line.react(t.root, "closed", true);
      // Always says who is talking, and whether that is from memory.
      const agent = this.partner(t), here = agent && this.presence(agent);
      const from = agent ? `${line.code(agent.name)}${here!.online ? "" : ` (${here!.text.slice(0, -1).toLowerCase()})`}: ` : "";
      const { error, id } = await line.post(from + text(line), t.root, t.asked ?? undefined);
      if (error) this.sql.exec("UPDATE channels SET last_error = ? WHERE id = ?", error, row.id);
      else this.belongs(row, id, t.root);
      await this.schedule(Date.now() + this.closeAfter);
    })());
  }

  /**
   * Tells the other channels that got this alert that someone is on it, once for each issue, or how it ended. `from` is
   * the channel where that was said. What was said there stays there. Channels that can't have a conversation only hear
   * how it ended, and only if they also want to hear that something is over.
   */
  private tellOthers(issue: IssueRow, actor: string, from = 0, end?: { outcome: string; note: string }): void {
    const agent = this.agent(issue.agent_id);
    if (!agent || (!end && issue.handled_at)) return;
    // Everyone heard already that it is over.
    if (issue.key.startsWith("event:") ? issue.key === "event:offline" && !agent.down_at : issue.resolved_at !== null) return;
    this.sql.exec("UPDATE issues SET handled_at = ? WHERE id = ?", Date.now(), issue.id);
    const where = actor.startsWith("slack:") ? "in Slack" : actor.startsWith("telegram:") ? "in Telegram" : "on the hub";
    const text = end ? `Closed as ${end.outcome} ${where}${end.note ? `: ${end.note}` : "."}` : `Being handled ${where}.`;
    const told = this.sql.exec<ChannelRow>(
      "SELECT * FROM channels WHERE id != ? AND id IN (SELECT t.channel_id FROM told t JOIN alerts a ON a.id = t.alert_id WHERE a.issue_id = ?) ORDER BY id", from, issue.id).toArray();
    this.ctx.waitUntil(Promise.all(told.map(async (row) => {
      const config = await this.open(row), line = config && this.line(row, config);
      if (!line) {
        if (end && (JSON.parse(row.kinds) as string[]).includes("resolved")) {
          await this.sendTo(row, { kind: "closed", agent: agent.name, title: issue.title, detail: text, explanation: "", at: Date.now(), url: `${row.page}/#/report/${issue.id}` });
        }
        return;
      }
      const talk = this.sql.exec<TalkRow>(
        "SELECT * FROM talks WHERE channel_id = ?1 AND (issue_id = ?2 OR alert_id IN (SELECT id FROM alerts WHERE issue_id = ?2)) ORDER BY last_at DESC LIMIT 1", row.id, issue.id).toArray()[0];
      if (!talk) return;
      const { error, id } = await line.post(line.escape(text), talk.root);
      if (error) this.sql.exec("UPDATE channels SET last_error = ? WHERE id = ?", error, row.id);
      else this.belongs(row, id, talk.root);
    })).catch((x) => console.error("tell others", x)));
  }

  /** Whether the last question in a thread came from Slack or Telegram. */
  private askedInChat(issue: number): boolean {
    return fromChat(this.sql.exec<{ actor: string }>("SELECT actor FROM messages WHERE issue_id = ? AND kind = 'owner' ORDER BY id DESC LIMIT 1", issue).toArray()[0]?.actor);
  }

  /** Marks conversations that nobody wrote in for a while. A later answer opens them again. Returns when the next one is due. */
  private async closeQuiet(now: number): Promise<number> {
    for (const t of this.sql.exec<TalkRow>("SELECT * FROM talks WHERE closed = 0 AND last_at <= ? ORDER BY last_at LIMIT 20", now - this.closeAfter).toArray()) {
      // Closed first, so that an app that is down isn't asked again and again.
      this.sql.exec("UPDATE talks SET closed = 1 WHERE channel_id = ? AND root = ?", t.channel_id, t.root);
      const row = this.channel(t.channel_id), config = row && (await this.open(row));
      if (config) await this.line(row, config)?.react(t.root, "closed");
    }
    const { at } = this.sql.exec<{ at: number | null }>("SELECT MIN(last_at) AS at FROM talks WHERE closed = 0").one();
    return at === null ? Infinity : Math.max(at + this.closeAfter, Date.now() + 1000);
  }

  /** Notices agents that went silent, also when their network died without closing the socket. */
  private findSilent(now: number): void {
    const rows = this.sql.exec<AgentRow>(
      "SELECT * FROM agents WHERE approved_at IS NOT NULL AND revoked_at IS NULL AND down_at IS NULL AND last_seen < ?", now - this.downAfter).toArray();
    for (const row of rows) {
      const after = this.silentAfter(row);
      if (now - row.last_seen! < after) continue;
      this.sql.exec("UPDATE agents SET down_at = ? WHERE id = ?", now, row.id);
      this.alert("offline", row, "Stopped reporting", after === this.downAfter
        ? "Nothing was heard for 3 minutes or more. The machine, its network or the agent is down."
        : `Nothing was heard for ${Math.round(after / 60_000)} minutes, so it missed at least two runs. Look at the function's log in AWS.`);
    }
  }

  /** A scheduled agent sleeps between its runs, so it may miss one before it counts as silent. */
  private silentAfter(row: AgentRow): number {
    const every = row.status ? (JSON.parse(row.status) as Status).every_s : null;
    return every ? Math.max(this.downAfter, 2.5 * every * 1000) : this.downAfter;
  }

  /** Everything the hub does later runs from one alarm. */
  private async schedule(at: number): Promise<void> {
    const current = await this.ctx.storage.getAlarm();
    if (current !== null && current <= at) return;
    this.sql.written++; // that is how Cloudflare counts it
    await this.ctx.storage.setAlarm(at);
  }

  // ---- State for the page ----

  /** Requests that the Worker answered by itself. It says so now and then, because each time is a request too. */
  @again async unseen(n: number): Promise<void> {
    this.meter.add({ worker: n });
  }

  @request async usage() {
    return this.meter.report();
  }

  /** One agent's past, for its own page. */
  @request async history(id: string, days: number) {
    const span = days === 7 || days === 30 ? days : 1, step = { 1: BUCKET_MS, 7: 6 * BUCKET_MS, 30: 24 * BUCKET_MS }[span];
    const metrics = this.sql.exec<{ at: number; mem: number | null; disk: number | null; load: number | null }>(
      "SELECT at - at % ?1 AS at, MAX(mem) AS mem, MAX(disk) AS disk, MAX(load) AS load FROM metrics WHERE agent_id = ?2 AND at >= ?3 GROUP BY 1 ORDER BY 1",
      step, id, Date.now() - span * DAY_MS).toArray();
    const checks = this.sql.exec<CheckRow>(
      "SELECT id, what, actor, at, done_at, ok, output FROM checks WHERE agent_id = ? ORDER BY id DESC", id).toArray().map(showCheck);
    const issues = this.sql.exec<{ id: number; title: string; detail: string; explanation: string; count: number; opened_at: number; resolved_at: number | null; dismissed_at: number | null; outcome: string | null }>(
      "SELECT id, title, detail, explanation, count, opened_at, resolved_at, dismissed_at, outcome FROM issues WHERE agent_id = ? AND key NOT LIKE 'event:%' AND (resolved_at IS NOT NULL OR dismissed_at IS NOT NULL) ORDER BY id DESC LIMIT 30", id).toArray();
    const row = this.approved(id), near = row && this.neighborhood(row);
    return { issues, checks, metrics, step, stored: this.stored(id), notes: this.notes(id), place: near ? { ...near[0].place, ip: row.ip, at: row.place_at, ...around(...near) } : null };
  }

  /** `unseen` is how many requests the Worker answered without the hub since it last said so. */
  @request async state(unseen = 0) {
    this.meter.add({ worker: unseen });
    const now = Date.now();
    this.tidy(now);
    const agents = this.sql
      .exec<AgentRow>("SELECT * FROM agents WHERE revoked_at IS NULL ORDER BY name")
      .toArray()
      .map((a) => {
        const connected = this.connected(a.id), status = a.status ? (JSON.parse(a.status) as Status) : null;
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
          approved_at: a.approved_at,
          connected_at: connected ? a.connected_at : null,
          ip: a.ip,
          last_seen: a.last_seen,
          state: this.stateOf(a, now),
          status,
          facts: a.facts ? (JSON.parse(a.facts) as unknown) : null,
          runs: a.runs ? (JSON.parse(a.runs) as unknown) : {},
          assignment: readAssignment(a.assignment),
          limit_mb: a.limit_mb ?? DEFAULT_LIMIT_MB,
          keep_days: a.keep_days ?? DEFAULT_KEEP_DAYS,
          muted_until: a.muted_until && a.muted_until > now ? a.muted_until : null,
          old: isOld(status?.version),
          wake: { ready: !!a.wake, at: a.wake_at, error: a.wake_error },
          assignment_version: a.assignment_version,
          secrets: this.sql
            .exec<{ name: string }>("SELECT name FROM secrets WHERE agent_id = ? ORDER BY name", a.id)
            .toArray()
            .map((x) => x.name),
          today,
        };
      });
    const enrolling = this.sql
      .exec<{ name: string; expires_at: number; uses: number }>("SELECT name, expires_at, uses FROM enrollments ORDER BY expires_at")
      .toArray();
    const quiet: Record<string, string[]> = {};
    const issues = this.sql
      .exec<{ id: number; agent_id: string; key: string; agent_name: string; title: string; detail: string; explanation: string; count: number; opened_at: number; last_at: number }>(
        `SELECT i.id, i.agent_id, i.key, a.name AS agent_name, i.title, i.detail, i.explanation, i.count, i.opened_at, i.last_at
         FROM issues i JOIN agents a ON a.id = i.agent_id
         WHERE i.resolved_at IS NULL AND i.dismissed_at IS NULL ORDER BY i.id DESC LIMIT 100`)
      .toArray().map((i) => ({ ...i, job: jobOf(i.key), quiet: isQuiet((quiet[i.agent_id] ??= this.quiet(i.agent_id)), i.key) }));
    const events = this.sql
      .exec<{ at: number; actor: string; action: string; agent_name: string }>(
        "SELECT at, actor, action, agent_name FROM events ORDER BY id DESC LIMIT 50")
      .toArray();
    const alerts = this.sql
      .exec<{ id: number; at: number; kind: Kind; agent_id: string; issue_id: number | null; agent_name: string; title: string; detail: string }>(
        "SELECT id, at, kind, agent_id, issue_id, agent_name, title, detail FROM alerts ORDER BY id DESC LIMIT 200")
      .toArray()
      // An approval alert was written before anyone decided, so say how it ended.
      .map((a) => (a.kind === "approval" ? { ...a, ...this.approvalOutcome(a) } : a));
    // The stored address or token of a channel never leaves the hub, only the hint does.
    const channels = this.sql.exec<ChannelRow>("SELECT * FROM channels ORDER BY id").toArray().map((c) => ({
      id: c.id, type: c.type, hint: c.hint, kinds: JSON.parse(c.kinds) as string[], agents: JSON.parse(c.agents) as string[],
      last_error: c.last_error, last_ok_at: c.last_ok_at, wait: c.wait,
    }));
    return { now, agents, enrolling, issues, events, alerts, channels, usage: this.meter.today(now) };
  }

  private connected(id: string): boolean {
    return this.ctx.getWebSockets(id).some((ws) => attachment(ws)?.authed);
  }

  private stateOf(a: AgentRow, now = Date.now()): "pending" | "offline" | "online" | "not responding" {
    if (a.approved_at === null) return "pending";
    const every = a.status ? (JSON.parse(a.status) as Status).every_s : null;
    const fresh = a.last_seen !== null && now - a.last_seen < (every ? this.silentAfter(a) : STALE_AFTER_MS);
    // A dead network can leave a socket looking open, so a late heartbeat overrides it.
    return !(this.connected(a.id) || (every && fresh)) ? "offline" : fresh ? "online" : "not responding";
  }

  private known(row: AgentRow): Known {
    return { id: row.id, name: row.name, ip: row.ip, place: row.place ? (JSON.parse(row.place) as Place) : null };
  }

  /** An agent and all the others, to find out which of them are close to it. */
  private neighborhood(row: AgentRow): [Known, Known[]] {
    return [this.known(row), this.sql.exec<AgentRow>("SELECT * FROM agents WHERE approved_at IS NOT NULL AND revoked_at IS NULL AND id != ? ORDER BY name", row.id).toArray().map((a) => this.known(a))];
  }

  private approvalOutcome(alert: { agent_id: string; title: string; detail: string }) {
    const row = this.agent(alert.agent_id);
    if (!row) return { title: "Asked to join, but was not approved in time", detail: "" };
    if (row.approved_at !== null) return { title: "Joined and was approved", detail: "" };
    if (row.revoked_at !== null) return { title: "Asked to join and was rejected", detail: "" };
    return { title: alert.title, detail: alert.detail };
  }

  // ---- Agent ----

  @request async enroll(origin: string, code: string, agent: { publicKey: string; boxKey: string; signature: string; platform: string }) {
    const { publicKey, boxKey, signature } = agent;
    const refused = { ok: false as const, error: "enrollment refused" };
    // The signature proves that the caller holds the private key it is registering.
    if (!isKey(boxKey)) return refused;
    if (!(await verify(publicKey, signature, `libero-enroll-v2\n${origin}\n${code}\n${publicKey}\n${boxKey}`))) return refused;
    const hash = b64url(await sha256(code));
    // No awaits from here on, so a code cannot be used twice at once.
    const row = this.sql
      .exec<{ name: string; numbered: number; assignment: string | null }>("SELECT name, numbered, assignment FROM enrollments WHERE code_hash = ? AND expires_at > ? AND uses > 0", hash, Date.now())
      .toArray()[0];
    if (!row) return refused;
    if (this.sql.exec("SELECT 1 FROM agents WHERE public_key = ?", publicKey).toArray().length) return refused;
    const id = crypto.randomUUID();
    this.sql.exec("UPDATE enrollments SET uses = uses - 1 WHERE code_hash = ?", hash);
    this.sql.exec("DELETE FROM enrollments WHERE code_hash = ? AND uses <= 0", hash);
    let name = row.name;
    if (row.numbered) for (let n = 1; this.nameTaken((name = `${row.name}-${n}`)); n++);
    this.sql.exec(
      "INSERT INTO agents (id, name, public_key, box_key, created_at, status, assignment) VALUES (?, ?, ?, ?, ?, ?, ?)",
      id,
      name,
      publicKey,
      boxKey,
      Date.now(),
      agent.platform === "aws" ? JSON.stringify(cleanStatus({ platform: "aws" })) : null, // the page says where to find its fingerprint
      agent.platform === "aws" ? null : row.assignment, // it gets this once it is approved
    );
    this.log(name, "agent.enrolled", name);
    this.alert("approval", { id, name }, "Waiting for your approval", "Compare its fingerprint on the page before you approve it.");
    return { ok: true as const, agent_id: id, name };
  }

  @request async fetch(request: Request): Promise<Response> {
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
      ip: request.headers.get("CF-Connecting-IP"),
    };
    server.serializeAttachment(state);
    server.send(JSON.stringify({ v: 1, type: "challenge", nonce }));
    await this.schedule(Date.now() + AUTH_TIMEOUT_MS);
    return new Response(null, { status: 101, webSocket: client });
  }

  @counted({ messages: 1 }) async webSocketMessage(ws: WebSocket, data: string | ArrayBuffer): Promise<void> {
    const state = attachment(ws);
    const msg = parse(data);
    if (!state || !msg) return close(ws, CLOSE_BAD_MESSAGE, "bad message");
    if (!state.authed) return this.authenticate(ws, state, msg);
    if (msg.type === "issues") return this.saveIssues(ws, state.agentId, msg.issues);
    if (msg.type === "check_result") return this.saveCheck(ws, state.agentId, msg);
    if (msg.type !== "status") return close(ws, CLOSE_BAD_MESSAGE, "unknown message type");
    const row = this.approved(state.agentId);
    if (!row) return;
    this.saveStatus(row, msg);
    // Agents send this when they connect and when it changed.
    const place = cleanPlace(msg.place), text = place && JSON.stringify(place);
    if (text && text !== row.place) this.sql.exec("UPDATE agents SET place = ?, place_at = ? WHERE id = ?", text, Date.now(), row.id);
  }

  private saveStatus(row: AgentRow, msg: Record<string, unknown>): void {
    const now = Date.now(), status = cleanStatus(msg), before = row.status ? (JSON.parse(row.status) as Status) : null;
    this.sql.exec("UPDATE agents SET last_seen = ?, status = ? WHERE id = ?", now, JSON.stringify(status), row.id);
    if (!status.every_s) this.keepMetrics(row.id, now, status);
    // The same machine, but its uptime went down. A pod that moved to another node has another name.
    if (before?.uptime_s && status.uptime_s !== null && status.uptime_s < before.uptime_s && status.hostname === before.hostname) {
      this.alert("restart", row, "The machine restarted", `It had been up for ${days(before.uptime_s)}.`);
    }
    if (isOld(status.version) && row.told_version !== LATEST) {
      this.sql.exec("UPDATE agents SET told_version = ? WHERE id = ?", LATEST, row.id);
      this.alert("outdated", row, "The agent is out of date", `It runs ${status.version}. The newest is ${LATEST}. Its page shows how to update.`);
    }
    if (row.down_at) {
      this.sql.exec("UPDATE agents SET down_at = NULL WHERE id = ?", row.id);
      // Nobody was told that it went silent, so nobody needs to hear that it is back.
      const quiet = this.takeBack(this.alertIds("agent_id = ? AND kind = 'offline' AND id IN (SELECT alert_id FROM deliveries)", row.id));
      this.alert("online", row, "Reporting again", `It was silent for about ${Math.max(1, Math.round((Date.now() - row.down_at + this.silentAfter(row)) / 60_000))} minutes.`, { quiet });
    }
  }

  /** Writes only a new 10 minutes or a new peak, so a steady machine costs few writes. */
  private keepMetrics(id: string, now: number, s: Status): void {
    const share = (used: number | null, total: number | null) => (used !== null && total ? Math.min(100, Math.round((1000 * used) / total) / 10) : null);
    const load = s.load1 === null ? null : Math.round((100 * s.load1) / (s.cpus || 1)) / 100;
    this.sql.exec(
      `INSERT INTO metrics VALUES (?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET
         mem = MAX(COALESCE(mem, excluded.mem), excluded.mem), disk = MAX(COALESCE(disk, excluded.disk), excluded.disk), load = MAX(COALESCE(load, excluded.load), excluded.load)
       WHERE excluded.mem > mem OR excluded.disk > disk OR excluded.load > load`,
      id, now - (now % BUCKET_MS), share(s.mem_used, s.mem_total), share(s.disk_used, s.disk_total), load);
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
    this.sql.exec("UPDATE agents SET connected_at = ?, ip = ? WHERE id = ?", Date.now(), state.ip ?? null, row.id);
    this.log(row.name, "agent.connected", row.name);
    ws.send(JSON.stringify({ v: 1, type: "ready" }));
    ws.send(this.config(row));
  }

  /** The agent sends all its open issues each time. Any that are missing from the list are over. */
  private saveIssues(ws: WebSocket, agentId: string, value: unknown): void {
    if (!Array.isArray(value) || value.length > MAX_ISSUES) return close(ws, CLOSE_BAD_MESSAGE, "bad issues");
    const agent = this.approved(agentId);
    if (agent) this.putIssues(agent, value, {});
  }

  /**
   * With `job`, the list is about that job only. With `partial` or `unsure`, the agent could not look everywhere, so
   * a missing issue may still be there. `unsure` names pieces of keys, such as a region. With `event`, each one is something that just happened.
   */
  private putIssues(agent: AgentRow, value: unknown[], { job, partial, unsure = [], event }: { job?: string; partial?: boolean; unsure?: unknown[]; event?: boolean }): void {
    const now = Date.now();
    const wait = readAssignment(agent.assignment).model ? EXPLAIN_WAIT_MS : 0;
    const quiet = this.quiet(agent.id);
    type Row = { id: number; key: string; title: string; dismissed_at: number | null; detail: string; explanation: string; count: number; evidence: string };
    const open = new Map(
      this.sql.exec<Row>("SELECT id, key, title, dismissed_at, detail, explanation, count, evidence FROM issues WHERE agent_id = ? AND resolved_at IS NULL", agent.id)
        .toArray().filter((r) => !job || jobOf(r.key) === job).map((r) => [r.key, r]));
    for (const item of value as Record<string, unknown>[]) {
      const text = (k: string, max: number) => (typeof item?.[k] === "string" ? (item[k] as string).slice(0, max) : "");
      const key = text("key", 300), title = text("title", 200), detail = text("detail", 500);
      if (!key || !title || (job && jobOf(key) !== job)) continue;
      const old = open.get(key);
      // A scheduled agent remembers nothing, so it can't repeat the explanation.
      const explanation = text("explanation", 1500) || (job && old ? old.explanation : "");
      const count = event ? (old?.count ?? 0) + 1 : Number.isSafeInteger(item?.count) && (item.count as number) > 0 ? (item.count as number) : 1;
      const evidence = cleanEvidence(item?.evidence) || (old?.evidence ?? "");
      open.delete(key);
      if (!old) {
        const { id } = this.sql.exec<{ id: number }>(
          "INSERT INTO issues (agent_id, key, title, detail, explanation, count, opened_at, last_at, evidence, snapshot) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
          agent.id, key, title, detail, explanation, count, now, now, evidence, snapshotOf(agent.status)).one();
        this.alert("issue", agent, title, detail, { issue: id, wait: explanation ? 0 : wait, quiet: isQuiet(quiet, key) });
      } else if (old.detail !== detail || old.explanation !== explanation || old.count !== count || old.evidence !== evidence) {
        this.sql.exec("UPDATE issues SET detail = ?, explanation = ?, evidence = ?, last_at = CASE WHEN count = ? THEN last_at ELSE ? END, count = ? WHERE id = ?",
          detail, explanation, evidence, count, now, count, old.id);
      }
    }
    if (partial || event) return;
    for (const over of open.values()) {
      if (over.key.split(":").some((piece) => unsure.includes(piece))) continue;
      this.sql.exec("UPDATE issues SET resolved_at = ? WHERE id = ?", now, over.id);
      // Gone before anyone was told: then nobody needs to hear that it is over either.
      const unsent = this.takeBack(this.alertIds("agent_id = ? AND issue_id = ?", agent.id, over.id));
      if (over.dismissed_at === null) this.alert("resolved", agent, over.title, "This is over.", { issue: over.id, quiet: unsent || isQuiet(quiet, over.key) });
    }
  }

  // ---- Scheduled agents ----

  private firstTime(key: string, until: number): boolean {
    return this.sql.exec("INSERT OR IGNORE INTO seen VALUES (?, ?)", key, until).rowsWritten > 0;
  }

  /** Checks who sent a signed request, and that it is fresh. Used once for each request. */
  private async caller(purpose: string, req: SignedCall): Promise<{ row: AgentRow } | { status: number; error: string }> {
    const refuse = (status: number, error: string) => ({ status, error });
    if (!/^[A-Za-z0-9_-]{22,64}$/.test(req.nonce)) return refuse(401, "bad signature");
    const key = this.agent(req.agentId)?.public_key ?? "";
    const text = `${purpose}\n${req.origin}\n${req.agentId}\n${req.time}\n${req.nonce}\n${req.bodyHash}`;
    if (!(await verify(key, req.signature, text))) return refuse(401, "bad signature");
    if (!(Math.abs(Date.now() - Number(req.time) * 1000) <= CLOCK_SKEW_MS)) return refuse(401, "the machine's clock is wrong");
    // Only the real agent learns where it stands.
    const row = this.agent(req.agentId);
    if (!row || row.revoked_at !== null) return refuse(410, "revoked");
    if (row.approved_at === null) return refuse(423, "waiting for approval");
    return { row };
  }

  /** One wake-up of a scheduled agent: it says what it found, and learns what to do. */
  @request async report(req: SignedCall, text: string): Promise<{ status: number; body: Record<string, unknown> }> {
    const who = await this.caller("libero-report-v1", req);
    if (!("row" in who)) return { status: who.status, body: { error: who.error } };
    const msg = parse(text), key = msg?.wake ? readWakeKey(msg.wake) : null;
    const sealed = key && hasVault(this.env) ? await seal(this.env, `wake:${who.row.id}`, JSON.stringify(key)) : null;
    // No awaits from here on, so nothing is handled twice.
    const now = Date.now();
    if (!this.firstTime(`n:${req.nonce}`, now + 2 * CLOCK_SKEW_MS)) return { status: 401, body: { error: "repeated request" } };
    if (!msg) return { status: 400, body: { error: "bad request" } };
    let row = who.row;
    if (key && sealed) {
      this.sql.exec("UPDATE agents SET wake = ?, wake_id = ?, wake_error = NULL WHERE id = ? AND revoked_at IS NULL", sealed, key.id, row.id);
      this.log(row.name, "wake.set", row.name);
    }
    const assigned = new Set<string>(readAssignment(row.assignment).jobs.map((j) => j.job));
    const array = (v: unknown, max: number) => (Array.isArray(v) ? v.slice(0, max) : []) as Record<string, unknown>[];

    if (msg.status && typeof msg.status === "object") this.saveStatus(row, msg.status as Record<string, unknown>);
    if (msg.cost && typeof msg.cost === "object" && assigned.has("aws-costs")) {
      this.sql.exec("UPDATE agents SET facts = ? WHERE id = ?", JSON.stringify({ cost: cleanCost(msg.cost as Record<string, unknown>, now) }), row.id);
    }
    const runs = JSON.parse(row.runs ?? "{}") as Record<string, number>;
    for (const done of array(msg.done, 9)) {
      if (typeof done?.job !== "string" || !assigned.has(done.job) || done.job === "aws-live") continue;
      this.putIssues(row, array(done.issues, MAX_JOB_ISSUES), { job: done.job, partial: done.partial === true, unsure: array(done.unsure, 100) });
      runs[done.job] = now;
    }
    if (array(msg.done, 1).length) this.sql.exec("UPDATE agents SET runs = ?, run_asked = NULL WHERE id = ?", JSON.stringify(runs), row.id);

    if (assigned.has("aws-live")) {
      for (const e of array(msg.events, 10)) {
        // AWS can deliver an event more than once, and tries again for up to a day.
        if (typeof e?.id !== "string" || !this.firstTime(`e:${row.id}:${e.id.slice(0, 100)}`, now + 2 * DAY_MS)) continue;
        if (e.note === true) this.note(row, e);
        else this.putIssues(row, [e], { job: "aws-live", event: true });
      }
    }
    for (const x of array(msg.explanations, 10)) {
      if (typeof x?.key === "string" && typeof x.text === "string") {
        this.sql.exec("UPDATE issues SET explanation = ? WHERE agent_id = ? AND key = ? AND resolved_at IS NULL", x.text.slice(0, 1500), row.id, x.key);
      }
    }

    row = this.agent(row.id)!;
    // The right was taken back in AWS, and the key with it.
    if (msg.status && row.wake_id && !this.allows(row, "aws-ask")) {
      this.sql.exec("UPDATE agents SET wake = NULL, wake_id = NULL WHERE id = ?", row.id);
      row = this.agent(row.id)!;
    }
    const plan = readAssignment(row.assignment);
    const explain = plan.model && msg.plan !== true // that one only asks for its jobs
      ? this.sql.exec<{ id: number; key: string; title: string; detail: string; evidence: string }>(
        "SELECT id, key, title, detail, evidence FROM issues WHERE agent_id = ? AND resolved_at IS NULL AND dismissed_at IS NULL AND explanation = '' AND explain_tries < ? AND explain_at < ? ORDER BY id DESC LIMIT 5",
        row.id, EXPLAIN_TRIES, now - EXPLAIN_AGAIN_MS).toArray()
      : [];
    for (const { id } of explain) this.sql.exec("UPDATE issues SET explain_tries = explain_tries + 1, explain_at = ? WHERE id = ?", now, id);
    return {
      status: 200,
      body: {
        v: 1,
        jobs: plan.jobs.map((j) => ({ ...j, last_run: runs[j.job] ?? 0 })),
        wake_key: row.wake_id, lookups: this.sql.exec("SELECT 1 FROM looks WHERE agent_id = ? LIMIT 1", row.id).toArray().length > 0,
        explain: explain.map(({ key, title, detail, evidence }) => ({ key, title, detail, ...(evidence && { evidence: JSON.parse(evidence) as Evidence }) })),
      },
    };
  }

  /** Normal activity: listed on the page, never sent. */
  private note(row: AgentRow, e: Record<string, unknown>): void {
    const now = Date.now();
    const { n } = this.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM alerts WHERE agent_id = ? AND at > ? AND kind = 'activity'", row.id, now - 3_600_000).one();
    if (n >= MAX_NOTES_PER_HOUR || typeof e.title !== "string") return;
    this.sql.exec("INSERT INTO alerts (at, kind, agent_id, agent_name, title, detail) VALUES (?, 'activity', ?, ?, ?, ?)",
      now, row.id, row.name, e.title.slice(0, 200), typeof e.detail === "string" ? e.detail.slice(0, 500) : "");
  }

  // ---- Model calls ----

  /** Checks the agent's signature, model and credit, and sets aside the most the call could cost. */
  @request async startCall(req: SignedCall, issueKey: string) {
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
    const { model } = readAssignment(row.assignment);
    if (!model) return refuse(403, "no model assigned");
    const known = this.knownAbout(row.id, issueKey);
    const id = this.reserve(row, req.nonce, req.bodyBytes + new TextEncoder().encode(known).length);
    return id === null ? refuse(402, "not enough credit left today") : { ok: true as const, id, model, known };
  }

  /** Sets aside the most a call with this many bytes could cost. Null if there isn't enough credit left today. */
  private reserve(row: AgentRow, nonce: string, bytes: number): number | null {
    const now = Date.now(), { model, daily_budget_usd } = readAssignment(row.assignment);
    if (!model) return null;
    const { spent } = this.sql.exec<{ spent: number }>(
      "SELECT COALESCE(SUM(cost_usd), 0) AS spent FROM calls WHERE agent_id = ? AND at >= ?", row.id, startOfDay(now)).one();
    // A token is at least one byte of text, so the size in bytes is a safe upper limit.
    const most = cost(model, bytes + 100, MAX_OUTPUT_TOKENS);
    if (spent + most > daily_budget_usd) {
      const told = this.sql.exec("SELECT 1 FROM alerts WHERE agent_id = ? AND kind = 'credit' AND at >= ? LIMIT 1", row.id, startOfDay(now)).toArray();
      if (!told.length) this.alert("credit", row, "Used up its AI credit for today", `The limit is $${daily_budget_usd}. It renews at midnight UTC. Watching goes on.`);
      return null;
    }
    const { id } = this.sql.exec<{ id: number }>(
      "INSERT INTO calls (agent_id, nonce, at, model, cost_usd) VALUES (?, ?, ?, ?, ?) RETURNING id",
      row.id, nonce, now, model, most).one();
    return id;
  }

  /** Replaces the amount set aside with the real cost. */
  @again async finishCall(id: number, r: { charged: boolean; input: number; output: number; latency: number }): Promise<void> {
    const row = this.sql.exec<{ model: string }>("SELECT model FROM calls WHERE id = ?", id).toArray()[0];
    if (!row) return;
    this.sql.exec("UPDATE calls SET cost_usd = ?, input_tokens = ?, output_tokens = ?, latency_ms = ? WHERE id = ?",
      r.charged ? cost(row.model, r.input, r.output) : 0, r.input, r.output, r.latency, id);
  }

  // ---- Threads and memory ----

  private issue(id: number): IssueRow | undefined {
    return this.sql.exec<IssueRow>("SELECT * FROM issues WHERE id = ?", id).toArray()[0];
  }

  private say(issue: number, agent: string, kind: Said["kind"], actor: string, text: string, offers: Said["offers"] = null): void {
    this.sql.exec("INSERT INTO messages (issue_id, agent_id, at, kind, actor, text, offers) VALUES (?, ?, ?, ?, ?, ?, ?)",
      issue, agent, Date.now(), kind, actor, text, offers && JSON.stringify(offers));
  }

  private said(issue: number): Said[] {
    return this.sql.exec<Omit<Said, "offers"> & { offers: string | null }>("SELECT id, at, kind, actor, text, offers FROM messages WHERE issue_id = ? ORDER BY id", issue)
      .toArray().map((m) => ({ ...m, offers: m.offers ? (JSON.parse(m.offers) as Said["offers"]) : null }));
  }

  private notes(agent: string): NoteRow[] {
    return this.sql.exec<NoteRow>("SELECT id, at, actor, text, quiet FROM notes WHERE agent_id = ? ORDER BY id DESC", agent).toArray();
  }

  /** The patterns of reports that the owner wants no messages about. */
  private quiet(agent: string): string[] {
    return this.sql.exec<{ quiet: string }>("SELECT quiet FROM notes WHERE agent_id = ? AND quiet != ''", agent).toArray().map((n) => n.quiet);
  }

  private earlier(agent: string, key: string, before: number) {
    const { n } = this.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM issues WHERE agent_id = ? AND key = ? AND id < ?", agent, key, before).one();
    const last = !n ? [] : this.sql.exec<Earlier>(
      "SELECT id, opened_at, resolved_at, outcome, outcome_note FROM issues WHERE agent_id = ? AND key = ? AND id < ? ORDER BY id DESC LIMIT 5", agent, key, before).toArray();
    return { earlier: last, earlier_count: n };
  }

  /** What an agent's own question to the model gets from the hub's memory. The agent never sees it. */
  private knownAbout(agent: string, key: string): string {
    const notes = this.notes(agent).slice(0, 20).map((n) => `- ${n.text}`);
    const current = key ? this.sql.exec<{ id: number }>("SELECT id FROM issues WHERE agent_id = ? AND key = ? AND resolved_at IS NULL ORDER BY id DESC LIMIT 1", agent, key).toArray()[0] : undefined;
    const { earlier, earlier_count: n } = key ? this.earlier(agent, key, current?.id ?? Number.MAX_SAFE_INTEGER) : { earlier: [], earlier_count: 0 };
    const day = (ms: number) => new Date(ms).toISOString().slice(0, 10);
    return [
      ...(notes.length ? ["The owner noted about this machine:", ...notes] : []),
      ...(n ? [`The same was reported ${n} ${n === 1 ? "time" : "times"} before:`, ...earlier.map((e) => `- ${day(e.opened_at)}${e.outcome ? `, the owner's verdict: ${e.outcome}${e.outcome_note ? ` (${e.outcome_note})` : ""}` : ""}`)] : []),
    ].join("\n");
  }

  private caseOf(issue: IssueRow, agent: { name: string; status: string | null }): Case {
    const s = agent.status ? (JSON.parse(agent.status) as Status) : null, row = this.approved(issue.agent_id);
    const before = this.sql.exec<Before>(
      "SELECT at, kind, title FROM alerts WHERE agent_id = ? AND at BETWEEN ? AND ? AND issue_id IS NOT ? AND kind NOT IN ('approval', 'activity') ORDER BY id DESC LIMIT 8",
      issue.agent_id, issue.opened_at - DAY_MS, issue.opened_at, issue.id).toArray();
    return {
      ...issue, agent: agent.name, machine: [s?.hostname, s?.os, s?.arch, s?.account].filter(Boolean).join(", "),
      evidence: issue.evidence ? (JSON.parse(issue.evidence) as Evidence) : null, snapshot: issue.snapshot ? (JSON.parse(issue.snapshot) as Snapshot) : null,
      before, place: row ? placeLines(...this.neighborhood(row)) : [], ...this.earlier(issue.agent_id, issue.key, issue.id), notes: this.notes(issue.agent_id).slice(0, 20).map((n) => n.text),
    };
  }

  /** One report with everything that is known about it. */
  @request async thread(id: number, page: string) {
    const issue = this.issue(id);
    if (!issue) return null;
    const row = this.agent(issue.agent_id);
    const name = row?.name ?? this.sql.exec<{ name: string }>("SELECT agent_name AS name FROM alerts WHERE agent_id = ? LIMIT 1", issue.agent_id).toArray()[0]?.name ?? "a removed agent";
    const c = this.caseOf(issue, { name, status: row?.status ?? null }), said = this.said(id), now = Date.now(), live = row?.approved_at != null && row.revoked_at === null;
    const waiting = this.sql.exec<CheckRow>("SELECT id, what, actor, at, done_at, ok, output FROM checks WHERE issue_id = ? AND done_at IS NULL ORDER BY id", id).toArray().map(showCheck);
    return {
      now, id, agent_id: issue.agent_id, agent_live: live, agent: c.agent, key: issue.key, quiet: isQuiet(this.quiet(issue.agent_id), issue.key), title: c.title, detail: c.detail, count: c.count,
      explanation: c.explanation, opened_at: c.opened_at, last_at: c.last_at, dismissed_at: issue.dismissed_at, resolved_at: c.resolved_at,
      // Things that happened, such as a restart, were never open.
      event: issue.key.startsWith("event:"), outcome: c.outcome, outcome_note: c.outcome_note,
      evidence: c.evidence, snapshot: c.snapshot, before: c.before, earlier: c.earlier, earlier_count: c.earlier_count, said, waiting,
      model: live ? readAssignment(row.assignment).model : null, checks: live ? this.offered(row) : [],
      looks: live && this.canLook(row), looking: (JSON.parse(this.look(id)?.wants ?? "[]") as Want[]).filter((w) => w.output === null).map((w) => brief(w.name, w.input)),
      busy: this.busy(issue, now), text: copyText(c, said, `${page}/#/report/${id}`),
    };
  }

  /** The checks that can be asked for now. */
  private offered(row: AgentRow): string[] {
    if (!this.ctx.getWebSockets(row.id).some((ws) => attachment(ws)?.authed)) return [];
    return row.status ? ((JSON.parse(row.status) as Status).checks ?? []) : [];
  }

  /** Other alerts, such as a restart, get a thread when someone opens one. */
  @request async threadOfAlert(id: number) {
    const a = this.sql.exec<{ at: number; kind: Kind; agent_id: string; issue_id: number | null; title: string; detail: string }>("SELECT * FROM alerts WHERE id = ?", id).toArray()[0];
    if (!a || a.kind === "approval") return { ok: false as const, error: "This alert has no thread." };
    if (a.issue_id && this.issue(a.issue_id)) return { ok: true as const, id: a.issue_id };
    const { id: issue } = this.sql.exec<{ id: number }>(
      "INSERT INTO issues (agent_id, key, title, detail, explanation, count, opened_at, last_at, resolved_at) VALUES (?, ?, ?, ?, '', 1, ?, ?, ?) RETURNING id",
      a.agent_id, `event:${a.kind}`, a.title, a.detail, a.at, a.at, a.at).one();
    this.sql.exec("UPDATE alerts SET issue_id = ? WHERE id = ?", issue, id);
    return { ok: true as const, id: issue };
  }

  /** Takes the owner's message and gets the question for the model ready. Without a text, the model looks at the last check. */
  @request async ask(id: number, text: string, actor: string) {
    const refuse = (error: string) => ({ ok: false as const, error });
    const issue = this.issue(id), row = issue && this.approved(issue.agent_id);
    if (!issue) return refuse("This report is gone.");
    if (!row) return refuse("The agent is gone, so there is no AI credit for this.");
    const { model } = readAssignment(row.assignment), said = this.said(id), now = Date.now();
    if (!model) return refuse("Choose an AI model and a daily credit on the agent's page first.");
    if (this.busy(issue, now)) return refuse("Wait for the answer first.");
    if (said.length >= MAX_SAID) return refuse("This thread is full.");
    if (!text && said.at(-1)?.kind !== "check") return refuse("Write a message first.");
    const checks = this.offered(row), looks = this.canLook(row) ? { tools: LOOKUPS, region: (JSON.parse(row.status!) as Status).region } : undefined;
    const q = question(this.caseOf(issue, row), text ? [...said, { id: 0, at: now, kind: "owner", actor, text, offers: null }] : said, checks, looks);
    const call = this.reserve(row, `t:${crypto.randomUUID()}`, new TextEncoder().encode(JSON.stringify(q)).length + 1000); // the provider adds some text for the tools
    if (call === null) return refuse("There is not enough AI credit left today. Raise it on the agent's page, or copy the case for your own AI.");
    if (text) this.say(id, row.id, "owner", actor, text);
    this.sql.exec("UPDATE issues SET asking_at = ? WHERE id = ?", now, id);
    this.reacted(id);
    if (!fromChat(actor)) this.tellOthers(issue, actor);
    this.sql.exec("DELETE FROM looks WHERE issue_id = ?", id);
    if (looks) this.sql.exec("INSERT INTO looks VALUES (?, ?, ?, ?, 0, 0, 0, ?, '[]', '[]', '[]')", id, row.id, now, now, JSON.stringify({ ...q, model, checks, turns: [] }));
    return { ok: true as const, call, model, checks, ...q };
  }

  /** Whether an answer is on its way. */
  private busy(issue: IssueRow, now = Date.now()): boolean {
    const look = this.look(issue.id);
    return look ? now < this.lookEnds(look) : now - issue.asking_at < ANSWER_WAIT_MS;
  }

  // ---- Lookups in AWS ----

  private look(issue: number): LookRow | undefined {
    return this.sql.exec<LookRow>("SELECT * FROM looks WHERE issue_id = ?", issue).toArray()[0];
  }

  /** While the agent looks, it may take until its next run. While the model thinks, much less. */
  private lookEnds(look: LookRow): number {
    return look.step_at + ((JSON.parse(look.wants) as Want[]).some((w) => w.output === null) ? LOOK_WAIT_MS : ANSWER_WAIT_MS);
  }

  private allows(row: AgentRow, job: string): boolean {
    return !!row.status && !!(JSON.parse(row.status) as Status).allows?.includes(job);
  }

  private canLook(row: AgentRow): boolean {
    return this.allows(row, "aws-ask") && readAssignment(row.assignment).jobs.some((j) => j.job === "aws-ask");
  }

  /** The AI wants to see something. Checks the limits, and wakes the agent for what is left to look up. */
  private async lookFor(look: LookRow, content: Block[], awake: boolean): Promise<Question | null> {
    const row = this.approved(look.agent_id), now = Date.now();
    if (!row) return null;
    const limit = Number(readAssignment(row.assignment).jobs.find((j) => j.job === "aws-ask")?.options.paid_a_day ?? 0);
    const q = JSON.parse(look.question) as Omit<Question, "issue" | "call">, offers = JSON.parse(look.offers) as Block[], names = JSON.parse(look.names) as string[];
    let { looked, paid } = look;
    const wants: Want[] = content.filter((b) => b.type === "tool_use").map((b) => {
      const want: Want = { id: b.id ?? "", name: b.name ?? "", input: b.input ?? {}, taken_at: 0, ok: false, output: null };
      const say = (output: string, ok = false): Want => ({ ...want, ok, output });
      if (!isLookup(b.name)) {
        offers.push(b);
        return say("The owner sees this with your answer.", true);
      }
      if (!this.canLook(row)) return say("Not possible: the owner turned this off.");
      if (looked >= MAX_LOOKUPS) return say("Not possible: that is enough lookups for one question. Answer with what you have.");
      if (PAID.includes(b.name)) {
        const what = `${b.name} ${JSON.stringify(want.input)}`;
        const same = this.sql.exec<{ output: string }>("SELECT output FROM paid_lookups WHERE agent_id = ? AND what = ? AND at > ? AND output IS NOT NULL ORDER BY id DESC LIMIT 1", row.id, what, now - SAME_PAID_MS).toArray()[0];
        if (same) return say(same.output, true);
        const { n } = this.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM paid_lookups WHERE agent_id = ? AND at >= ?", row.id, startOfDay(now)).one();
        if (paid >= MAX_PAID || n >= limit) return say(`Not possible: the limit for paid cost lookups is reached, ${paid >= MAX_PAID ? "for this question" : "for today"}.`);
        // Counted before it is used, so that nothing can go over the limit.
        this.sql.exec("INSERT INTO paid_lookups (agent_id, at, what) VALUES (?, ?, ?)", row.id, now, what);
        paid++;
      }
      looked++;
      names.push(brief(b.name, want.input));
      return want;
    });
    q.turns!.push({ role: "assistant", content });
    this.sql.exec("UPDATE looks SET step_at = ?, rounds = rounds + 1, looked = ?, paid = ?, question = ?, wants = ?, offers = ?, names = ? WHERE issue_id = ?",
      now, looked, paid, JSON.stringify(q), JSON.stringify(wants), JSON.stringify(offers), JSON.stringify(names), look.issue_id);
    if (wants.every((w) => w.output !== null)) return this.lookOn(look.issue_id);
    if (!awake) await this.wakeUp(row, look.issue_id);
    return null;
  }

  /** Everything was looked up, so the model is next. Null if that is not possible, which the thread then says. */
  private lookOn(issue: number): Question | null {
    const look = this.look(issue), row = look && this.approved(look.agent_id);
    if (!look || !row) return null;
    const q = JSON.parse(look.question) as Omit<Question, "issue" | "call">, wants = JSON.parse(look.wants) as Want[];
    const results: Turn = { role: "user", content: wants.map((w) => ({ type: "tool_result", tool_use_id: w.id, content: w.output ?? "", ...(!w.ok && { is_error: true }) })) };
    q.turns!.push(results);
    const call = this.reserve(row, `t:${crypto.randomUUID()}`, new TextEncoder().encode(JSON.stringify(q)).length + 1000);
    if (call === null) {
      this.finish(issue, "", { error: "There is not enough AI credit left today to finish this answer. Raise it on the agent's page." });
      return null;
    }
    this.sql.exec("UPDATE looks SET step_at = ?, question = ?, wants = '[]' WHERE issue_id = ?", Date.now(), JSON.stringify(q), issue);
    return { ...q, issue, call, last: look.rounds >= MAX_ROUNDS };
  }

  /** Wakes the function in AWS. Returns what went wrong. */
  private async callUp(row: AgentRow): Promise<string | null> {
    const text = row.wake && (await unseal(this.env, `wake:${row.id}`, row.wake));
    const error = text ? await wake(this.env, JSON.parse(text) as WakeKey) : hasVault(this.env) ? "The agent has not sent its wake-up key yet." : NO_VAULT;
    this.sql.exec("UPDATE agents SET wake_at = ?, wake_error = ? WHERE id = ?", Date.now(), error, row.id);
    // A key that can't be opened any more is asked for again.
    if (row.wake && !text) this.sql.exec("UPDATE agents SET wake = NULL, wake_id = NULL WHERE id = ?", row.id);
    return error;
  }

  private async wakeUp(row: AgentRow, issue: number): Promise<void> {
    const error = await this.callUp(row), every = Math.round(((JSON.parse(row.status!) as Status).every_s ?? 600) / 60);
    if (error && this.askedInChat(issue)) this.tell(issue, () => `I can't wake the agent in AWS right now, so the answer comes with its next run, within ${every} minutes.`);
  }

  /** What the agent found. Returns the questions that can go on now. */
  @request async lookedUp(req: SignedCall, text: string): Promise<{ ok: true; next: Question[] } | { ok: false; status: number; error: string }> {
    const who = await this.caller("libero-lookups-v1", req);
    if (!("row" in who)) return { ok: false, status: who.status, error: who.error };
    // No awaits from here on, so nothing is handled twice.
    const now = Date.now();
    if (!this.firstTime(`n:${req.nonce}`, now + 2 * CLOCK_SKEW_MS)) return { ok: false, status: 401, error: "repeated request" };
    const msg = parse(text, 2 * MAX_MESSAGE);
    if (!msg) return { ok: false, status: 400, error: "bad request" };
    const next: Question[] = [], changed = new Set<number>();
    for (const r of (Array.isArray(msg.results) ? msg.results.slice(0, 2 * MAX_LOOKUPS) : []) as Record<string, unknown>[]) {
      if (typeof r?.id !== "string" || typeof r.output !== "string") continue;
      const at = r.id.indexOf(":"), issue = Number(r.id.slice(0, at)), look = Number.isSafeInteger(issue) ? this.look(issue) : undefined;
      if (!look || look.agent_id !== who.row.id) continue;
      const wants = JSON.parse(look.wants) as Want[], want = wants.find((w) => w.id === (r.id as string).slice(at + 1) && w.output === null && w.taken_at);
      if (!want) continue; // never asked for, or answered already
      want.ok = r.ok === true;
      want.output = r.output.slice(0, MAX_RESULT + 100);
      if (want.ok && PAID.includes(want.name)) {
        this.sql.exec("UPDATE paid_lookups SET output = ? WHERE id = (SELECT id FROM paid_lookups WHERE agent_id = ? AND what = ? ORDER BY id DESC LIMIT 1)", want.output, who.row.id, `${want.name} ${JSON.stringify(want.input)}`);
      }
      this.sql.exec("UPDATE looks SET wants = ? WHERE issue_id = ?", JSON.stringify(wants), issue);
      changed.add(issue);
    }
    for (const issue of changed) {
      if ((JSON.parse(this.look(issue)!.wants) as Want[]).some((w) => w.output === null)) continue;
      const q = this.lookOn(issue);
      if (q) next.push(q);
    }
    return { ok: true, next };
  }

  /** What an agent should look up now, and whether someone asked for a full run. Only for the agent that just proved who it is. */
  @again async wanted(agent: string): Promise<{ lookups: { id: string; name: string; input: string }[]; run: boolean }> {
    const row = this.approved(agent), now = Date.now(), out: { id: string; name: string; input: string }[] = [], run = !!row?.run_asked;
    if (run) this.sql.exec("UPDATE agents SET run_asked = NULL WHERE id = ?", agent);
    if (!row || !this.canLook(row)) return { lookups: out, run };
    for (const look of this.sql.exec<LookRow>("SELECT * FROM looks WHERE agent_id = ? ORDER BY at", agent).toArray()) {
      const wants = JSON.parse(look.wants) as Want[];
      for (const w of wants) {
        if (w.output !== null || now - w.taken_at < LOOK_AGAIN_MS || out.length >= MAX_LOOKUPS) continue;
        w.taken_at = now;
        out.push({ id: `${look.issue_id}:${w.id}`, name: w.name, input: JSON.stringify(w.input) });
      }
      this.sql.exec("UPDATE looks SET wants = ? WHERE issue_id = ?", JSON.stringify(wants), look.issue_id);
    }
    return { lookups: out, run };
  }

  /** Questions that nobody came back for. */
  private dropLooks(now: number): void {
    for (const look of this.sql.exec<LookRow>("SELECT * FROM looks").toArray()) {
      if (now >= this.lookEnds(look)) this.finish(look.issue_id, "", { error: "The agent in AWS did not look it up in time. Its log in CloudWatch may say why. Ask again to retry." });
    }
  }

  /** Takes what the model said. Returns the next question if it wanted to look something up and that is there already. */
  @again async answered(id: number, model: string, checks: string[], content: Block[] | null, awake = false): Promise<Question | null> {
    const look = this.look(id);
    if (look && content?.some((b) => b.type === "tool_use" && isLookup(b.name)) && look.rounds < MAX_ROUNDS) return this.lookFor(look, content, awake);
    if (!content) this.finish(id, model, { error: "The AI did not answer. Try again in a minute." });
    else this.finish(id, model, { content: [...(look ? (JSON.parse(look.offers) as Block[]) : []), ...content], checks, names: look ? (JSON.parse(look.names) as string[]) : [] });
    return null;
  }

  /** The end of a question: the answer or what went wrong goes to the thread, and to Slack or Telegram if it was asked there. */
  private finish(id: number, model: string, end: { error: string } | { content: Block[]; checks: string[]; names: string[] }): void {
    this.sql.exec("DELETE FROM looks WHERE issue_id = ?", id);
    const issue = this.issue(id);
    if (!issue) return;
    this.sql.exec("UPDATE issues SET asking_at = 0 WHERE id = ?", id);
    const inChat = this.askedInChat(id);
    if ("error" in end) {
      this.say(id, issue.agent_id, "error", "", end.error);
      if (inChat) this.tell(id, (l) => l.escape(end.error));
      return;
    }
    const { text: answer, offers } = readAnswer(end.content, end.checks);
    const text = end.names.length ? `${answer}\n\nLooked up: ${end.names.join("; ")}` : answer;
    this.say(id, issue.agent_id, "ai", model, text, offers);
    if (!inChat) return;
    this.tell(id, (l) => [l.escape(cut(text)), ...(offers?.checks ?? []).map((c) => `To run this check, write ${l.code(`check ${c}`)}`),
      ...(offers?.note ? [`To keep this, write ${l.code(`note: ${offers.note}`)}`] : [])].join("\n"));
  }

  @request async threadCheck(id: number, what: string, actor: string) {
    const issue = this.issue(id);
    if (!issue) return { ok: false as const, error: "This report is gone." };
    this.reacted(id);
    if (!fromChat(actor)) this.tellOthers(issue, actor);
    return this.runCheck(issue.agent_id, what, actor, id);
  }

  /** How it ended, in the owner's words. What was expected or false needs no more attention, so it is hidden as well. */
  @request async setOutcome(id: number, outcome: string, note: string, actor: string, from = 0): Promise<string | null> {
    const issue = this.issue(id);
    if (!issue) return "This report is gone.";
    if (!(OUTCOMES as readonly string[]).includes(outcome)) return "Unknown outcome.";
    this.reacted(id);
    if (issue.outcome !== outcome || issue.outcome_note !== note) this.tellOthers(issue, actor, from, { outcome, note });
    this.sql.exec("UPDATE issues SET outcome = ?, outcome_note = ? WHERE id = ?", outcome, note, id);
    if (outcome !== "fixed" && issue.resolved_at === null && issue.dismissed_at === null) await this.dismissIssue(id, actor);
    this.log(actor, "issue.outcome", this.agent(issue.agent_id)?.name ?? "");
    return null;
  }

  /** Something lasting that the owner knows about a machine. Only people write here. */
  @request async addNote(agent: string, text: string, quiet: string, actor: string): Promise<string | null> {
    const row = this.approved(agent);
    if (!row) return "No such agent.";
    if (!text || text.length > 500) return "Write a note of 500 characters at most.";
    const bad = quietError(quiet);
    if (bad) return bad;
    if (this.notes(agent).length >= MAX_NOTES) return `${MAX_NOTES} notes at most.`;
    this.sql.exec("INSERT INTO notes (agent_id, at, actor, text, quiet) VALUES (?, ?, ?, ?, ?)", agent, Date.now(), actor, text, quiet);
    if (quiet) {
      for (const i of this.sql.exec<{ id: number; key: string }>("SELECT id, key FROM issues WHERE agent_id = ? AND resolved_at IS NULL", agent).toArray()) {
        if (isQuiet([quiet], i.key)) this.sql.exec("DELETE FROM deliveries WHERE tries = 0 AND alert_id IN (SELECT id FROM alerts WHERE agent_id = ? AND issue_id = ?)", agent, i.id);
      }
    }
    this.log(actor, "note.added", row.name);
    return null;
  }

  @request async deleteNote(id: number, actor: string): Promise<string | null> {
    const note = this.sql.exec<{ agent_id: string }>("SELECT agent_id FROM notes WHERE id = ?", id).toArray()[0];
    if (!note) return "No such note.";
    this.sql.exec("DELETE FROM notes WHERE id = ?", id);
    this.log(actor, "note.deleted", this.agent(note.agent_id)?.name ?? "");
    return null;
  }

  // ---- Shared ----

  private config(row: AgentRow): string {
    const { jobs, model } = readAssignment(row.assignment);
    const { job, options } = jobs[0] ?? { job: "none", options: {} }; // v0.1.0 agents know only one job
    const secrets = this.sql
      .exec<{ name: string; sealed: string }>("SELECT name, sealed FROM secrets WHERE agent_id = ? ORDER BY name", row.id).toArray();
    return JSON.stringify({ v: 1, type: "config", version: row.assignment_version, jobs, job, options, model: model ?? "", secrets });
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

  @counted({}) async webSocketClose(ws: WebSocket): Promise<void> {
    const state = attachment(ws);
    if (!state?.authed) return;
    ws.serializeAttachment({ ...state, authed: false });
    const row = this.agent(state.agentId);
    if (row && row.revoked_at === null) {
      this.log(row.name, "agent.disconnected", row.name);
      await this.schedule(Date.now() + this.downAfter + 5000);
    }
  }

  async webSocketError(ws: WebSocket): Promise<void> {
    await this.webSocketClose(ws);
  }

  /** Drops sockets that never proved who they are, sends alerts, looks for silent agents and tidies old rows. */
  @counted({ alarms: 1 }) async alarm(): Promise<void> {
    const now = Date.now();
    let next = Infinity;
    for (const ws of this.ctx.getWebSockets()) {
      const state = attachment(ws);
      if (state?.authed || ws.readyState !== WebSocket.OPEN) continue;
      if (!state || now - state.openedAt >= AUTH_TIMEOUT_MS) close(ws, CLOSE_UNAUTHENTICATED, "too slow");
      else next = Math.min(next, state.openedAt + AUTH_TIMEOUT_MS);
    }
    this.findSilent(now);
    this.dropLooks(now);
    await this.sealOld();
    await this.deliver();
    next = Math.min(next, await this.closeQuiet(now));
    const queue = this.sql.exec<{ at: number | null }>("SELECT MIN(next_at) AS at FROM deliveries").one();
    if (queue.at !== null) next = Math.min(next, Math.max(queue.at, Date.now() + 1000));
    if (this.sql.exec("SELECT 1 FROM agents WHERE approved_at IS NOT NULL AND revoked_at IS NULL LIMIT 1").toArray().length) {
      next = Math.min(next, now + SWEEP_MS);
    }
    this.tidy(now);
    this.meter.tidy(now);
    this.sql.exec("DELETE FROM seen WHERE until < ?", now);
    this.sql.exec("DELETE FROM talks WHERE last_at < ?", now - 90 * DAY_MS);
    this.sql.exec("DELETE FROM talk_messages WHERE NOT EXISTS (SELECT 1 FROM talks t WHERE t.channel_id = talk_messages.channel_id AND t.root = talk_messages.root)");
    this.sql.exec("DELETE FROM told WHERE NOT EXISTS (SELECT 1 FROM alerts WHERE id = told.alert_id)");
    this.sql.exec("DELETE FROM paid_lookups WHERE at < ?", now - 2 * DAY_MS);
    this.sql.exec("DELETE FROM alerts WHERE at < ?", now - 90 * DAY_MS);
    this.sql.exec("DELETE FROM calls WHERE at < ?", now - 90 * DAY_MS);
    this.sql.exec("DELETE FROM issues WHERE resolved_at < ?", now - 90 * DAY_MS);
    // One agent at a time, because that way the index finds the old rows without reading the rest.
    for (const { id } of this.sql.exec<{ id: string }>("SELECT id FROM agents WHERE revoked_at IS NULL").toArray()) {
      this.sql.exec("DELETE FROM metrics WHERE agent_id = ? AND at < ?", id, now - HISTORY_MS);
      this.sql.exec("UPDATE issues SET resolved_at = ? WHERE agent_id = ? AND resolved_at IS NULL AND key LIKE ? AND last_at < ?", now, id, `${LIVE}%`, now - LIVE_DAYS * DAY_MS);
    }
    this.sql.exec(
      "DELETE FROM events WHERE action IN ('agent.connected', 'agent.disconnected') AND at < ?",
      now - 30 * DAY_MS,
    );
    const trimmed = this.sql.exec<{ value: number }>("SELECT value FROM settings WHERE name = 'trimmed_at'").toArray()[0]?.value ?? 0;
    if (now - trimmed >= TRIM_EVERY_MS) this.trimAll();
    if (next < Infinity) await this.schedule(next);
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

const fromChat = (actor: string | undefined): boolean => /^(slack|telegram):/.test(actor ?? "");

function days(seconds: number): string {
  const [n, unit] = seconds >= 172_800 ? [seconds / 86_400, "days"] : seconds >= 7200 ? [seconds / 3600, "hours"] : [Math.max(1, seconds / 60), "minutes"];
  return `about ${Math.floor(n as number)} ${unit}`;
}

function since(ms: number): string {
  return ms < 60_000 ? "less than a minute ago" : `${days(ms / 1000)} ago`;
}

/** How the machine was when something was reported. */
function snapshotOf(status: string | null): string | null {
  const s = status ? (JSON.parse(status) as Status) : null;
  if (!s || s.mem_total === null) return null;
  const share = (used: number | null, total: number | null) => (used !== null && total ? Math.round((100 * used) / total) : null);
  return JSON.stringify({
    version: s.version, mem: share(s.mem_used, s.mem_total), disk: share(s.disk_used, s.disk_total),
    load: s.load1 === null ? null : Math.round((100 * s.load1) / (s.cpus || 1)) / 100, uptime_s: s.uptime_s,
  } satisfies Snapshot);
}

function showCheck(row: CheckRow) {
  const state = row.done_at === null ? (Date.now() - row.at > CHECK_WAIT_MS ? "no answer" : "waiting") : row.ok ? "done" : "failed";
  return { id: row.id, what: row.what, actor: row.actor, at: row.at, state, output: row.output };
}

function cleanKinds(kinds: string[]): Kind[] {
  return KINDS.filter((k) => kinds.includes(k));
}

/** Credit renews at midnight UTC. */
function startOfDay(now: number): number {
  return now - (now % DAY_MS);
}

/** Keeps only known fields with sane values. An agent's report is never trusted as is. */
function cleanStatus(msg: Record<string, unknown>) {
  const text = (k: string, max = 100) => (typeof msg[k] === "string" ? (msg[k] as string).slice(0, max) : null);
  const num = (k: string) => {
    const n = msg[k];
    return typeof n === "number" && Number.isFinite(n) && n >= 0 ? n : null;
  };
  return {
    hostname: text("hostname"),
    os: text("os"),
    arch: text("arch"),
    version: text("version"),
    job: text("job", 600),
    checks: (Array.isArray(msg.checks) ? msg.checks : [])
      .filter((c): c is string => typeof c === "string" && /^[a-z]{1,20}(:[^\s\0]{1,120})?$/.test(c)).slice(0, 60),
    config_version: num("config_version"),
    cpus: num("cpus"),
    uptime_s: num("uptime_s"),
    load1: num("load1"),
    mem_used: num("mem_used"),
    mem_total: num("mem_total"),
    disk_used: num("disk_used"),
    disk_total: num("disk_total"),
    self_mem: num("self_mem"),
    self_cpu_s: num("self_cpu_s"),
    self_disk: num("self_disk"),
    self_sent: num("self_sent"),
    self_received: num("self_received"),
    self_up_s: num("self_up_s"),
    platform: msg.platform === "aws" || msg.platform === "k8s" ? msg.platform : null,
    allows: Array.isArray(msg.allows) ? msg.allows.filter((j): j is string => typeof j === "string" && /^[a-z-]{1,30}$/.test(j)).slice(0, 20) : null,
    // The page and the silence rule trust this, so it has limits.
    every_s: msg.platform === "aws" ? Math.min(7200, Math.max(60, num("every_s") ?? 600)) : null,
    account: text("account", 12),
    region: text("region", 30),
    regions: num("regions"),
    run_ms: num("run_ms"),
  };
}
type Status = ReturnType<typeof cleanStatus>;

function cleanCost(c: Record<string, unknown>, at: number) {
  const usd = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? Math.round(v * 100) / 100 : null);
  const rows = (v: unknown, max: number) => (Array.isArray(v) ? v.slice(-max) : []) as Record<string, unknown>[];
  return {
    at, month: usd(c.month), forecast: usd(c.forecast),
    days: rows(c.days, 45).filter((d) => typeof d?.day === "string" && /^\d{4}-\d\d-\d\d$/.test(d.day)).map((d) => ({ day: d.day as string, usd: usd(d.usd) ?? 0 })),
    top: rows(c.top, 8).filter((t) => typeof t?.name === "string").map((t) => ({ name: (t.name as string).slice(0, 80), usd: usd(t.usd) ?? 0 })),
  };
}

function parse(data: string | ArrayBuffer, max = MAX_MESSAGE): Record<string, unknown> | null {
  if (typeof data !== "string" || data.length > max) return null;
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
