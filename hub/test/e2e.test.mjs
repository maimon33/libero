// Runs the real hub (wrangler dev) with the real agent, plus clients that misbehave.
// Needs Go. Node 22 or later.
import assert from "node:assert/strict";
import { spawn, execFileSync } from "node:child_process";
import { createHash, createHmac, generateKeyPairSync, sign, webcrypto, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, appendFileSync, rmSync, statSync, writeFileSync, chmodSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { exportJWK, SignJWT } from "jose";

const hubDir = join(import.meta.dirname, "..");
const tmp = mkdtempSync(join(tmpdir(), "libero-"));
const liberod = join(tmp, "liberod");
const DEV = "http://localhost:8791"; // login skipped
const PROD = "http://localhost:8792"; // login enforced
const procs = [];
const VARS = { DEV_ADMIN: "1", ANTHROPIC_API_KEY: "sk-provider", ANTHROPIC_BASE_URL: "http://127.0.0.1:8794" };
let jwks, accessKey, provider;
const asked = []; // what the fake model provider received

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(what, fn, ms = 20_000) {
  const end = Date.now() + ms;
  for (;;) {
    const v = await Promise.resolve().then(fn).catch(() => null);
    if (v) return v;
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await sleep(150);
  }
}
function start(cmd, args, opts = {}) {
  const p = spawn(cmd, args, { ...opts, detached: true, stdio: ["pipe", "pipe", "pipe"] });
  p.out = "";
  p.stdout.on("data", (d) => (p.out += d));
  p.stderr.on("data", (d) => (p.out += d));
  p.done = new Promise((r) => p.on("exit", (code) => ((p.ended = true), r(code))));
  procs.push(p);
  return p;
}
function stop(p, signal = "SIGTERM") {
  if (!p.ended) try { process.kill(-p.pid, signal); } catch {}
  return p.done;
}
function hub(port, vars) {
  // An empty env file keeps a developer's own .dev.vars out of the test.
  const env = join(tmp, `${port}.env`);
  writeFileSync(env, "");
  return start("npx", ["wrangler", "dev", "--port", String(port), "--inspector-port", "0", "--env-file", env,
    "--persist-to", join(tmp, `state-${port}`), "--show-interactive-dev-session=false",
    ...Object.entries(vars).flatMap(([k, v]) => ["--var", `${k}:${v}`])], { cwd: hubDir });
}
const post = (base, path, body, headers = {}) =>
  fetch(base + path, { method: "POST", body: JSON.stringify(body), headers: { "Content-Type": "application/json", Origin: base, ...headers } });
const state = async () => (await fetch(DEV + "/api/state")).json();
const agentNamed = async (name) => (await state()).agents.find((a) => a.name === name);
const newCode = async (name) => (await (await post(DEV, "/api/enrollments", { name })).json()).code;

const b64 = (b) => Buffer.from(b).toString("base64url");
function keypair() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const box = generateKeyPairSync("x25519");
  return { box: box.publicKey.export({ format: "jwk" }).x, pub: publicKey.export({ format: "jwk" }).x, sign: (t) => b64(sign(null, Buffer.from(t), privateKey)) };
}
const enrollBody = (key, code, origin = DEV) => ({ code, public_key: key.pub, box_key: key.box, signature: key.sign(`libero-enroll-v2\n${origin}\n${code}\n${key.pub}\n${key.box}`) });
const printOf = (pub, box) => createHash("sha256").update(`libero-fingerprint-v1\n${pub}\n${box}`).digest("hex").slice(0, 32).match(/.{4}/g).join("-");
const act = async (id, action, body = {}) => (await post(DEV, `/api/agents/${id}/${action}`, body)).status;
const PLAN = { jobs: [], model: "claude-haiku-5-5", daily_budget_usd: 1 };
/** The same sealing that the page does. */
async function seal(agent, name, text) {
  const c = webcrypto.subtle, to = Buffer.from(agent.box_key, "base64url"), once = await c.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const from = Buffer.from(await c.exportKey("raw", once.publicKey));
  const shared = await c.deriveBits({ name: "X25519", public: await c.importKey("raw", to, { name: "X25519" }, false, []) }, once.privateKey, 256);
  const key = await c.deriveKey({ name: "HKDF", hash: "SHA-256", salt: Buffer.concat([from, to]), info: Buffer.from(`libero-secret-v1\n${agent.id}\n${name}`) },
    await c.importKey("raw", shared, "HKDF", false, ["deriveKey"]), { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const iv = randomBytes(12);
  return b64(Buffer.concat([from, iv, Buffer.from(await c.encrypt({ name: "AES-GCM", iv }, key, Buffer.from(text)))]));
}
/** A signed model call. `over` changes parts after signing. */
function ask(a, over = {}) {
  const body = JSON.stringify({ system: "s", prompt: over.prompt ?? "p" }), nonce = over.nonce ?? b64(randomBytes(24));
  const time = String(Math.floor(Date.now() / 1000) + (over.skew ?? 0));
  const text = `libero-model-v1\n${DEV}\n${a.id}\n${time}\n${nonce}\n${createHash("sha256").update(body).digest("hex")}`;
  return fetch(DEV + "/agent/model", { method: "POST", body: over.body ?? body, headers: {
    "Content-Type": "application/json", "X-Libero-Agent": a.id, "X-Libero-Time": time, "X-Libero-Nonce": nonce, "X-Libero-Signature": (over.key ?? a.key).sign(text) } });
}
async function enrolled(name, approve = true) {
  const key = keypair();
  const res = await post(DEV, "/agent/enroll", enrollBody(key, await newCode(name)));
  assert.equal(res.status, 200);
  const { agent_id: id } = await res.json();
  if (approve) assert.equal(await act(id, "approve", { fingerprint: printOf(key.pub, key.box) }), 200);
  return { key, id };
}
/** A raw agent connection that records messages and its close code. */
async function dial(id) {
  const ws = new WebSocket(DEV.replace("http", "ws") + "/agent/connect", { headers: { "X-Libero-Agent": id } });
  const c = { ws, msgs: [], send: (m) => ws.send(typeof m === "string" ? m : JSON.stringify(m)) };
  ws.onmessage = (e) => c.msgs.push(JSON.parse(e.data));
  c.closed = new Promise((r) => (ws.onclose = (e) => r(e.code)));
  c.next = (type) => until(type, () => c.msgs.find((m) => m.type === type), 5000);
  return c;
}
const authText = (id, nonce, origin = DEV) => `libero-auth-v1\n${origin}\n${id}\n${nonce}`;
async function login(a) {
  const c = await dial(a.id);
  const { nonce } = await c.next("challenge");
  c.send({ v: 1, type: "auth", signature: a.key.sign(authText(a.id, nonce)) });
  await c.next("ready");
  return c;
}
async function enrollBinary(dir, code) {
  const p = start(liberod, ["enroll", "--hub", DEV, "--state", dir]);
  p.stdin.end(code + "\n");
  return { code: await p.done, out: p.out };
}

before(async () => {
  execFileSync("go", ["build", "-o", liberod, "."], { cwd: join(hubDir, "../agent"), stdio: "inherit" });
  const pair = await webcrypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"]);
  accessKey = pair.privateKey;
  const jwk = { ...(await exportJWK(pair.publicKey)), kid: "k1", alg: "RS256" };
  jwks = http.createServer((_, res) => res.setHeader("Content-Type", "application/json").end(JSON.stringify({ keys: [jwk] })));
  await new Promise((r) => jwks.listen(8793, "127.0.0.1", r));
  provider = http.createServer(async (req, res) => {
    let body = ""; for await (const c of req) body += c;
    asked.push({ key: req.headers["x-api-key"], ...JSON.parse(body) });
    const fail = body.includes("please fail");
    res.writeHead(fail ? 500 : 200, { "Content-Type": "application/json" }).end(JSON.stringify(fail ? { error: "provider-internal" }
      : { content: [{ type: "thinking", thinking: "hidden" }, { type: "text", text: "Free up space." }], usage: { input_tokens: 1000, output_tokens: 200 } }));
  });
  await new Promise((r) => provider.listen(8794, "127.0.0.1", r));
  hub(8791, VARS);
  hub(8792, { ACCESS_ISSUER: "http://127.0.0.1:8793", ACCESS_AUD: "aud-1" });
  for (const base of [DEV, PROD]) await until(base, () => fetch(base).then(() => true), 90_000);
}, { timeout: 120_000 });

after(async () => {
  await Promise.all(procs.map((p) => stop(p, "SIGKILL")));
  jwks?.close();
  provider?.close();
  rmSync(tmp, { recursive: true, force: true });
});

test("the page and API need a valid Access login", async () => {
  const token = (over = {}, key = accessKey) =>
    new SignJWT({ email: "me@example.com" }).setProtectedHeader({ alg: "RS256", kid: "k1" })
      .setIssuer(over.iss ?? "http://127.0.0.1:8793").setAudience(over.aud ?? "aud-1").setExpirationTime(over.exp ?? "5m").sign(key);
  const get = async (t, path = "/api/state") => (await fetch(PROD + path, { headers: t ? { "Cf-Access-Jwt-Assertion": t } : {} })).status;
  const other = (await webcrypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign", "verify"])).privateKey;
  assert.equal(await get(), 403);
  assert.equal(await get(null, "/"), 403);
  assert.equal(await get("junk"), 403);
  assert.equal(await get(await token({ aud: "other-app" })), 403);
  assert.equal(await get(await token({ iss: "https://evil.example" })), 403);
  assert.equal(await get(await token({ exp: Math.floor(Date.now() / 1000) - 60 })), 403);
  assert.equal(await get(await token({}, other)), 403);
  assert.equal(await get(await token()), 200);
  assert.equal(await get(await token(), "/"), 200);
  assert.equal((await post(PROD, "/api/enrollments", { name: "x" })).status, 403);
});

test("another website cannot act for the admin", async () => {
  assert.equal((await post(DEV, "/api/enrollments", { name: "x" }, { Origin: "https://evil.example" })).status, 403);
  assert.equal((await post(DEV, "/api/enrollments", { name: "x" }, { "Content-Type": "text/plain" })).status, 400);
});

test("a code works once, needs proof of the key, and is tied to this hub", async () => {
  const code = await newCode("codes"), a = keypair(), b = keypair();
  const tryIt = async (body) => (await post(DEV, "/agent/enroll", body)).status;
  assert.equal(await tryIt({ ...enrollBody(a, code), signature: b.sign("x") }), 403);
  assert.equal(await tryIt(enrollBody(a, code, "https://other-hub.example")), 403);
  assert.equal(await tryIt(enrollBody(a, "wrong")), 403);
  const race = await Promise.all([a, b].map((k) => tryIt(enrollBody(k, code))));
  assert.deepEqual(race.sort(), [200, 403]);
  assert.equal(await tryIt(enrollBody(keypair(), code)), 403);
  assert.equal((await post(DEV, "/api/enrollments", { name: "codes" })).status, 409);
});

test("connecting needs the right key and a fresh challenge", async () => {
  const a = await enrolled("handshake");
  let c = await dial(a.id);
  const first = (await c.next("challenge")).nonce;
  c.send({ v: 1, type: "auth", signature: keypair().sign(authText(a.id, first)) });
  assert.equal(await c.closed, 4001, "wrong key");

  c = await dial(a.id);
  assert.notEqual((await c.next("challenge")).nonce, first);
  c.send({ v: 1, type: "auth", signature: a.key.sign(authText(a.id, first)) });
  assert.equal(await c.closed, 4001, "replayed challenge");

  c = await dial(a.id);
  const { nonce } = await c.next("challenge");
  c.send({ v: 1, type: "auth", signature: a.key.sign(authText(a.id, nonce, "https://evil.example")) });
  assert.equal(await c.closed, 4001, "signature made for another hub");

  c = await dial(a.id);
  await c.next("challenge");
  c.send({ v: 1, type: "status", hostname: "fake" });
  assert.equal(await c.closed, 4001, "status before login");
  assert.equal((await agentNamed("handshake")).status, null);

  c = await dial("00000000-0000-0000-0000-000000000000");
  assert.equal(await c.closed, 1006, "unknown agent");
});

test("a silent connection is dropped", async () => {
  const a = await enrolled("silent");
  const c = await dial(a.id);
  await c.next("challenge");
  assert.equal(c.ws.readyState, WebSocket.OPEN);
  // CLOSING means that the hub's close frame arrived. The local simulator may keep the TCP link longer.
  await until("the hub to close it", () => c.ws.readyState >= WebSocket.CLOSING, 14_000);
});

test("reports are cleaned, and bad messages end the connection", async () => {
  const a = await enrolled("reports");
  let c = await login(a);
  c.send({ v: 1, type: "status", hostname: "h".repeat(500), cpus: "many", load1: -4, mem_used: 1, extra: "x" });
  const s = await until("status", async () => (await agentNamed("reports")).status);
  assert.equal(s.hostname.length, 100);
  assert.equal(s.cpus, null);
  assert.equal(s.load1, null);
  assert.equal(s.mem_used, 1);
  assert.ok(!("extra" in s));
  c.send("not json");
  assert.equal(await c.closed, 4002);
  c = await login(a);
  c.send({ v: 1, type: "status", hostname: "x".repeat(70_000) });
  assert.equal(await c.closed, 4002);
});

test("a second connection replaces the first", async () => {
  const a = await enrolled("twice");
  const one = await login(a);
  await login(a);
  assert.equal(await one.closed, 4000);
  assert.equal((await agentNamed("twice")).state !== "offline", true);
});

test("the real agent enrolls, reports, reconnects and stops when revoked", async () => {
  const dir = join(tmp, "agent-state");
  const code = await newCode("real");
  const e = await enrollBinary(dir, code);
  assert.equal(e.code, 0, e.out);
  assert.ok(!e.out.includes(code));
  const waiting = await agentNamed("real");
  assert.equal(waiting.state, "pending");
  const print = printOf(waiting.public_key, waiting.box_key);
  assert.ok(e.out.includes(print), "the machine and the page show the same fingerprint");
  assert.equal(statSync(join(dir, "agent.json")).mode & 0o777, 0o600);
  assert.notEqual((await enrollBinary(join(tmp, "again"), code)).code, 0, "used code");

  chmodSync(join(dir, "agent.json"), 0o644);
  assert.equal(await start(liberod, ["run", "--state", dir]).done, 1, "refuses a readable key");
  chmodSync(join(dir, "agent.json"), 0o600);

  const log = join(tmp, "app.log"), policy = join(tmp, "policy.json");
  writeFileSync(log, "");
  writeFileSync(policy, JSON.stringify({ jobs: ["system", "logs"], checks: ["disk", "processes"], log_files: [log], log_units: [], docker: "", model: true }), { mode: 0o644 });
  const agent = start(liberod, ["run", "--state", dir, "--policy", policy]);
  await until("waiting", () => agent.out.includes(`waiting for approval on the page; fingerprint ${print}`));
  assert.equal(await act(waiting.id, "approve", { fingerprint: print }), 200);
  const a = await until("online", async () => { const x = await agentNamed("real"); return x?.state === "online" && x; });
  assert.ok(a.status.hostname && a.status.disk_total > 0);

  // Pulls its job, and reports what it finds, with secrets removed and the model's explanation.
  const job = (...jobs) => act(a.id, "assignment", { ...PLAN, jobs });
  const says = (text) => until(text, async () => (await agentNamed("real")).status.job.startsWith(text));
  assert.equal(await job({ job: "docker", options: {} }), 200);
  await says("refused: this machine's policy does not allow the docker job");
  assert.equal(await job({ job: "logs", options: { files: ["/etc/passwd"] } }), 200);
  await says("refused: this machine's policy does not allow /etc/passwd");
  assert.equal(await job({ job: "logs", options: { files: [log] } }), 200);
  await says("logs");
  await sleep(500);
  appendFileSync(log, "all good\nERROR login password=hunter2 failed\n");
  const found = await until("issue", async () => (await state()).issues.find((i) => i.agent_name === "real" && i.explanation), 30_000);
  assert.equal(found.explanation, "Free up space.");
  assert.match(found.detail, /ERROR login password=\[redacted\] failed/);
  assert.ok(!JSON.stringify(asked).includes("hunter2"));
  assert.equal((await post(DEV, `/api/issues/${found.id}/dismiss`, {})).status, 200);
  appendFileSync(log, "ERROR again\n");
  await sleep(8000);
  assert.ok(!(await state()).issues.some((i) => i.agent_name === "real"), "stays dismissed");

  // Secrets: only this agent can open them, and not under another name.
  const target = await agentNamed("real");
  const sealed = await seal(target, "SLACK_TOKEN", "s3cret-value");
  assert.equal(await act(a.id, "secret", { name: "SLACK_TOKEN", sealed }), 200);
  await until("one secret", () => agent.out.includes("1 secrets"));
  assert.ok(!JSON.stringify(await state()).includes(sealed), "the page never gets a secret back");
  assert.equal(await act(a.id, "secret", { name: "OTHER", sealed }), 200);
  await says("logs; can't open secret OTHER");
  assert.equal(await act(a.id, "secret-delete", { name: "OTHER" }), 200);
  await until("back to normal", async () => (await agentNamed("real")).status.job === "logs");
  for (const f of ["agent.json", "config.json"]) {
    assert.equal(statSync(join(dir, f)).mode & 0o777, 0o600);
    assert.ok(!readFileSync(join(dir, f), "utf8").includes("s3cret-value"));
  }
  assert.ok(!agent.out.includes("s3cret-value"));

  // A second job runs next to the first, and changing one leaves the other's issues alone.
  assert.equal(await job({ job: "logs", options: { files: [log] } }, { job: "system", options: { disk_pct: 0.01 } }), 200);
  await says("logs, system");
  const mine = async () => (await state()).issues.filter((i) => i.agent_name === "real");
  const disk = await until("disk issue", async () => (await mine()).find((i) => i.title === "Disk is nearly full"), 30_000);
  assert.equal(await job({ job: "system", options: { disk_pct: 0.01 } }), 200);
  await says("system");
  await sleep(6000);
  assert.deepEqual((await mine()).map((i) => i.id), [disk.id], "the same issue is still open");

  // Read-only checks: only what the machine's policy offers.
  assert.deepEqual((await agentNamed("real")).status.checks, ["disk", "processes"]);
  const run = async (check) => { const res = await post(DEV, `/api/agents/${a.id}/check`, { check }); return { status: res.status, ...(await res.json()) }; };
  for (const bad of ["ports", "logs:nginx", "rm -rf /", "disk; id", ""]) assert.equal((await run(bad)).status, 409, bad);
  const { id: checkId } = await run("disk");
  const done = await until("the check", async () => { const { check } = await (await fetch(`${DEV}/api/checks/${checkId}`)).json(); return check.state !== "waiting" && check; });
  assert.equal(done.state, "done");
  assert.match(done.output, /MOUNT +USED/);
  const past = await (await fetch(`${DEV}/api/agents/${a.id}?days=7`)).json();
  assert.equal(past.checks[0].id, checkId);
  const own = (await agentNamed("real")).status;
  assert.ok(own.self_mem > 1e6 && own.self_cpu_s > 0 && own.self_disk > 1e6 && own.self_sent > 100 && own.self_received > 100, JSON.stringify(own));
  assert.ok(past.metrics.length >= 1 && past.metrics[0].disk > 0 && past.metrics[0].mem > 0);

  // Restart the hub: the agent comes back by itself, and the hub still knows it.
  await stop(procs[0], "SIGKILL");
  await until("disconnect", () => agent.out.includes("disconnected"));
  procs[0] = hub(8791, VARS);
  await until("reconnect", () => agent.out.match(/^connected$/gm)?.length >= 2, 90_000);
  await until("online again", async () => (await agentNamed("real"))?.state === "online");

  assert.equal((await post(DEV, `/api/agents/${a.id}/revoke`, {})).status, 200);
  assert.equal(await agent.done, 78);
  assert.equal(await start(liberod, ["run", "--state", dir]).done, 78, "stays revoked");
  assert.equal(await agentNamed("real"), undefined);
  const actions = (await state()).events.filter((x) => x.agent_name === "real").map((x) => x.action);
  for (const want of ["enrollment.created", "agent.enrolled", "agent.approved", "agent.assigned", "secret.set", "check.run", "agent.connected", "agent.revoked"]) {
    assert.ok(actions.includes(want), want);
  }
  assert.ok(!readFileSync(join(dir, "agent.json"), "utf8").includes(code));
});

test("the agent refuses a hub without https", async () => {
  const p = start(liberod, ["enroll", "--hub", "http://hub.example.com", "--state", join(tmp, "x")]);
  p.stdin.end("code\n");
  assert.equal(await p.done, 1);
  assert.match(p.out, /must use https/);
});

test("a new agent can do nothing until its fingerprint is approved", async () => {
  const a = await enrolled("newcomer", false);
  assert.equal(await (await dial(a.id)).closed, 1006);
  assert.equal((await ask(a)).status, 403);
  assert.equal(await act(a.id, "assignment", PLAN), 409);
  assert.equal(await act(a.id, "approve", { fingerprint: printOf(keypair().pub, a.key.box) }), 409, "someone else's key");
  assert.equal(await act(a.id, "approve", {}), 409);
  assert.equal((await agentNamed("newcomer")).state, "pending");
  assert.equal(await act(a.id, "approve", { fingerprint: printOf(a.key.pub, a.key.box) }), 200);
  const c = await login(a);
  assert.equal((await c.next("config")).job, "none");
  const b = await enrolled("rejected", false);
  assert.equal(await act(b.id, "revoke"), 200);
  assert.equal(await act(b.id, "approve", { fingerprint: printOf(b.key.pub, b.key.box) }), 409);
});

test("an approval alert says how it ended, and the page gets the facts about an agent", async () => {
  const titles = async (id) => (await state()).alerts.filter((x) => x.agent_id === id && x.kind === "approval").map((x) => x.title);
  const yes = await enrolled("joiner", false), no = await enrolled("stranger", false);
  assert.deepEqual(await titles(yes.id), ["Waiting for your approval"]);
  assert.equal(await act(yes.id, "approve", { fingerprint: printOf(yes.key.pub, yes.key.box) }), 200);
  assert.equal(await act(no.id, "revoke"), 200);
  assert.deepEqual([await titles(yes.id), await titles(no.id)], [["Joined and was approved"], ["Asked to join and was rejected"]]);
  assert.equal((await agentNamed("joiner")).connected_at, null);
  const c = await login(yes), a = await agentNamed("joiner");
  assert.ok(a.approved_at >= a.created_at && a.connected_at >= a.approved_at);
  assert.equal(await act(yes.id, "revoke"), 200);
  assert.equal(await c.closed, 4003);
  assert.deepEqual(await titles(yes.id), ["Joined and was approved"], "deleting it later doesn't change that");
});

test("restarts, old versions, history, and answers nobody asked for", async () => {
  const a = await enrolled("steady"), c = await login(a), other = await login(await enrolled("nosy"));
  const { latest } = await state();
  const mine = async () => (await state()).alerts.filter((x) => x.agent_id === a.id && x.kind !== "approval").map((x) => x.kind);
  const beat = async (m) => { c.send({ v: 1, type: "status", hostname: "h", version: latest, cpus: 2, checks: ["disk", "bad name", 7, "service:nginx"], ...m });
    await until("report", async () => (await agentNamed("steady")).status?.uptime_s === m.uptime_s); };
  await beat({ uptime_s: 90_000, load1: 1, mem_used: 1, mem_total: 4, disk_used: 1, disk_total: 2 });
  await beat({ uptime_s: 90_060, load1: 4, mem_used: 2, mem_total: 4, disk_used: 1, disk_total: 2 });
  await beat({ uptime_s: 90_120, load1: 1, mem_used: 1, mem_total: 4, disk_used: 1, disk_total: 2 });
  assert.deepEqual(await mine(), []);
  assert.deepEqual((await agentNamed("steady")).status.checks, ["disk", "service:nginx"]);
  const { metrics } = await (await fetch(`${DEV}/api/agents/${a.id}`)).json();
  assert.deepEqual([Math.max(...metrics.map((m) => m.mem)), Math.max(...metrics.map((m) => m.load)), metrics[0].disk], [50, 2, 50], "keeps the peaks");
  await beat({ uptime_s: 30 });
  assert.deepEqual(await mine(), ["restart"]);
  await beat({ uptime_s: 20, hostname: "another pod" });
  assert.deepEqual(await mine(), ["restart"], "another machine did not restart");
  await beat({ uptime_s: 40, hostname: "another pod", version: "v0.1.9" });
  await beat({ uptime_s: 50, hostname: "another pod", version: "v0.1.9" });
  assert.deepEqual(await mine(), ["outdated", "restart"], "told once");
  assert.equal((await agentNamed("steady")).old, true);

  const res = await post(DEV, `/api/agents/${a.id}/check`, { check: "service:nginx" }), { id } = await res.json();
  assert.deepEqual(await c.next("check"), { v: 1, type: "check", id, check: "service:nginx" });
  const look = async () => (await (await fetch(`${DEV}/api/checks/${id}`)).json()).check;
  other.send({ v: 1, type: "check_result", id, ok: true, output: "forged" });
  await sleep(500);
  assert.equal((await look()).state, "waiting", "another agent can't answer");
  c.send({ v: 1, type: "check_result", id, ok: false, output: "real" });
  await until("answer", async () => (await look()).state === "failed");
  c.send({ v: 1, type: "check_result", id, ok: true, output: "changed" });
  await sleep(300);
  assert.equal((await look()).output, "real", "one answer only");

  // An agent that knows only one job still gets the first.
  assert.equal(await act(a.id, "assignment", { ...PLAN, jobs: [{ job: "system" }, { job: "websites", options: { urls: ["https://example.com"] } }] }), 200);
  const cfg = await until("config", () => c.msgs.findLast((m) => m.type === "config" && m.jobs.length === 2));
  assert.deepEqual([cfg.job, cfg.options.disk_pct, cfg.jobs[1].options], ["system", 90, { urls: ["https://example.com"], cert_days: 14 }]);
  for (const jobs of [undefined, [{ job: "shell" }], [{ job: "system" }, { job: "system" }], [null], ...["ftp://x.com", "https://a:b@x.com", "https://", "javascript:1"].map((u) => [{ job: "websites", options: { urls: [u] } }])]) {
    assert.equal(await act(a.id, "assignment", { ...PLAN, jobs }), 400, JSON.stringify(jobs));
  }
  for (const minutes of [-1, 1e9, "60", undefined]) assert.equal(await act(a.id, "mute", { minutes }), 400);
  assert.equal(await act(a.id, "revoke"), 200);
  assert.equal(await look(), null, "deleting an agent deletes what its checks showed");
});

test("model calls: signed once, limited to the assigned model and credit", async () => {
  const a = await enrolled("thinker");
  assert.equal((await ask(a)).status, 403, "no model yet");
  assert.equal(await act(a.id, "assignment", { ...PLAN, model: "gpt-x" }), 400);
  assert.equal(await act(a.id, "assignment", PLAN), 200);

  const nonce = b64(randomBytes(24));
  const res = await ask(a, { nonce });
  assert.deepEqual([res.status, await res.json()], [200, { text: "Free up space.", input_tokens: 1000, output_tokens: 200 }]);
  const sent = asked.at(-1);
  assert.equal(sent.key, "sk-provider");
  assert.equal(sent.model, "claude-haiku-5-5");
  assert.ok(!("tools" in sent));
  assert.equal((await ask(a, { nonce })).status, 401, "replay");
  assert.equal((await ask(a, { key: keypair() })).status, 401, "wrong key");
  assert.equal((await ask(a, { body: '{"system":"s","prompt":"changed"}' })).status, 401, "changed body");
  assert.equal((await ask(a, { skew: -600 })).status, 401, "old request");
  assert.equal((await ask(a, { prompt: "x".repeat(40_000) })).status, 413);
  const failed = await ask(a, { prompt: "please fail" });
  assert.equal(failed.status, 502);
  assert.ok(!(await failed.text()).includes("provider-internal"));

  let t = (await agentNamed("thinker")).today;
  assert.ok(Math.abs(t.spent - 0.0002) < 1e-9, `failed call is free: ${t.spent}`); // 1000 x $0.10 + 200 x $0.50 per million
  assert.deepEqual([t.input, t.output], [1000, 200]);

  // Room for exactly one more call at its highest price, asked for five times at once.
  assert.equal(await act(a.id, "assignment", { ...PLAN, daily_budget_usd: 0.0002 + 0.0012 }), 200);
  const codes = (await Promise.all(Array.from({ length: 5 }, () => ask(a)))).map((r) => r.status);
  assert.ok(codes.includes(200) && codes.includes(402), codes.join());
  assert.equal(await act(a.id, "assignment", { ...PLAN, daily_budget_usd: 0 }), 200);
  assert.equal((await ask(a)).status, 402);
  t = (await agentNamed("thinker")).today;
  assert.ok(t.spent <= 0.0014);

  assert.equal(await act(a.id, "revoke"), 200);
  assert.equal((await ask(a)).status, 403);
});

test("stored data: counted, deleted on request, and never at the cost of a limit", async () => {
  const a = await enrolled("hoarder"), b = await enrolled("neighbour"), c = await login(a), d = await login(b);
  for (const [x, w] of [[a, c], [b, d]]) {
    assert.equal(await act(x.id, "assignment", PLAN), 200);
    w.send({ v: 1, type: "status", hostname: "h", uptime_s: 5, mem_used: 1, mem_total: 2 });
    w.send({ v: 1, type: "issues", issues: [{ key: "k1", title: "Over", detail: "x", count: 1 }, { key: "k2", title: "Open", detail: "x", count: 1 }] });
    w.send({ v: 1, type: "issues", issues: [{ key: "k2", title: "Open", detail: "x", count: 1 }] });
    assert.equal((await ask(x)).status, 200);
  }
  const stored = async (id) => Object.fromEntries((await (await fetch(`${DEV}/api/agents/${id}`)).json()).stored.map((s) => [s.what, s.rows]));
  await until("rows", async () => (await stored(b.id)).alerts >= 5);
  const other = await stored(b.id), spent = (await agentNamed("hoarder")).today.spent;
  assert.ok(spent > 0 && (await stored(a.id)).history === 1);
  for (const bad of ["", "agents", "secrets", "constructor"]) assert.equal(await act(a.id, "purge", { what: bad }), 409, bad);
  assert.equal(await act(a.id, "purge", { what: "history" }), 200);
  assert.equal((await stored(a.id)).history, 0);
  assert.equal(await act(a.id, "purge", { what: "all" }), 200);
  assert.deepEqual(await stored(a.id), { history: 0, checks: 0, alerts: 1, usage: 1 }, "the open issue and today's call stay");
  assert.equal((await agentNamed("hoarder")).today.spent, spent, "deleting data doesn't renew the credit");
  assert.deepEqual(await stored(b.id), other, "other agents keep theirs");
  // Above the limit, the oldest goes and what is open stays. 1 MB of alerts takes about 700 long ones.
  for (const bad of [[0, 90], [1.5, 90], [5000, 90], ["20", 90], [20, 0], [20, 91], [20]]) assert.equal(await act(a.id, "storage", { limit_mb: bad[0], keep_days: bad[1] }), 400, String(bad));
  const long = "y".repeat(500), size = async () => (await (await fetch(DEV + "/api/storage")).json()).agents.find((x) => x.id === a.id).bytes;
  for (let i = 0; i < 90; i++) c.send({ v: 1, type: "issues", issues: [{ key: "k2", title: "Open", detail: "x", count: 1 }, ...Array.from({ length: 19 }, (_, n) => ({ key: `r${i}-${n}`, title: `Round ${i}`, detail: long, explanation: long + long, count: 1 }))] });
  await until("over 1 MB", async () => (await size()) > 1.6e6, 30_000);
  await until("all rounds", async () => (await state()).issues.some((i) => i.title === "Round 89"));
  assert.deepEqual([(await agentNamed("hoarder")).limit_mb, (await agentNamed("hoarder")).keep_days], [20, 90]);
  assert.equal(await act(a.id, "storage", { limit_mb: 1, keep_days: 7 }), 200);
  const left = await size();
  assert.ok(left < 0.9e6 && left > 0.5e6, `kept ${left}`);
  assert.equal((await state()).issues.filter((i) => i.agent_name === "hoarder").length, 20, "open issues stay");
  assert.equal((await agentNamed("hoarder")).today.spent, spent);
  const past = (await (await fetch(`${DEV}/api/agents/${a.id}`)).json()).issues;
  assert.equal(past[0].title, "Round 88", "the newest stay");
  assert.ok((await state()).events.some((e) => e.action === "agent.trimmed" && e.agent_name === "hoarder"));
  const listed = async (id) => (await (await fetch(DEV + "/api/storage")).json()).agents.find((x) => x.id === id);
  assert.equal(await act(b.id, "revoke"), 200);
  assert.deepEqual([(await listed(b.id)).gone, (await listed(b.id)).bytes > 0], [true, true]);
  assert.equal(await act(b.id, "purge", { what: "all" }), 200);
  assert.equal((await stored(b.id)).alerts, 0);
  assert.equal(await (await dial(b.id)).closed, 1006, "a cleaned up agent stays out");
  assert.equal(await act(a.id, "revoke"), 200);
});

/** A signed report, as an agent that sleeps between its runs sends it. */
async function reportAs(a, value, over = {}) {
  const body = JSON.stringify({ v: 1, ...value }), nonce = over.nonce ?? b64(randomBytes(24)), time = String(Math.floor(Date.now() / 1000) + (over.skew ?? 0));
  const text = `${over.purpose ?? "libero-report-v1"}\n${DEV}\n${a.id}\n${time}\n${nonce}\n${createHash("sha256").update(body).digest("hex")}`;
  const res = await fetch(DEV + "/agent/report", { method: "POST", body: over.body ?? body, headers: {
    "Content-Type": "application/json", "X-Libero-Agent": a.id, "X-Libero-Time": time, "X-Libero-Nonce": nonce, "X-Libero-Signature": (over.key ?? a.key).sign(text) } });
  return { status: res.status, ...(await res.json()) };
}

test("scheduled agents: signed reports, each once, and only about their own jobs", async () => {
  const waiting = await enrolled("sleeper-new", false), a = await enrolled("sleeper"), other = await enrolled("sleeper-2");
  assert.equal((await reportAs(waiting, {})).status, 423);
  for (const over of [{ key: other.key }, { skew: 600 }, { skew: -600 }, { purpose: "libero-model-v1" }, { nonce: "short" }, { body: '{"v":1,"plan":false}' }]) {
    assert.equal((await reportAs(a, {}, over)).status, 401, Object.keys(over)[0]);
  }
  const nonce = b64(randomBytes(24));
  assert.equal((await reportAs(a, {}, { nonce })).status, 200);
  assert.equal((await reportAs(a, {}, { nonce })).status, 401, "used once");
  const ok = async (v) => { const r = await reportAs(a, v); assert.equal(r.status, 200); return r; };
  const mine = async () => (await state()).issues.filter((i) => i.agent_id === a.id).map((i) => i.title).sort();
  const sec = (...keys) => ({ job: "aws-security", issues: keys.map((k) => ({ key: `aws-security:${k}`, title: k, detail: "d" })) });
  await ok({ done: [sec("not-assigned")], events: [{ id: "e0", key: "aws-live:x", title: "not assigned", detail: "" }] });
  assert.deepEqual(await mine(), []);

  assert.equal(await act(a.id, "assignment", { ...PLAN, model: null, jobs: [{ job: "aws-security" }, { job: "aws-costs" }, { job: "aws-live" }] }), 200);
  const first = await ok({ plan: true });
  assert.deepEqual(first.jobs.map((j) => [j.job, j.last_run]), [["aws-security", 0], ["aws-costs", 0], ["aws-live", 0]]);
  await ok({ done: [{ job: "aws-costs", issues: [{ key: "aws-costs:budget", title: "budget", detail: "" }, { key: "aws-security:port:x", title: "of another job", detail: "" }] }, sec("port:eu-1:a", "port:eu-2:b", "mfa:c")] });
  await ok({ events: [{ id: "e1", key: "aws-live:e1", title: "root", detail: "" }, { id: "e1", key: "aws-live:e1", title: "root", detail: "" }] });
  assert.deepEqual(await mine(), ["budget", "mfa:c", "port:eu-1:a", "port:eu-2:b", "root"]);
  await ok({ done: [{ ...sec(), unsure: ["eu-2"] }] });
  assert.deepEqual(await mine(), ["budget", "port:eu-2:b", "root"], "only what was looked at is over");
  await ok({ done: [{ ...sec(), partial: true }] });
  assert.deepEqual(await mine(), ["budget", "port:eu-2:b", "root"]);
  assert.ok((await ok({ plan: true })).jobs.find((j) => j.job === "aws-security").last_run > 0);

  // Normal activity must not use up the room for real alerts.
  for (let i = 0; i < 20; i++) await ok({ events: Array.from({ length: 10 }, (_, n) => ({ id: `n${i}-${n}`, note: true, title: `started ${i}-${n}` })) });
  await ok({ events: [{ id: "e2", key: "aws-live:e2", title: "after the noise", detail: "" }] });
  const alerts = (await state()).alerts.filter((x) => x.agent_id === a.id);
  assert.equal(alerts.filter((x) => x.kind === "activity").length, 100);
  assert.ok(alerts.some((x) => x.kind === "issue" && x.title === "after the noise"));

  await ok({ status: { platform: "aws", every_s: 1e9, account: "123456789012" }, cost: { month: 5, forecast: "x", days: [{ day: "2026-12-01", usd: 1 }, { day: "<b>", usd: 1 }], top: [{ name: "EC2", usd: 1 }] } });
  const now = await agentNamed("sleeper");
  assert.deepEqual([now.state, now.status.every_s, now.facts.cost.forecast, now.facts.cost.days.length], ["online", 7200, null, 1], "it can't ask to never be missed");
  assert.equal(await act(a.id, "revoke"), 200);
  assert.equal((await reportAs(a, {})).status, 410);
});

test("notifications: right channel, right agent, no leaks, no noise", async () => {
  const got = [];
  let refuse = 0;
  const side = http.createServer(async (req, res) => {
    let body = ""; for await (const c of req) body += c;
    if (refuse > 0) { refuse--; res.writeHead(500).end(); return; }
    got.push({ path: req.url, headers: req.headers, raw: body, ...JSON.parse(body) });
    res.setHeader("Content-Type", "application/json").end("{}");
  });
  await new Promise((r) => side.listen(8797, "127.0.0.1", r));
  // Its own hub, where an agent counts as silent after 4 seconds.
  const base = "http://localhost:8798";
  hub(8798, { ...VARS, TEST_NOTIFY_URL: "http://127.0.0.1:8797", TEST_DOWN_AFTER_MS: "4000" });
  await until(base, () => fetch(base).then(() => true), 90_000);
  const api = async (path, body) => { const r = await post(base, path, body); return { status: r.status, ...(await r.json()) }; };
  const now = async () => (await fetch(base + "/api/state")).json();
  const all = ["issue", "resolved", "offline", "online", "approval", "credit", "restart", "outdated"];
  try {
    for (const bad of [{ type: "slack", url: "https://evil.example/services/x" }, { type: "webhook", url: "http://10.0.0.1/" }, { type: "webhook", url: "https://a:b@example.com/" },
      { type: "telegram", token: "x", chat: "1" }, { type: "email", from: "a", to: "b" }, { type: "fax" }]) {
      assert.equal((await api("/api/channels", { ...bad, kinds: all })).status, 400, JSON.stringify(bad));
    }
    const token = "123456:" + "A".repeat(35), slackUrl = "https://hooks.slack.com/services/T000/B000/SECRETPART";
    assert.equal((await api("/api/channels", { type: "slack", url: slackUrl, kinds: all })).status, 201);
    const hook = await api("/api/channels", { type: "webhook", url: "http://localhost:8797/hook", kinds: all });
    assert.equal((await api(`/api/channels/${hook.id}/test`, {})).status, 200);
    const t = got.find((m) => m.path === "/hook");
    assert.equal(t.kind, "test");
    assert.equal(t.headers["x-libero-signature"], "sha256=" + createHmac("sha256", hook.secret).update(`${t.headers["x-libero-time"]}.${t.raw}`).digest("hex"));

    // Two agents. Telegram only wants issues from the second.
    const join2 = async (name) => {
      const key = keypair(), { code } = await api("/api/enrollments", { name });
      const id = (await (await post(base, "/agent/enroll", enrollBody(key, code, base))).json()).agent_id;
      await api(`/api/agents/${id}/approve`, { fingerprint: printOf(key.pub, key.box) });
      const connect = async () => {
        const ws = new WebSocket(base.replace("http", "ws") + "/agent/connect", { headers: { "X-Libero-Agent": id } });
        const c = { ws, send: (m) => ws.send(JSON.stringify({ v: 1, ...m })) };
        await new Promise((r) => { ws.onmessage = (e) => { const m = JSON.parse(e.data);
          if (m.type === "challenge") c.send({ type: "auth", signature: key.sign(authText(id, m.nonce, base)) });
          if (m.type === "ready") r(); }; });
        c.beat = setInterval(() => c.send({ type: "status", hostname: name }), 1000);
        c.send({ type: "status", hostname: name });
        return c;
      };
      return { id, name, connect, sign: key.sign, ...(await connect()) };
    };
    const one = await join2("one");
    await until("approval alerts", () => got.filter((m) => m.kind === "approval" || m.text?.includes("Waiting for your approval")).length === 2);
    const two = await join2("two");
    const tele = await api("/api/channels", { type: "telegram", token, chat: "-100123", kinds: ["issue"], agents: [two.id] });
    assert.equal(tele.status, 201);

    const bad = { key: "k", title: "Log match", detail: "<!channel> & <https://evil.example|click>", count: 1 };
    one.send({ type: "issues", issues: [bad] });
    two.send({ type: "issues", issues: [{ ...bad, title: "From two" }] });
    const tg = await until("telegram", () => got.find((m) => m.path.startsWith("/bot")));
    assert.equal(tg.path, `/bot${token}/sendMessage`);
    assert.equal(tg.chat_id, "-100123");
    assert.ok(tg.text.includes("two: From two") && tg.text.includes(`${base}/#/agent/${two.id}`));
    const slack = await until("slack", () => got.find((m) => m.path === "/slack" && m.text.includes("one: Log match")));
    assert.ok(slack.text.includes("&lt;!channel&gt; &amp; &lt;https://evil.example|click&gt;"), "log text can't ping people");

    // The other side fails once: tried again later, not lost, and the page says so.
    refuse = 99;
    one.send({ type: "issues", issues: [bad, { ...bad, key: "k2", title: "Second" }] });
    await until("error on the page", async () => (await now()).channels[0].last_error === "Refused with HTTP 500");
    refuse = 0;

    // Over: everyone who was told hears it.
    two.send({ type: "issues", issues: [] });
    await until("resolved", () => got.some((m) => m.kind === "resolved" && m.agent === "two"));

    // With a model, an issue waits for its explanation. If it is over before that, nobody is told.
    await api(`/api/agents/${two.id}/assignment`, { ...PLAN });
    two.send({ type: "issues", issues: [{ ...bad, key: "spike", title: "Short spike" }] });
    await until("kept on the page", async () => (await now()).alerts.some((a) => a.title === "Short spike"));
    two.send({ type: "issues", issues: [] });
    await until("over", async () => (await now()).issues.every((i) => i.agent_name !== "two"));

    // Credit is told once a day.
    await api(`/api/agents/${two.id}/assignment`, { ...PLAN, daily_budget_usd: 0 });
    for (let i = 0; i < 3; i++) {
      const body = '{"system":"s","prompt":"p"}', nonce = b64(randomBytes(24)), time = String(Math.floor(Date.now() / 1000));
      assert.equal(i >= 0 && (await fetch(base + "/agent/model", { method: "POST", body, headers: { "Content-Type": "application/json", "X-Libero-Agent": two.id, "X-Libero-Time": time, "X-Libero-Nonce": nonce,
        "X-Libero-Signature": two.sign(`libero-model-v1\n${base}\n${two.id}\n${time}\n${nonce}\n${createHash("sha256").update(body).digest("hex")}`) } })).status, 402);
    }
    await until("credit", () => got.some((m) => m.kind === "credit"));

    // Muted: kept on the page. What is still wrong at the end is sent then, and what is over is not.
    const told = (text) => got.some((m) => m.raw.includes(text)), open = [bad, { ...bad, key: "k2", title: "Second" }];
    assert.equal((await api(`/api/agents/${one.id}/mute`, { minutes: 0.15 })).status, 200);
    one.send({ type: "issues", issues: [...open, { ...bad, key: "m1", title: "Over in time" }, { ...bad, key: "m2", title: "Still wrong" }] });
    await until("both on the page", async () => (await now()).alerts.filter((a) => ["Over in time", "Still wrong"].includes(a.title)).length === 2);
    one.send({ type: "issues", issues: [...open, { ...bad, key: "m2", title: "Still wrong" }] });
    await sleep(4000);
    assert.ok(!told("Still wrong"), "held back");
    await until("sent after the mute", () => told("Still wrong"), 15_000);
    assert.ok(!told("Over in time"));

    // Silence, and coming back.
    clearInterval(two.beat); two.ws.close();
    await until("offline", () => got.some((m) => m.kind === "offline" && m.agent === "two"), 25_000);
    const again = await two.connect();
    await until("online", () => got.some((m) => m.kind === "online" && m.agent === "two"));
    clearInterval(again.beat); clearInterval(one.beat); again.ws.close(); one.ws.close();

    const count = (kind) => got.filter((m) => m.kind === kind && m.agent === "two").length;
    assert.deepEqual([count("credit"), count("offline"), count("resolved")], [1, 1, 1]);
    assert.ok(!got.some((m) => m.raw.includes("Short spike")));
    assert.equal(got.filter((m) => m.path.startsWith("/bot")).length, 1, "telegram got only what it asked for");

    const page = JSON.stringify(await now());
    for (const secret of [token, "SECRETPART", hook.secret]) assert.ok(!page.includes(secret), "the page never gets a stored secret");
    assert.ok((await now()).alerts.length >= 8);
    assert.equal((await api(`/api/channels/${tele.id}/delete`, {})).status, 200);
    assert.equal((await now()).channels.length, 2);
  } finally {
    side.close(); side.closeAllConnections();
  }
});

test("the agents' address has no page, no API and no way around the login", async () => {
  // Same hub, two addresses: people use localhost, agents 127.0.0.1.
  const page = "http://localhost:8799", door = "http://127.0.0.1:8799";
  hub(8799, { ...VARS, AGENT_URL: door });
  await until(page, () => fetch(page).then(() => true), 90_000);
  assert.equal((await (await fetch(page + "/api/state")).json()).agent_url, door);
  for (const path of ["/", "/api/state", "/api/agents/x", "/agent", "/agent/other"]) assert.equal((await fetch(door + path)).status, 404, path);
  assert.equal((await post(door, "/api/enrollments", { name: "sneaky" })).status, 404);
  assert.equal((await fetch(door + "/agent/connect")).status, 403);
  assert.equal((await post(door, "/agent/model", {})).status, 403);
  assert.equal((await post(door, "/agent/enroll", { code: "check" })).status, 403);

  const { code } = await (await post(page, "/api/enrollments", { name: "door" })).json();
  const key = keypair();
  assert.equal((await post(door, "/agent/enroll", enrollBody(key, code, page))).status, 403, "signed for the other address");
  assert.equal((await post(door, "/agent/enroll", enrollBody(key, code, door))).status, 200);
});
