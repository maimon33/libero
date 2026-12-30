// The real Lambda code against a simulated AWS (moto) and the real hub (wrangler dev).
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import dns from "node:dns";
import http from "node:http";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import * as ec2 from "@aws-sdk/client-ec2";
import * as iam from "@aws-sdk/client-iam";
import * as rds from "@aws-sdk/client-rds";
import * as s3 from "@aws-sdk/client-s3";
import { GetParameterCommand, SSMClient } from "@aws-sdk/client-ssm";

const HUB = "http://localhost:8796", tmp = mkdtempSync(join(tmpdir(), "libero-aws-")), procs = [];
Object.assign(process.env, {
  AWS_ENDPOINT_URL: "http://127.0.0.1:8797", AWS_ENDPOINT_URL_S3_CONTROL: "http://localhost:8798", AWS_ENDPOINT_URL_COST_EXPLORER: "http://127.0.0.1:8798", AWS_REGION: "eu-west-1", AWS_ACCESS_KEY_ID: "test", AWS_SECRET_ACCESS_KEY: "test",
  PARAMETER: "/libero/agent-key", VERSION: "v0.6.0", EVERY_MINUTES: "10", JOBS: "aws-security,aws-costs,aws-resources,aws-live,aws-ask", WAKE_PARAMETER: "/libero/wake-key",
});
// S3 Control puts the account number in front of the host.
const lookup = dns.lookup;
dns.lookup = (host, ...rest) => lookup(host.endsWith(".localhost") ? "127.0.0.1" : host, ...rest);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(what, fn, ms = 90_000) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(200)) {
    const v = await Promise.resolve().then(fn).catch(() => null);
    if (v) return v;
  }
  throw new Error(`timed out waiting for ${what}`);
}
const api = async (path, body) => {
  const res = await fetch(HUB + path, body && { method: "POST", body: JSON.stringify(body), headers: { "Content-Type": "application/json", Origin: HUB } });
  return { status: res.status, ...(await res.json()) };
};
const agent = async () => (await api("/api/state")).agents[0];
const issues = async () => (await api("/api/state")).issues.map((i) => i.title).sort();
const context = { invokedFunctionArn: "arn:aws:lambda:eu-west-1:123456789012:function:libero-agent", getRemainingTimeInMillis: () => 300_000 };
let handler, answers = [], costs, asked = 0, helper, model, woken = [], sleepy = false;
const calls = []; // what the model was sent

before(async () => {
  const start = (cmd, args, opts) => procs.push(spawn(cmd, args, { ...opts, detached: true, stdio: "ignore" }));
  start("moto_server", ["-H", "127.0.0.1", "-p", "8797"]);
  writeFileSync(join(tmp, "env"), "");
  const vars = { DEV_ADMIN: "1", VAULT_KEY: Buffer.alloc(32, 7).toString("base64url"), TEST_AWS_URL: "http://127.0.0.1:8798/events", ANTHROPIC_API_KEY: "k", ANTHROPIC_BASE_URL: "http://127.0.0.1:8798/model" };
  start("npx", ["wrangler", "dev", "--port", "8796", "--inspector-port", "0", "--env-file", join(tmp, "env"), "--persist-to", join(tmp, "state"), "--show-interactive-dev-session=false",
    ...Object.entries(vars).flatMap(([k, v]) => ["--var", `${k}:${v}`])], { cwd: join(import.meta.dirname, "../../hub") });
  // Cost Explorer, the model provider, and the place where CloudFormation waits for its answer.
  helper = http.createServer(async (req, res) => {
    let body = "";
    for await (const c of req) body += c;
    const json = (v) => res.writeHead(200, { "Content-Type": "application/x-amz-json-1.1" }).end(JSON.stringify(v));
    if (req.url.startsWith("/cfn")) return answers.push(JSON.parse(body)), res.end();
    if (req.url.startsWith("/v20180820")) return res.writeHead(404, { "Content-Type": "application/xml" }).end("<ErrorResponse><Error><Code>NoSuchPublicAccessBlockConfiguration</Code><Message>x</Message></Error></ErrorResponse>");
    if (req.url.startsWith("/events")) return woken.push({ target: req.headers["x-amz-target"], auth: req.headers.authorization, ...JSON.parse(body) }), sleepy ? res.writeHead(400).end('{"__type":"AccessDeniedException"}') : json({ FailedEntryCount: 0 });
    if (req.url.startsWith("/model") && model) return calls.push(JSON.parse(body)), json({ content: model(calls.at(-1)), usage: { input_tokens: 100, output_tokens: 20 } });
    if (req.url.startsWith("/model")) return asked++, json({ content: [{ type: "text", text: "Look at it." }], usage: { input_tokens: 100, output_tokens: 20 } });
    return json(costs(req.headers["x-amz-target"].split(".")[1], JSON.parse(body)));
  });
  await new Promise((r) => helper.listen(8798, "127.0.0.1", r));
  await until("the hub", () => fetch(HUB).then(() => true));
  await until("the simulated AWS", () => fetch(process.env.AWS_ENDPOINT_URL + "/moto-api/").then(() => true));
  ({ handler } = await import("../lambda/index.mjs"));
}, { timeout: 200_000 });
after(() => {
  for (const p of procs) try { process.kill(-p.pid, "SIGKILL"); } catch {}
  helper?.close();
  rmSync(tmp, { recursive: true, force: true });
});

const cfn = async (RequestType, properties, old) => {
  await handler({ RequestType, ResponseURL: "http://127.0.0.1:8798/cfn", StackId: "s", RequestId: "r", LogicalResourceId: "Identity", ResourceProperties: properties, OldResourceProperties: old }, context);
  return answers.at(-1);
};
const wake = () => handler({ libero: "schedule" }, context);
const plan = async (jobs, model = null) => assert.equal((await api(`/api/agents/${(await agent()).id}/assignment`, { jobs, model, daily_budget_usd: 1 })).status, 200);

test("the stack registers the agent, and nothing happens before it is approved", async () => {
  const bad = await cfn("Create", { Hub: HUB, Code: "x".repeat(43) });
  assert.equal(bad.Status, "FAILED");
  assert.match(bad.Reason, /refused the code/);
  const { code } = await api("/api/enrollments", { name: "aws" });
  const ok = await cfn("Create", { Hub: HUB, Code: code });
  assert.equal(ok.Status, "SUCCESS");
  const a = await agent();
  const print = createHash("sha256").update(`libero-fingerprint-v1\n${a.public_key}\n${a.box_key}`).digest("hex").slice(0, 32).match(/.{4}/g).join("-");
  assert.equal(ok.Data.Fingerprint, print);
  assert.equal((await cfn("Update", { Hub: HUB, Code: code }, { Hub: HUB, Code: code })).Data.Fingerprint, print, "an update keeps the identity");
  const stored = await new SSMClient({}).send(new GetParameterCommand({ Name: process.env.PARAMETER }));
  assert.equal(stored.Parameter.Type, "SecureString");
  assert.deepEqual([a.state, a.status.platform], ["pending", "aws"]);
  await wake();
  assert.equal((await agent()).last_seen, null);
  assert.equal((await api(`/api/agents/${a.id}/approve`, { fingerprint: print })).status, 200);
  await wake();
  const now = await agent();
  assert.deepEqual([now.state, now.status.account, now.status.every_s, now.status.allows.length], ["online", "123456789012", 600, 5]);
});

test("security and resources: found, over when fixed, and not over when nobody could look", async () => {
  const net = new ec2.EC2Client({}), users = new iam.IAMClient({}), files = new s3.S3Client({ forcePathStyle: true }), data = new rds.RDSClient({});
  const { Vpcs } = await net.send(new ec2.DescribeVpcsCommand({}));
  const { GroupId } = await net.send(new ec2.CreateSecurityGroupCommand({ GroupName: "web", Description: "x", VpcId: Vpcs[0].VpcId }));
  const open = { GroupId, IpPermissions: [{ IpProtocol: "tcp", FromPort: 22, ToPort: 22, IpRanges: [{ CidrIp: "0.0.0.0/0" }] }] };
  await net.send(new ec2.AuthorizeSecurityGroupIngressCommand(open));
  await net.send(new ec2.CreateVolumeCommand({ AvailabilityZone: "eu-west-1a", Size: 50 }));
  await net.send(new ec2.AllocateAddressCommand({ Domain: "vpc" }));
  await users.send(new iam.CreateUserCommand({ UserName: "dana" }));
  await users.send(new iam.CreateLoginProfileCommand({ UserName: "dana", Password: "Aa1!aaaaaaaa" }));
  await files.send(new s3.CreateBucketCommand({ Bucket: "open-files", ACL: "public-read", ObjectOwnership: "ObjectWriter", CreateBucketConfiguration: { LocationConstraint: "eu-west-1" } }));
  await files.send(new s3.DeletePublicAccessBlockCommand({ Bucket: "open-files" })).catch(() => {});
  await files.send(new s3.PutBucketAclCommand({ Bucket: "open-files", ACL: "public-read" }));
  await files.send(new s3.CreateBucketCommand({ Bucket: "own-files", CreateBucketConfiguration: { LocationConstraint: "eu-west-1" } }));
  await data.send(new rds.CreateDBInstanceCommand({ DBInstanceIdentifier: "shop", DBInstanceClass: "db.t3.micro", Engine: "postgres", MasterUsername: "u", MasterUserPassword: "pppppppp", AllocatedStorage: 20, PubliclyAccessible: true, BackupRetentionPeriod: 0 }));

  await plan([{ job: "aws-security" }, { job: "aws-resources" }]);
  await wake();
  const found = await issues();
  for (const title of ["web opens SSH (22) to everyone", "1 unused disk in eu-west-1", "1 unused IP address in eu-west-1", "dana can sign in without MFA", "The bucket open-files is public", "CloudTrail does not record all regions", "The database shop has a public address", "The database shop has no automatic backups"]) {
    assert.ok(found.includes(title), `${title}\nfound: ${found.join("\n")}\nstatus: ${(await agent()).status.job}`);
  }
  assert.ok(!found.some((t) => t.includes("own-files")));
  const seen = await agent();
  assert.ok(seen.status.regions > 10 && seen.runs["aws-security"] > 0);

  // Not due yet, so a fix is not noticed. "Run now" makes it due.
  await net.send(new ec2.RevokeSecurityGroupIngressCommand(open));
  await wake();
  assert.ok((await issues()).includes("web opens SSH (22) to everyone"));
  assert.equal((await api(`/api/agents/${seen.id}/wake`, {})).status, 200);
  await wake();
  assert.ok(!(await issues()).includes("web opens SSH (22) to everyone"));

  // AWS doesn't answer: the job says so, and no issue is called over.
  const before = await issues(), url = process.env.AWS_ENDPOINT_URL;
  await api(`/api/agents/${seen.id}/wake`, {});
  process.env.AWS_ENDPOINT_URL_EC2 = process.env.AWS_ENDPOINT_URL_IAM = "http://127.0.0.1:1";
  process.env.AWS_MAX_ATTEMPTS = "1";
  try { await wake(); } finally { delete process.env.AWS_ENDPOINT_URL_EC2; delete process.env.AWS_ENDPOINT_URL_IAM; delete process.env.AWS_MAX_ATTEMPTS; }
  assert.equal(process.env.AWS_ENDPOINT_URL, url);
  assert.deepEqual(await issues(), before);
  assert.match((await agent()).status.job, /can't/);
});

test("costs: a jump, the budget, and few paid requests", async () => {
  const calls = [];
  const usd = (n) => ({ UnblendedCost: { Amount: String(n), Unit: "USD" } });
  costs = (action, input) => {
    calls.push(action);
    if (action === "GetCostForecast") return { Total: { Amount: "300", Unit: "USD" } };
    const days = [];
    for (let t = Date.parse(input.TimePeriod.Start); t < Date.parse(input.TimePeriod.End); t += 86_400_000) days.push(new Date(t).toISOString().slice(0, 10));
    return { ResultsByTime: days.map((day, i) => ({ TimePeriod: { Start: day }, Groups: [{ Keys: ["Amazon EC2"], Metrics: usd(i === days.length - 2 ? 60 : 10) }, { Keys: ["Amazon S3"], Metrics: usd(1) }] })) };
  };
  await plan([{ job: "aws-costs", options: { budget_usd: 100 } }]);
  await wake();
  await wake();
  assert.deepEqual(calls, ["GetCostAndUsage", "GetCostForecast"], "once a day, however often it wakes up");
  const found = await issues();
  assert.ok(found.some((t) => t.startsWith("Spending jumped to $61.00")), found.join());
  assert.ok(found.some((t) => /budget/.test(t)), found.join());
  const { cost } = (await agent()).facts;
  assert.ok(cost.days.length >= 15 && cost.top[0].name === "Amazon EC2" && cost.forecast >= 300, JSON.stringify(cost));
});

test("live events: once each, explained by AI, and only while the job is on", async () => {
  const event = (id, detail) => ({ id, region: "us-east-1", "detail-type": "AWS API Call via CloudTrail", detail: { awsRegion: "us-east-1", sourceIPAddress: "198.51.100.7", userIdentity: { type: "Root" }, ...detail } });
  const trail = event("ev-1", { eventName: "StopLogging" });
  await plan([]);
  await handler(trail, context);
  assert.deepEqual(await issues(), [], "the job is off");
  await plan([{ job: "aws-live" }], "claude-haiku-5-5");
  asked = 0;
  await Promise.all([handler(trail, context), handler(trail, context)]);
  await handler(trail, context);
  const { issues: list } = await api("/api/state");
  assert.deepEqual(list.map((i) => [i.title, i.count, i.explanation]), [["CloudTrail was turned off", 1, "Look at it."]]);
  assert.equal(asked, 1);
  assert.ok((await agent()).today.spent > 0);
  await handler(event("ev-2", { eventName: "DescribeTrails" }), context);
  await wake();
  assert.deepEqual(await issues(), ["CloudTrail was turned off"], "a scheduled run doesn't end what happened live");
});

test("questions: the hub wakes it, it looks up only what is known, and the limits hold", async () => {
  // CloudFormation hands over the key, and the hub gets it at once.
  const wakeKey = (KeyId) => ({ Kind: "wake", KeyId, KeySecret: "s".repeat(40), Bus: "libero-wake" });
  const made = await cfn("Create", wakeKey("AKIAFIRST0000000000X"));
  assert.deepEqual([made.Status, made.PhysicalResourceId], ["SUCCESS", "libero-wake"]);
  assert.equal((await agent()).wake.ready, true);
  assert.equal((await new SSMClient({}).send(new GetParameterCommand({ Name: process.env.WAKE_PARAMETER }))).Parameter.Type, "SecureString");
  assert.ok(!JSON.stringify(await api("/api/state")).includes("ssssssss"), "the page never gets it");

  const paid = [], usd = (n) => ({ UnblendedCost: { Amount: String(n), Unit: "USD" } });
  costs = (action, input) => (paid.push(input), { ResultsByTime: [{ TimePeriod: { Start: input.TimePeriod.Start }, Groups: [{ Keys: ["Amazon EC2"], Metrics: usd(42) }, { Keys: ["Amazon S3"], Metrics: usd(1.5) }] }] });
  await plan([{ job: "aws-live" }, { job: "aws-ask", options: { paid_a_day: 3 } }], "claude-haiku-5-5");
  const { id } = (await api("/api/state")).issues[0], page = async () => api(`/api/reports/${id}`);
  let n = 0;
  const use = (name, input) => ({ type: "tool_use", id: `toolu_${++n}`, name, input }), say = (text) => [{ type: "text", text }], results = (call) => call.messages.at(-1).content;
  const cost = { start: "2026-12-01", end: "2026-12-08", granularity: "DAILY", group_by: "SERVICE" };
  const steps = (...list) => { calls.length = 0; model = () => { const s = list[Math.min(calls.length, list.length) - 1]; return typeof s === "function" ? s() : s; }; };
  
  // Two rounds of lookups in one wake-up. A note that it offers on the way is not lost.
  steps([{ type: "thinking", thinking: "t", signature: "x" }, use("costs", cost), use("instances", { region: "eu-west-1" }), use("offer_note", { text: "web runs at night" })], [use("databases", { region: "eu-west-1" })], say("EC2 cost $42."));
  assert.equal((await api(`/api/reports/${id}/ask`, { text: "Why so expensive?" })).status, 200);
  let r = await page();
  assert.deepEqual([r.busy, r.looking.length], [true, 2]);
  assert.equal(woken.length, 1);
  assert.deepEqual([woken[0].target, woken[0].Entries], ["AWSEvents.PutEvents", [{ EventBusName: "libero-wake", Source: "libero.hub", DetailType: "wake", Detail: "{}" }]]);
  assert.match(woken[0].auth, /^AWS4-HMAC-SHA256 Credential=AKIAFIRST0000000000X\/\d{8}\/eu-west-1\/events\/aws4_request/);
  assert.equal((await api(`/api/reports/${id}/ask`, { text: "again" })).status, 409, "one question at a time");
  await handler({ libero: "wake" }, context);
  r = await page();
  assert.match(r.said.at(-1).text, /^EC2 cost \$42\.\n\nLooked up: costs \(2026-12-01, .*instances \(eu-west-1\); databases/);
  assert.deepEqual([r.busy, r.said.at(-1).offers.note, calls.length, woken.length], [false, "web runs at night", 3, 1]);
  assert.deepEqual(calls[1].messages.map((m) => m.role), ["user", "assistant", "user"]);
  assert.equal(calls[1].messages[1].content[0].signature, "x", "the model gets its own words back unchanged");
  assert.deepEqual(results(calls[1]).map((x) => x.tool_use_id), calls[1].messages[1].content.slice(1).map((x) => x.id));
  assert.match(results(calls[1])[0].content, /2026-12-01 \| total \$43\.50 \| Amazon EC2 \$42\.00/);
  assert.match(results(calls[2])[0].content, /shop \| postgres/);
  assert.equal(paid.length, 1);
  await handler({ libero: "wake" }, context);
  assert.equal(calls.length, 3, "waking it for nothing does nothing");

  // Someone wants it awake now: it runs its jobs at once, and only that time.
  const last = async () => (await agent()).last_seen, slept = await last(), rang = woken.length;
  assert.match((await api(`/api/agents/${(await agent()).id}/wake`, {})).note, /runs all its jobs now/);
  assert.equal(woken.length, rang + 1);
  assert.match((await api(`/api/agents/${(await agent()).id}/wake`, {})).note, /a moment ago/);
  await handler({ libero: "wake" }, context);
  const ran = await last();
  assert.ok(ran > slept, "it reported");
  await handler({ libero: "wake" }, context);
  assert.equal(await last(), ran, "once");

  // The same cost lookup isn't bought twice, and the day has a limit. Wrong values and unknown names are answers too.
  const at = (day) => ({ ...cost, end: `2026-12-${day}` });
  steps([use("costs", cost)], [use("costs", at("09")), use("costs", at("10")), use("costs", at("11")), use("instances", { region: "eu-west-1; rm" }), use("metric", { region: "eu-west-1", namespace: "AWS/EC2", metric: "CPUUtilization", dimensions: {}, statistic: "Average", hours: 1e9 })], say("done"));
  await api(`/api/reports/${id}/ask`, { text: "More" });
  await handler({ libero: "wake" }, context);
  assert.equal(paid.length, 3);
  assert.deepEqual(results(calls[2]).map((x) => !!x.is_error), [false, false, true, true, true]);
  assert.match(results(calls[2])[2].content, /limit.*today/);
  assert.match(results(calls[2])[3].content, /region is not valid/);

  // A model that never stops looking is told to answer.
  steps(() => (calls.at(-1).tool_choice?.type === "none" ? say("enough") : [use("alarms", { region: "eu-west-1" })]));
  await api(`/api/reports/${id}/ask`, { text: "Loop" });
  await handler({ libero: "wake" }, context);
  assert.match((await page()).said.at(-1).text, /^enough/);
  assert.equal(calls.length, 6);

  // The other lookups, against the simulated AWS.
  steps([use("ecs_services", { region: "eu-west-1" }), use("metric_names", { region: "eu-west-1", namespace: "AWS/EC2" }), use("metric", { region: "eu-west-1", namespace: "AWS/EC2", metric: "CPUUtilization", dimensions: { InstanceId: "i-1" }, statistic: "Average", hours: 3 })], say("ok"));
  await api(`/api/reports/${id}/ask`, { text: "Rest" });
  await handler({ libero: "wake" }, context);
  assert.deepEqual(results(calls[1]).map((x) => x.content.slice(0, 9)), ["No ECS se", "No metric", "No values"]);

  // If it can't be woken, the next scheduled run brings the answer. The page says what is wrong.
  sleepy = true;
  steps([use("alarms", { region: "eu-west-1" })], say("late but there"));
  await api(`/api/reports/${id}/ask`, { text: "Awake?" });
  assert.match((await agent()).wake.error, /AccessDenied/);
  await wake();
  assert.match((await page()).said.at(-1).text, /^late but there/);
  sleepy = false;

  // A new key replaces the old one. If the hub loses it, the next run sends it again.
  await cfn("Update", wakeKey("AKIASECOND000000000X"), wakeKey("AKIAFIRST0000000000X"));
  steps([use("alarms", { region: "eu-west-1" })], say("ok"));
  await api(`/api/reports/${id}/ask`, { text: "New key?" });
  assert.match(woken.at(-1).auth, /AKIASECOND/);
  await handler({ libero: "wake" }, context);

  // Without the job, the AI has no lookups.
  await plan([{ job: "aws-live" }], "claude-haiku-5-5");
  steps(say("plain"));
  await api(`/api/reports/${id}/ask`, { text: "And now?" });
  assert.ok(calls[0].tools.every((t) => t.name.startsWith("offer_")));
  assert.equal((await cfn("Delete", wakeKey("AKIASECOND000000000X"))).Status, "SUCCESS");
  await assert.rejects(new SSMClient({}).send(new GetParameterCommand({ Name: process.env.WAKE_PARAMETER })), { name: "ParameterNotFound" });
  model = undefined;
});

test("deleted on the page: it stops without errors, and the stack takes its key along", async () => {
  assert.equal((await api(`/api/agents/${(await agent()).id}/revoke`, {})).status, 200);
  await wake();
  assert.equal((await cfn("Delete", {})).Status, "SUCCESS");
  assert.equal((await cfn("Delete", {})).Status, "SUCCESS");
  await assert.rejects(new SSMClient({}).send(new GetParameterCommand({ Name: process.env.PARAMETER })), { name: "ParameterNotFound" });
});
