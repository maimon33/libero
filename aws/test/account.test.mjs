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
  PARAMETER: "/libero/agent-key", VERSION: "v0.3.0", EVERY_MINUTES: "10", JOBS: "aws-security,aws-costs,aws-resources,aws-live",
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
let handler, answers = [], costs, asked = 0, helper;

before(async () => {
  const start = (cmd, args, opts) => procs.push(spawn(cmd, args, { ...opts, detached: true, stdio: "ignore" }));
  start("moto_server", ["-H", "127.0.0.1", "-p", "8797"]);
  writeFileSync(join(tmp, "env"), "");
  const vars = { DEV_ADMIN: "1", ANTHROPIC_API_KEY: "k", ANTHROPIC_BASE_URL: "http://127.0.0.1:8798/model" };
  start("npx", ["wrangler", "dev", "--port", "8796", "--inspector-port", "0", "--env-file", join(tmp, "env"), "--persist-to", join(tmp, "state"), "--show-interactive-dev-session=false",
    ...Object.entries(vars).flatMap(([k, v]) => ["--var", `${k}:${v}`])], { cwd: join(import.meta.dirname, "../../hub") });
  // Cost Explorer, the model provider, and the place where CloudFormation waits for its answer.
  helper = http.createServer(async (req, res) => {
    let body = "";
    for await (const c of req) body += c;
    const json = (v) => res.writeHead(200, { "Content-Type": "application/x-amz-json-1.1" }).end(JSON.stringify(v));
    if (req.url.startsWith("/cfn")) return answers.push(JSON.parse(body)), res.end();
    if (req.url.startsWith("/v20180820")) return res.writeHead(404, { "Content-Type": "application/xml" }).end("<ErrorResponse><Error><Code>NoSuchPublicAccessBlockConfiguration</Code><Message>x</Message></Error></ErrorResponse>");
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
  assert.deepEqual([now.state, now.status.account, now.status.every_s, now.status.allows.length], ["online", "123456789012", 600, 4]);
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
  assert.equal((await api(`/api/agents/${seen.id}/run`, {})).status, 200);
  await wake();
  assert.ok(!(await issues()).includes("web opens SSH (22) to everyone"));

  // AWS doesn't answer: the job says so, and no issue is called over.
  const before = await issues(), url = process.env.AWS_ENDPOINT_URL;
  await api(`/api/agents/${seen.id}/run`, {});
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

test("deleted on the page: it stops without errors, and the stack takes its key along", async () => {
  assert.equal((await api(`/api/agents/${(await agent()).id}/revoke`, {})).status, 200);
  await wake();
  assert.equal((await cfn("Delete", {})).Status, "SUCCESS");
  assert.equal((await cfn("Delete", {})).Status, "SUCCESS");
  await assert.rejects(new SSMClient({}).send(new GetParameterCommand({ Name: process.env.PARAMETER })), { name: "ParameterNotFound" });
});
