// The Libero agent for an AWS account. It wakes up on a schedule and for events, reports to the hub and stops.
// It only reads. Its IAM role decides what it can see, and the hub can't change that.
import { EC2Client, DescribeRegionsCommand } from "@aws-sdk/client-ec2";
import { askModel, dropWake, enroll, fingerprint, forget, identity, lookups, offerWake, Refused, report, saveWake } from "./hub.mjs";
import costs from "./costs.mjs";
import { judge } from "./live.mjs";
import { lookUp, PAID } from "./lookups.mjs";
import resources from "./resources.mjs";
import security from "./security.mjs";

const HOUR = 3_600_000;
const EVERY = { "aws-security": HOUR, "aws-resources": 6 * HOUR, "aws-costs": 24 * HOUR };
const ALLOWED = (process.env.JOBS ?? "").split(",").filter(Boolean); // what the IAM role was made for
const REGION = process.env.AWS_REGION;

export async function handler(event, context) {
  if (event.RequestType) return stack(event, context);
  try {
    const account = context.invokedFunctionArn.split(":")[4];
    if (event.libero === "wake") {
      // The hub also says whether someone asked for a full run.
      if (await answer(context)) await wakeUp(account, context);
    }
    else await (event.libero === "schedule" ? wakeUp(account, context) : live(event, account));
  } catch (e) {
    // Nothing to do until someone acts on the page, so AWS should not try again.
    if (e instanceof Refused && e.status === 423) return console.log("Waiting for approval on the page.");
    if (e instanceof Refused && e.status === 410) return console.log("This agent was deleted on the page. Remove it here with install-aws.sh --remove.");
    throw e;
  }
}

const status = (account, more) => ({
  platform: "aws", hostname: `aws-${account}`, account, region: REGION, os: "aws", arch: "lambda", version: process.env.VERSION,
  every_s: Number(process.env.EVERY_MINUTES) * 60, allows: ALLOWED, ...more,
});

async function wakeUp(account, context) {
  const started = Date.now();
  const plan = await report({ plan: true });
  if (ALLOWED.includes("aws-ask")) {
    await offerWake(plan.wake_key).catch((e) => console.log("the wake-up key:", e.message));
    // Normally the hub wakes this function for a question. This is for when that didn't work.
    if (plan.lookups) await answer(context).catch((e) => console.log("lookups:", e.message));
  }
  const refused = plan.jobs.filter((j) => !ALLOWED.includes(j.job)).map((j) => `refused: the IAM role does not allow ${j.job}`);
  // A minute of slack, because the schedule is not exact.
  const due = plan.jobs.filter((j) => ALLOWED.includes(j.job) && EVERY[j.job] && started - j.last_run >= EVERY[j.job] - 60_000);
  const done = [], problems = [];
  let cost, regions = [REGION], all = true;
  if (due.some((j) => j.job !== "aws-costs")) {
    // Only the regions that are turned on.
    regions = await new EC2Client({}).send(new DescribeRegionsCommand({})).then((r) => r.Regions.map((x) => x.RegionName), (e) => {
      console.log("regions:", e.message);
      problems.push("can't list the regions");
      all = false;
      return regions;
    });
  }
  await Promise.all(due.map(async ({ job, options }) => {
    let found;
    if (job === "aws-costs") ({ found, cost } = await costs({ options }));
    else found = await { "aws-security": security, "aws-resources": resources }[job]({ options, account, regions });
    const result = found.result();
    done.push(all || job === "aws-costs" ? result : { ...result, partial: true });
    if (found.problems.length) problems.push(`${job} can't read ${found.problems.slice(0, 4).join(", ")}`);
  }));
  const names = plan.jobs.filter((j) => ALLOWED.includes(j.job)).map((j) => j.job);
  const next = await report({
    status: status(account, { job: [names.join(", "), ...refused, ...problems].filter(Boolean).join("; ") || "none", run_ms: Date.now() - started, ...(regions.length > 1 && { regions: regions.length }) }),
    done, ...(cost && { cost }),
  });
  await explain(next.explain, context);
}

/** Looks up what the AI wants to know, and stays until it has its answer. Returns whether to run all jobs as well. */
async function answer(context) {
  if (!ALLOWED.includes("aws-ask")) return false;
  let results = [], paid = 0, all = false;
  do {
    const { lookups: wanted, run } = await lookups(results);
    all ||= run;
    results = await Promise.all(wanted.map((l) => {
      // The hub counts too. This holds even if someone took it over.
      if (PAID.includes(l.name) && ++paid > 10) return { id: l.id, ok: false, output: "Not possible: too many paid lookups in one run." };
      return lookUp(l);
    }));
  } while (results.length && context.getRemainingTimeInMillis() > 110_000);
  return all;
}

async function live(event, account) {
  if (!ALLOWED.includes("aws-live")) return;
  const plan = await report({ plan: true });
  const job = plan.jobs.find((j) => j.job === "aws-live");
  const item = job && (await judge(event, job.options, account));
  if (!item) return;
  const next = await report({ events: [item] });
  await explain(next.explain);
}

/** The hub says which issues have no explanation yet. */
async function explain(issues, context) {
  const explanations = [];
  for (const issue of new Map(issues.map((i) => [i.key, i])).values()) {
    if (context && context.getRemainingTimeInMillis() < 75_000) break;
    const text = await askModel(issue);
    if (!text) break; // no credit or no provider, so the others would fail too
    explanations.push({ key: issue.key, text });
  }
  if (explanations.length) await report({ explanations });
}

/** CloudFormation calls this once when the stack is made, changed or deleted, and waits for the answer. */
async function stack(event, context) {
  const { RequestType, ResourceProperties: p, OldResourceProperties: old } = event;
  let answer;
  try {
    let id;
    if (p.Kind === "wake") {
      if (RequestType === "Delete") await dropWake();
      else {
        await saveWake({ id: p.KeyId, secret: p.KeySecret, region: REGION, bus: p.Bus });
        // An agent that isn't approved yet sends it with its first run.
        await offerWake(null).catch((e) => console.log("the hub gets the wake-up key later:", e.message));
      }
    } else if (RequestType === "Delete") await forget();
    // A new code makes a new identity. Without one, the agent stays who it is.
    else if (RequestType === "Create" || (p.Code && p.Code !== old?.Code)) id = await enroll(p.Hub, p.Code);
    else id = await identity();
    answer = { Status: "SUCCESS", Data: id ? { Fingerprint: fingerprint(id) } : {} };
  } catch (e) {
    console.log("error:", e);
    // Undoing a failed creation must not fail as well, or the stack is stuck.
    answer = RequestType === "Delete" ? { Status: "SUCCESS" } : { Status: "FAILED", Reason: e.message };
  }
  const body = JSON.stringify({
    ...answer, PhysicalResourceId: event.PhysicalResourceId ?? `libero-${p.Kind ?? "identity"}`,
    StackId: event.StackId, RequestId: event.RequestId, LogicalResourceId: event.LogicalResourceId,
  });
  const res = await fetch(event.ResponseURL, { method: "PUT", body, headers: { "Content-Type": "" } });
  if (!res.ok) throw new Error(`CloudFormation did not take the answer (HTTP ${res.status})`);
}
