import { AwsClient } from "aws4fetch";
import type { Env } from "./auth";

// What the AI may look up in an AWS account while it answers. The hub only names a lookup and its values. The
// function in the account checks them again and runs them, with the rights of its own IAM role.

export const MAX_ROUNDS = 5; // times the AI may look, for one question
export const MAX_LOOKUPS = 8; // for one question
export const MAX_PAID = 5; // for one question
export const LOOKUP_USD = 0.01; // what AWS charges for one request to Cost Explorer
export const PAID = ["costs", "cost_forecast"];
export const MAX_RESULT = 8000;

const region = { type: "string", description: "Such as eu-west-1" };
const day = (what: string) => ({ type: "string", description: `${what}, as YYYY-MM-DD` });
const tool = (name: string, description: string, properties: Record<string, object>, required: string[]) =>
  ({ name, description, input_schema: { type: "object", properties, required } });

export const LOOKUPS = [
  tool("costs", "Spending from Cost Explorer, without tax and credits. Each use costs the owner $0.01. The last day or two may not be complete yet.", {
    start: day("First day"), end: day("The day after the last one"), granularity: { type: "string", enum: ["DAILY", "MONTHLY"] },
    group_by: { type: "string", enum: ["SERVICE", "REGION", "USAGE_TYPE", "INSTANCE_TYPE", "LINKED_ACCOUNT", "OPERATION"] },
    service: { type: "string", description: "Only this service, named as Cost Explorer does, such as Amazon Elastic Compute Cloud - Compute" },
  }, ["start", "end", "granularity"]),
  tool("cost_forecast", "What AWS expects to be spent from today until a day. Each use costs the owner $0.01.", { end: day("The day after the last one") }, ["end"]),
  tool("instances", "EC2 instances in a region: name, type, state, start time and addresses.", { region }, ["region"]),
  tool("databases", "RDS databases in a region: engine, size, state, storage and backups.", { region }, ["region"]),
  tool("ecs_services", "ECS services in a region: tasks wanted and running, deployments, and the last events.", { region, cluster: { type: "string", description: "Only this cluster, by name" } }, ["region"]),
  tool("metric_names", "Which CloudWatch metrics exist, with their dimensions. Use it when you don't know the exact dimensions for metric.", {
    region, namespace: { type: "string", description: "Such as AWS/EC2, AWS/RDS, AWS/Lambda, AWS/ApplicationELB, AWS/S3" }, metric: { type: "string" },
  }, ["region", "namespace"]),
  tool("metric", "Values of one CloudWatch metric over time.", {
    region, namespace: { type: "string" }, metric: { type: "string", description: "Such as CPUUtilization" },
    dimensions: { type: "object", description: "Such as {\"InstanceId\": \"i-0123\"}", additionalProperties: { type: "string" } },
    statistic: { type: "string", enum: ["Average", "Maximum", "Minimum", "Sum", "SampleCount"] }, hours: { type: "number", description: "How far back, 1 to 336" },
  }, ["region", "namespace", "metric", "dimensions", "statistic", "hours"]),
  tool("alarms", "CloudWatch alarms that are ringing in a region.", { region }, ["region"]),
  tool("changes", "Who changed what in a region, from CloudTrail's last 90 days: time, action, user and resource. Newest first, 50 at most. IAM and other global services are in us-east-1.", {
    region, hours: { type: "number", description: "How far back, 1 to 2160" }, action: { type: "string", description: "Only this action, such as RunInstances" }, resource: { type: "string", description: "Only this resource, by name or ID" },
  }, ["region", "hours"]),
];
const NAMES = new Set(LOOKUPS.map((l) => l.name));
export const isLookup = (name: unknown): name is string => typeof name === "string" && NAMES.has(name);

/** One line that says what was looked up. */
export function brief(name: string, input: unknown): string {
  const values = input && typeof input === "object" ? Object.values(input).map((v) => (v && typeof v === "object" ? Object.values(v).join(" ") : String(v))) : [];
  return `${name.replaceAll("_", " ")}${values.length ? ` (${values.join(", ").slice(0, 100)})` : ""}`;
}

/** What wakes the function: a key that may do nothing but put an event on one bus. */
export type WakeKey = { id: string; secret: string; region: string; bus: string };

export function readWakeKey(value: unknown): WakeKey | null {
  const v = (value ?? {}) as Record<string, unknown>, ok = (key: string, shape: RegExp) => typeof v[key] === "string" && shape.test(v[key] as string);
  return ok("id", /^[A-Z0-9]{16,128}$/) && ok("secret", /^[A-Za-z0-9/+=]{30,128}$/) && ok("region", /^[a-z]{2}(-[a-z]+)+-\d$/) && ok("bus", /^[A-Za-z0-9._-]{1,200}$/)
    ? { id: v.id as string, secret: v.secret as string, region: v.region as string, bus: v.bus as string } : null;
}

/** Puts an empty event on the bus. The rule there gives the function a fixed input, so nothing in it would count anyway. */
export async function wake(env: Env, key: WakeKey): Promise<string | null> {
  const host = `https://events.${key.region}.amazonaws.com${key.region.startsWith("cn-") ? ".cn" : ""}/`;
  const aws = new AwsClient({ accessKeyId: key.id, secretAccessKey: key.secret, region: key.region, service: "events", retries: 1 });
  try {
    const res = await aws.fetch((env.DEV_ADMIN === "1" && env.TEST_AWS_URL) || host, {
      method: "POST", signal: AbortSignal.timeout(10_000), headers: { "Content-Type": "application/x-amz-json-1.1", "X-Amz-Target": "AWSEvents.PutEvents" },
      body: JSON.stringify({ Entries: [{ EventBusName: key.bus, Source: "libero.hub", DetailType: "wake", Detail: "{}" }] }),
    });
    const data = (await res.json().catch(() => null)) as { FailedEntryCount?: unknown; __type?: unknown } | null;
    if (res.ok && data?.FailedEntryCount === 0) return null;
    return `AWS refused the wake-up: ${typeof data?.__type === "string" ? data.__type.split("#").pop()!.slice(0, 60) : `HTTP ${res.status}`}`;
  } catch {
    return "No answer from AWS.";
  }
}
