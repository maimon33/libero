// What the AI may look up while it answers a question. Each one only reads settings, numbers or names, never what is
// stored in the account. The hub is not trusted here: names and values are checked again before they are used.
import { CloudTrailClient, LookupEventsCommand } from "@aws-sdk/client-cloudtrail";
import { CloudWatchClient, DescribeAlarmsCommand, GetMetricStatisticsCommand, ListMetricsCommand } from "@aws-sdk/client-cloudwatch";
import { CostExplorerClient, GetCostAndUsageCommand, GetCostForecastCommand } from "@aws-sdk/client-cost-explorer";
import { DescribeInstancesCommand, EC2Client } from "@aws-sdk/client-ec2";
import { DescribeServicesCommand, ECSClient, ListClustersCommand, ListServicesCommand } from "@aws-sdk/client-ecs";
import { DescribeDBInstancesCommand, RDSClient } from "@aws-sdk/client-rds";
import { DAY, pages } from "./tools.mjs";

const HOUR = 3_600_000, MAX_RESULT = 8000;
const NO_CREDITS = { Not: { Dimensions: { Key: "RECORD_TYPE", Values: ["Credit", "Refund", "Tax"] } } };
const GROUPS = ["SERVICE", "REGION", "USAGE_TYPE", "INSTANCE_TYPE", "LINKED_ACCOUNT", "OPERATION"];
const STATISTICS = ["Average", "Maximum", "Minimum", "Sum", "SampleCount"];

class Wrong extends Error {}
const text = (v, name, shape) => {
  if (typeof v !== "string" || !shape.test(v)) throw new Wrong(`${name} is not valid`);
  return v;
};
const maybe = (v, name, shape) => (v === undefined || v === null || v === "" ? undefined : text(v, name, shape));
const one = (v, name, of) => {
  if (!of.includes(v)) throw new Wrong(`${name} must be one of ${of.join(", ")}`);
  return v;
};
const hoursBack = (v, max) => {
  if (typeof v !== "number" || !(v >= 1 && v <= max)) throw new Wrong(`hours must be from 1 to ${max}`);
  return v;
};
const day = (v, name) => {
  text(v, name, /^\d{4}-\d\d-\d\d$/);
  if (Number.isNaN(Date.parse(v))) throw new Wrong(`${name} is not a day`);
  return v;
};
const regionOf = (v) => text(v, "region", /^[a-z]{2}(-[a-z]+)+-\d$/);
const NAME = /^[^\0\n]{1,256}$/;
const when = (d) => (d ? new Date(d).toISOString().slice(0, 16).replace("T", " ") : "?");
const num = (n) => (Number.isInteger(n) ? String(n) : String(Number(n.toPrecision(5))));
const row = (...parts) => parts.filter((p) => p !== undefined && p !== null && p !== "").join(" | ");
const none = (lines, what) => (lines.length ? lines.join("\n") : `No ${what}.`);

const LOOKUPS = {
  async costs({ start, end, granularity, group_by, service }) {
    const from = day(start, "start"), to = day(end, "end"), days = (Date.parse(to) - Date.parse(from)) / DAY;
    one(granularity, "granularity", ["DAILY", "MONTHLY"]);
    if (!(days > 0 && days <= (granularity === "DAILY" ? 92 : 400))) throw new Wrong("end must be after start, by at most 92 days, or 400 for MONTHLY");
    const only = maybe(service, "service", NAME), group = group_by ? one(group_by, "group_by", GROUPS) : undefined;
    // One page, because each one costs money.
    const page = await new CostExplorerClient({ region: "us-east-1" }).send(new GetCostAndUsageCommand({
      TimePeriod: { Start: from, End: to }, Granularity: granularity, Metrics: ["UnblendedCost"],
      Filter: only ? { And: [NO_CREDITS, { Dimensions: { Key: "SERVICE", Values: [only] } }] } : NO_CREDITS,
      ...(group && { GroupBy: [{ Type: "DIMENSION", Key: group }] }),
    }));
    const lines = (page.ResultsByTime ?? []).map((r) => {
      const at = `${r.TimePeriod.Start}${r.Estimated ? " (not final)" : ""}`;
      if (!group) return row(at, `$${Number(r.Total?.UnblendedCost?.Amount ?? 0).toFixed(2)}`);
      const groups = (r.Groups ?? []).map((g) => [g.Keys[0], Number(g.Metrics.UnblendedCost.Amount) || 0]).sort((a, b) => b[1] - a[1]);
      const shown = groups.filter(([, usd]) => usd >= 0.01).slice(0, 12), rest = groups.reduce((n, [, usd]) => n + usd, 0) - shown.reduce((n, [, usd]) => n + usd, 0);
      return row(at, `total $${groups.reduce((n, [, usd]) => n + usd, 0).toFixed(2)}`, ...shown.map(([name, usd]) => `${name} $${usd.toFixed(2)}`), rest >= 0.01 && `others $${rest.toFixed(2)}`);
    });
    return none(lines, "costs") + (page.NextPageToken ? "\nThis is only the first page. Ask for fewer days or another group." : "");
  },

  async cost_forecast({ end }) {
    const today = new Date().toISOString().slice(0, 10), to = day(end, "end");
    if (!(to > today)) throw new Wrong("end must be after today");
    const { Total } = await new CostExplorerClient({ region: "us-east-1" }).send(new GetCostForecastCommand({
      TimePeriod: { Start: today, End: to }, Granularity: "MONTHLY", Metric: "UNBLENDED_COST", Filter: NO_CREDITS,
    }));
    return `From ${today} until ${to}, AWS expects $${Number(Total.Amount).toFixed(2)}.`;
  },

  async instances({ region }) {
    const all = (await pages(new EC2Client({ region: regionOf(region) }), DescribeInstancesCommand, {}, "Reservations")).flatMap((r) => r.Instances ?? []);
    return none(all.map((i) => row(i.InstanceId, i.Tags?.find((t) => t.Key === "Name")?.Value, i.InstanceType, i.State?.Name, `started ${when(i.LaunchTime)}`, i.Placement?.AvailabilityZone,
      i.PrivateIpAddress, i.PublicIpAddress && `public ${i.PublicIpAddress}`, i.StateTransitionReason)), "instances");
  },

  async databases({ region }) {
    const all = await pages(new RDSClient({ region: regionOf(region) }), DescribeDBInstancesCommand, {}, "DBInstances", ["Marker", "Marker"]);
    return none(all.map((d) => row(d.DBInstanceIdentifier, `${d.Engine} ${d.EngineVersion ?? ""}`.trim(), d.DBInstanceClass, d.DBInstanceStatus, `${d.AllocatedStorage} GB`, d.MultiAZ ? "multi-AZ" : "single-AZ",
      `backups kept ${d.BackupRetentionPeriod} days`, d.PubliclyAccessible && "public address")), "databases");
  },

  async ecs_services({ region, cluster }) {
    const ecs = new ECSClient({ region: regionOf(region) }), only = maybe(cluster, "cluster", /^[A-Za-z0-9_-]{1,255}$/), out = [];
    const clusters = only ? [only] : (await pages(ecs, ListClustersCommand, {}, "clusterArns", ["nextToken", "nextToken"])).slice(0, 10);
    for (const c of clusters) {
      const arns = (await pages(ecs, ListServicesCommand, { cluster: c }, "serviceArns", ["nextToken", "nextToken"])).slice(0, 30);
      for (let i = 0; i < arns.length; i += 10) {
        const { services } = await ecs.send(new DescribeServicesCommand({ cluster: c, services: arns.slice(i, i + 10) }));
        for (const s of services ?? []) {
          out.push(row(`${c.split("/").pop()}/${s.serviceName}`, s.status, `${s.runningCount} of ${s.desiredCount} tasks running`, s.pendingCount && `${s.pendingCount} starting`,
            ...(s.deployments ?? []).map((d) => `deployment ${d.status} ${d.rolloutState ?? ""} ${when(d.createdAt)}`)), ...(s.events ?? []).slice(0, 5).map((e) => `  ${when(e.createdAt)} ${e.message}`));
        }
      }
    }
    return none(out, "ECS services");
  },

  async metric_names({ region, namespace, metric }) {
    const { Metrics = [], NextToken } = await new CloudWatchClient({ region: regionOf(region) }).send(new ListMetricsCommand({
      Namespace: text(namespace, "namespace", /^[A-Za-z0-9./_#:-]{1,255}$/), MetricName: maybe(metric, "metric", NAME),
    }));
    return none(Metrics.slice(0, 100).map((m) => row(m.MetricName, (m.Dimensions ?? []).map((d) => `${d.Name}=${d.Value}`).join(", "))), "metrics") + (NextToken || Metrics.length > 100 ? "\nThere are more. Name a metric to see fewer." : "");
  },

  async metric({ region, namespace, metric, dimensions, statistic, hours }) {
    const back = hoursBack(hours, 336), pairs = Object.entries(dimensions && typeof dimensions === "object" ? dimensions : {});
    if (pairs.length > 10) throw new Wrong("10 dimensions at most");
    // About 48 values, however long it is.
    const Period = Math.max(300, Math.ceil((back * 3600) / 48 / 300) * 300), now = Date.now();
    const { Datapoints = [], Label } = await new CloudWatchClient({ region: regionOf(region) }).send(new GetMetricStatisticsCommand({
      Namespace: text(namespace, "namespace", /^[A-Za-z0-9./_#:-]{1,255}$/), MetricName: text(metric, "metric", NAME), Statistics: [one(statistic, "statistic", STATISTICS)],
      Dimensions: pairs.map(([Name, Value]) => ({ Name: text(Name, "a dimension", NAME), Value: text(Value, "a dimension's value", /^[^\0\n]{1,1024}$/) })), Period, StartTime: new Date(now - back * HOUR), EndTime: new Date(now),
    }));
    const points = Datapoints.sort((a, b) => a.Timestamp - b.Timestamp);
    if (!points.length) return "No values. The metric or its dimensions may be wrong: metric_names lists them. Or nothing was reported in that time.";
    return `${Label ?? metric}, ${statistic} of each ${Period / 60} minutes, ${points[0].Unit}, UTC\n${points.map((p) => `${when(p.Timestamp)} ${num(p[statistic])}`).join("\n")}`;
  },

  async alarms({ region }) {
    const all = await pages(new CloudWatchClient({ region: regionOf(region) }), DescribeAlarmsCommand, { StateValue: "ALARM" }, "MetricAlarms");
    return none(all.map((a) => row(a.AlarmName, `since ${when(a.StateUpdatedTimestamp)}`, a.StateReason)), "ringing alarms");
  },

  async changes({ region, hours, action, resource }) {
    const back = hoursBack(hours, 2160), name = maybe(action, "action", /^[A-Za-z0-9]{1,100}$/), what = maybe(resource, "resource", NAME);
    // CloudTrail takes one filter. Without one, only what changed something is of interest.
    const [Key, Value] = what ? ["ResourceName", what] : name ? ["EventName", name] : ["ReadOnly", "false"];
    const { Events = [], NextToken } = await new CloudTrailClient({ region: regionOf(region) }).send(new LookupEventsCommand({
      LookupAttributes: [{ AttributeKey: Key, AttributeValue: Value }], StartTime: new Date(Date.now() - back * HOUR), EndTime: new Date(), MaxResults: 50,
    }));
    // Without the event itself: what was sent to AWS can hold private values.
    const shown = Events.filter((e) => !name || e.EventName === name);
    return none(shown.map((e) => row(when(e.EventTime), e.EventName, e.Username, (e.Resources ?? []).slice(0, 4).map((r) => r.ResourceName).join(", "))), "changes") + (NextToken ? "\nThere are older ones. Ask for fewer hours, an action or a resource." : "");
  },
};

export const PAID = ["costs", "cost_forecast"];

/** Runs one lookup. A mistake or a missing right becomes an answer too, so that the AI can say so. */
export async function lookUp({ id, name, input }) {
  try {
    if (!Object.hasOwn(LOOKUPS, name)) throw new Wrong("this agent doesn't know that lookup yet. Update it");
    const out = await LOOKUPS[name](input && typeof input === "object" ? input : {});
    return { id, ok: true, output: out.length > MAX_RESULT ? `${out.slice(0, MAX_RESULT)}\n[shortened]` : out };
  } catch (e) {
    console.log(`lookup ${name}: ${e.name}: ${e.message}`);
    const why = e instanceof Wrong ? e.message : /AccessDenied|UnauthorizedOperation/.test(e.name) ? "the agent's IAM role does not allow it" : e.code === "ENOTFOUND" ? "AWS does not offer this in that region" : `AWS answered ${e.name}`;
    return { id, ok: false, output: `Not possible: ${why}.` };
  }
}
