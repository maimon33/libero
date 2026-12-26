import { S3Client } from "@aws-sdk/client-s3";
import { accountBlock, openPorts, publicBucket } from "./security.mjs";
import { list } from "./tools.mjs";

const today = () => new Date().toISOString().slice(0, 10);

/** Who did it, as short as it is still clear. */
function who(d) {
  const u = d.userIdentity ?? {};
  const name = u.type === "Root" ? "the root user" : (u.arn?.split(":").pop().replace(/^(user|assumed-role)\//, "") ?? u.invokedBy ?? "someone");
  return `By ${name}, from ${d.sourceIPAddress ?? "an unknown address"}${d.awsRegion ? `, in ${d.awsRegion}` : ""}.`;
}

/** What the event itself says. Request parameters are left out, because they can hold secrets. */
function factsOf(event) {
  const d = event.detail ?? {}, u = d.userIdentity ?? {};
  return Object.entries({
    Event: d.eventName ?? event["detail-type"], Time: d.eventTime ?? event.time, Region: d.awsRegion ?? event.region, "AWS service": d.eventSource ?? event.source,
    "Who, type": u.type, "Who, ARN": u.arn, "Assumed role": u.sessionContext?.sessionIssuer?.arn, "From address": d.sourceIPAddress, "With program": d.userAgent,
    "MFA in the session": u.sessionContext?.attributes?.mfaAuthenticated, "CloudTrail event": d.eventID, "Finding type": d.eventName ? undefined : d.type,
    Resources: event.resources?.slice(0, 5).join(", "),
  }).filter(([, v]) => v).map(([k, v]) => [k, String(v).slice(0, 400)]);
}

/** Is it a machine that thieves would want for mining? */
const isBig = (type = "") => /^(p|g|trn|inf|dl|vt|hpc)\d/.test(type) || /\.(metal|(8|9|1\d|2\d|3\d|4\d|56|112)xlarge)/.test(type);
const isAdmin = (arn = "") => /\/(AdministratorAccess|IAMFullAccess|PowerUserAccess)$/.test(arn);
function allowsAll(document) {
  try {
    const all = (v) => [v].flat().includes("*");
    return [JSON.parse(document).Statement].flat().some((s) => s.Effect === "Allow" && all(s.Action) && all(s.Resource));
  } catch {
    return false;
  }
}

/** CloudTrail writes rules in another form than the EC2 API. */
const rulesOf = (p) => (p?.ipPermissions?.items ?? []).map((r) => ({
  IpProtocol: r.ipProtocol, FromPort: r.fromPort, ToPort: r.toPort,
  IpRanges: r.ipRanges?.items?.map((x) => ({ CidrIp: x.cidrIp })), Ipv6Ranges: r.ipv6Ranges?.items?.map((x) => ({ CidrIpv6: x.cidrIpv6 })),
}));

const CHANGES = {
  CreateUser: (p) => `A new user was made: ${p.userName}`,
  CreateAccessKey: (p, d) => `A new access key was made for ${p?.userName ?? d.userIdentity?.userName ?? "the root user"}`,
  CreateLoginProfile: (p) => `${p.userName} got a console password`,
  DeactivateMFADevice: (p) => `MFA was turned off for ${p.userName}`,
  AttachUserPolicy: (p) => isAdmin(p.policyArn) && `The user ${p.userName} got admin rights`,
  AttachRolePolicy: (p) => isAdmin(p.policyArn) && `The role ${p.roleName} got admin rights`,
  AttachGroupPolicy: (p) => isAdmin(p.policyArn) && `The group ${p.groupName} got admin rights`,
  PutUserPolicy: (p) => allowsAll(p.policyDocument) && `The user ${p.userName} got all rights`,
  PutRolePolicy: (p) => allowsAll(p.policyDocument) && `The role ${p.roleName} got all rights`,
  PutGroupPolicy: (p) => allowsAll(p.policyDocument) && `The group ${p.groupName} got all rights`,
  StopLogging: () => "CloudTrail was turned off",
  DeleteTrail: () => "A CloudTrail trail was deleted",
  DeleteDetector: () => "GuardDuty was turned off",
  UpdateDetector: (p) => p.enable === false && "GuardDuty was turned off",
  AuthorizeSecurityGroupIngress: (p) => {
    const open = [...new Set(rulesOf(p).flatMap(openPorts))];
    return open.length > 0 && `${p.groupId ?? p.groupName} now opens ${list(open, 3)} to everyone`;
  },
};
const BUCKET = ["PutBucketPolicy", "PutBucketAcl", "PutBucketPublicAccessBlock", "DeleteBucketPublicAccessBlock"];

/** Decides what an event means: an issue, a note for the page only, or nothing. */
export async function judge(event, options, account, isPublic = checkBucket) {
  const d = event.detail ?? {}, region = event.region, type = event["detail-type"] ?? "";
  const issue = (key, title, detail) => ({ id: event.id, key: `aws-live:${key}`, title: title.slice(0, 200), detail: detail.slice(0, 500), evidence: { facts: factsOf(event) } });
  const note = (title, detail = "") => (options.show_normal ? { id: event.id, note: true, title: title.slice(0, 200), detail: detail.slice(0, 500) } : null);

  if (/^AWS Console Sign.?in via CloudTrail$/i.test(type)) {
    if (d.eventName !== "ConsoleLogin") return null;
    const root = d.userIdentity?.type === "Root", failed = d.responseElements?.ConsoleLogin === "Failure";
    if (root) return issue(failed ? `root-failed:${today()}` : event.id, failed ? "Someone failed to sign in as the root user" : "The root user signed in", `${who(d)} MFA used: ${d.additionalEventData?.MFAUsed ?? "unknown"}.`);
    if (!failed && d.userIdentity?.type === "IAMUser" && d.additionalEventData?.MFAUsed === "No") return issue(event.id, `${d.userIdentity.userName} signed in without MFA`, who(d));
    return null;
  }
  if (type === "AWS API Call via CloudTrail") {
    if (d.errorCode) return null; // it was refused
    const p = d.requestParameters ?? {};
    if (BUCKET.includes(d.eventName)) {
      const why = await isPublic(p.bucketName, d.awsRegion, account);
      return why ? issue(`bucket:${p.bucketName}`, `The bucket ${p.bucketName} is now public`, `${why}. ${who(d)}`) : null;
    }
    if (d.eventName === "RunInstances") {
      const strange = options.regions?.length && !options.regions.includes(d.awsRegion);
      const count = d.responseElements?.instancesSet?.items?.length ?? 1, what = `${count} ${p.instanceType ?? "unknown"}`;
      if (strange) return issue(`region:${d.awsRegion}:${today()}`, `Instances were started in ${d.awsRegion}, which you don't use`, `${what}. ${who(d)}`);
      return isBig(p.instanceType) ? issue(`big:${d.awsRegion}:${p.instanceType}:${today()}`, `A large instance was started: ${p.instanceType}`, `${what}. ${who(d)}`) : null;
    }
    const title = CHANGES[d.eventName]?.(p, d);
    return title ? issue(event.id, title, who(d)) : null;
  }
  switch (type) {
    case "GuardDuty Finding":
      return d.severity >= 4 ? issue(`guardduty:${d.id}`, `GuardDuty: ${d.title}`, `Severity ${d.severity}, ${region}. ${d.description ?? ""}`) : null;
    case "AWS Health Event":
      return issue(`health:${d.eventArn}`, `AWS: ${(d.eventTypeCode ?? "health event").replace(/^AWS_/, "").replaceAll("_", " ").toLowerCase()}`, `${d.service ?? ""} in ${d.eventRegion ?? region}. ${d.eventDescription?.[0]?.latestDescription ?? ""}`);
    case "EC2 Spot Instance Interruption Warning":
      return issue(`spot:${region}:${today()}`, `AWS is taking back a spot instance in ${region}`, `${d["instance-id"]} will ${d["instance-action"] ?? "stop"} in about 2 minutes.`);
    case "EC2 Instance Launch Unsuccessful":
      return issue(`scaling:${region}:${d.AutoScalingGroupName}:${today()}`, `${d.AutoScalingGroupName} could not start an instance`, d.StatusMessage ?? d.Cause ?? "");
    case "ECS Deployment State Change":
      return d.eventName === "SERVICE_DEPLOYMENT_FAILED" ? issue(`ecs-deploy:${event.resources?.[0]}:${today()}`, `The deployment of ${event.resources?.[0]?.split("/").pop() ?? "a service"} failed`, d.reason ?? "") : null;
    case "ECS Task State Change": {
      const bad = (d.containers ?? []).filter((c) => c.exitCode || c.reason), group = d.group ?? "a task";
      if (d.lastStatus !== "STOPPED" || !(d.stopCode === "TaskFailedToStart" || (d.stopCode === "EssentialContainerExited" && bad.some((c) => c.exitCode)))) return null;
      return issue(`ecs-task:${region}:${group}:${today()}`, `${group.replace(/^(service|family):/, "")} ${d.stopCode === "TaskFailedToStart" ? "can't start" : "crashed"} on ECS`, `${d.stoppedReason ?? ""} ${bad.map((c) => `${c.name}: ${c.reason ?? `exit code ${c.exitCode}`}`).join("; ")} ${region}.`.trim());
    }
    case "EC2 Instance State-change Notification":
      return ["running", "stopped", "terminated"].includes(d.state) ? note(`${d["instance-id"]} is ${d.state}`, region) : null;
  }
  return null;
}

async function checkBucket(name, region, account) {
  return publicBucket(new S3Client({ region, followRegionRedirects: true }), name, await accountBlock(account));
}
