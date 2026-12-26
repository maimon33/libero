import * as cloudtrail from "@aws-sdk/client-cloudtrail";
import * as ec2 from "@aws-sdk/client-ec2";
import * as guardduty from "@aws-sdk/client-guardduty";
import * as iam from "@aws-sdk/client-iam";
import * as rds from "@aws-sdk/client-rds";
import * as s3 from "@aws-sdk/client-s3";
import * as s3control from "@aws-sdk/client-s3-control";
import { DAY, each, Findings, list, pages } from "./tools.mjs";

const RISKY = { 22: "SSH", 23: "Telnet", 445: "SMB", 1433: "SQL Server", 2375: "Docker", 3306: "MySQL", 3389: "Remote Desktop", 5432: "PostgreSQL", 5601: "Kibana", 6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB" };

/** Which risky ports a rule opens to everyone. "all ports" if it opens everything. */
export function openPorts(rule) {
  const everyone = [...(rule.IpRanges ?? []).map((r) => r.CidrIp), ...(rule.Ipv6Ranges ?? []).map((r) => r.CidrIpv6)].some((c) => c === "0.0.0.0/0" || c === "::/0");
  if (!everyone) return [];
  if (rule.IpProtocol === "-1") return ["all ports"];
  if (rule.IpProtocol !== "tcp" && rule.IpProtocol !== "udp") return [];
  if (rule.FromPort <= 1 && rule.ToPort >= 65535) return ["all ports"];
  return Object.entries(RISKY).filter(([port]) => rule.IpProtocol === "tcp" && port >= rule.FromPort && port <= rule.ToPort).map(([port, name]) => `${name} (${port})`);
}

/** Why everyone can read a bucket, or null if they can't. */
export async function publicBucket(client, name, account) {
  const missing = (...names) => (e) => {
    if (names.includes(e.name)) return null;
    throw e;
  };
  const block = (await client.send(new s3.GetPublicAccessBlockCommand({ Bucket: name })).catch(missing("NoSuchPublicAccessBlockConfiguration")))?.PublicAccessBlockConfiguration ?? {};
  if (!(block.RestrictPublicBuckets || account.RestrictPublicBuckets)) {
    const policy = await client.send(new s3.GetBucketPolicyStatusCommand({ Bucket: name })).catch(missing("NoSuchBucketPolicy"));
    if (policy?.PolicyStatus?.IsPublic) return "its policy lets everyone in";
  }
  if (!(block.IgnorePublicAcls || account.IgnorePublicAcls)) {
    const { Grants = [] } = await client.send(new s3.GetBucketAclCommand({ Bucket: name }));
    if (Grants.some((g) => /\/(AllUsers|AuthenticatedUsers)$/.test(g.Grantee?.URI ?? ""))) return "its access list lets everyone in";
  }
  return null;
}

export async function accountBlock(account) {
  const { PublicAccessBlockConfiguration } = await new s3control.S3ControlClient({}).send(new s3control.GetPublicAccessBlockCommand({ AccountId: account }))
    .catch((e) => (e.name === "NoSuchPublicAccessBlockConfiguration" ? {} : Promise.reject(e)));
  return PublicAccessBlockConfiguration ?? {};
}

export default async function security({ options, account, regions }) {
  const found = new Findings("aws-security");
  const identity = new iam.IAMClient({});

  await found.part("root user", ["root-mfa", "root-key"], async () => {
    const { SummaryMap } = await identity.send(new iam.GetAccountSummaryCommand({}));
    if (!SummaryMap.AccountMFAEnabled) found.add("root-mfa", "The root user has no MFA", "Anyone with its password controls the whole account. Turn on MFA for the root user.");
    if (SummaryMap.AccountAccessKeysPresent) found.add("root-key", "The root user has an access key", "It can do everything and can't be limited. Delete it and use a role instead.");
  });

  await found.part("users", ["mfa", "key"], async () => {
    const users = await pages(identity, iam.ListUsersCommand, {}, "Users", ["Marker", "Marker"]);
    await each(users, 5, async ({ UserName }) => {
      const [keys, mfa, login] = await Promise.all([
        pages(identity, iam.ListAccessKeysCommand, { UserName }, "AccessKeyMetadata", ["Marker", "Marker"]),
        pages(identity, iam.ListMFADevicesCommand, { UserName }, "MFADevices", ["Marker", "Marker"]),
        identity.send(new iam.GetLoginProfileCommand({ UserName })).catch((e) => (/NoSuchEntity/.test(e.name) ? null : Promise.reject(e))),
      ]);
      if (login && !mfa.length) found.add(`mfa:${UserName}`, `${UserName} can sign in without MFA`, "This user has a password for the AWS console, but no second factor.");
      for (const key of keys) {
        const age = Math.floor((Date.now() - key.CreateDate) / DAY);
        // The end of the ID is enough to find it.
        if (key.Status === "Active" && age > options.key_days) found.add(`key:${UserName}:${key.AccessKeyId.slice(-4)}`, `${UserName} has an old access key`, `The key ending in ${key.AccessKeyId.slice(-4)} was made ${age - (age % 10)} days ago or more. Replace it, or delete it if nothing uses it.`);
      }
    });
  });

  await found.part("S3 buckets", ["bucket"], async () => {
    const block = await accountBlock(account);
    if (block.RestrictPublicBuckets && block.IgnorePublicAcls) return; // no bucket can be public
    const client = new s3.S3Client({ followRegionRedirects: true });
    const { Buckets = [] } = await client.send(new s3.ListBucketsCommand({}));
    await each(Buckets, 8, async ({ Name }) => {
      const why = await publicBucket(client, Name, block);
      if (why) found.add(`bucket:${Name}`, `The bucket ${Name} is public`, `Everyone on the internet can get in: ${why}.`);
    });
  });

  await found.part("CloudTrail", ["trail"], async () => {
    const client = new cloudtrail.CloudTrailClient({});
    const { trailList = [] } = await client.send(new cloudtrail.DescribeTrailsCommand({}));
    const logging = await Promise.all(trailList.filter((t) => t.IsMultiRegionTrail).map((t) =>
      new cloudtrail.CloudTrailClient({ region: t.HomeRegion }).send(new cloudtrail.GetTrailStatusCommand({ Name: t.TrailARN })).then((s) => s.IsLogging)));
    if (!logging.includes(true)) found.add("trail", "CloudTrail does not record all regions", "Without a trail there is no lasting record of who did what, and live alerts for logins and changes don't work.");
  });

  await each(regions, 6, (region) => found.part(region, [region], async () => {
    const net = new ec2.EC2Client({ region }), data = new rds.RDSClient({ region });
    for (const g of await pages(net, ec2.DescribeSecurityGroupsCommand, {}, "SecurityGroups")) {
      const open = [...new Set((g.IpPermissions ?? []).flatMap(openPorts))];
      if (open.length) found.add(`port:${region}:${g.GroupId}`, `${g.GroupName} opens ${list(open, 3)} to everyone`, `Security group ${g.GroupId} in ${region}. Allow only the addresses that need it.`);
    }
    for (const d of await pages(data, rds.DescribeDBInstancesCommand, {}, "DBInstances", ["Marker", "Marker"])) {
      if (d.PubliclyAccessible) found.add(`database:${region}:${d.DBInstanceIdentifier}`, `The database ${d.DBInstanceIdentifier} has a public address`, `${d.Engine} in ${region}. Its security group is then all that protects it.`);
    }
  }));

  // On its own, because AWS doesn't offer it in every region.
  await each(regions, 6, (region) => found.part(`GuardDuty in ${region}`, [region], async () => {
    const guard = new guardduty.GuardDutyClient({ region });
    const { DetectorIds = [] } = await guard.send(new guardduty.ListDetectorsCommand({}));
    for (const DetectorId of DetectorIds) {
      const { FindingIds = [] } = await guard.send(new guardduty.ListFindingsCommand({
        DetectorId, MaxResults: 20, SortCriteria: { AttributeName: "severity", OrderBy: "DESC" },
        FindingCriteria: { Criterion: { "service.archived": { Eq: ["false"] }, severity: { GreaterThanOrEqual: 4 }, updatedAt: { GreaterThanOrEqual: Date.now() - 7 * DAY } } },
      }));
      if (!FindingIds.length) continue;
      const { Findings: list = [] } = await guard.send(new guardduty.GetFindingsCommand({ DetectorId, FindingIds }));
      for (const f of list) found.add(`guardduty:${region}:${f.Id}`, `GuardDuty: ${f.Title}`, `Severity ${f.Severity}, ${region}, seen ${f.Service?.Count ?? 1} times. ${f.Description ?? ""}`);
    }
  }));
  return found;
}
