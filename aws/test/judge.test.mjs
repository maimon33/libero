import assert from "node:assert/strict";
import { test } from "node:test";
import { findJump } from "../lambda/costs.mjs";
import { judge } from "../lambda/live.mjs";
import { openPorts } from "../lambda/security.mjs";
import { Findings } from "../lambda/tools.mjs";

const api = (eventName, requestParameters = {}, more = {}) => ({
  id: "e1", region: "eu-west-1", "detail-type": "AWS API Call via CloudTrail",
  detail: { eventName, requestParameters, awsRegion: "eu-west-1", sourceIPAddress: "198.51.100.7", userIdentity: { type: "IAMUser", userName: "dana", arn: "arn:aws:iam::1:user/dana" }, ...more },
});
const login = (type, mfa, result = "Success") => ({ id: "e2", region: "us-east-1", "detail-type": "AWS Console Sign In via CloudTrail",
  detail: { eventName: "ConsoleLogin", userIdentity: { type, userName: "dana", arn: "arn:aws:iam::1:user/dana" }, responseElements: { ConsoleLogin: result }, additionalEventData: { MFAUsed: mfa }, sourceIPAddress: "198.51.100.7" } });
const other = (type, detail, more = {}) => ({ id: "e3", region: "eu-west-1", "detail-type": type, detail, ...more });
const see = async (event, options = {}, isPublic) => (await judge(event, options, "1", isPublic))?.title ?? null;
const rule = (cidrIp, fromPort, toPort = fromPort, ipProtocol = "tcp") => ({ groupId: "sg-1", ipPermissions: { items: [{ ipProtocol, fromPort, toPort, ipRanges: { items: [{ cidrIp }] }, ipv6Ranges: {} }] } });

test("security events", async () => {
  assert.equal(await see(login("Root", "Yes")), "The root user signed in");
  assert.equal(await see(login("Root", "No", "Failure")), "Someone failed to sign in as the root user");
  assert.equal(await see(login("IAMUser", "No")), "dana signed in without MFA");
  for (const quiet of [login("IAMUser", "Yes"), login("AssumedRole", "No"), login("IAMUser", "No", "Failure")]) assert.equal(await see(quiet), null);
  assert.equal(await see(api("CreateAccessKey", { userName: "bob" })), "A new access key was made for bob");
  assert.equal(await see(api("CreateAccessKey", null)), "A new access key was made for dana");
  assert.equal(await see(api("CreateUser", { userName: "bob" }, { errorCode: "AccessDenied" })), null, "it was refused");
  assert.equal(await see(api("AttachUserPolicy", { userName: "bob", policyArn: "arn:aws:iam::aws:policy/AdministratorAccess" })), "The user bob got admin rights");
  assert.equal(await see(api("AttachUserPolicy", { userName: "bob", policyArn: "arn:aws:iam::aws:policy/ReadOnlyAccess" })), null);
  assert.equal(await see(api("PutRolePolicy", { roleName: "r", policyDocument: '{"Statement":{"Effect":"Allow","Action":"*","Resource":["*"]}}' })), "The role r got all rights");
  assert.equal(await see(api("PutRolePolicy", { roleName: "r", policyDocument: '{"Statement":[{"Effect":"Allow","Action":"s3:Get*","Resource":"*"}]}' })), null);
  assert.equal(await see(api("PutRolePolicy", { roleName: "r", policyDocument: "not json" })), null);
  assert.equal(await see(api("StopLogging")), "CloudTrail was turned off");
  assert.equal(await see(api("UpdateDetector", { enable: true })), null);
  assert.equal(await see(api("AuthorizeSecurityGroupIngress", rule("0.0.0.0/0", 22))), "sg-1 now opens SSH (22) to everyone");
  assert.equal(await see(api("AuthorizeSecurityGroupIngress", rule("0.0.0.0/0", 443))), null);
  assert.equal(await see(api("AuthorizeSecurityGroupIngress", rule("10.0.0.0/8", 22))), null);
  assert.equal(await see(api("PutBucketPolicy", { bucketName: "b" }), {}, async () => "its policy lets everyone in"), "The bucket b is now public");
  assert.equal(await see(api("PutBucketPolicy", { bucketName: "b" }), {}, async () => null), null);
  assert.equal(await see(other("GuardDuty Finding", { id: "f", severity: 8, title: "Mining" })), "GuardDuty: Mining");
  assert.equal(await see(other("GuardDuty Finding", { id: "f", severity: 2, title: "Port probe" })), null);
});

test("compute events", async () => {
  const started = (type, region) => api("RunInstances", { instanceType: type }, { awsRegion: region });
  assert.equal(await see(started("t3.micro", "eu-west-1")), null);
  assert.equal(await see(started("p5.48xlarge", "eu-west-1")), "A large instance was started: p5.48xlarge");
  assert.equal(await see(started("m7i.metal-24xl", "eu-west-1")), "A large instance was started: m7i.metal-24xl");
  assert.equal(await see(started("m7i.xlarge", "eu-west-1")), null);
  assert.equal(await see(started("t3.micro", "sa-east-1"), { regions: ["eu-west-1"] }), "Instances were started in sa-east-1, which you don't use");
  assert.equal(await see(other("EC2 Spot Instance Interruption Warning", { "instance-id": "i-1", "instance-action": "terminate" })), "AWS is taking back a spot instance in eu-west-1");
  const task = (stopCode, exitCode) => other("ECS Task State Change", { lastStatus: "STOPPED", stopCode, group: "service:shop", containers: [{ name: "app", exitCode }] });
  assert.equal(await see(task("EssentialContainerExited", 1)), "shop crashed on ECS");
  assert.equal(await see(task("EssentialContainerExited", 0)), null, "a job that finished well");
  assert.equal(await see(task("TaskFailedToStart")), "shop can't start on ECS");
  const state = other("EC2 Instance State-change Notification", { "instance-id": "i-1", state: "running" });
  assert.equal(await see(state), null);
  assert.equal((await judge(state, { show_normal: 1 }, "1")).note, true);
  assert.equal(await see(other("Something new", {})), null);
  // Crashes of one service on one day are one issue, not hundreds.
  assert.equal((await judge({ ...task("EssentialContainerExited", 1), id: "a" }, {}, "1")).key, (await judge({ ...task("EssentialContainerExited", 1), id: "b" }, {}, "1")).key);
});

test("open ports", () => {
  const r = (IpProtocol, FromPort, ToPort, ip = { IpRanges: [{ CidrIp: "0.0.0.0/0" }] }) => openPorts({ IpProtocol, FromPort, ToPort, ...ip });
  assert.deepEqual(r("-1"), ["all ports"]);
  assert.deepEqual(r("tcp", 0, 65535), ["all ports"]);
  assert.deepEqual(r("tcp", 3300, 3400), ["MySQL (3306)", "Remote Desktop (3389)"]);
  assert.deepEqual(r("tcp", 22, 22, { Ipv6Ranges: [{ CidrIpv6: "::/0" }] }), ["SSH (22)"]);
  for (const fine of [r("tcp", 80, 443), r("icmp", -1, -1), r("udp", 53, 53), r("tcp", 22, 22, { IpRanges: [{ CidrIp: "192.0.2.0/24" }] })]) assert.deepEqual(fine, []);
});

test("a jump in spending", () => {
  const days = (...usd) => usd.map((n, i) => ({ day: `2026-12-${String(i + 1).padStart(2, "0")}`, usd: n, services: { EC2: n - 1, S3: 1 } }));
  const o = { jump_pct: 50, jump_usd: 5 };
  assert.equal(findJump(days(10, 10, 10, 10, 10, 10, 10, 11, 12), o), null);
  assert.equal(findJump(days(1, 1, 1, 1, 1, 1, 1, 4, 4), o), null, "too small to matter");
  assert.equal(findJump(days(10, 10, 40), o), null, "too little history");
  const jump = findJump(days(10, 10, 10, 10, 10, 10, 10, 40, 3), o);
  assert.deepEqual([jump.day, jump.before, jump.grew], ["2026-12-08", 10, [{ name: "EC2", more: 30 }]], "yesterday's bill is not complete yet, so the day before counts too");
  assert.equal(findJump(days(0, 0, 0, 0, 0, 0, 0, 0, 9), o).usd, 9);
});

test("findings: a part that fails is reported, and a long list is cut", async () => {
  const f = new Findings("aws-security");
  await f.part("users", ["mfa"], async () => { throw Object.assign(new Error("no"), { name: "AccessDenied" }); });
  await f.part("GuardDuty in xx", ["xx"], async () => { throw Object.assign(new Error("no"), { code: "ENOTFOUND" }); });
  for (let i = 0; i < 60; i++) f.add(`x${i}`, "t", "d");
  const r = f.result();
  assert.deepEqual([r.unsure, r.issues.length, r.issues[49].title, f.problems], [["mfa"], 50, "11 more findings are not shown", ["users (AccessDenied)"]]);
});
