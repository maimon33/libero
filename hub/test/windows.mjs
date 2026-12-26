// Runs on Windows, as administrator: installs the agent the way the page says, against the real hub.
// Needs dist/windows-amd64 from a build. GitHub Actions runs this on a throwaway machine.
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const root = resolve(import.meta.dirname, "../..");
const tmp = mkdtempSync(join(tmpdir(), "libero-"));
const HUB = "http://localhost:8795";
const ps = (command, env = {}) => {
  // Windows PowerShell 5.1, which every Windows has.
  const out = execFileSync("powershell.exe", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", command], { env: { ...process.env, ...env }, encoding: "utf8" });
  console.log(out);
  return out;
};
async function until(what, fn, ms = 90_000) {
  const end = Date.now() + ms;
  for (;;) {
    const v = await Promise.resolve().then(fn).catch(() => null);
    if (v) return v;
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 500));
  }
}
const post = async (path, body) => {
  const res = await fetch(HUB + path, { method: "POST", body: JSON.stringify(body), headers: { "Content-Type": "application/json", Origin: HUB } });
  assert.ok(res.ok, `${path}: ${res.status}`);
  return res.json();
};
const agent = async () => (await (await fetch(HUB + "/api/state")).json()).agents[0];

// A release, served locally.
const zip = join(tmp, "libero-agent-windows-amd64.zip");
ps(`Compress-Archive -Path '${join(root, "dist", "windows-amd64")}' -DestinationPath '${zip}'`);
const files = { "/libero-agent-windows-amd64.zip": readFileSync(zip) };
files["/SHA256SUMS"] = `${createHash("sha256").update(files["/libero-agent-windows-amd64.zip"]).digest("hex")}  libero-agent-windows-amd64.zip\n`;
const release = spawn(process.execPath, ["-e", `
  const f = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
  require("http").createServer((q, r) => f[q.url] ? r.end(Buffer.from(f[q.url], "base64")) : r.writeHead(404).end()).listen(8796, "127.0.0.1");
`, (writeFileSync(join(tmp, "f.json"), JSON.stringify(Object.fromEntries(Object.entries(files).map(([k, v]) => [k, Buffer.from(v).toString("base64")])))), join(tmp, "f.json"))], { stdio: "inherit" });

writeFileSync(join(tmp, "env"), "DEV_ADMIN=1\n");
const hub = spawn(process.execPath, ["node_modules/wrangler/bin/wrangler.js", "dev", "--port", "8795", "--inspector-port", "0", "--env-file", join(tmp, "env"),
  "--persist-to", join(tmp, "state"), "--show-interactive-dev-session=false"], { cwd: join(root, "hub"), stdio: "inherit" });

let failed = true;
try {
  await until("the hub", () => fetch(HUB).then((r) => r.ok));
  const { code } = await post("/api/enrollments", { name: "win-1" });
  const line = `& ([scriptblock]::Create((Get-Content -Raw '${join(root, "install.ps1")}'))) ${HUB}`;
  const env = { LIBERO_RELEASE: "http://127.0.0.1:8796" };

  const out = ps(`${line} ${code}`, env);
  const a = await agent();
  const print = createHash("sha256").update(`libero-fingerprint-v1\n${a.public_key}\n${a.box_key}`).digest("hex").slice(0, 32).match(/.{4}/g).join("-");
  assert.ok(out.includes(print), "same fingerprint on the machine and the page");
  await post(`/api/agents/${a.id}/approve`, { fingerprint: print });
  const status = await until("online", async () => { const x = await agent(); return x.state === "online" && x.status; });
  assert.equal(status.os, "windows");
  assert.ok(status.mem_total > 1e9 && status.disk_total > 1e9 && status.uptime_s > 0, JSON.stringify(status));

  await post(`/api/agents/${a.id}/assignment`, { jobs: [{ job: "system", options: { disk_pct: 0.01 } }], model: null, daily_budget_usd: 0 });
  await until("an issue", async () => (await (await fetch(HUB + "/api/state")).json()).issues.some((i) => i.title === "Disk is nearly full"));

  const acl = ps("icacls C:\\ProgramData\\Libero\\agent.json; (Get-CimInstance Win32_Process -Filter \"Name='liberod.exe'\" | Invoke-CimMethod -MethodName GetOwner).User");
  assert.ok(!/\\Users:|Everyone:/.test(acl), "other users can't read the key");
  assert.match(acl, /LOCAL SERVICE\s*$/, "runs with a limited account");

  // The same line without a code updates it and keeps the identity.
  assert.match(ps(line, env), /Updated and restarted/);
  await until("online after the update", async () => { const x = await agent(); return x.id === a.id && x.state === "online"; });
  const own = (await agent()).status;
  assert.ok(own.self_mem > 1e6 && own.self_cpu_s >= 0 && own.self_disk > 1e6, JSON.stringify(own));
  // The line that the page shows for a job.
  assert.match(ps(`& ([scriptblock]::Create((Get-Content -Raw '${join(root, "allow.ps1")}'))) websites --site intranet.example.com`), /now allows: system, websites/);
  assert.match(ps("Get-Content -Raw 'C:\\Program Files\\Libero\\policy.json'"), /intranet\.example\.com/);
  await until("online after the change", async () => (await agent()).state === "online");
  failed = false;
  console.log("Windows install works.");
} finally {
  hub.kill();
  release.kill();
}
process.exit(failed ? 1 : 0);
