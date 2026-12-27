// Sets up the hub on a Cloudflare account: login rules first, then the Worker, then a check from outside.
// Safe to run again. Answers can also come from CLOUDFLARE_API_TOKEN, HUB_HOST, ADMIN_EMAIL and ANTHROPIC_API_KEY.
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";

const API = process.env.CLOUDFLARE_API_BASE_URL ?? "https://api.cloudflare.com/client/v4";
const PERMISSIONS = [
  { key: "workers_scripts", type: "edit" },
  { key: "workers_routes", type: "edit" },
  { key: "zone", type: "read" },
  { key: "access", type: "edit" }, // the two login rules
  { key: "access_acct", type: "edit" }, // the team name, and a login method if there is none
];
const TOKEN_URL = "https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=" +
  encodeURIComponent(JSON.stringify(PERMISSIONS)) + "&accountId=*&zoneId=all&name=Libero%20setup";

const CI = process.env.GITHUB_ACTIONS === "true";

class Stop extends Error {}

function ask(question, { env, hidden = false }) {
  if (process.env[env] !== undefined) return Promise.resolve(process.env[env].trim());
  return new Promise((resolve, reject) => {
    const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: process.stdin.isTTY });
    let done = false;
    rl.on("close", () => done || reject(new Stop("Stopped.")));
    rl.question(question, (answer) => {
      done = true;
      rl.close();
      if (hidden) console.log();
      resolve(answer.trim());
    });
    if (hidden) rl._writeToOutput = () => {}; // don't show what is typed
  });
}

async function cloudflare(token, method, path, body) {
  const res = await fetch(API + path, {
    method,
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: body && JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || !data.success) {
    const why = data.errors?.map((e) => e.message).join("; ") || `HTTP ${res.status}`;
    throw Object.assign(new Stop(`Cloudflare refused ${method} ${path.split("?")[0]}: ${why}`), { status: res.status });
  }
  return data.result;
}

async function main() {
  if (!CI) console.log(`\nThis creates the hub on your Cloudflare account and locks its page to your email.\n
1. Open this link, choose Continue, then Create token:\n\n${TOKEN_URL}\n`);
  const token = await ask("2. Paste the token (it stays hidden): ", { env: "CLOUDFLARE_API_TOKEN", hidden: true });
  if (!token) throw new Stop("No token given.");
  const host = (await ask("3. Address for the hub, such as libero.example.com: ", { env: "HUB_HOST" })).toLowerCase();
  if (!/^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/.test(host)) throw new Stop("That is not a hostname.");
  const email = await ask("4. Your email, the only one that can open the page: ", { env: "ADMIN_EMAIL" });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new Stop("That is not an email address.");
  const anthropic = await ask("5. Claude API key for AI explanations (hidden, empty to skip): ", { env: "ANTHROPIC_API_KEY", hidden: true });
  const api = (method, path, body) => cloudflare(token, method, path, body);

  // The domain is the longest part of the hostname that is on this account.
  let zone;
  for (let name = host; name.includes(".") && !zone; name = name.slice(name.indexOf(".") + 1)) {
    [zone] = await api("GET", `/zones?name=${encodeURIComponent(name)}`);
  }
  if (!zone) throw new Stop(`No domain for ${host} on your Cloudflare account. Add the domain there first.`);
  const access = `/accounts/${zone.account.id}/access`;

  const org = await api("GET", `${access}/organizations`).catch((e) => {
    if (e.status === 404) return null;
    throw e;
  });
  if (!org?.auth_domain) {
    throw new Stop("Zero Trust is not set up yet. Open https://one.dash.cloudflare.com, pick a team name and the Free plan, then run this again.");
  }
  const issuer = `https://${org.auth_domain}`;
  if (!(await api("GET", `${access}/identity_providers`)).length) {
    await api("POST", `${access}/identity_providers`, { name: "One-time PIN", type: "onetimepin", config: {} });
    console.log("Added a login method: a code by email");
  }

  // Login rules come before the Worker, so the page is never open.
  const apps = await api("GET", `${access}/apps?per_page=1000`);
  const rule = async (name, domain, policy) => {
    const old = apps.find((a) => a.domain?.replace(/\/$/, "") === domain);
    if (old) {
      console.log(`Kept the login rule that already exists for ${domain}`);
      return old;
    }
    const app = await api("POST", `${access}/apps`, {
      name, type: "self_hosted", domain, destinations: [{ type: "public", uri: domain }],
      session_duration: "24h", policies: [{ precedence: 1, ...policy }],
    });
    console.log(`Added the login rule for ${domain}`);
    return app;
  };
  const page = await rule("Libero", host, { name: "Libero admin", decision: "allow", include: [{ email: { email } }] });
  // Agents can't use a login page. The hub checks each agent's own key.
  await rule("Libero agents", `${host}/agent`, { name: "Agents", decision: "bypass", include: [{ everyone: {} }] });

  const wranglerEnv = { ...process.env, CLOUDFLARE_API_TOKEN: token, CLOUDFLARE_ACCOUNT_ID: zone.account.id };
  delete wranglerEnv.ANTHROPIC_API_KEY;
  const door = spawnSync(process.execPath, [join(import.meta.dirname, "agent-url.mjs")], { env: wranglerEnv, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] });
  if (door.status !== 0) throw new Stop("Agents have no address yet. See above.");
  const agentUrl = door.stdout.trim();

  const vault = spawnSync(process.execPath, [join(import.meta.dirname, "vault-key.mjs")], { env: wranglerEnv, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] });
  if (vault.status !== 0) throw new Stop("Nothing was deployed. See above.");
  const secrets = { ...(vault.stdout.trim() && { VAULT_KEY: vault.stdout.trim() }), ...(anthropic && { ANTHROPIC_API_KEY: anthropic }) };

  console.log("Deploying the hub");
  const args = ["wrangler", "deploy", "--domain", host, "--var", `ACCESS_ISSUER:${issuer}`, "--var", `ACCESS_AUD:${page.aud}`, "--var", `AGENT_URL:${agentUrl}`];
  const dir = mkdtempSync(join(tmpdir(), "libero-"));
  try {
    if (Object.keys(secrets).length) {
      const file = join(dir, "secrets.json");
      writeFileSync(file, JSON.stringify(secrets), { mode: 0o600 });
      args.push("--secrets-file", file);
    }
    if (spawnSync("npx", args, { stdio: "inherit", env: wranglerEnv }).status !== 0) throw new Stop("The deployment failed. The reason is above.");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  console.log("Checking it from outside. A new address can take a few minutes.");
  if (spawnSync("bash", [join(import.meta.dirname, "../deploy/check.sh"), host, issuer, agentUrl], { stdio: "inherit" }).status !== 0) {
    throw new Stop("The hub is deployed, but the check failed. It stays locked until the login rules are right.");
  }
  console.log(`
Done: https://${host}
Agents connect to ${agentUrl}

${CI ? `This token can also change who gets in. To keep only a token that can deploy, add the variables below, then replace
CLOUDFLARE_API_TOKEN with one from the "Edit Cloudflare Workers" template and delete this one.`
    : 'Now delete the "Libero setup" token: https://dash.cloudflare.com/profile/api-tokens'}

Variables for the "production" environment in GitHub:
  CLOUDFLARE_ACCOUNT_ID  ${zone.account.id}
  HUB_HOST               ${host}
  ACCESS_ISSUER          ${issuer}
  ACCESS_AUD             ${page.aud}`);
}

main().catch((e) => {
  console.error(`\nerror: ${e instanceof Stop ? e.message : e.stack}`);
  process.exit(1);
});
