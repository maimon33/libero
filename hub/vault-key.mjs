// Prints a new VAULT_KEY if the hub has none yet, and nothing if it has one: a new key would lock the hub out of
// everything that the old one encrypted. If Cloudflare doesn't say clearly which it is, this stops.
// Needs CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID.
import { randomBytes } from "node:crypto";

const { CLOUDFLARE_API_TOKEN: token, CLOUDFLARE_ACCOUNT_ID: account } = process.env;
const API = process.env.CLOUDFLARE_API_BASE_URL ?? "https://api.cloudflare.com/client/v4";
const res = await fetch(`${API}/accounts/${account}/workers/scripts/libero-hub/secrets`, { headers: { Authorization: `Bearer ${token}` } });
const data = await res.json().catch(() => ({}));
const first = res.status === 404 && data.errors?.some((e) => e.code === 10007); // there is no such Worker yet
if (!first && !(res.ok && Array.isArray(data.result))) {
  console.error(`error: Cloudflare did not list the hub's secrets (HTTP ${res.status}), so it is not clear whether it has a VAULT_KEY. Try again.`);
  process.exit(1);
}
if (first || !data.result.some((s) => s.name === "VAULT_KEY")) console.log(randomBytes(32).toString("base64url"));
