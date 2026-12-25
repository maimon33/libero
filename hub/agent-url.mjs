// Prints the address that agents use: https://libero-hub.<account>.workers.dev
// It is outside your own domain, so the domain's bot protection doesn't stop agents there.
// Needs CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID.
const { CLOUDFLARE_API_TOKEN: token, CLOUDFLARE_ACCOUNT_ID: account } = process.env;
const API = process.env.CLOUDFLARE_API_BASE_URL ?? "https://api.cloudflare.com/client/v4";
const res = await fetch(`${API}/accounts/${account}/workers/subdomain`, { headers: { Authorization: `Bearer ${token}` } });
const data = await res.json().catch(() => ({}));
const name = data.result?.subdomain;
if (!res.ok || !/^[a-z0-9-]+$/.test(name ?? "")) {
  console.error(`error: no workers.dev address on this account (HTTP ${res.status}). Open "Workers & Pages" in the Cloudflare dashboard once, then try again.`);
  process.exit(1);
}
console.log(`https://libero-hub.${name}.workers.dev`);
