import type { Env } from "./auth";
import { b64url, unb64url } from "./crypto";

// What the hub itself has to be able to read, such as a bot token, is kept encrypted in its database. The key is a
// Worker secret, so a copy of the database alone opens nothing. `label` ties a value to what it is for.

export const NO_VAULT = "This hub has no VAULT_KEY yet, so it can't store this safely. Deploy it again with setup-hub.sh or the workflow, which make one.";
const PREFIX = "v1.";

const vaultKey = (env: Env) => crypto.subtle.importKey("raw", unb64url(env.VAULT_KEY!), "AES-GCM", false, ["encrypt", "decrypt"]);
const about = (label: string) => new TextEncoder().encode(`libero-vault-v1\n${label}`);

export const hasVault = (env: Env): boolean => /^[A-Za-z0-9_-]{43}$/.test(env.VAULT_KEY ?? "");
export const isSealed = (stored: string): boolean => stored.startsWith(PREFIX);

export async function seal(env: Env, label: string, text: string): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: about(label) }, await vaultKey(env), new TextEncoder().encode(text)));
  const all = new Uint8Array(iv.length + data.length);
  all.set(iv);
  all.set(data, iv.length);
  return PREFIX + b64url(all);
}

/** Null if the key is missing or not the one it was sealed with. */
export async function unseal(env: Env, label: string, stored: string): Promise<string | null> {
  if (!isSealed(stored) || !hasVault(env)) return null;
  try {
    const all = unb64url(stored.slice(PREFIX.length));
    return new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: all.slice(0, 12), additionalData: about(label) }, await vaultKey(env), all.slice(12)));
  } catch {
    return null;
  }
}
