export async function sha256(data: string | ArrayBuffer): Promise<Uint8Array> {
  const bytes = typeof data === "string" ? new TextEncoder().encode(data) : data;
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

export function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** What a person compares between the machine and the page. Covers both of the agent's keys. */
export async function fingerprint(publicKey: string, boxKey: string): Promise<string> {
  const digest = hex(await sha256(`libero-fingerprint-v1\n${publicKey}\n${boxKey}`));
  return digest.slice(0, 32).match(/.{4}/g)!.join("-");
}

export async function verify(publicKey: string, signature: string, message: string): Promise<boolean> {
  try {
    if (!isKey(publicKey)) return false;
    const key = await crypto.subtle.importKey("raw", unb64url(publicKey), { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify("Ed25519", key, unb64url(signature), new TextEncoder().encode(message));
  } catch {
    return false;
  }
}

/** 32 bytes in their one canonical spelling, so a key can't be registered under two strings. */
export function isKey(text: string): boolean {
  try {
    const raw = unb64url(text);
    return raw.length === 32 && b64url(raw) === text;
  } catch {
    return false;
  }
}

export function b64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

export function unb64url(text: string): Uint8Array {
  return Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));
}
