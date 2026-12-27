import { createRemoteJWKSet, jwtVerify } from "jose";
import type { Hub } from "./hub";

export interface Env {
  HUB: DurableObjectNamespace<Hub>;
  ACCESS_ISSUER: string;
  ACCESS_AUD: string;
  /** Where agents connect. Set by the deployment to the workers.dev address. */
  AGENT_URL?: string;
  DEV_ADMIN?: string;
  /** Worker secret: npx wrangler secret put ANTHROPIC_API_KEY */
  ANTHROPIC_API_KEY?: string;
  /** Worker secret, 32 random bytes. Encrypts what the hub keeps for itself. The setup makes it. */
  VAULT_KEY?: string;
  /** Cloudflare Email Service. */
  EMAIL?: SendEmail;
  /** For tests. */
  TEST_NOTIFY_URL?: string;
  /** For tests. */
  TEST_DOWN_AFTER_MS?: string;
  /** For tests. */
  TEST_CLOSE_AFTER_MS?: string;
  /** For tests. */
  TEST_AWS_URL?: string;
  /** For tests. */
  ANTHROPIC_BASE_URL?: string;
}

let keys: { issuer: string; get: ReturnType<typeof createRemoteJWKSet> } | undefined;

/**
 * Returns the admin's email, or null. The Worker checks the Cloudflare Access token itself, so
 * a hostname that Access does not cover is refused rather than open.
 */
export async function requireAdmin(request: Request, env: Env): Promise<string | null> {
  const host = new URL(request.url).hostname;
  if (env.DEV_ADMIN === "1" && (host === "localhost" || host === "127.0.0.1")) return "local-dev";

  const issuer = env.ACCESS_ISSUER?.replace(/\/$/, "");
  const token = request.headers.get("Cf-Access-Jwt-Assertion");
  if (!issuer || !env.ACCESS_AUD || !token) return null;

  if (keys?.issuer !== issuer) {
    keys = { issuer, get: createRemoteJWKSet(new URL(`${issuer}/cdn-cgi/access/certs`)) };
  }
  try {
    const { payload } = await jwtVerify(token, keys.get, {
      issuer,
      audience: env.ACCESS_AUD,
      algorithms: ["RS256"],
      requiredClaims: ["exp"],
    });
    return typeof payload.email === "string" && payload.email ? payload.email : null;
  } catch {
    return null;
  }
}
