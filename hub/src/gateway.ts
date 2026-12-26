import type { Env } from "./auth";
import { hex, sha256 } from "./crypto";
import type { Hub } from "./hub";
import { MAX_OUTPUT_TOKENS, MAX_PROMPT_BYTES } from "./models";

export type SignedCall = { origin: string; agentId: string; time: string; nonce: string; signature: string; bodyHash: string; bodyBytes: number };

/** Reads a signed request. The hub object checks the signature. Null if the body is missing or too big. */
export async function signedCall(request: Request, max: number): Promise<{ call: SignedCall; text: string } | null> {
  const length = Number(request.headers.get("Content-Length") ?? NaN);
  if (!(length > 0 && length <= max)) return null;
  const raw = await request.arrayBuffer();
  const h = (name: string) => request.headers.get(name) ?? "";
  return {
    text: new TextDecoder().decode(raw),
    call: {
      origin: new URL(request.url).origin,
      agentId: h("X-Libero-Agent"),
      time: h("X-Libero-Time"),
      nonce: h("X-Libero-Nonce"),
      signature: h("X-Libero-Signature"),
      bodyHash: hex(await sha256(raw)),
      bodyBytes: raw.byteLength,
    },
  };
}

/**
 * Model calls for agents. The provider key stays here as a Worker secret. The agent signs each
 * request; the hub decides which model is used and whether there is credit left.
 */
export async function modelCall(request: Request, env: Env, hub: DurableObjectStub<Hub>): Promise<Response> {
  const reply = (body: unknown, status: number) => Response.json(body, { status, headers: { "Cache-Control": "no-store" } });
  if (!env.ANTHROPIC_API_KEY) return reply({ error: "no model provider is set up" }, 503);

  const signed = await signedCall(request, MAX_PROMPT_BYTES);
  if (!signed) return reply({ error: "bad size" }, 413);
  const call = await hub.startCall(signed.call);
  if (!call.ok) return reply({ error: call.error }, call.status);

  let input: { system?: unknown; prompt?: unknown };
  try {
    input = JSON.parse(signed.text);
    if (typeof input.system !== "string" || typeof input.prompt !== "string") throw new Error();
  } catch {
    await hub.finishCall(call.id, { charged: false, input: 0, output: 0, latency: 0 });
    return reply({ error: "bad request" }, 400);
  }

  const started = Date.now();
  let res: Response;
  try {
    res = await fetch(`${env.ANTHROPIC_BASE_URL || "https://api.anthropic.com"}/v1/messages`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-api-key": env.ANTHROPIC_API_KEY,
        "anthropic-version": "2023-06-01",
      },
      // Built here field by field, so an agent can't ask for tools, another model or more output.
      body: JSON.stringify({
        model: call.model,
        max_tokens: MAX_OUTPUT_TOKENS,
        output_config: { effort: "low" },
        system: input.system,
        messages: [{ role: "user", content: input.prompt }],
      }),
      signal: AbortSignal.timeout(60_000),
    });
    if (!res.ok) {
      // Goes to the Worker's log only. The agent learns no provider details.
      console.error("model provider", res.status, (await res.text()).slice(0, 500));
      await hub.finishCall(call.id, { charged: false, input: 0, output: 0, latency: Date.now() - started });
      return reply({ error: "the model provider refused the call" }, 502);
    }
    const out = (await res.json()) as {
      content: { type: string; text?: string }[];
      usage: { input_tokens: number; output_tokens: number };
    };
    const { input_tokens, output_tokens } = out.usage;
    await hub.finishCall(call.id, { charged: true, input: input_tokens, output: output_tokens, latency: Date.now() - started });
    const text = out.content.filter((c) => c.type === "text").map((c) => c.text ?? "").join("");
    return reply({ text, input_tokens, output_tokens }, 200);
  } catch {
    // The provider may have done the work, so the reserved amount stays counted as spent.
    return reply({ error: "the model call failed" }, 504);
  }
}
