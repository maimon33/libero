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
  // Which issue this is about, so that the hub can add what it remembers. Older agents don't say.
  const issue = (() => { try { const v = (JSON.parse(signed.text) as { issue?: unknown }).issue; return typeof v === "string" ? v.slice(0, 300) : ""; } catch { return ""; } })();
  const call = await hub.startCall(signed.call, issue);
  if (!call.ok) return reply({ error: call.error }, call.status);

  let input: { system?: unknown; prompt?: unknown };
  try {
    input = JSON.parse(signed.text);
    if (typeof input.system !== "string" || typeof input.prompt !== "string") throw new Error();
  } catch {
    await hub.finishCall(call.id, { charged: false, input: 0, output: 0, latency: 0 });
    return reply({ error: "bad request" }, 400);
  }

  const prompt = call.known ? `${input.prompt}\n<known>\n${call.known}\n</known>` : input.prompt;
  const out = await provider(env, hub, call.id, { model: call.model, system: input.system, prompt });
  if (out === "refused") return reply({ error: "the model provider refused the call" }, 502);
  if (out === "lost") return reply({ error: "the model call failed" }, 504);
  const text = out.content.filter((c) => c.type === "text").map((c) => c.text ?? "").join("");
  return reply({ text, input_tokens: out.usage.input_tokens, output_tokens: out.usage.output_tokens }, 200);
}

/** The hub object, called from the Worker or from inside itself. */
type ThreadHub = Pick<Hub, "ask" | "answered" | "finishCall">;

/** The next answer in a thread. The model has no way to act: it can only offer a check or a note to the owner. */
export async function threadCall(env: Env, hub: ThreadHub, id: number, text: string, admin: string): Promise<string | null> {
  if (!env.ANTHROPIC_API_KEY) return "No model provider is set up. Copy the case for your own AI instead.";
  const q = await hub.ask(id, text, admin);
  if (!q.ok) return q.error;
  const out = await provider(env, hub, q.call, q);
  await hub.answered(id, q.model, q.checks, typeof out === "string" ? null : out.content);
  return null;
}

type Answer = { content: { type: string; text?: string; name?: string; input?: Record<string, string> }[]; usage: { input_tokens: number; output_tokens: number } };

/** Calls the model and books what it cost. */
async function provider(env: Env, hub: Pick<ThreadHub, "finishCall">, call: number, q: { model: string; system: string; prompt: string; tools?: object[] }): Promise<Answer | "refused" | "lost"> {
  const started = Date.now();
  try {
    const res = await fetch(`${env.ANTHROPIC_BASE_URL || "https://api.anthropic.com"}/v1/messages`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-api-key": env.ANTHROPIC_API_KEY!, "anthropic-version": "2023-06-01" },
      // Built here field by field, so an agent can't ask for tools, another model or more output.
      body: JSON.stringify({
        model: q.model,
        max_tokens: MAX_OUTPUT_TOKENS,
        output_config: { effort: "low" },
        system: q.system,
        messages: [{ role: "user", content: q.prompt }],
        ...(q.tools && { tools: q.tools }),
      }),
      signal: AbortSignal.timeout(60_000),
    });
    if (!res.ok) {
      // Goes to the Worker's log only. The agent learns no provider details.
      console.error("model provider", res.status, (await res.text()).slice(0, 500));
      await hub.finishCall(call, { charged: false, input: 0, output: 0, latency: Date.now() - started });
      return "refused";
    }
    const out = (await res.json()) as Answer;
    await hub.finishCall(call, { charged: true, input: out.usage.input_tokens, output: out.usage.output_tokens, latency: Date.now() - started });
    return out;
  } catch {
    // The provider may have done the work, so the reserved amount stays counted as spent.
    return "lost";
  }
}
