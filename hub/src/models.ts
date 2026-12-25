/** Models an agent may be given, with USD prices per million tokens. Checked 2026-12-25 at
 *  https://platform.claude.com/docs/en/about-claude/pricing. Spend is worked out from these. */
export const MODELS: Record<string, { input: number; output: number }> = {
  "claude-haiku-5-5": { input: 0.1, output: 0.5 }, // prompts under 100k tokens; the gateway allows far less
  "claude-sonnet-5-6": { input: 2, output: 10 },
  "claude-opus-5-6": { input: 4, output: 20 },
};

export const MAX_PROMPT_BYTES = 32_768;
export const MAX_OUTPUT_TOKENS = 2048;

export function cost(model: string, input: number, output: number): number {
  const price = MODELS[model]!;
  return (input * price.input + output * price.output) / 1e6;
}
