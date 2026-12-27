// What a conversation needs from a chat app. Slack and Telegram each have one, so everything else is the same for both.

/** seen: an answer is on its way. closed: nobody wrote for a while. over: the problem is gone. stranger: not on the list. */
export type Mark = "seen" | "closed" | "over" | "stranger";

export type Line = {
  name: "slack" | "telegram";
  /** Text from a machine or a person, made safe for this app. */
  escape(text: string): string;
  code(text: string): string;
  block(text: string): string;
  /** Without a root, it starts a conversation. `to` is the message that this answers. */
  post(text: string, root?: string, to?: string): Promise<{ error: string | null; id: string }>;
  react(id: string, mark: Mark, remove?: boolean): Promise<unknown>;
};

/** `root` is the message that it answers. `direct` means a chat with only the bot. `fresh` asks for a new conversation. */
export type Heard = { id: string; user: string; text: string; root?: string; toMe: boolean; direct: boolean; fresh: boolean };

const MAX_TEXT = 3500; // both apps cut longer messages, or refuse them
export const cut = (text: string, max = MAX_TEXT) => (text.length > max ? `${text.slice(0, max)}\n[shortened. The rest is on the page.]` : text);
