/** Runs `work` for each item, a few at a time. */
export async function each(items, limit, work) {
  const queue = [...items];
  await Promise.all(Array.from({ length: Math.min(limit, queue.length) }, async () => {
    while (queue.length) await work(queue.shift());
  }));
}

/** All pages of a list. `key` is the name of the list, `next` the names of the marker in the answer and the request. */
export async function pages(client, Command, input, key, [from, to] = ["NextToken", "NextToken"]) {
  const all = [];
  let marker;
  do {
    const page = await client.send(new Command({ ...input, ...(marker && { [to]: marker }) }));
    all.push(...(page[key] ?? []));
    marker = page[from];
  } while (marker && all.length < 10_000);
  return all;
}

/**
 * Collects what a job finds. If one part fails, the others still count, and the hub is told where nobody could
 * look, so that it doesn't call an issue over for that reason. Keys look like port:eu-west-1:sg-1, and `covers`
 * names the pieces of a key that a part is about, such as a region.
 */
export class Findings {
  issues = [];
  problems = [];
  unsure = [];
  constructor(job) {
    this.job = job;
  }
  add(key, title, detail) {
    this.issues.push({ key: `${this.job}:${key}`, title: title.slice(0, 200), detail: detail.slice(0, 500) });
  }
  async part(name, covers, work) {
    try {
      await work();
    } catch (e) {
      if (e.code === "ENOTFOUND") return; // AWS doesn't offer this service in this region
      this.unsure.push(...covers);
      console.log(`${this.job}, ${name}: ${e.name}: ${e.message}`);
      this.problems.push(`${name} (${e.name})`);
    }
  }
  result(max = 50) {
    const more = this.issues.length - max;
    if (more > 0) {
      this.issues.length = max - 1;
      this.add("more", `${more + 1} more findings are not shown`, "Fix or dismiss some of the others to see them.");
    }
    return { job: this.job, issues: this.issues, unsure: this.unsure };
  }
}

export const list = (names, max = 8) => names.slice(0, max).join(", ") + (names.length > max ? ` and ${names.length - max} more` : "");
export const money = (n) => `$${n.toFixed(2)}`;
export const DAY = 86_400_000;
