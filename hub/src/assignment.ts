import { MODELS } from "./models";

export type Job = { job: "system" | "logs" | "docker" | "kubernetes" | "websites"; options: Record<string, number | string[]> };

/** What an agent is in charge of, and what it may spend. Set on the page, pulled by the agent. */
export type Assignment = { jobs: Job[]; model: string | null; daily_budget_usd: number };

export const EMPTY: Assignment = { jobs: [], model: null, daily_budget_usd: 0 };

/** Reads a stored assignment. The first version held a single job. */
export function readAssignment(text: string | null): Assignment {
  if (!text) return EMPTY;
  const { job, options, ...rest } = JSON.parse(text) as Assignment & { job?: Job["job"] | "none"; options?: Job["options"] };
  return { ...rest, jobs: rest.jobs ?? (job && job !== "none" ? [{ job, options: options ?? {} }] : []) };
}

/** Which job an issue belongs to. The agent has the same list. */
export function jobOf(key: string): string {
  const prefix = key.split(":")[0]!;
  return { log: "logs", logfile: "logs", unit: "logs", k8s: "kubernetes", site: "websites" }[prefix] ?? prefix;
}

/** Returns a clean assignment, or a message saying what is wrong. */
export function parseAssignment(body: Record<string, unknown>): Assignment | string {
  const model = body.model === null || body.model === "" ? null : body.model;
  if (model !== null && !(typeof model === "string" && Object.hasOwn(MODELS, model))) return "Unknown model.";
  const budget = body.daily_budget_usd;
  if (typeof budget !== "number" || !(budget >= 0 && budget <= 1000)) return "Daily credit must be from 0 to 1000 USD.";
  if (!Array.isArray(body.jobs) || body.jobs.length > 5) return "Unknown job.";
  const jobs: Job[] = [];
  for (const item of body.jobs) {
    const job = parseJob(item?.job, item?.options && typeof item.options === "object" ? item.options : {});
    if (typeof job === "string") return job;
    if (jobs.some((j) => j.job === job.job)) return "Each job can be given once.";
    jobs.push(job);
  }
  return { jobs, model, daily_budget_usd: budget };
}

function parseJob(name: unknown, options: Record<string, unknown>): Job | string {
  switch (name) {
    case "system": {
      const n = (key: string, fallback: number, max: number) => {
        const v = options[key] ?? fallback;
        return typeof v === "number" && v > 0 && v <= max ? v : null;
      };
      const disk_pct = n("disk_pct", 90, 100), mem_pct = n("mem_pct", 90, 100), load_per_cpu = n("load_per_cpu", 2, 100);
      if (disk_pct === null || mem_pct === null || load_per_cpu === null) return "Limits must be numbers above 0 (100 at most).";
      return { job: "system", options: { disk_pct, mem_pct, load_per_cpu } };
    }
    case "logs": {
      const files = list(options.files, 10, /^\/[^\0\n]{1,300}$/);
      const units = list(options.units, 10, /^[A-Za-z0-9@_][A-Za-z0-9@._:-]{0,100}$/);
      const patterns = list(options.patterns, 10, /^[^\0\n]{1,200}$/);
      if (!files) return "Log files must be full paths, 10 at most.";
      if (!units) return "Service names are not valid, or there are more than 10.";
      if (!patterns) return "Use 10 patterns at most, up to 200 characters each.";
      if (!files.length && !units.length) return "Give at least one log file or service to watch.";
      return { job: "logs", options: { files, units, patterns } };
    }
    case "docker": {
      const containers = list(options.containers, 50, /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/);
      if (!containers) return "Container names are not valid, or there are more than 50.";
      return { job: "docker", options: { containers } };
    }
    case "kubernetes": {
      const namespaces = list(options.namespaces, 20, /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/);
      if (!namespaces) return "Namespaces are not valid, or there are more than 20.";
      return { job: "kubernetes", options: { namespaces } };
    }
    case "websites": {
      const urls = list(options.urls, 20, /^https?:\/\/[^\s/?#@\\]+([/?#][^\s]*)?$/);
      const cert_days = options.cert_days ?? 14;
      if (!urls?.length || urls.some((u) => u.length > 300 || !URL.canParse(u))) return "Give 1 to 20 website addresses that start with https:// or http://, without a password.";
      if (typeof cert_days !== "number" || !(cert_days >= 1 && cert_days <= 365)) return "Certificate days must be from 1 to 365.";
      return { job: "websites", options: { urls, cert_days } };
    }
    default:
      return "Unknown job.";
  }
}

function list(value: unknown, max: number, shape: RegExp): string[] | null {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > max) return null;
  return value.every((v) => typeof v === "string" && shape.test(v)) ? (value as string[]) : null;
}
