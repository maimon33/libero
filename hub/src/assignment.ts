import { MODELS } from "./models";

export type Job = { job: "system" | "logs" | "docker" | "kubernetes" | "websites" | "aws-security" | "aws-costs" | "aws-resources" | "aws-live" | "aws-ask"; options: Record<string, number | string[]> };

/** What an agent is in charge of, and what it may spend. Set on the page, pulled by the agent. */
export type Assignment = { jobs: Job[]; model: string | null; daily_budget_usd: number };

export const EMPTY: Assignment = { jobs: [], model: null, daily_budget_usd: 0 };

/** Reads a stored assignment. The first version held a single job. */
export function readAssignment(text: string | null): Assignment {
  if (!text) return EMPTY;
  const { job, options, ...rest } = JSON.parse(text) as Assignment & { job?: Job["job"] | "none"; options?: Job["options"] };
  return { ...rest, jobs: rest.jobs ?? (job && job !== "none" ? [{ job, options: options ?? {} }] : []) };
}

/** Which job an issue belongs to. The agent has the same list. AWS keys start with the name of the job. */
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
  if (!Array.isArray(body.jobs) || body.jobs.length > 9) return "Unknown job.";
  const jobs: Job[] = [];
  for (const item of body.jobs) {
    const job = parseJob(item?.job, item?.options && typeof item.options === "object" ? item.options : {});
    if (typeof job === "string") return job;
    if (jobs.some((j) => j.job === job.job)) return "Each job can be given once.";
    jobs.push(job);
  }
  return { jobs, model, daily_budget_usd: budget };
}

/** What a new Linux agent starts with once it is approved. Null for nothing. */
export function parseStart(value: unknown): Assignment | string | null {
  if (value === undefined || value === null) return null;
  if (!Array.isArray(value) || value.some((j) => !["system", "logs", "docker", "websites"].includes(j?.job))) return "Unknown job.";
  return value.length ? parseAssignment({ jobs: value, model: null, daily_budget_usd: 0 }) : null;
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
    case "aws-security": {
      const key_days = number(options.key_days, 180, 1, 3650);
      return key_days === null ? "Days must be from 1 to 3650." : { job: name, options: { key_days } };
    }
    case "aws-costs": {
      const jump_pct = number(options.jump_pct, 50, 5, 1000), jump_usd = number(options.jump_usd, 5, 0, 1e6), budget_usd = number(options.budget_usd, 0, 0, 1e7);
      if (jump_pct === null || jump_usd === null || budget_usd === null) return "A jump is from 5 to 1000%, and amounts can't be below 0.";
      return { job: name, options: { jump_pct, jump_usd, budget_usd } };
    }
    case "aws-resources": {
      const cert_days = number(options.cert_days, 21, 1, 365);
      return cert_days === null ? "Certificate days must be from 1 to 365." : { job: name, options: { cert_days } };
    }
    case "aws-live": {
      const regions = list(options.regions, 40, /^[a-z]{2}(-[a-z]+)+-\d$/), show_normal = number(options.show_normal, 0, 0, 1);
      if (!regions || show_normal === null) return "Regions look like eu-west-1.";
      return { job: name, options: { regions, show_normal } };
    }
    case "aws-ask": {
      const paid_a_day = number(options.paid_a_day, 50, 0, 500);
      return paid_a_day === null || !Number.isInteger(paid_a_day) ? "Paid lookups a day must be from 0 to 500." : { job: name, options: { paid_a_day } };
    }
    default:
      return "Unknown job.";
  }
}

function number(value: unknown, fallback: number, min: number, max: number): number | null {
  const n = value ?? fallback;
  return typeof n === "number" && n >= min && n <= max ? n : null;
}

function list(value: unknown, max: number, shape: RegExp): string[] | null {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > max) return null;
  return value.every((v) => typeof v === "string" && shape.test(v)) ? (value as string[]) : null;
}
