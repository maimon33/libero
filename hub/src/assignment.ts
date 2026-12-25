import { MODELS } from "./models";

/** What an agent is in charge of, and what it may spend. Set on the page, pulled by the agent. */
export type Assignment = {
  job: "none" | "system" | "logs" | "docker" | "kubernetes";
  options: Record<string, number | string[]>;
  model: string | null;
  daily_budget_usd: number;
};

export const EMPTY: Assignment = { job: "none", options: {}, model: null, daily_budget_usd: 0 };

/** Returns a clean assignment, or a message saying what is wrong. */
export function parseAssignment(body: Record<string, unknown>): Assignment | string {
  const options = (body.options && typeof body.options === "object" ? body.options : {}) as Record<string, unknown>;
  const model = body.model === null || body.model === "" ? null : body.model;
  if (model !== null && !(typeof model === "string" && Object.hasOwn(MODELS, model))) return "Unknown model.";
  const budget = body.daily_budget_usd;
  if (typeof budget !== "number" || !(budget >= 0 && budget <= 1000)) return "Daily credit must be from 0 to 1000 USD.";
  const base = { model, daily_budget_usd: budget };

  switch (body.job) {
    case "none":
      return { job: "none", options: {}, ...base };
    case "system": {
      const n = (key: string, fallback: number, max: number) => {
        const v = options[key] ?? fallback;
        return typeof v === "number" && v > 0 && v <= max ? v : null;
      };
      const disk_pct = n("disk_pct", 90, 100), mem_pct = n("mem_pct", 90, 100), load_per_cpu = n("load_per_cpu", 2, 100);
      if (disk_pct === null || mem_pct === null || load_per_cpu === null) return "Limits must be numbers above 0 (100 at most).";
      return { job: "system", options: { disk_pct, mem_pct, load_per_cpu }, ...base };
    }
    case "logs": {
      const files = list(options.files, 10, /^\/[^\0\n]{1,300}$/);
      const units = list(options.units, 10, /^[A-Za-z0-9@_][A-Za-z0-9@._:-]{0,100}$/);
      const patterns = list(options.patterns, 10, /^[^\0\n]{1,200}$/);
      if (!files) return "Log files must be full paths, 10 at most.";
      if (!units) return "Service names are not valid, or there are more than 10.";
      if (!patterns) return "Use 10 patterns at most, up to 200 characters each.";
      if (!files.length && !units.length) return "Give at least one log file or service to watch.";
      return { job: "logs", options: { files, units, patterns }, ...base };
    }
    case "docker": {
      const containers = list(options.containers, 50, /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/);
      if (!containers) return "Container names are not valid, or there are more than 50.";
      return { job: "docker", options: { containers }, ...base };
    }
    case "kubernetes": {
      const namespaces = list(options.namespaces, 20, /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/);
      if (!namespaces) return "Namespaces are not valid, or there are more than 20.";
      return { job: "kubernetes", options: { namespaces }, ...base };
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
