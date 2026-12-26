import { CostExplorerClient, GetCostAndUsageCommand, GetCostForecastCommand } from "@aws-sdk/client-cost-explorer";
import { DAY, Findings, list, money } from "./tools.mjs";

const day = (ms) => new Date(ms).toISOString().slice(0, 10);
// Credits would hide a jump, and tax arrives on one day of the month.
const Filter = { Not: { Dimensions: { Key: "RECORD_TYPE", Values: ["Credit", "Refund", "Tax"] } } };
const Metrics = ["UnblendedCost"];

/** Compares each of the last two days with the week before them. Yesterday's bill is often not complete yet. */
export function findJump(days, { jump_pct, jump_usd }) {
  if (days.length < 9) return null;
  const week = days.slice(-9, -2);
  const usual = (get) => week.reduce((n, d) => n + get(d), 0) / week.length;
  const before = usual((d) => d.usd);
  const worst = days.slice(-2).filter((d) => d.usd > before * (1 + jump_pct / 100) && d.usd - before >= jump_usd).sort((a, b) => b.usd - a.usd)[0];
  if (!worst) return null;
  const grew = Object.entries(worst.services).map(([name, usd]) => ({ name, more: usd - usual((d) => d.services[name] ?? 0) }))
    .filter((s) => s.more > 0.01).sort((a, b) => b.more - a.more);
  return { day: worst.day, usd: worst.usd, before, grew };
}

/** Two requests a day, at $0.01 each. */
export default async function costs({ options, now = Date.now() }) {
  const found = new Findings("aws-costs");
  const client = new CostExplorerClient({ region: "us-east-1" }); // it exists only there
  const today = day(now), month = today.slice(0, 7), first = `${month}-01`;
  let cost = null;
  await found.part("costs", ["jump", "budget"], async () => {
    const start = [first, day(now - 15 * DAY)].sort()[0];
    const days = [];
    let NextPageToken;
    do {
      const page = await client.send(new GetCostAndUsageCommand({ TimePeriod: { Start: start, End: today }, Granularity: "DAILY", Metrics, Filter, GroupBy: [{ Type: "DIMENSION", Key: "SERVICE" }], NextPageToken }));
      for (const r of page.ResultsByTime ?? []) {
        let d = days.find((x) => x.day === r.TimePeriod.Start);
        if (!d) days.push((d = { day: r.TimePeriod.Start, usd: 0, services: {} }));
        for (const g of r.Groups ?? []) {
          const usd = Number(g.Metrics.UnblendedCost.Amount) || 0;
          d.usd += usd;
          d.services[g.Keys[0]] = (d.services[g.Keys[0]] ?? 0) + usd;
        }
      }
      NextPageToken = page.NextPageToken;
    } while (NextPageToken);
    days.sort((a, b) => a.day.localeCompare(b.day));

    const now_ = days.filter((d) => d.day.startsWith(month)), spent = now_.reduce((n, d) => n + d.usd, 0), services = {};
    for (const d of now_) for (const [name, usd] of Object.entries(d.services)) services[name] = (services[name] ?? 0) + usd;
    cost = { month: spent, forecast: null, days: days.map(({ day, usd }) => ({ day, usd })), top: Object.entries(services).map(([name, usd]) => ({ name, usd })).filter((s) => s.usd >= 0.01).sort((a, b) => b.usd - a.usd).slice(0, 8) };

    const jump = findJump(days, options);
    if (jump) found.add(`jump:${jump.day}`, `Spending jumped to ${money(jump.usd)} on ${jump.day}`, `The usual is ${money(jump.before)} a day. Grew most: ${list(jump.grew.map((s) => `${s.name} +${money(s.more)}`), 3) || "unknown"}.`);
  });
  if (!cost) return { found, cost };

  const nextMonth = new Date(now);
  nextMonth.setUTCMonth(nextMonth.getUTCMonth() + 1, 1);
  try {
    const { Total } = await client.send(new GetCostForecastCommand({ TimePeriod: { Start: today, End: day(nextMonth) }, Granularity: "MONTHLY", Metric: "UNBLENDED_COST", Filter }));
    cost.forecast = cost.month + Number(Total.Amount);
  } catch (e) {
    console.log("no forecast:", e.name); // a young account has too little history for one
  }
  const budget = options.budget_usd;
  if (budget && cost.month > budget) found.add("budget", "This month's budget is used up", `${money(cost.month)} spent, and the budget is ${money(budget)}.`);
  else if (budget && cost.forecast > budget) found.add("budget", "This month will probably go over budget", `AWS expects ${money(cost.forecast)}. The budget is ${money(budget)}, and ${money(cost.month)} is spent so far.`);
  return { found, cost };
}
