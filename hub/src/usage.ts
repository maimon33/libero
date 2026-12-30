// Counts what the hub uses of Cloudflare's free plan. The limits are for the whole account and start over at midnight UTC.
// https://developers.cloudflare.com/durable-objects/platform/pricing/ and https://developers.cloudflare.com/workers/platform/limits/

/** A day's limits on the free plan. The time that the hub is awake has one too, but a single object can't reach it. */
export const FREE = { worker: 100_000, objects: 100_000, read: 5_000_000, written: 100_000, stored: 5e9 };
export const WARN_AT = 0.8;
const MESSAGES_FOR_ONE = 20; // incoming WebSocket messages that Cloudflare counts as one request
const KEEP_DAYS = 90;
const DAY_MS = 86_400_000;
const BUSY_AFTER_MS = 120_000;

/** worker: requests that arrived. calls: from there to the hub object. messages: from connected agents. alarms: the hub's own. */
type Counts = { worker: number; calls: number; messages: number; alarms: number; read: number; written: number };
type DayRow = Counts & { day: number };
const none = (): Counts => ({ worker: 0, calls: 0, messages: 0, alarms: 0, read: 0, written: 0 });
const objects = (c: Counts) => c.calls + c.alarms + Math.ceil(c.messages / MESSAGES_FOR_ONE);

/** The hub's database, with a count of the rows. A cursor knows its numbers once it was read, so each is added when the next one starts. */
export class CountedSql {
  read = 0;
  written = 0;
  private last: { rowsRead: number; rowsWritten: number } | null = null;

  constructor(private raw: SqlStorage) {}

  get databaseSize(): number {
    return this.raw.databaseSize;
  }

  exec<T extends Record<string, SqlStorageValue>>(query: string, ...values: unknown[]): SqlStorageCursor<T> {
    this.settle();
    const cursor = this.raw.exec<T>(query, ...values);
    this.last = cursor;
    return cursor;
  }

  settle(): void {
    if (this.last) {
      this.read += this.last.rowsRead;
      this.written += this.last.rowsWritten;
      this.last = null;
    }
  }
}

export class Meter {
  private counts = none();
  private born = Date.now();
  private savedAt = 0;
  private timer: ReturnType<typeof setTimeout> | null = null;

  constructor(private sql: CountedSql) {
    sql.exec(`CREATE TABLE IF NOT EXISTS cloudflare (day INTEGER PRIMARY KEY, worker INTEGER NOT NULL, calls INTEGER NOT NULL, messages INTEGER NOT NULL,
      alarms INTEGER NOT NULL, read INTEGER NOT NULL, written INTEGER NOT NULL)`);
  }

  add(more: Partial<Counts>): void {
    for (const key of Object.keys(more) as (keyof Counts)[]) this.counts[key] += more[key]!;
  }

  /**
   * After each event. A quiet hub is unloaded after some seconds, and forgets what it didn't write down. A busy one
   * stays, so it can write less often: each time is a row that counts as well.
   */
  done(): void {
    const now = Date.now(), wait = now - this.born > BUSY_AFTER_MS ? 30_000 : 1000;
    if (now - this.savedAt >= wait) this.save();
    else if (wait === 1000) this.timer ??= setTimeout(() => this.save(), wait);
  }

  private save(): void {
    clearTimeout(this.timer);
    this.timer = null;
    this.sql.settle();
    const c = { ...this.counts, read: this.sql.read, written: this.sql.written };
    this.counts = none();
    this.sql.read = this.sql.written = 0;
    this.savedAt = Date.now();
    this.sql.exec(`INSERT INTO cloudflare VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET worker = worker + excluded.worker, calls = calls + excluded.calls,
      messages = messages + excluded.messages, alarms = alarms + excluded.alarms, read = read + excluded.read, written = written + excluded.written`,
      Math.floor(this.savedAt / DAY_MS), c.worker, c.calls, c.messages, c.alarms, c.read, c.written);
  }

  tidy(now: number): void {
    this.sql.exec("DELETE FROM cloudflare WHERE day < ?", Math.floor(now / DAY_MS) - KEEP_DAYS);
  }

  private show(row: DayRow) {
    return { at: row.day * DAY_MS, ...row, objects: objects(row) };
  }

  /** Today so far, against the limits. `near` names what is almost used up. */
  today(now = Date.now()) {
    const day = Math.floor(now / DAY_MS), t = this.show(this.sql.exec<DayRow>("SELECT * FROM cloudflare WHERE day = ?", day).toArray()[0] ?? { day, ...none() });
    return { ...t, near: (["worker", "objects", "read", "written"] as const).filter((k) => t[k] >= WARN_AT * FREE[k]) };
  }

  /** For the page about it. */
  report() {
    const now = Date.now();
    return {
      now, limits: FREE, stored: this.sql.databaseSize, today: this.today(now),
      days: this.sql.exec<DayRow>("SELECT * FROM cloudflare WHERE day > ? ORDER BY day", Math.floor(now / DAY_MS) - 30).toArray().map((r) => this.show(r)),
    };
  }
}

type Metered = { meter: Meter };

/** Marks a method that the Worker calls, so that it is counted. `counts` is what one call adds. */
export function counted(counts: Partial<Counts>) {
  return function <This extends Metered, Args extends unknown[], R>(method: (this: This, ...args: Args) => Promise<R>, _: ClassMethodDecoratorContext) {
    return async function (this: This, ...args: Args): Promise<R> {
      this.meter.add(counts);
      try {
        return await method.apply(this, args);
      } finally {
        this.meter.done();
      }
    };
  };
}
/** The first call that a request makes. */
export const request = counted({ worker: 1, calls: 1 });
/** A further call for the same request. */
export const again = counted({ calls: 1 });
