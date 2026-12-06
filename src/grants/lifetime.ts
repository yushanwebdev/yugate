/** How long a grant lives (criterion 3, ADR-0006). The clock is a parameter, so a test can move it. */
export const DAY_MS = 24 * 60 * 60_000;
/** A grant ends this long after its last use. */
export const IDLE_MS = 30 * DAY_MS;
/** A grant ends this long after approval, however busy it is. */
export const ABSOLUTE_MS = 90 * DAY_MS;
/** The refresh token just replaced is accepted once, this long after it was replaced. */
export const RETRY_WINDOW_MS = 10 * 60_000;

export type Ended = "idle" | "absolute";

export interface Times {
  createdAt: number;
  /** Last code redemption or refresh; null before the first use. */
  lastSeenAt: number | null;
}

/** When the grant ends if nothing else happens. */
export const endsAt = ({ createdAt, lastSeenAt }: Times): number =>
  Math.min(createdAt + ABSOLUTE_MS, (lastSeenAt ?? createdAt) + IDLE_MS);

/** Why the grant has ended at `now`, or null while it has not. The absolute limit wins a tie. */
export function endedBy(grant: Times, now: number): Ended | null {
  if (now >= grant.createdAt + ABSOLUTE_MS) return "absolute";
  return now >= (grant.lastSeenAt ?? grant.createdAt) + IDLE_MS ? "idle" : null;
}

/**
 * `endedBy(...) === null` as SQL over a `grant_meta` row aliased `alias`, with `now` as the SQL expression or
 * placeholder `nowSql`. Anything that must stop at the limits without waiting for the alarm to set
 * `revoked_at` uses this one fragment (the reconnect ticket's insert, lookup and claim), so the two cannot
 * drift; `test/connections/ticket-lifetime.test.ts` checks them against each other at every boundary.
 * The constants are numbers from this file, never input.
 */
export const grantLiveSql = (alias: string, nowSql: string): string =>
  `${alias}.revoked_at IS NULL AND ${nowSql} < ${alias}.created_at + ${ABSOLUTE_MS} AND ${nowSql} < COALESCE(${alias}.last_seen_at, ${alias}.created_at) + ${IDLE_MS}`;
