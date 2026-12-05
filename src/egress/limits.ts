/** Byte caps and timeouts by class of request (ADR-0005). */
const KB = 1024;
const MB = 1024 * KB;

export interface Limit {
  maxBytes: number;
  /** Headers and body together, redirects included. */
  totalMs: number;
  /** Until the response headers. */
  firstByteMs?: number;
  /** Between body chunks. */
  idleMs?: number;
}

/** `metadata` is every anonymous request; the others are credentialed. */
export const LIMITS = {
  metadata: { maxBytes: 64 * KB, totalMs: 10_000 },
  token: { maxBytes: 64 * KB, totalMs: 10_000 },
  tools_list: { maxBytes: 2 * MB, totalMs: 10_000 },
  tool_call: { maxBytes: 4 * MB, totalMs: 300_000, firstByteMs: 10_000, idleMs: 60_000 },
} satisfies Record<string, Limit>;

export type RequestClass = keyof typeof LIMITS;

/** Bytes of upstream responses still being read, across the whole object (ADR-0010). */
export interface Budget {
  readonly max: number;
  used: number;
}

export const createBudget = (max = 24 * MB): Budget => ({ max, used: 0 });
