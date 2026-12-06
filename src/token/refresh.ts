/** The refresh rule of ADR-0006, as a decision over what is stored. No I/O. */
import { RETRY_WINDOW_MS } from "../grants/lifetime";

export interface Stored {
  /** SHA-256 hex of the grant's current refresh token, and of the one the library keeps as previous. */
  current: string | undefined;
  previous: string | undefined;
}

export interface Rotation {
  rotatedAt: number | null;
  predecessorUsed: boolean;
}

export type Verdict =
  /** The current token: rotate normally. */
  | "current"
  /** The token just replaced, used for the first time within the window: the lost-response retry. */
  | "retry"
  /** The replaced token a second time or late, or an older one: revoke the grant. */
  | "reuse"
  /** Not a token this grant ever issued, as far as is remembered: refuse, nothing more. */
  | "unknown";

export function judge(hash: string, stored: Stored, rotation: Rotation, retired: ReadonlySet<string>, now: number): Verdict {
  if (hash === stored.current) return "current";
  if (stored.previous !== undefined && hash === stored.previous) {
    const inWindow = rotation.rotatedAt !== null && now - rotation.rotatedAt <= RETRY_WINDOW_MS;
    return !rotation.predecessorUsed && inWindow ? "retry" : "reuse";
  }
  return retired.has(hash) ? "reuse" : "unknown";
}
