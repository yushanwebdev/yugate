/** What the object keeps in memory for the token endpoint and revocation; never written to storage. */
import { KeyedLock } from "../authorize/concurrency";

export class TokenState {
  /** One token request or revocation per grant at a time (ADR-0010). */
  readonly grants = new KeyedLock();
}
