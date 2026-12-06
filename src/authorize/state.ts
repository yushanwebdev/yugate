/** What the object keeps in memory for authorization: nothing here is ever written to storage. */
import { KeyedLock, Slots } from "./concurrency";
import { RegistrationLimiter } from "./register";

export class AuthorizeState {
  /** One completion per consent handle at a time. */
  readonly consentLock = new KeyedLock();
  /** Client ID Metadata Document resolutions in flight. */
  readonly cimd = new Slots(4);
  /** The lookups of approvals the owner has begun: only a signed-in owner with a passkey gets here. */
  readonly approvals = new Slots(4);
  readonly registrations = new RegistrationLimiter();
}
