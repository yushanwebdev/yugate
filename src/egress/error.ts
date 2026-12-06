/** An outbound request yugate refused or cut off. `code` is safe to log; no URL or header is kept. */
export class EgressError extends Error {
  override name = "EgressError";
  constructor(readonly code: string) {
    super(code);
  }
}
