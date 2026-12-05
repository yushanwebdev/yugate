/** The command line's sign-in request, checked strictly (ADR-0002). */
export interface LoginParams {
  port: number;
  codeChallenge: string;
  state: string;
}

export function parseLoginParams(get: (name: string) => unknown): LoginParams | null {
  const [port, codeChallenge, method, state] = ["port", "code_challenge", "code_challenge_method", "state"].map(get);
  // Digits only, as written: `01024`, `+1024` and `1024 ` are not ports here.
  if (typeof port !== "string" || !/^[1-9][0-9]{3,4}$/.test(port)) return null;
  if (Number(port) < 1024 || Number(port) > 65535) return null;
  if (method !== "S256") return null;
  if (typeof codeChallenge !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(codeChallenge)) return null;
  if (typeof state !== "string" || !/^[A-Za-z0-9_-]{16,128}$/.test(state)) return null;
  return { port: Number(port), codeChallenge, state };
}

/** Where the code goes: the command line's own listener on this computer, and nowhere else. */
export function callbackUrl(port: number): URL {
  const url = new URL("http://127.0.0.1/callback");
  url.port = String(port);
  if (url.protocol !== "http:" || url.hostname !== "127.0.0.1" || url.port !== String(port)) {
    throw new Error("callback is not on loopback");
  }
  return url;
}
