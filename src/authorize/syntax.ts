/**
 * The checks of an authorization request that need no client lookup, so no outbound request. Made
 * before sign-in, and again before the library parses it.
 */
const LOOPBACK = /^(localhost|127(\.\d{1,3}){3}|\[::1\])$/;

function isRedirectShape(value: string): boolean {
  if (!URL.canParse(value) || value.includes("#")) return false;
  const url = new URL(value);
  if (url.username || url.password) return false;
  return url.protocol === "https:" || (url.protocol === "http:" && LOOPBACK.test(url.hostname));
}

export function isWellFormed(params: URLSearchParams): boolean {
  const once = (name: string) => (params.getAll(name).length === 1 ? (params.get(name) as string) : "");
  return (
    once("response_type") === "code" &&
    once("client_id") !== "" &&
    isRedirectShape(once("redirect_uri")) &&
    /^[A-Za-z0-9_-]{43,128}$/.test(once("code_challenge")) &&
    once("code_challenge_method") === "S256"
  );
}
