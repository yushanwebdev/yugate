/** The rules every hop's URL and every DNS name must pass (ADR-0005). */
import { EgressError } from "./error";

const SPECIAL_SUFFIXES = [".localhost", ".local", ".internal", ".arpa"];

/** Lower case with one trailing dot removed. */
export const normaliseName = (name: string): string => name.toLowerCase().replace(/\.$/, "");

export function checkName(name: string, ownHost: string): void {
  if (name.split(".").includes("")) throw new EgressError("bad_name");
  if (name === "localhost" || SPECIAL_SUFFIXES.some((s) => name.endsWith(s))) throw new EgressError("special_name");
  if (name === normaliseName(ownHost)) throw new EgressError("own_host");
  if (!name.includes(".")) throw new EgressError("single_label");
}

/** The URL to send to, with the host as checked. The URL parser has applied IDNA already. */
export function checkUrl(url: URL, ownHost: string): URL {
  if (url.protocol !== "https:") throw new EgressError("scheme");
  if (url.username || url.password) throw new EgressError("userinfo");
  if (url.port) throw new EgressError("port");
  const name = normaliseName(url.hostname);
  // The parser writes every IPv4 spelling as dotted decimal and IPv6 in brackets.
  if (name.startsWith("[") || /^\d+\.\d+\.\d+\.\d+$/.test(name)) throw new EgressError("ip_literal");
  checkName(name, ownHost);
  const checked = new URL(url);
  checked.hostname = name;
  return checked;
}
