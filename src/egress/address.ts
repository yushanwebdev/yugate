/** Which addresses are public (ADR-0005). */

/** Special-purpose IPv4 blocks of RFC 6890 and the IANA registry, plus multicast. */
const SPECIAL_V4 = [
  "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
  "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
  "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
];
/** Carved out of global unicast: protocol assignments (with Teredo), documentation, 6to4. */
const SPECIAL_V6 = ["2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"];

function parseV4(address: string): bigint | null {
  const parts = address.split(".");
  if (parts.length !== 4 || !parts.every((p) => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255)) return null;
  return parts.reduce((sum, p) => (sum << 8n) | BigInt(p), 0n);
}

function parseV6(address: string): bigint | null {
  let text = address.toLowerCase();
  const tail = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(text);
  if (tail) {
    const v4 = parseV4(tail[2]!);
    if (v4 === null) return null;
    text = `${tail[1]}${(v4 >> 16n).toString(16)}:${(v4 & 0xffffn).toString(16)}`;
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const [head = [], rest = []] = halves.map((half) => (half ? half.split(":") : []));
  const gap = 8 - head.length - rest.length;
  if (halves.length === 2 ? gap < 1 : gap !== 0) return null;
  const groups = [...head, ...Array<string>(halves.length === 2 ? gap : 0).fill("0"), ...rest];
  if (!groups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;
  return groups.reduce((sum, g) => (sum << 16n) | BigInt(`0x${g}`), 0n);
}

function within(value: bigint, cidr: string, width: 32 | 128): boolean {
  const [base, bits] = cidr.split("/") as [string, string];
  const shift = BigInt(width - Number(bits));
  return value >> shift === (width === 32 ? parseV4(base)! : parseV6(base)!) >> shift;
}

/**
 * True for a public address, false for any other, null for text that is not an address.
 * IPv6 is public only inside `2000::/3`, so every form that embeds an IPv4 address (mapped,
 * NAT64, 6to4, Teredo) is refused whatever it embeds.
 */
export function isPublicAddress(address: string): boolean | null {
  if (address.includes(":")) {
    const value = parseV6(address);
    if (value === null) return null;
    return within(value, "2000::/3", 128) && !SPECIAL_V6.some((c) => within(value, c, 128));
  }
  const value = parseV4(address);
  if (value === null) return null;
  return !SPECIAL_V4.some((c) => within(value, c, 32));
}
