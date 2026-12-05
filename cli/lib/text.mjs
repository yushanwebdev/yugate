/**
 * Text from the gateway or an upstream server, safe to print: one line, with control, invisible and
 * bidirectional characters removed, cut at `max`.
 */
export function printable(value, max = 2048) {
  const line = String(value)
    .replace(/[\p{Cc}\p{Zl}\p{Zp}]+/gu, " ")
    .replace(/[\p{Cf}\p{Co}\p{Cs}\p{Cn}]/gu, "");
  return line.length > max ? `${line.slice(0, max - 1)}…` : line;
}
