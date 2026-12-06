/** What a harness sees of an upstream tool definition (criterion 8). */
import { redact } from "../connections/redact";

export interface ExposedTool {
  name: string;
  title?: string;
  description: string;
  inputSchema: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  annotations?: Record<string, unknown>;
}

const MAX_DESCRIPTION_BYTES = 4096;
const MAX_TITLE = 256;

/** Format characters (zero-width, bidirectional controls, tags, BOM) and the line and paragraph separators. */
const INVISIBLE = /[\p{Cf}\p{Zl}\p{Zp}]/gu;
const strip = (text: string) => text.replace(INVISIBLE, "");

/** The longest prefix of `text` that fits in `bytes` of UTF-8, never inside a character. */
function cut(text: string, bytes: number): string {
  const encoder = new TextEncoder();
  let used = 0;
  let out = "";
  for (const character of text) {
    used += encoder.encode(character).length;
    if (used > bytes) break;
    out += character;
  }
  return out;
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/**
 * The definition as the harness gets it: only the six forwarded fields, the connection's label in
 * front of the description, invisible characters gone, the description cut at 4 KB, and the
 * connection's credentials (`secrets`) redacted from every string and key. Null when `upstream` is
 * not a definition at all.
 */
export function exposeDefinition(label: string, name: string, upstream: unknown, secrets: string[]): ExposedTool | null {
  if (!isRecord(upstream)) return null;
  const prefix = `[${label}] `;
  const description = typeof upstream.description === "string" ? strip(upstream.description) : "";
  const exposed: ExposedTool = {
    name,
    description: prefix + cut(description, MAX_DESCRIPTION_BYTES - new TextEncoder().encode(prefix).length),
    inputSchema: isRecord(upstream.inputSchema) ? upstream.inputSchema : { type: "object" },
  };
  if (typeof upstream.title === "string") exposed.title = cut(strip(upstream.title), MAX_TITLE);
  if (isRecord(upstream.outputSchema)) exposed.outputSchema = upstream.outputSchema;
  if (isRecord(upstream.annotations)) exposed.annotations = upstream.annotations;
  return redact(exposed, secrets);
}
