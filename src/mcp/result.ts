/**
 * What a harness gets of an upstream tool result (criterion 9, plan Out of scope): text, image and
 * audio content, `structuredContent` and `isError`. Resource links and embedded resources become a
 * text note naming them; `_meta` and anything else is dropped. Every credential of the connection is
 * redacted from the whole result, keys included.
 */
import { redact } from "../connections/redact";

type Json = Record<string, unknown>;
const isRecord = (value: unknown): value is Json => typeof value === "object" && value !== null && !Array.isArray(value);
const note = (text: string) => ({ type: "text", text });

function block(item: unknown): Json | null {
  if (!isRecord(item)) return null;
  switch (item.type) {
    case "text":
      return typeof item.text === "string" ? note(item.text) : null;
    case "image":
    case "audio":
      return typeof item.data === "string" && typeof item.mimeType === "string"
        ? { type: item.type, data: item.data, mimeType: item.mimeType }
        : null;
    case "resource": {
      const uri = isRecord(item.resource) && typeof item.resource.uri === "string" ? item.resource.uri : "unknown";
      return note(`[embedded resource not forwarded: ${uri}]`);
    }
    case "resource_link":
      return note(`[resource link not forwarded: ${typeof item.uri === "string" ? item.uri : "unknown"}]`);
    default:
      return null;
  }
}

export function forwardResult(result: unknown, secrets: string[]): Json {
  const source = isRecord(result) ? result : {};
  const content = (Array.isArray(source.content) ? source.content : []).map(block).filter((b): b is Json => b !== null);
  const out: Json = { content };
  if (source.structuredContent !== undefined) out.structuredContent = source.structuredContent;
  if (source.isError === true) out.isError = true;
  return redact(out, secrets);
}

/** A result that tells the model what went wrong, in words that carry no upstream text. */
export const errorResult = (message: string): Json => ({ content: [note(message)], isError: true });
