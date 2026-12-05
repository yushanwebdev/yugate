// Criterion 9's five forms, applied here to the tool list shown before a connection is saved.
import { describe, expect, it } from "vitest";
import { redact } from "../../src/connections/redact";

const KEY = 'canary-key+/="\\abc';
const base64 = btoa(KEY);

describe("redaction", () => {
  it("[redact-forms] removes a credential raw, base64, base64url, URL-encoded and JSON-escaped", () => {
    const forms = [
      KEY, base64, base64.replace(/=+$/, ""), base64.replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, ""),
      encodeURIComponent(KEY), JSON.stringify(KEY).slice(1, -1),
    ];
    const tools = [{ name: `t_${KEY}`, description: forms.join(" ") }, { [KEY]: [`x${KEY}y`, 3, null] }];
    const out = JSON.stringify(redact(tools, [KEY]));
    for (const form of forms) expect(out).not.toContain(JSON.stringify(form).slice(1, -1));
    expect(out).toContain("[redacted]");
    expect(redact({ name: "plain", n: 1 }, [KEY])).toEqual({ name: "plain", n: 1 });
  });
});
