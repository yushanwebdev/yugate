// ADR-0005: streaming byte caps, the object-wide buffer budget and timeouts by request class.
import { describe, expect, it } from "vitest";
import { createBudget, LIMITS } from "../../src/egress/limits";
import { codeOf, fakeNet } from "./stubs";

const ORIGIN = "https://big.example";
const KB = 1024;
const MB = 1024 * KB;

/** A chunked body (no Content-Length) of `total` bytes, counting what is pulled from it. */
function chunked(total: number, chunk = 64 * KB) {
  const state = { pulled: 0, cancelled: false };
  const body = new ReadableStream<Uint8Array>(
    {
      pull(controller) {
        if (state.pulled >= total) return controller.close();
        state.pulled += chunk;
        controller.enqueue(new Uint8Array(chunk));
      },
      cancel() {
        state.cancelled = true;
      },
    },
    { highWaterMark: 0 },
  );
  return { state, response: new Response(body) };
}

async function drain(response: Response): Promise<number> {
  let size = 0;
  for await (const part of response.body as ReadableStream<Uint8Array>) size += part.byteLength;
  return size;
}

describe("byte caps", () => {
  it("[egress-limits-table] has the caps and timeouts of ADR-0005", () => {
    expect(LIMITS).toEqual({
      metadata: { maxBytes: 64 * KB, totalMs: 10_000 },
      token: { maxBytes: 64 * KB, totalMs: 10_000 },
      tools_list: { maxBytes: 2 * MB, totalMs: 10_000 },
      tool_call: { maxBytes: 4 * MB, totalMs: 300_000, firstByteMs: 10_000, idleMs: 60_000 },
    });
    expect(createBudget().max).toBe(24 * MB);
  });

  it.each([
    ["metadata", 64 * KB],
    ["token", 64 * KB],
    ["tools_list", 2 * MB],
    ["tool_call", 4 * MB],
  ] as const)("[egress-cap] aborts a chunked 200 MB %s response at its cap", async (kind, cap) => {
    const big = chunked(200 * MB);
    const net = fakeNet({}, { [ORIGIN]: () => big.response });
    const response =
      kind === "metadata"
        ? await net.guard().fetch(ORIGIN)
        : await net.guard().credentialed({ origin: ORIGIN }, kind)(ORIGIN, { method: "POST" });
    expect(await codeOf(drain(response))).toBe("too_large");
    expect(big.state.pulled).toBeLessThanOrEqual(cap + 64 * KB);
    expect(big.state.cancelled).toBe(true);
  });

  it("[egress-cap] passes a body of exactly the cap and refuses a declared larger one unread", async () => {
    const exact = chunked(64 * KB, 16 * KB);
    const net = fakeNet({}, { [ORIGIN]: () => exact.response });
    expect(await drain(await net.guard().fetch(ORIGIN))).toBe(64 * KB);

    const declared = new Response("x", { headers: { "Content-Length": String(200 * MB) } });
    const second = fakeNet({}, { [ORIGIN]: () => declared });
    expect(await codeOf(second.guard().fetch(ORIGIN))).toBe("too_large");
  });

  it("[egress-budget] bounds the bytes buffered across all responses, and releases them", async () => {
    const budget = createBudget(3 * MB);
    const net = fakeNet({}, { [ORIGIN]: () => chunked(2 * MB).response });
    const guard = net.guard({ budget });
    const send = () => guard.credentialed({ origin: ORIGIN }, "tool_call")(ORIGIN, { method: "POST" });

    const held = ((await send()).body as ReadableStream<Uint8Array>).getReader();
    for (let read = 0; read < 2 * MB; ) read += (await held.read()).value?.byteLength ?? 0;
    expect(budget.used).toBe(2 * MB);
    expect(await codeOf(drain(await send()))).toBe("buffer_full");
    expect(budget.used).toBe(2 * MB);

    expect((await held.read()).done).toBe(true);
    expect(budget.used).toBe(0);
    expect(await drain(await send())).toBe(2 * MB);

    const cancelled = (await send()).body as ReadableStream<Uint8Array>;
    const reader = cancelled.getReader();
    await reader.read();
    await reader.cancel();
    expect(budget.used).toBe(0);
  });
});

const never = () => new Promise<never>(() => {});
const after = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
/** Sends `parts` chunks `gapMs` apart, then closes, or hangs when `end` is false. */
function paced(parts: number, gapMs: number, end = true): Response {
  let sent = 0;
  return new Response(
    new ReadableStream<Uint8Array>({
      async pull(controller) {
        if (sent === parts) return end ? controller.close() : never();
        await after(gapMs);
        sent++;
        controller.enqueue(new Uint8Array(1));
      },
    }),
  );
}
const short = {
  metadata: { maxBytes: KB, totalMs: 100 },
  token: { maxBytes: KB, totalMs: 100 },
  tools_list: { maxBytes: KB, totalMs: 100 },
  tool_call: { maxBytes: KB, totalMs: 400, firstByteMs: 100, idleMs: 100 },
};

describe("timeouts", () => {
  const tool = (net: ReturnType<typeof fakeNet>) =>
    net.guard({ limits: short }).credentialed({ origin: ORIGIN }, "tool_call")(ORIGIN, { method: "POST" });

  it("[egress-timeout] times out discovery with no response, and with a body that stalls", async () => {
    const silent = fakeNet({}, { [ORIGIN]: never });
    expect(await codeOf(silent.guard({ limits: short }).fetch(ORIGIN))).toBe("timeout");
    const stalled = fakeNet({}, { [ORIGIN]: () => paced(1, 1, false) });
    expect(await codeOf(drain(await stalled.guard({ limits: short }).fetch(ORIGIN)))).toBe("timeout");
  });

  it("[egress-timeout] a tool call has a first-byte, an idle and a total limit", async () => {
    expect(await codeOf(tool(fakeNet({}, { [ORIGIN]: never })))).toBe("timeout");
    const idle = fakeNet({}, { [ORIGIN]: () => paced(1, 1, false) });
    expect(await codeOf(drain(await tool(idle)))).toBe("timeout");
    // Longer than the first-byte and idle limits, but never idle that long.
    const busy = fakeNet({}, { [ORIGIN]: () => paced(5, 40) });
    expect(await drain(await tool(busy))).toBe(5);
    const endless = fakeNet({}, { [ORIGIN]: () => paced(100, 40) });
    expect(await codeOf(drain(await tool(endless)))).toBe("timeout");
  });

  it("[egress-timeout] aborts the transport request, and honours the caller's own signal", async () => {
    let signal: AbortSignal | undefined;
    const handler = (request: Request) => ((signal = request.signal), never());
    await codeOf(tool(fakeNet({}, { [ORIGIN]: handler })));
    expect(signal?.aborted).toBe(true);

    const caller = new AbortController();
    const pending = fakeNet({}, { [ORIGIN]: never }).guard().fetch(ORIGIN, { signal: caller.signal });
    setTimeout(() => caller.abort(), 10);
    expect(await codeOf(pending)).toMatch(/^AbortError/);
  });
});
