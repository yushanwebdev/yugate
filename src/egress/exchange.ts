/** One outbound exchange: its timers, and a response body held to a byte cap and the budget. */
import { EgressError } from "./error";
import type { Budget, Limit } from "./limits";

export function startExchange(limit: Limit, caller: AbortSignal | undefined) {
  const controller = new AbortController();
  const { signal } = controller;
  const expire = (ms: number) => setTimeout(() => controller.abort(new EgressError("timeout")), ms);
  const total = expire(limit.totalMs);
  const firstByte = limit.firstByteMs === undefined ? undefined : expire(limit.firstByteMs);
  const callerAborted = () => controller.abort(caller?.reason);
  if (caller?.aborted) callerAborted();
  else caller?.addEventListener("abort", callerAborted, { once: true });

  function end(): void {
    clearTimeout(total);
    clearTimeout(firstByte);
    caller?.removeEventListener("abort", callerAborted);
  }

  /** `work`, or the abort reason: also for work that ignores the signal. */
  function bounded<T>(work: Promise<T>): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      const aborted = () => reject(signal.reason as Error);
      if (signal.aborted) {
        work.catch(() => {});
        return aborted();
      }
      signal.addEventListener("abort", aborted, { once: true });
      work.then(resolve, reject).finally(() => signal.removeEventListener("abort", aborted));
    });
  }

  /** The response with its body counted as it streams; nothing is read ahead of the consumer. */
  function capped(response: Response, budget: Budget): Response {
    clearTimeout(firstByte);
    if (Number(response.headers.get("Content-Length") ?? 0) > limit.maxBytes) {
      void response.body?.cancel().catch(() => {});
      throw new EgressError("too_large");
    }
    if (!response.body) {
      end();
      return response;
    }
    const reader = (response.body as ReadableStream<Uint8Array>).getReader();
    let size = 0;
    let held = 0;
    let open = true;
    let fail: (reason: unknown) => void;
    const onAbort = () => fail(signal.reason);
    function close(): void {
      open = false;
      budget.used -= held;
      held = 0;
      signal.removeEventListener("abort", onAbort);
      end();
    }
    const body = new ReadableStream<Uint8Array>(
      {
        start(stream) {
          fail = (reason) => {
            if (!open) return;
            close();
            controller.abort(reason);
            void reader.cancel().catch(() => {});
            stream.error(reason);
          };
          if (signal.aborted) onAbort();
          else signal.addEventListener("abort", onAbort, { once: true });
        },
        async pull(stream) {
          const idle = limit.idleMs === undefined ? undefined : expire(limit.idleMs);
          try {
            const next = await bounded(reader.read());
            if (!open) return;
            if (next.done) {
              close();
              return stream.close();
            }
            const length = next.value.byteLength;
            size += length;
            if (size > limit.maxBytes) throw new EgressError("too_large");
            if (budget.used + length > budget.max) throw new EgressError("buffer_full");
            budget.used += length;
            held += length;
            stream.enqueue(next.value);
          } catch (error) {
            fail(error);
          } finally {
            clearTimeout(idle);
          }
        },
        async cancel() {
          if (!open) return;
          close();
          await reader.cancel().catch(() => {});
        },
      },
      { highWaterMark: 0 },
    );
    const headers = new Headers(response.headers);
    // The body is already decoded, and may now end early.
    headers.delete("Content-Length");
    headers.delete("Content-Encoding");
    return new Response(body, { status: response.status, statusText: response.statusText, headers });
  }

  /** Ends a failed exchange and aborts whatever is still in flight. */
  function abort(reason: unknown): void {
    end();
    controller.abort(reason);
  }

  return { signal, bounded, capped, abort };
}
