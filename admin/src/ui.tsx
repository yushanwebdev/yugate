import { createSignal, For, Show, type JSX } from "solid-js";
import { AdminApiError } from "./api";

// Everything the views show from the network is rendered as a Solid text
// node, which the DOM escapes. Nothing here uses innerHTML (T21, T22).

export function Notice(props: { error?: string | null; info?: string | null }) {
  return (
    <>
      <Show when={props.error}>
        {(e) => (
          <div class="notice err" role="alert">
            {e()}
          </div>
        )}
      </Show>
      <Show when={props.info}>{(i) => <div class="notice" role="status">{i()}</div>}</Show>
    </>
  );
}

export function describe(e: unknown): string {
  if (e instanceof AdminApiError) return `${e.code} (${e.status})`;
  return e instanceof Error ? e.message : "failed";
}

/** Wraps an async action with a busy flag and an error message. */
export function useAction() {
  const [busy, setBusy] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);
  const run = async <T,>(fn: () => Promise<T>): Promise<T | undefined> => {
    setBusy(true);
    setError(null);
    try {
      return await fn();
    } catch (e) {
      setError(describe(e));
      return undefined;
    } finally {
      setBusy(false);
    }
  };
  return { busy, error, setError, run };
}

export function Badge(props: { tone?: "good" | "bad" | "warn" | "muted"; children: JSX.Element }) {
  return <span class={`badge ${props.tone ?? "muted"}`}>{props.children}</span>;
}

export function ago(ms: number): string {
  if (!ms) return "never";
  return new Date(ms).toISOString().replace("T", " ").slice(0, 19) + "Z";
}

export function Empty(props: { what: string }) {
  return <p class="muted">No {props.what} yet.</p>;
}

export function List<T>(props: { items: T[]; children: (t: T) => JSX.Element }) {
  return <For each={props.items}>{props.children}</For>;
}
