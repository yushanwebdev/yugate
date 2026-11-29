import { createResource, Show } from "solid-js";
import { adminFetch, AdminApiError } from "./api";

type Status = { ok: true } | { ok: false; code: string };

// Placeholder shell. Screens for connections, profiles, bindings, the
// quarantine diff and grants arrive with their milestones.
export default function App() {
  const [status] = createResource<Status>(() =>
    adminFetch<{ ok: true }>("/api/admin/status").catch((e: unknown): Status => {
      if (e instanceof AdminApiError) return { ok: false, code: e.code };
      throw e;
    }),
  );

  const label = (s: Status) => (s.ok ? "reachable" : `not ready (${s.code})`);

  return (
    <main style={{ "font-family": "system-ui, sans-serif", padding: "16px", "max-width": "720px" }}>
      <h1>yugate admin</h1>
      <p>Connections, profiles, bindings and grants will live here.</p>
      <Show when={status()} fallback={<p>Checking the gateway…</p>}>
        {(s) => <p>Gateway status: {label(s())}</p>}
      </Show>
    </main>
  );
}
