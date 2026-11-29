import { createSignal, For, onMount } from "solid-js";
import { adminFetch } from "../api";
import { ago, Empty, Notice, useAction } from "../ui";
import type { AuditRow } from "../types";
import { visible } from "./Tools";

export default function Audit() {
  const [rows, setRows] = createSignal<AuditRow[]>([]);
  const [done, setDone] = createSignal(false);
  const { busy, error, run } = useAction();

  const more = async () => {
    const last = rows().at(-1);
    const q = last ? `?before=${last.id}&limit=50` : "?limit=50";
    const r = await run(() => adminFetch<{ audit: AuditRow[] }>(`/api/admin/audit${q}`));
    if (r) {
      setRows([...rows(), ...r.audit]);
      if (r.audit.length < 50) setDone(true);
    }
  };
  onMount(() => void more());

  return (
    <section>
      <h1>Audit</h1>
      <p class="muted">Sizes and digests only; call content is never stored.</p>
      <Notice error={error()} />
      <table>
        <thead>
          <tr><th>Time</th><th>Phase</th><th>Tool</th><th>Client</th><th>Outcome</th></tr>
        </thead>
        <tbody>
          <For each={rows()}>
            {(r) => (
              <tr>
                <td>{ago(r.at_ms)}</td>
                <td>{r.phase}</td>
                <td>{visible(r.tool)}</td>
                <td>{r.client_id}</td>
                <td>{visible(typeof r.outcome === "string" ? r.outcome : JSON.stringify(r.outcome ?? ""))}</td>
              </tr>
            )}
          </For>
        </tbody>
      </table>
      {rows().length === 0 && !busy() && <Empty what="audit rows" />}
      <button disabled={busy() || done()} onClick={() => void more()}  class="mt8">
        {done() ? "End of log" : "Load more"}
      </button>
    </section>
  );
}
