import { createResource, For, Show } from "solid-js";
import { adminFetch } from "../api";
import { ago, Badge, Empty, Notice, useAction } from "../ui";
import type { Grant } from "../types";
import { visible } from "./Tools";

export default function Grants() {
  const [data, { refetch }] = createResource(() => adminFetch<{ grants: Grant[] }>("/api/admin/grants"));
  const { busy, error, run } = useAction();
  const revoke = async (g: Grant) => {
    if (await run(() => adminFetch(`/api/admin/grants/${g.id}/revoke`, { method: "POST", body: {} }))) await refetch();
  };
  return (
    <section>
      <h1>Grants</h1>
      <Notice error={error()} />
      <For each={data()?.grants ?? []} fallback={<Empty what="grants" />}>
        {(g) => (
          <div class="card">
            <div class="row">
              <strong class="grow">{visible(g.client_id)}</strong>
              <Badge tone={g.status === "active" ? "good" : "muted"}>{g.status}</Badge>
              <Show when={g.status === "active"}>
                <button class="danger" disabled={busy()} onClick={() => revoke(g)}>Revoke</button>
              </Show>
            </div>
            <div class="muted">
              profile {g.profile} v{g.version} · created {ago(g.created_at)} · last used {ago(g.last_used_at)}
            </div>
          </div>
        )}
      </For>
    </section>
  );
}
