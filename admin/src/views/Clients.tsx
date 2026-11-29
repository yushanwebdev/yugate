import { createResource, createSignal, For } from "solid-js";
import { adminFetch } from "../api";
import { Badge, Empty, Notice, useAction } from "../ui";
import { visible } from "./Tools";

interface Dcr { client_id: string; client_name: string; redirect_uris: string[]; approved: boolean }
interface View { allowed_hosts: string[]; dcr: Dcr[] }

export default function Clients() {
  const [data, { refetch }] = createResource(() => adminFetch<View>("/api/admin/clients"));
  const { busy, error, run } = useAction();
  const [host, setHost] = createSignal("");

  const after = async (p: Promise<unknown | undefined>) => {
    if (await p) await refetch();
  };
  const add = async (ev: SubmitEvent) => {
    ev.preventDefault();
    await after(run(() => adminFetch("/api/admin/clients/hosts", { method: "POST", body: { host: host() } })));
    setHost("");
  };

  return (
    <section>
      <h1>Clients</h1>
      <Notice error={error()} />
      <h2>Allowed client hosts</h2>
      <p class="muted">A client can reach the consent page only if its client ID is on one of these hosts.</p>
      <For each={data()?.allowed_hosts ?? []} fallback={<Empty what="allowed hosts" />}>
        {(h) => (
          <div class="row">
            <span class="grow">{h}</span>
            <button class="danger" disabled={busy()} onClick={() => after(run(() => adminFetch(`/api/admin/clients/hosts/${encodeURIComponent(h)}`, { method: "DELETE" })))}>
              Remove
            </button>
          </div>
        )}
      </For>
      <form class="row mt8" onSubmit={add}>
        <input aria-label="Host" placeholder="claude.ai" required value={host()} onInput={(e) => setHost(e.currentTarget.value)} />
        <button class="primary" type="submit" disabled={busy()}>Allow host</button>
      </form>

      <h2>Registered clients</h2>
      <For each={data()?.dcr ?? []} fallback={<Empty what="registered clients" />}>
        {(c) => (
          <div class="card">
            <div class="row">
              <strong class="grow">{visible(c.client_name)}</strong>
              <Badge tone={c.approved ? "good" : "warn"}>{c.approved ? "approved" : "waiting"}</Badge>
              <button
                disabled={busy()}
                onClick={() => after(run(() => adminFetch(`/api/admin/clients/dcr/${c.client_id}/${c.approved ? "unapprove" : "approve"}`, { method: "POST", body: {} })))}
              >
                {c.approved ? "Withdraw" : "Approve"}
              </button>
            </div>
            <div class="muted">{visible(c.client_id)}</div>
            <For each={c.redirect_uris}>{(u) => <div class="muted">redirects to {visible(u)}</div>}</For>
          </div>
        )}
      </For>
    </section>
  );
}
