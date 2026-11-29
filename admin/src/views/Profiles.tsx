import { createMemo, createResource, createSignal, For, Show } from "solid-js";
import { adminFetch, AdminApiError } from "../api";
import { Badge, Empty, Notice, useAction } from "../ui";
import type { Connection, ProfileVersion, ToolSnapshot } from "../types";
import { visible } from "./Tools";

// Keyed by definition hash, not name: two approved versions of one name stay distinct.
type Pick = { connection: Connection; tools: Record<string, { snap: ToolSnapshot; on: boolean; constraints: string }> };

export default function Profiles() {
  const [profiles, { refetch }] = createResource(() =>
    adminFetch<{ profiles: ProfileVersion[] }>("/api/admin/profiles"),
  );
  const [conns, { refetch: refetchConns }] = createResource(() => adminFetch<{ connections: Connection[] }>("/api/admin/connections"));
  const { busy, error, setError, run } = useAction();

  const toggle = async (p: ProfileVersion) => {
    const action = p.active ? "deactivate" : "activate";
    if (await run(() => adminFetch(`/api/admin/profiles/${p.name}/${p.version}/${action}`, { method: "POST", body: {} }))) {
      await refetch();
    }
  };

  // ---- new profile version ----
  const [name, setName] = createSignal("");
  const [description, setDescription] = createSignal("");
  const [picks, setPicks] = createSignal<Pick[]>([]);
  const [confirmMix, setConfirmMix] = createSignal("");
  const [loaded, setLoaded] = createSignal(false);

  const load = async () => {
    // Labels drive the mix warning, so read them afresh.
    await refetchConns();
    const list = (conns()?.connections ?? []).filter((c) => c.status !== "pending");
    const out: Pick[] = [];
    for (const c of list) {
      const r = await adminFetch<{ tools: ToolSnapshot[] }>(`/api/admin/connections/${c.id}/tools`);
      const tools: Pick["tools"] = {};
      for (const s of r.tools.filter((s) => s.approved)) {
        tools[s.hash] = { snap: s, on: false, constraints: "" };
      }
      out.push({ connection: c, tools });
    }
    setPicks(out);
    setLoaded(true);
  };

  const setTool = (ci: number, tn: string, patch: Partial<Pick["tools"][string]>) =>
    setPicks((ps) =>
      ps.map((p, i) =>
        i !== ci ? p : { ...p, tools: { ...p.tools, [tn]: { ...p.tools[tn]!, ...patch } } },
      ),
    );

  // The composition warning (C3): private data and an untrusted source in one profile.
  const mix = createMemo(() => {
    const used = picks().filter((p) => Object.values(p.tools).some((t) => t.on));
    const priv = used.filter((p) => p.connection.private_source).map((p) => p.connection.alias).sort();
    const untr = used.filter((p) => p.connection.trust === "untrusted").map((p) => p.connection.alias).sort();
    return priv.length && untr.length ? `${priv.join(", ")} with ${untr.join(", ")}` : null;
  });

  const create = async (ev: SubmitEvent) => {
    ev.preventDefault();
    let bindings;
    try {
      bindings = picks()
        .map((p) => ({
          connection_id: p.connection.id,
          tools: Object.values(p.tools)
            .filter((t) => t.on)
            .map((t) => ({
              name: t.snap.name,
              hash: t.snap.hash,
              constraints: t.constraints.trim() ? (JSON.parse(t.constraints) as unknown) : [],
            })),
        }))
        .filter((b) => b.tools.length > 0);
    } catch {
      setError("A constraints field is not valid JSON.");
      return;
    }
    const body: Record<string, unknown> = { name: name(), description: description(), bindings };
    if (mix()) body.confirm_mix = confirmMix();
    const r = await run(() => adminFetch("/api/admin/profiles", { method: "POST", body }));
    if (r) {
      setConfirmMix("");
      await refetch();
    }
  };

  return (
    <section>
      <h1>Profiles</h1>
      <Notice error={error()} />
      <For each={profiles()?.profiles ?? []} fallback={<Empty what="profiles" />}>
        {(p) => (
          <div class="card">
            <div class="row">
              <strong class="grow">{p.name} v{p.version}</strong>
              <Badge tone={p.active ? "good" : "muted"}>{p.active ? "active" : "inactive"}</Badge>
              <button disabled={busy()} onClick={() => toggle(p)}>{p.active ? "Deactivate" : "Activate"}</button>
            </div>
            <div class="muted">{visible(p.description)}</div>
            <For each={p.bindings}>
              {(b) => (
                <div>
                  <span class="muted">{conns()?.connections.find((c) => c.id === b.connection_id)?.alias ?? b.connection_id}:</span>{" "}
                  {b.tools.map((t) => visible(t.name) + (t.constraints.length ? " (constrained)" : "")).join(", ")}
                </div>
              )}
            </For>
          </div>
        )}
      </For>

      <h2>New profile version</h2>
      <p class="muted">
        Versions are immutable: saving creates the next version. Existing grants stay on the version they were approved for.
      </p>
      <Show when={loaded()} fallback={<button disabled={!conns()} onClick={() => run(load)}>Choose tools</button>}>
        <form class="card" onSubmit={create}>
          <label class="block" for="pname">Name</label>
          <input id="pname" required pattern="[a-z][a-z0-9\-]{0,31}" value={name()} onInput={(e) => setName(e.currentTarget.value)} />
          <label class="block" for="pdesc">Description</label>
          <input id="pdesc" class="full" maxlength="200" value={description()} onInput={(e) => setDescription(e.currentTarget.value)} />
          <For each={picks()} fallback={<Empty what="confirmed connections" />}>
            {(p, ci) => (
              <fieldset>
                <legend>{p.connection.alias} <span class="muted">({p.connection.trust}{p.connection.private_source ? ", private" : ""})</span></legend>
                <For each={Object.entries(p.tools)} fallback={<p class="muted">No approved tools. Approve some first.</p>}>
                  {([tn, t]) => (
                    <div>
                      <label>
                        <input type="checkbox" checked={t.on} onChange={(e) => setTool(ci(), tn, { on: e.currentTarget.checked })} /> {visible(t.snap.name)}{" "}
                        <code title="definition hash">{tn.slice(0, 12)}</code>
                      </label>
                      <Show when={t.on}>
                        <input
                          aria-label={`Constraints for ${t.snap.name}`}
                          placeholder='Constraints, JSON: [{"pointer":"/account","rule":"one_of","values":["work"]}]'
                          class="full"
                          value={t.constraints}
                          onInput={(e) => setTool(ci(), tn, { constraints: e.currentTarget.value })}
                        />
                      </Show>
                    </div>
                  )}
                </For>
              </fieldset>
            )}
          </For>
          <Show when={mix()}>
            {(m) => (
              <div class="notice err" role="alert">
                <p>
                  This profile puts a connection that holds private data next to one that serves untrusted
                  content. Text from the untrusted side could steer a model into misusing the private side. To
                  accept that, type exactly: <strong>{m()}</strong>
                </p>
                <input aria-label="Confirm mix" value={confirmMix()} onInput={(e) => setConfirmMix(e.currentTarget.value)} />
              </div>
            )}
          </Show>
          <div class="row mt12">
            <button class="primary" type="submit" disabled={busy() || (mix() !== null && confirmMix().trim().toLowerCase() !== mix()!.toLowerCase())}>
              Save new version
            </button>
          </div>
        </form>
      </Show>
    </section>
  );
}

export { AdminApiError };
