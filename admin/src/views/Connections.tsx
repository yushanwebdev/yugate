import { createResource, createSignal, For, Show } from "solid-js";
import { adminFetch } from "../api";
import { Badge, Empty, Notice, useAction } from "../ui";
import type { Connection } from "../types";
import Tools from "./Tools";

type Created = { connection: Connection; typed_confirmation: string | null };

export default function Connections(props: { flash: { info?: string; error?: string } }) {
  const [data, { refetch }] = createResource(() =>
    adminFetch<{ connections: Connection[] }>("/api/admin/connections"),
  );
  const { busy, error, run } = useAction();
  const [info, setInfo] = createSignal<string | null>(props.flash.info ?? null);
  const [open, setOpen] = createSignal<string | null>(null);

  const [alias, setAlias] = createSignal("");
  const [url, setUrl] = createSignal("");
  const [auth, setAuth] = createSignal<"none" | "dcr" | "static">("dcr");
  const [trust, setTrust] = createSignal<"trusted" | "untrusted">("untrusted");
  const [clientId, setClientId] = createSignal("");
  const [clientSecret, setClientSecret] = createSignal("");

  const create = async (ev: SubmitEvent) => {
    ev.preventDefault();
    const body: Record<string, unknown> = {
      alias: alias(),
      url: url(),
      auth: auth(),
      trust: trust(),
      scopes: [],
    };
    if (auth() === "static") {
      body.client = {
        client_id: clientId(),
        client_secret: clientSecret() || undefined,
        auth_method: clientSecret() ? "client_secret_basic" : "none",
      };
    }
    const r = await run(() => adminFetch<Created>("/api/admin/connections", { method: "POST", body }));
    if (r) {
      setClientSecret("");
      setInfo(
        r.typed_confirmation
          ? `Created ${r.connection.alias}. Confirm the pinned issuer below to continue.`
          : `Created ${r.connection.alias}.`,
      );
      setAlias("");
      setUrl("");
      await refetch();
    }
  };

  const act = async (c: Connection, action: string, body?: unknown) => {
    const r = await run(() =>
      adminFetch<Record<string, unknown>>(`/api/admin/connections/${c.id}/${action}`, {
        method: "POST",
        body: body ?? {},
      }),
    );
    if (!r) return;
    if (action === "authorize" && typeof r.authorization_url === "string") {
      // Only ever follow an https URL the gateway built from the pinned endpoints.
      let ok = false;
      try {
        const u = new URL(r.authorization_url);
        ok = u.protocol === "https:" && !!c.pin && u.origin === new URL(c.pin.authorization_endpoint).origin;
      } catch {
        ok = false;
      }
      if (ok) {
        window.location.assign(r.authorization_url);
        return;
      }
      setInfo("The gateway returned an unexpected authorization URL; not following it.");
      return;
    }
    if (action === "sync") {
      const n = (k: string) => (Array.isArray(r[k]) ? (r[k] as unknown[]).length : 0);
      setInfo(`Synced ${c.alias}: ${n("new")} new, ${n("changed")} changed, ${n("rejected")} rejected.`);
    } else {
      setInfo(null);
    }
    await refetch();
  };

  const remove = async (c: Connection) => {
    if (await run(() => adminFetch(`/api/admin/connections/${c.id}`, { method: "DELETE" }))) {
      await refetch();
    }
  };

  const setLabels = async (c: Connection, body: Record<string, unknown>) => {
    await run(() => adminFetch(`/api/admin/connections/${c.id}/labels`, { method: "POST", body }));
    // Success or not, show what the server holds: these labels drive the C3 warning.
    await refetch();
  };

  return (
    <section>
      <h1>Connections</h1>
      <Notice error={error() ?? props.flash.error} info={info()} />
      <For each={data()?.connections ?? []} fallback={<Empty what="connections" />}>
        {(c) => (
          <div class="card">
            <div class="row">
              <strong class="grow">{c.alias}</strong>
              <Badge tone={c.status === "active" ? "good" : c.status === "suspended" ? "warn" : "muted"}>
                {c.status}
              </Badge>
              <Badge tone={c.trust === "untrusted" ? "warn" : "good"}>{c.trust}</Badge>
              <Show when={c.needs_reauth}>
                <Badge tone="bad">needs authorization</Badge>
              </Show>
            </div>
            <div class="muted">{c.url}</div>
            <Show when={c.pin}>
              {(p) => (
                <div class="muted">
                  Pinned issuer: {p().issuer} · token endpoint: {p().token_endpoint}
                </div>
              )}
            </Show>
            <Show when={c.status === "pending"}>
              <Confirm
                host={c.typed_confirmation_required}
                pin={c.pin}
                onConfirm={(typed) => act(c, "confirm", typed === null ? {} : { typed })}
                busy={busy()}
              />
            </Show>
            <div class="row mt8">
              <Show when={c.status === "unauthorized" || (c.status === "active" && c.needs_reauth)}>
                <button class="primary" disabled={busy()} onClick={() => act(c, "authorize")}>
                  Authorize
                </button>
              </Show>
              <Show when={c.status === "active"}>
                <button disabled={busy()} onClick={() => act(c, "sync")}>Sync tools</button>
              </Show>
              <Show when={c.status === "active"}>
                <button disabled={busy()} onClick={() => act(c, "suspend")}>Suspend</button>
              </Show>
              <Show when={c.status === "suspended"}>
                <button disabled={busy()} onClick={() => act(c, "resume")}>Resume</button>
              </Show>
              <label>
                <input
                  type="checkbox"
                  checked={c.private_source}
                  onChange={(e) => setLabels(c, { private_source: e.currentTarget.checked })}
                />{" "}
                Holds private data
              </label>
              <select
                aria-label={`Trust for ${c.alias}`}
                value={c.trust}
                onChange={(e) => setLabels(c, { trust: e.currentTarget.value })}
              >
                <option value="untrusted">untrusted</option>
                <option value="trusted">trusted</option>
              </select>
              <button onClick={() => setOpen(open() === c.id ? null : c.id)}>
                {open() === c.id ? "Hide tools" : "Tools"}
              </button>
              <DeleteButton alias={c.alias} busy={busy()} onDelete={() => remove(c)} />
            </div>
            <Show when={open() === c.id}>
              <Tools connection={c} />
            </Show>
          </div>
        )}
      </For>

      <h2>Add a connection</h2>
      <form class="card" onSubmit={create}>
        <label class="block" for="alias">Alias</label>
        <input id="alias" required pattern="[a-z][a-z0-9\-]{0,15}" value={alias()} onInput={(e) => setAlias(e.currentTarget.value)} />
        <label class="block" for="url">MCP server URL</label>
        <input id="url" required type="url" class="grow full" value={url()} onInput={(e) => setUrl(e.currentTarget.value)} />
        <label class="block" for="auth">Authorization</label>
        <select id="auth" value={auth()} onChange={(e) => setAuth(e.currentTarget.value as "none" | "dcr" | "static")}>
          <option value="dcr">OAuth, register automatically</option>
          <option value="static">OAuth, existing client</option>
          <option value="none">None</option>
        </select>
        <Show when={auth() === "static"}>
          <label class="block" for="cid">Client ID</label>
          <input id="cid" required value={clientId()} onInput={(e) => setClientId(e.currentTarget.value)} />
          <label class="block" for="csec">Client secret (optional)</label>
          <input id="csec" type="password" autocomplete="off" value={clientSecret()} onInput={(e) => setClientSecret(e.currentTarget.value)} />
        </Show>
        <label class="block" for="trust">Trust</label>
        <select id="trust" value={trust()} onChange={(e) => setTrust(e.currentTarget.value as "trusted" | "untrusted")}>
          <option value="untrusted">untrusted (default)</option>
          <option value="trusted">trusted</option>
        </select>
        <div class="row mt12">
          <button class="primary" type="submit" disabled={busy()}>Create</button>
        </div>
      </form>
    </section>
  );
}

function Confirm(props: {
  host: string | null;
  pin: Connection["pin"];
  busy: boolean;
  onConfirm: (typed: string | null) => void;
}) {
  const [typed, setTyped] = createSignal("");
  return (
    <div class="notice">
      <Show when={props.pin}>
        {(p) => (
          <p>
            Pin this server’s authorization: issuer <strong>{p().issuer}</strong>, token endpoint{" "}
            <strong>{p().token_endpoint}</strong>.
          </p>
        )}
      </Show>
      <Show when={props.host}>
        {(h) => (
          <p>
            The issuer is not the server’s own or a known vendor’s. Type its host to continue: <strong>{h()}</strong>
          </p>
        )}
      </Show>
      <div class="row">
        <Show when={props.host}>
          <input aria-label="Issuer host" value={typed()} onInput={(e) => setTyped(e.currentTarget.value)} />
        </Show>
        <button
          class="primary"
          disabled={props.busy || (props.host !== null && typed().trim() !== props.host)}
          onClick={() => props.onConfirm(props.host === null ? null : typed().trim())}
        >
          Confirm and pin
        </button>
      </div>
    </div>
  );
}

function DeleteButton(props: { alias: string; busy: boolean; onDelete: () => void }) {
  const [asking, setAsking] = createSignal(false);
  const [typed, setTyped] = createSignal("");
  return (
    <Show
      when={asking()}
      fallback={
        <button class="danger" disabled={props.busy} onClick={() => setAsking(true)}>
          Delete
        </button>
      }
    >
      <span class="row">
        <input
          aria-label={`Type ${props.alias} to delete`}
          placeholder={`type ${props.alias}`}
          value={typed()}
          onInput={(e) => setTyped(e.currentTarget.value)}
        />
        <button class="danger" disabled={props.busy || typed() !== props.alias} onClick={props.onDelete}>
          Delete for good
        </button>
        <button onClick={() => setAsking(false)}>Cancel</button>
      </span>
    </Show>
  );
}
