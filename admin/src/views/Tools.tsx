import { createResource, For, Show } from "solid-js";
import { adminFetch } from "../api";
import { lineDiff, pretty } from "../diff";
import { Badge, Empty, Notice, useAction } from "../ui";
import type { Connection, ToolSnapshot } from "../types";

// The quarantine screen (C38): a new or changed tool definition stays unserved
// until the owner approves exactly this hash. Definitions are attacker-controlled
// text, so they are shown only as text nodes in <pre>, with control characters
// made visible (T21).

export function visible(s: string): string {
  return s.replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2064\u2066-\u206f\ufeff\ufff9-\ufffb]/gu, (c) =>
    `\u27e6U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}\u27e7`,
  );
}

export default function Tools(props: { connection: Connection }) {
  const id = props.connection.id;
  const [data, { refetch }] = createResource(() =>
    adminFetch<{ tools: ToolSnapshot[] }>(`/api/admin/connections/${id}/tools`),
  );
  const { busy, error, run } = useAction();

  const set = async (t: ToolSnapshot, action: "approve" | "unapprove") => {
    if (await run(() => adminFetch(`/api/admin/connections/${id}/tools/${t.hash}/${action}`, { method: "POST", body: {} }))) {
      await refetch();
    }
  };
  const byHash = (h: string | null) => data()?.tools.find((t) => t.hash === h);

  return (
    <div class="mt12">
      <h2>Tools of {props.connection.alias}</h2>
      <Notice error={error()} />
      <For each={data()?.tools ?? []} fallback={<Empty what="tool snapshots (use Sync tools)" />}>
        {(t) => (
          <div class="card" data-tool={t.name}>
            <div class="row">
              <strong class="grow">{visible(t.name)}</strong>
              <Badge tone={t.approved ? "good" : "warn"}>{t.approved ? "approved" : "quarantined"}</Badge>
              <code title="definition hash">{t.hash.slice(0, 12)}</code>
              <Show when={t.approved} fallback={
                <button class="primary" disabled={busy()} onClick={() => set(t, "approve")}>Approve this version</button>
              }>
                <button disabled={busy()} onClick={() => set(t, "unapprove")}>Withdraw approval</button>
              </Show>
            </div>
            <Show
              when={byHash(t.replaces)}
              fallback={<pre aria-label="definition">{visible(pretty(t.definition))}</pre>}
            >
              {(old) => (
                <>
                  <p class="warn">Changed since the approved version {old().hash.slice(0, 12)}:</p>
                  <div class="diff" aria-label="definition changes">
                    <For each={lineDiff(pretty(old().definition), pretty(t.definition))}>
                      {(l) => (
                        <pre class={l.kind}>
                          {l.kind === "add" ? "+ " : l.kind === "del" ? "- " : "  "}
                          {visible(l.text)}
                        </pre>
                      )}
                    </For>
                  </div>
                </>
              )}
            </Show>
          </div>
        )}
      </For>
    </div>
  );
}
