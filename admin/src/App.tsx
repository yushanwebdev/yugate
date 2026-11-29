import { createSignal, Match, Switch } from "solid-js";
import Audit from "./views/Audit";
import Clients from "./views/Clients";
import Connections from "./views/Connections";
import Grants from "./views/Grants";
import Profiles from "./views/Profiles";
import "./style.css";

const TABS = ["connections", "profiles", "clients", "grants", "audit"] as const;
type Tab = (typeof TABS)[number];

// After the upstream authorization callback the gateway redirects here with
// ?connected=<id> or ?error=<code>. Show it once and drop it from the URL.
function takeFlash(): { info?: string; error?: string } {
  const q = new URLSearchParams(window.location.search);
  const flash: { info?: string; error?: string } = {};
  if (/^[A-Za-z0-9_-]{1,64}$/.test(q.get("connected") ?? "")) flash.info = "Connected. Use Sync tools to read its tools.";
  else if (q.get("error")) {
    // Only the gateway's own short codes; anything else is a made-up link.
    const code = q.get("error")!;
    flash.error = /^[a-z_]{1,32}$/.test(code) ? `Authorization failed: ${code}` : "Authorization failed.";
  }
  if (q.has("connected") || q.has("error")) window.history.replaceState(null, "", window.location.pathname);
  return flash;
}

function fromPath(): Tab {
  const seg = window.location.pathname.split("/")[2] ?? "";
  return (TABS as readonly string[]).includes(seg) ? (seg as Tab) : "connections";
}

export default function App() {
  const flash = takeFlash();
  const [tab, setTab] = createSignal<Tab>(fromPath());
  const go = (t: Tab) => {
    window.history.pushState(null, "", `/admin/${t}`);
    setTab(t);
  };
  window.addEventListener("popstate", () => setTab(fromPath()));

  return (
    <main>
      <nav aria-label="Sections">
        {TABS.map((t) => (
          <button aria-current={tab() === t ? "page" : undefined} onClick={() => go(t)}>
            {t[0]!.toUpperCase() + t.slice(1)}
          </button>
        ))}
      </nav>
      <Switch>
        <Match when={tab() === "connections"}><Connections flash={flash} /></Match>
        <Match when={tab() === "profiles"}><Profiles /></Match>
        <Match when={tab() === "clients"}><Clients /></Match>
        <Match when={tab() === "grants"}><Grants /></Match>
        <Match when={tab() === "audit"}><Audit /></Match>
      </Switch>
    </main>
  );
}
