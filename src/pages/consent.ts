/**
 * The consent page. Everything a client says about itself is shown as escaped plain text: no
 * remote logo, no link, and no invisible or direction-changing characters.
 */
import type { ConsentDescription } from "@cloudflare/workers-oauth-provider";
import type { ActiveGrant, Registration } from "../authorize/grants";
import type { Profile } from "../authorize/profiles";
import { escapeHtml, secured } from "./layout";

const text = (value: string) => escapeHtml(value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, "�"));
const value = (shown: string) => `<bdi>${text(shown)}</bdi>`;

const document = (title: string, main: string, status = 200) =>
  secured(
    `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title} · yugate</title>
<main>
<h1>${title}</h1>
${main}
<p id="status" role="status"></p>
</main>
<script src="/assets/webauthn.js"></script>
<script src="/assets/consent.js"></script>
</html>`,
    "text/html; charset=utf-8",
    status,
  );

export const signInPage = () =>
  document(
    "Sign in to continue",
    `<p>A harness asks to connect to yugate.</p>
<button id="authorize-signin" type="button">Sign in with a passkey</button>`,
  );

/** `code` is an OAuth error code. */
export const errorPage = (code: string) =>
  document(
    "This request cannot be approved",
    `<p>Error: ${text(code)}. Nothing was approved. Start again from the harness.</p>`,
    400,
  );

export interface ConsentView {
  handle: string;
  facts: ConsentDescription;
  registration: Registration;
  profiles: Profile[];
  grants: ActiveGrant[];
}

export function consentPage({ handle, facts, registration, profiles, grants }: ConsentView): Response {
  const how =
    registration === "cimd"
      ? `Client ID Metadata Document served by ${value(facts.clientDomain as string)}`
      : "Dynamic Client Registration: the name above is self-declared and nobody has checked it";
  const profileName = (id: string) => profiles.find((p) => p.id === id)?.name ?? id;
  // By Dynamic Client Registration one client ID is one installation; a CIMD one is shared.
  const checked = registration === "dcr" ? " checked" : "";
  const others = grants.length
    ? `<fieldset>
<legend>This client ID already has these approvals. Ticked ones are revoked when you approve.</legend>
${grants
  .map(
    (g) =>
      `<label><input type="checkbox" name="revoke" value="${text(g.id)}"${checked}> Profile ${value(profileName(g.profileId))}, ` +
      `approved ${new Date(g.createdAt).toISOString().slice(0, 16).replace("T", " ")} UTC, to ${value(g.redirectUri)}</label>`,
  )
  .join("<br>\n")}
</fieldset>`
    : "";
  return document(
    "Approve a harness",
    `<form id="consent" data-handle="${text(handle)}">
<dl>
<dt>Harness</dt><dd>${value(facts.clientName)}</dd>
<dt>Client ID</dt><dd>${value(facts.clientId)}</dd>
<dt>Registered by</dt><dd>${how}</dd>
<dt>Redirect URI</dt><dd>${value(facts.redirectUri)}</dd>
</dl>
${facts.redirectIsLoopback ? "<p>The redirect goes to this computer: any program on it could be listening.</p>" : ""}
<label>Profile <select name="profile">
${profiles.map((p) => `<option value="${text(p.id)}"${p.name === "default" ? " selected" : ""}>${text(p.name)}</option>`).join("\n")}
</select></label>
${others}
<button id="approve" type="submit">Approve with a passkey</button>
</form>`,
  );
}
