import { escapeHtml, page } from "./layout";

const status = `<p id="status" role="status"></p>`;

export const setupPage = () =>
  page(
    "Set up yugate",
    `<p>Register your first passkey with the one-time setup secret.</p>
<label>Setup secret <input id="secret" type="password" autocomplete="off"></label>
<button id="register" type="button">Register passkey</button>
${status}`,
  );

export const setupUnavailable = (code: 410 | 503) =>
  page(
    code === 410 ? "Setup is closed" : "Setup is unavailable",
    code === 410
      ? `<p>The first passkey is registered. <a href="/login">Sign in</a>.</p>`
      : `<p>No setup secret is configured.</p>`,
    code,
  );

export const loginPage = () =>
  page("Sign in", `<button id="signin" type="button">Sign in with a passkey</button>\n${status}`);

export const passkeysPage = (labels: string[]) =>
  page(
    "Passkeys",
    `<ul>${labels.map((label) => `<li>${escapeHtml(label)}</li>`).join("")}</ul>
<button id="add" type="button">Add a passkey</button>
${status}
<p>Adding a passkey needs a <a href="/login">sign-in</a> in the last 5 minutes.</p>`,
  );
