/**
 * The pages of an upstream sign-in (001 plan step 8): the ticket page, where the owner proves it is
 * them with a passkey before being sent upstream, and the page the upstream's callback answers with.
 * Label and upstream URL are shown as escaped plain text. Plan step 9's reconnect link opens the same page.
 */
import { escapeHtml, secured } from "./layout";

const text = (value: string) => escapeHtml(value.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, "�"));

const document = (title: string, main: string, status = 200, scripts = "") =>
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
${scripts}
</html>`,
    "text/html; charset=utf-8",
    status,
  );

export interface TicketView {
  ticket: string;
  label: string;
  upstreamUrl: string;
}

export const ticketPage = ({ ticket, label, upstreamUrl }: TicketView) =>
  document(
    "Sign in to an upstream server",
    `<form id="signin" data-ticket="${text(ticket)}">
<dl>
<dt>Connection</dt><dd><bdi>${text(label)}</bdi></dd>
<dt>Upstream server</dt><dd><bdi>${text(upstreamUrl)}</bdi></dd>
</dl>
<p>yugate will send you to this server to sign in. Only approve a link you asked for.</p>
<button id="continue" type="submit">Continue with a passkey</button>
</form>`,
    200,
    `<script src="/assets/webauthn.js"></script>\n<script src="/assets/signin.js"></script>`,
  );

export const invalidTicketPage = () =>
  document("This link cannot be used", "<p>It was used already, it ran out, or the connection has changed. Nothing was signed in. Ask for a new link.</p>", 400);

export const signedInPage = (label: string) =>
  document("Signed in", `<p>The connection <bdi>${text(label)}</bdi> is signed in. You can close this window and go back to what you were doing.</p>`);

/** One page for every refusal: it says nothing about which check failed. */
export const refusedPage = () =>
  document("This sign-in could not be finished", "<p>Nothing was changed. Start again with a new link from yugate.</p>", 400);

export { secured };
