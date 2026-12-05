/** Every yugate page: no inline or third-party content, no framing, no caching. */
const HEADERS = {
  "Content-Security-Policy":
    "default-src 'none'; script-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  // Not `no-referrer`: that would send `Origin: null` on a form POST.
  "Referrer-Policy": "same-origin",
  "Cache-Control": "no-store",
};

export const secured = (body: string, contentType: string, status = 200): Response =>
  new Response(body, { status, headers: { ...HEADERS, "Content-Type": contentType } });

export const escapeHtml = (text: string): string =>
  text.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

/** `main` is trusted markup: escape anything dynamic before passing it in. */
export const page = (title: string, main: string, status = 200): Response =>
  secured(
    `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title} · yugate</title>
<main>
<h1>${title}</h1>
${main}
</main>
<script src="/assets/webauthn.js"></script>
<script src="/assets/passkeys.js"></script>
</html>`,
    "text/html; charset=utf-8",
    status,
  );
