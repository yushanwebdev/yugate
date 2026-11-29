// The spike's consent page. It mirrors the real gateway's page closely enough
// to test embedded browsers (profile picker, single-use request id, strict
// CSP) but auto-selects the "test" profile after 5 seconds so UI automation
// and humans both get through it.

function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c] ?? c);
}

export function consentPage(opts: {
  requestId: string;
  clientId: string;
  clientKind: string;
  redirectUri: string;
  scope: string;
  nonce: string;
}): Response {
  const host = (() => {
    try {
      return new URL(opts.clientId).host;
    } catch {
      return opts.clientId;
    }
  })();
  const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Connect a client (spike)</title>
<style nonce="${opts.nonce}">
body{font-family:system-ui,sans-serif;max-width:560px;margin:0 auto;padding:16px;line-height:1.45}
code{word-break:break-all;background:#f3f3f3;padding:1px 4px;border-radius:4px}
fieldset{border:1px solid #ccc;border-radius:8px;margin:16px 0}
button{font-size:1rem;padding:8px 16px;margin-right:8px}
#count{color:#666}
</style></head><body>
<h1>Connect a client</h1>
<p>This is the <strong>Spike 1 recorder</strong>, not the real gateway. Tokens issued here are throwaway.</p>
<p>Client host: <code>${esc(host)}</code> (${esc(opts.clientKind)})<br>
Redirect URI: <code>${esc(opts.redirectUri)}</code><br>
Scope: <code>${esc(opts.scope || "(none)")}</code></p>
<form method="post" action="/authorize/consent" id="f">
<input type="hidden" name="request_id" value="${esc(opts.requestId)}">
<fieldset><legend>Profile</legend>
<label><input type="radio" name="profile" value="test"> Test</label><br>
<label><input type="radio" name="profile" value="read-only"> Read-only</label>
</fieldset>
<button type="submit" name="decision" value="approve" id="approve">Approve</button>
<button type="submit" name="decision" value="deny">Deny</button>
<p id="count">Selecting "Test" and approving in 5 seconds…</p>
</form>
<script nonce="${opts.nonce}">
setTimeout(function(){
  var r=document.querySelector('input[value="test"]'); if(r) r.checked=true;
  var b=document.getElementById('approve'); if(b) b.click();
},5000);
</script>
</body></html>`;
  return new Response(html, {
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "content-security-policy": `default-src 'none'; script-src 'nonce-${opts.nonce}'; style-src 'nonce-${opts.nonce}'; frame-ancestors 'none'; img-src 'none'`,
      "x-frame-options": "DENY",
      "referrer-policy": "no-referrer",
    },
  });
}

export function errorPage(message: string, status = 400): Response {
  return new Response(`<!doctype html><meta charset="utf-8"><title>Error</title><p>${esc(message)}</p>`, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
    },
  });
}
