/* global document, location, fetch, URLSearchParams, SimpleWebAuthnBrowser */
// Served as /assets/cli-login.js: one passkey assertion, then back to the waiting command line.
const status = document.getElementById("status");

async function post(path, body) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    // The page's policy is no-referrer, under which a browser may send `Origin: null` on a POST.
    referrerPolicy: "same-origin",
    body: JSON.stringify(body),
  });
  const result = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error("Sign-in failed. Run yugate login again.");
  return result;
}

document.getElementById("cli")?.addEventListener("click", async () => {
  status.textContent = "Waiting for your passkey…";
  try {
    const params = Object.fromEntries(new URLSearchParams(location.search));
    const optionsJSON = await post("/cli/login/options", params);
    const credential = await SimpleWebAuthnBrowser.startAuthentication({ optionsJSON });
    const { redirectTo } = await post("/cli/login/verify", { ...params, credential });
    location.assign(redirectTo);
  } catch (error) {
    status.textContent = error.message;
  }
});
