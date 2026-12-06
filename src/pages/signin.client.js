/* global document, location, fetch, SimpleWebAuthnBrowser */
// Served as /assets/signin.js: the passkey check of an upstream sign-in link, then the upstream.
const messages = {
  invalid_ticket: "This link was used already, or it ran out. Ask for a new one.",
  challenge_expired: "That took too long. Try again.",
  verification_failed: "The passkey was not accepted. Try again.",
  kek_missing: "The gateway has no key to seal the sign-in with.",
};

async function post(path, body) {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const result = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(messages[result.error] ?? "That did not work. Try again.");
  return result;
}

const form = document.getElementById("signin");
form?.addEventListener("submit", async (event) => {
  event.preventDefault();
  const status = document.getElementById("status");
  status.textContent = "Waiting for your passkey…";
  try {
    const ticket = form.dataset.ticket;
    const optionsJSON = await post("/connections/signin/challenge", { ticket });
    const response = await SimpleWebAuthnBrowser.startAuthentication({ optionsJSON });
    const { redirectTo } = await post("/connections/signin/start", { ticket, response });
    // Not a form redirect, so the page keeps `form-action 'self'`.
    location.assign(redirectTo);
  } catch (error) {
    status.textContent = error.message;
  }
});
