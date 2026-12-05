/* global document, location, fetch, FormData, SimpleWebAuthnBrowser */
// Served as /assets/consent.js: sign-in on /authorize, then approval of the consent form.
const messages = {
  sign_in_required: "Your sign-in ran out. Reload the page.",
  challenge_expired: "That took too long. Try again.",
  invalid_choice: "This consent page is out of date. Start again from the harness.",
  authorization_failed: "The harness could not be approved. Start again from it.",
  temporarily_unavailable: "yugate is busy. Try again.",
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

async function passkey(run) {
  const status = document.getElementById("status");
  status.textContent = "Waiting for your passkey…";
  try {
    await run();
    status.textContent = "";
  } catch (error) {
    status.textContent = error.message;
  }
}

document.getElementById("authorize-signin")?.addEventListener("click", () =>
  passkey(async () => {
    const optionsJSON = await post("/login/options", {});
    await post("/login/verify", await SimpleWebAuthnBrowser.startAuthentication({ optionsJSON }));
    location.reload();
  }),
);

const form = document.getElementById("consent");
form?.addEventListener("submit", (event) => {
  event.preventDefault();
  void passkey(async () => {
    // The profile and revocations are fixed before the challenge, which is bound to them.
    const data = new FormData(form);
    const choice = { handle: form.dataset.handle, profile: data.get("profile"), revoke: data.getAll("revoke") };
    const optionsJSON = await post("/authorize/challenge", choice);
    const response = await SimpleWebAuthnBrowser.startAuthentication({ optionsJSON });
    const { redirectTo } = await post("/authorize/approve", { ...choice, response });
    // Not a form redirect, so the page keeps `form-action 'self'`.
    location.assign(redirectTo);
  });
});
