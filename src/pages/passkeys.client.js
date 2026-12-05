/* global document, location, fetch, SimpleWebAuthnBrowser */
// Served as /assets/passkeys.js. Runs the ceremony of whichever button the page has.
const messages = {
  wrong_secret: "That setup secret is wrong.",
  too_many_tries: "Too many tries. Wait and try again.",
  setup_closed: "Setup is closed.",
  recent_sign_in_required: "Sign in again, then add the passkey.",
  sign_in_required: "Sign in first.",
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

function on(id, run) {
  document.getElementById(id)?.addEventListener("click", async () => {
    const status = document.getElementById("status");
    status.textContent = "Waiting for your passkey…";
    try {
      status.textContent = (await run()) ?? "";
    } catch (error) {
      status.textContent = error.message;
    }
  });
}

async function register(base, body) {
  const optionsJSON = await post(`${base}/options`, body);
  await post(`${base}/verify`, await SimpleWebAuthnBrowser.startRegistration({ optionsJSON }));
}

on("register", async () => {
  await register("/setup", { secret: document.getElementById("secret").value });
  location.assign("/login");
});

on("signin", async () => {
  const optionsJSON = await post("/login/options", {});
  await post("/login/verify", await SimpleWebAuthnBrowser.startAuthentication({ optionsJSON }));
  location.assign("/passkeys");
});

on("add", async () => {
  await register("/passkeys", {});
  location.reload();
});
