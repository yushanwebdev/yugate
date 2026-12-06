// Calls the admin API with the stored session.
import process from "node:process";
import { CliError } from "./error.mjs";
import { gatewayOrigin, send } from "./gateway.mjs";
import { readSession } from "./session.mjs";
import { printable } from "./text.mjs";

const SIGN_IN = "Run: yugate login";

const messages = {
  invalid_session: () => `Your admin session has ended. ${SIGN_IN}`,
  step_up_required: () => `That change needs a passkey sign-in from the last 10 minutes. ${SIGN_IN}`,
  invalid_name: () => "A profile name is 1 to 16 lowercase letters, digits and single inner hyphens.",
  invalid_label: () => "A connection label is 1 to 16 lowercase letters, digits and single inner hyphens.",
  invalid_url: () => "The upstream URL must be https on port 443, with a host name and no user or fragment.",
  invalid_api_key: () => "That API key cannot be sent in an HTTP header.",
  invalid_api_key_header: () => "--api-key-header takes a plain header name (letters, digits and - only), not one yugate or HTTP itself uses (Host, Cookie, Content-*, Mcp-*).",
  profile_exists: () => "That profile already exists.",
  label_exists: () => "That label is already taken.",
  unknown_profile: () => "There is no such profile.",
  unknown_connection: () => "There is no such connection.",
  invalid_id: () => "A grant id is the 16 characters `yugate grant list` shows.",
  unknown_grant: () => "There is no such grant. See: yugate grant list",
  temporarily_unavailable: () => "The gateway is busy with that grant. Try again in a moment.",
  not_in_profile: () => "That connection is not in that profile.",
  kek_missing: (b) => `The gateway has no key-encryption key ${printable(b.kekId)} configured.`,
  invalid_client_id: () => "The OAuth client ID cannot be sent as given, or a client secret came without one.",
  invalid_client_secret: () => "That client secret cannot be sent in an HTTP header.",
  no_registration: () =>
    "yugate cannot register with that server: it takes no Client ID Metadata Document yugate can serve, and no Dynamic Client Registration. Register a client there and pass --oauth-client-id.",
  discovery_failed: (b) =>
    `The server did not describe how to sign in${b.reason ? ` (${printable(b.reason)})` : ""}. Nothing was saved.`,
  registration_failed: (b) =>
    `The server refused to register yugate${b.reason ? ` (${printable(b.reason)})` : ""}. Nothing was saved.`,
  needs_signin: () => "That connection is not signed in yet. Run: yugate connection signin <label>",
  not_oauth: () => "That connection does not sign in with OAuth.",
  invalid: () => "Give the label of a connection.",
  upstream_failed: (b) =>
    `The upstream server did not list its tools${b.reason ? ` (${printable(b.reason)})` : ""}. Nothing was saved.`,
};

export async function admin(path, body) {
  const stored = readSession();
  const named = process.env.YUGATE_URL;
  if (!stored || (named && gatewayOrigin(named) !== stored.gateway)) {
    throw new CliError(`Not signed in. ${SIGN_IN} --url <gateway>`);
  }
  const answer = await send(gatewayOrigin(stored.gateway), path, {
    body,
    headers: { Authorization: `Bearer ${stored.session}` },
  });
  if (answer.status < 300) return answer.body;
  const known = Object.hasOwn(messages, answer.body.error) && messages[answer.body.error];
  throw new CliError(known ? known(answer.body) : `The gateway answered ${answer.status}.`);
}
