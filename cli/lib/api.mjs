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
  profile_exists: () => "That profile already exists.",
  label_exists: () => "That label is already taken.",
  unknown_profile: () => "There is no such profile.",
  unknown_connection: () => "There is no such connection.",
  invalid_id: () => "A grant id is the 16 characters `yugate grant list` shows.",
  unknown_grant: () => "There is no such grant. See: yugate grant list",
  temporarily_unavailable: () => "The gateway is busy with that grant. Try again in a moment.",
  not_in_profile: () => "That connection is not in that profile.",
  kek_missing: (b) => `The gateway has no key-encryption key ${printable(b.kekId)} configured.`,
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
