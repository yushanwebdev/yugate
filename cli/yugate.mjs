#!/usr/bin/env node
// The `yugate` command line: manages a gateway's profiles and connections with an admin session it
// gets from a passkey sign-in in the browser (ADR-0002). Node's own modules only.
import process from "node:process";
import { parseArgs } from "node:util";
import { admin } from "./lib/api.mjs";
import { CliError } from "./lib/error.mjs";
import { login, openBrowser } from "./lib/login.mjs";
import { input } from "./lib/prompt.mjs";
import { printable } from "./lib/text.mjs";

const USAGE = `usage:
  yugate login [--url <gateway>] [--no-browser]
  yugate profile create <name>
  yugate profile list
  yugate profile add <profile> <connection>
  yugate profile remove <profile> <connection>
  yugate connection add <label> <url> [--profile <name>]... (--api-key-stdin [--api-key-header <name>] | --no-auth | --oauth) [--yes]
      with --oauth: [--oauth-client-id <id> [--client-secret-stdin]] for a client registered by hand;
      the connection is saved in no profile: sign in, then confirm its tools
  yugate connection signin <label> [--no-browser]
  yugate connection confirm <label> [--profile <name>]... [--yes]
      after signing in: shows the tools and adds the connection to the profiles it was added for
      (--profile, if given, must name exactly those)
  yugate connection list
  yugate grant list [--json]
  yugate grant revoke <grant-id>

--url (or YUGATE_URL) names the gateway; it is remembered after a sign-in.`;

const say = (line = "") => process.stdout.write(`${line}\n`);
const names = (list) => (list.length ? list.map((item) => printable(item)).join(", ") : "(none)");
const table = (rows) => {
  const widths = rows[0]?.map((_, i) => Math.max(...rows.map((row) => row[i].length))) ?? [];
  for (const row of rows) say(row.map((cell, i) => cell.padEnd(widths[i])).join("  ").trimEnd());
};

async function profileList() {
  const { profiles } = await admin("/admin/profiles");
  table(profiles.map((p) => [printable(p.name), names(p.connections)]));
}

async function connectionList() {
  const { connections } = await admin("/admin/connections");
  table(
    connections.map((c) => [
      printable(c.label),
      printable(c.auth),
      c.missingKek ? `key ${printable(c.missingKek)} not configured` : printable(c.status),
      printable(c.url),
      names(c.profiles),
    ]),
  );
}

const when = (ms) => (ms === null ? "-" : new Date(ms).toISOString().slice(0, 16).replace("T", " "));

/** Every approval, with what it covers and when it ends; `--json` prints the gateway's answer as it is. */
async function grantList(options) {
  const { grants } = await admin("/admin/grants");
  if (options.json) return say(JSON.stringify(grants, null, 2));
  if (!grants.length) return say("No grants.");
  table([
    ["ID", "CLIENT", "HOW", "PROFILE", "APPROVED", "LAST USED", "ENDS", "STATE"],
    ...grants.map((g) => [
      printable(g.id),
      printable(g.clientName, 40),
      printable(g.registration),
      printable(g.profile.name ?? g.profile.id),
      when(g.createdAt),
      when(g.lastSeenAt),
      g.status === "active" ? when(g.expiresAt) : "-",
      g.status === "revoked" ? `revoked (${printable(g.revokeReason ?? "")})${g.cleanupPending ? ", cleaning up" : ""}` : printable(g.status),
    ]),
  ]);
}

async function grantRevoke(id) {
  const { status } = await admin("/admin/grants/revoke", { id });
  say(status === "already_revoked" ? `Grant ${printable(id)} was already revoked.` : `Revoked grant ${printable(id)}.`);
}

/** The command that confirms a pending connection for the profiles it was added for. */
const confirmCommand = (label, profiles) =>
  `yugate connection confirm ${printable(label)}${profiles.map((name) => ` --profile ${printable(name)}`).join("")}`;

/** The sign-in link for an OAuth connection: shown, and opened unless `--no-browser`. */
async function connectionSignin(label, options) {
  const { url, pendingProfiles } = await admin("/admin/connections/signin", { label });
  say(`Sign in to ${printable(label)} with your passkey, then at the upstream server. The link works once, for 5 minutes:`);
  say(url);
  if (!options["no-browser"]) openBrowser(url);
  // Only a connection that was never confirmed has a confirmation to run; it is for the profiles it was added for.
  if (pendingProfiles) say(`\nWhen you have signed in, run: ${confirmCommand(label, pendingProfiles)}`);
}

/** After sign-in: shows the tools the connection would pass on, and adds it to profiles only on a yes. */
async function connectionConfirm(label, options) {
  const request = { label, profiles: options.profile ?? [] };
  const { tools, profiles, previewToken } = await admin("/admin/connections/tools", request);
  say(`${printable(label)}\n\nTools (${tools.length}):`);
  for (const tool of tools) say(`  ${printable(tool.name, 80)}  ${printable(tool.description, 100)}`.trimEnd());
  say("\nIt would join these profiles, next to their connections:");
  for (const profile of profiles) say(`  ${printable(profile.name)}: ${names(profile.connections)}`);
  say();
  const from = input();
  try {
    if (!options.yes && !/^y(es)?$/i.test(await from.line("Add this connection to those profiles? [y/N] "))) {
      throw new CliError("It stays in no profile, so no harness sees it.");
    }
  } finally {
    from.close();
  }
  // The token ties the yes to what was shown: if the tools or the profiles change meanwhile, it is refused.
  const saved = await admin("/admin/connections/confirm", { label, previewToken });
  say(`Added ${printable(saved.label)} to ${names(saved.profiles)}.`);
}

/** Shows what saving would do, and saves only on a yes. */
async function connectionAdd(label, url, options) {
  const ways = ["api-key-stdin", "no-auth", "oauth"].filter((way) => options[way]);
  if (ways.length > 1) throw new CliError("Use only one of --api-key-stdin, --no-auth and --oauth.");
  if (!ways.length) throw new CliError("Pass --api-key-stdin, --no-auth or --oauth.");
  if ((options["oauth-client-id"] || options["client-secret-stdin"]) && !options.oauth) {
    throw new CliError("--oauth-client-id and --client-secret-stdin go with --oauth.");
  }
  if (options["client-secret-stdin"] && !options["oauth-client-id"]) {
    throw new CliError("--client-secret-stdin needs --oauth-client-id.");
  }
  if (options["api-key-header"] !== undefined && !options["api-key-stdin"]) {
    throw new CliError("--api-key-header goes with --api-key-stdin.");
  }
  const from = input();
  try {
    const request = { label, url, profiles: options.profile ?? [], auth: options.oauth ? "oauth" : options["no-auth"] ? "none" : "api_key" };
    if (request.auth === "api_key") {
      request.apiKey = await from.secret("API key: ");
      if (!request.apiKey) throw new CliError("No API key was given on standard input.");
      if (options["api-key-header"] !== undefined) request.apiKeyHeader = options["api-key-header"];
    }
    if (request.auth === "oauth" && options["oauth-client-id"]) {
      request.oauthClientId = options["oauth-client-id"];
      if (options["client-secret-stdin"]) {
        request.clientSecret = await from.secret("Client secret: ");
        if (!request.clientSecret) throw new CliError("No client secret was given on standard input.");
      }
    }
    const { tools, oauth, profiles } = await admin("/admin/connections/preview", request);
    say(`${printable(label)} → ${printable(url)}`);
    if (oauth) {
      const how = { pre: "the client you gave", cimd: "a Client ID Metadata Document yugate serves", dcr: "Dynamic Client Registration" }[oauth.registration];
      say(`\nSign-in server: ${printable(oauth.issuer)}`);
      say(`yugate would identify itself with ${how ?? printable(oauth.registration)}.`);
      say("Its tools are listed after you sign in. Until you confirm them it is in no profile.");
    } else {
      say(`\nTools (${tools.length}):`);
      for (const tool of tools) say(`  ${printable(tool.name, 80)}  ${printable(tool.description, 100)}`.trimEnd());
    }
    say(oauth ? "\nAfter you confirm its tools it would join these profiles, next to their connections:" : "\nIt joins these profiles, next to their connections:");
    for (const profile of profiles) say(`  ${printable(profile.name)}: ${names(profile.connections)}`);
    say();
    if (!options.yes && !/^y(es)?$/i.test(await from.line(oauth ? "Register this connection? [y/N] " : "Add this connection? [y/N] "))) {
      throw new CliError("Nothing was saved.");
    }
    const saved = await admin("/admin/connections", request);
    if (oauth) {
      // Saved in no profile: no harness sees it before the owner has seen its tools.
      say(`Registered ${printable(saved.label)}. It is in no profile yet.`);
      say(`Next: yugate connection signin ${printable(saved.label)}`);
      say(`Then: ${confirmCommand(saved.label, saved.pendingProfiles ?? profiles.map((p) => p.name))}`);
    } else {
      say(`Added ${printable(saved.label)} to ${names(saved.profiles)}.`);
    }
  } finally {
    from.close();
  }
}

const commands = {
  login: { args: 0, run: (_args, options) => login(options) },
  "profile create": {
    args: 1,
    run: async ([name]) => {
      await admin("/admin/profiles", { name });
      say(`Created profile ${printable(name)}.`);
    },
  },
  "profile list": { args: 0, run: profileList },
  "profile add": {
    args: 2,
    run: async ([profile, connection]) => {
      await admin("/admin/profiles/add", { profile, connection });
      say(`Added ${printable(connection)} to ${printable(profile)}.`);
    },
  },
  "profile remove": {
    args: 2,
    run: async ([profile, connection]) => {
      await admin("/admin/profiles/remove", { profile, connection });
      say(`Removed ${printable(connection)} from ${printable(profile)}.`);
    },
  },
  "connection add": { args: 2, run: ([label, url], options) => connectionAdd(label, url, options) },
  "connection signin": { args: 1, run: ([label], options) => connectionSignin(label, options) },
  "connection confirm": { args: 1, run: ([label], options) => connectionConfirm(label, options) },
  "connection list": { args: 0, run: connectionList },
  "grant list": { args: 0, run: (_args, options) => grantList(options) },
  "grant revoke": { args: 1, run: ([id]) => grantRevoke(id) },
};

async function main(argv) {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      url: { type: "string" },
      "no-browser": { type: "boolean" },
      profile: { type: "string", multiple: true },
      "api-key-stdin": { type: "boolean" },
      "api-key-header": { type: "string" },
      "no-auth": { type: "boolean" },
      oauth: { type: "boolean" },
      "oauth-client-id": { type: "string" },
      "client-secret-stdin": { type: "boolean" },
      yes: { type: "boolean" },
      json: { type: "boolean" },
      help: { type: "boolean" },
    },
  });
  if (values.help) return say(USAGE);
  const words = positionals[0] === "login" ? 1 : 2;
  const name = positionals.slice(0, words).join(" ");
  const args = positionals.slice(words);
  const command = Object.hasOwn(commands, name) ? commands[name] : undefined;
  if (!command || args.length !== command.args) throw new CliError(USAGE);
  await command.run(args, values);
}

try {
  await main(process.argv.slice(2));
} catch (error) {
  const known = error instanceof CliError || error.code?.startsWith?.("ERR_PARSE_ARGS");
  process.stderr.write(`${known ? error.message : `yugate: ${error.message}`}\n`);
  process.exitCode = 1;
}
