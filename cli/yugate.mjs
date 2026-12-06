#!/usr/bin/env node
// The `yugate` command line: manages a gateway's profiles and connections with an admin session it
// gets from a passkey sign-in in the browser (ADR-0002). Node's own modules only.
import process from "node:process";
import { parseArgs } from "node:util";
import { admin } from "./lib/api.mjs";
import { CliError } from "./lib/error.mjs";
import { login } from "./lib/login.mjs";
import { input } from "./lib/prompt.mjs";
import { printable } from "./lib/text.mjs";

const USAGE = `usage:
  yugate login [--url <gateway>] [--no-browser]
  yugate profile create <name>
  yugate profile list
  yugate profile add <profile> <connection>
  yugate profile remove <profile> <connection>
  yugate connection add <label> <url> [--profile <name>]... (--api-key-stdin | --no-auth) [--yes]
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

/** Shows what saving would do, and saves only on a yes. */
async function connectionAdd(label, url, options) {
  if (options["api-key-stdin"] && options["no-auth"]) throw new CliError("Use --api-key-stdin or --no-auth, not both.");
  if (!options["api-key-stdin"] && !options["no-auth"]) {
    throw new CliError("Pass --api-key-stdin or --no-auth. Signing in to an OAuth server is not built yet.");
  }
  const from = input();
  try {
    const request = { label, url, profiles: options.profile ?? [], auth: options["no-auth"] ? "none" : "api_key" };
    if (request.auth === "api_key") {
      request.apiKey = await from.secret("API key: ");
      if (!request.apiKey) throw new CliError("No API key was given on standard input.");
    }
    const { tools, profiles } = await admin("/admin/connections/preview", request);
    say(`${printable(label)} → ${printable(url)}`);
    say(`\nTools (${tools.length}):`);
    for (const tool of tools) say(`  ${printable(tool.name, 80)}  ${printable(tool.description, 100)}`.trimEnd());
    say("\nIt joins these profiles, next to their connections:");
    for (const profile of profiles) say(`  ${printable(profile.name)}: ${names(profile.connections)}`);
    say();
    if (!options.yes && !/^y(es)?$/i.test(await from.line("Add this connection? [y/N] "))) {
      throw new CliError("Nothing was saved.");
    }
    const saved = await admin("/admin/connections", request);
    say(`Added ${printable(saved.label)} to ${names(saved.profiles)}.`);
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
      "no-auth": { type: "boolean" },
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
