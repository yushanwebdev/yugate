// The admin session on disk: a 0600 file in a 0700 directory, refused if either is wider
// (ADR-0002). Not the Keychain: `security -w <value>` shows the token in the process list.
import { randomBytes } from "node:crypto";
import { chmodSync, lstatSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import process from "node:process";
import { CliError } from "./error.mjs";

const directory = () =>
  process.env.YUGATE_CONFIG_DIR ||
  join(process.env.XDG_CONFIG_HOME || join(homedir(), ".config"), "yugate");
const file = () => join(directory(), "session.json");

/** False when there is nothing there; throws for anything others could read, write or replace. */
function ownOnly(path, kind, mode) {
  let found;
  try {
    found = lstatSync(path);
  } catch (error) {
    if (error.code === "ENOENT") return false;
    throw error;
  }
  const right = kind === "directory" ? found.isDirectory() : found.isFile();
  if (!right || found.uid !== process.getuid?.() || found.mode & 0o077) {
    throw new CliError(
      `Refusing ${path}: its permissions must be ${mode} on a ${kind} you own (chmod ${mode} ${path}).`,
    );
  }
  return true;
}

/** Makes the directory if needed, and checks it before there is a session to put there. */
export function prepareSession() {
  mkdirSync(directory(), { recursive: true, mode: 0o700 });
  ownOnly(directory(), "directory", "700");
  ownOnly(file(), "file", "600");
}

export function readSession() {
  if (!ownOnly(directory(), "directory", "700") || !ownOnly(file(), "file", "600")) return null;
  return JSON.parse(readFileSync(file(), "utf8"));
}

export function writeSession(value) {
  prepareSession();
  const partial = `${file()}.${randomBytes(6).toString("hex")}`;
  writeFileSync(partial, JSON.stringify(value), { mode: 0o600, flag: "wx" });
  chmodSync(partial, 0o600);
  renameSync(partial, file());
}
