// The vendored conformance reference server (ADR-0008): its SOURCE check, and running it.
/* global setTimeout */
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { createConnection, createServer } from "node:net";
import { join } from "node:path";
import process from "node:process";
import { fileURLToPath, URL } from "node:url";

const local = (path) => fileURLToPath(new URL(path, import.meta.url));
export const REFERENCE_DIR = local("../conformance-ref");

/** Differences between the directory and its SOURCE file; empty when they agree. */
export function verifySource(dir = REFERENCE_DIR) {
  const source = readFileSync(join(dir, "SOURCE"), "utf8");
  const listed = new Map([...source.matchAll(/^([0-9a-f]{64}) {2}(\S+)/gm)].map(([, hash, file]) => [file, hash]));
  const errors = [];
  if (!/^commit: [0-9a-f]{40}$/m.test(source)) errors.push("SOURCE: no commit");
  if (!listed.has("everything-server.ts")) errors.push("SOURCE: everything-server.ts not listed");
  // Dot entries are tool litter (.DS_Store); nothing imports them.
  const present = readdirSync(dir).filter((f) => f !== "SOURCE" && !f.startsWith("."));
  for (const [file, hash] of listed) {
    if (!present.includes(file)) errors.push(`${file}: missing`);
    else if (createHash("sha256").update(readFileSync(join(dir, file))).digest("hex") !== hash) {
      errors.push(`${file}: hash differs from SOURCE`);
    }
  }
  for (const file of present) if (!listed.has(file)) errors.push(`${file}: not listed in SOURCE`);
  return errors;
}

const freePort = () =>
  new Promise((resolve) => {
    const server = createServer().listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
const accepts = (port) =>
  new Promise((resolve) => {
    const socket = createConnection(port, "127.0.0.1", () => {
      socket.destroy();
      resolve(true);
    });
    socket.on("error", () => resolve(false));
  });

/** Runs the server only if SOURCE verifies. It has no recorder or control API of its own. */
export async function startReference() {
  const errors = verifySource();
  if (errors.length) throw new Error(`reference server: ${errors.join("; ")}`);
  const port = await freePort();
  let output = "";
  const child = spawn(
    process.execPath,
    ["--import", "tsx", "--import", local("loopback.mjs"), join(REFERENCE_DIR, "everything-server.ts")],
    {
      cwd: local("../../.."),
      // Not the repo's tsconfig: its verbatimModuleSyntax keeps the server's type-only imports.
      env: { ...process.env, PORT: String(port), TSX_TSCONFIG_PATH: local("../tsconfig.ref.json") },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  const keep = (chunk) => (output = (output + chunk).slice(-64_000));
  child.stdout.on("data", keep);
  child.stderr.on("data", keep);
  const exited = new Promise((resolve) => child.once("exit", resolve));
  const close = async () => {
    child.kill("SIGKILL");
    await exited;
  };
  for (let i = 0; i < 200; i++) {
    if (child.exitCode !== null) break;
    if (output.includes("listening on") && (await accepts(port))) {
      return { name: "conf", port, url: `http://127.0.0.1:${port}`, output: () => output, close };
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  await close();
  throw new Error(`reference server did not start:\n${output}`);
}
