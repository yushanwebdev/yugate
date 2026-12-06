// The reference server and its SOURCE file, canaries, and the launcher later stages use.
/* global fetch, setTimeout */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { makeCanaries } from "../lib/canaries.mjs";
import { REFERENCE_DIR, startReference, verifySource } from "../lib/reference.mjs";
import { connect } from "./helpers.mjs";

const dir = mkdtempSync(join(tmpdir(), "fixtures-"));
after(() => rmSync(dir, { recursive: true, force: true }));

test("[fix-conf-source] the vendored reference server matches SOURCE, and a change is seen", () => {
  assert.deepEqual(verifySource(), []);
  assert.match(readFileSync(join(REFERENCE_DIR, "SOURCE"), "utf8"), /^commit: [0-9a-f]{40}$/m);
  const copy = join(dir, "ref");
  cpSync(REFERENCE_DIR, copy, { recursive: true });
  writeFileSync(join(copy, "everything-server.ts"), "// edited\n", { flag: "a" });
  writeFileSync(join(copy, "extra.ts"), "");
  assert.deepEqual(verifySource(copy), ["everything-server.ts: hash differs from SOURCE", "extra.ts: not listed in SOURCE"]);
});

test("[fix-conf-server] the reference server runs on loopback only and serves both eras", async () => {
  const fixture = await startReference({});
  try {
    for (const era of ["modern", "legacy"]) {
      const client = await connect(fixture, { era });
      const result = await client.callTool({ name: "test_simple_text", arguments: {} });
      assert.equal(result.content[0].type, "text");
      await client.close();
    }
    assert.match(fixture.output(), /listening on 127\.0\.0\.1/);
  } finally {
    await fixture.close();
  }
});

test("[fix-canaries] secrets differ per run and carry characters that change when encoded", () => {
  const [a, b] = [makeCanaries(), makeCanaries()];
  for (const name of ["workAccount", "personalAccount", "keyfixKey"]) {
    assert.notEqual(a[name], b[name]);
    assert.ok(a[name].length >= 32, name);
    assert.notEqual(encodeURIComponent(a[name]), a[name]);
  }
  assert.notEqual(JSON.stringify(a.keyfixKey).slice(1, -1), a.keyfixKey);
  assert.notEqual(a.preRegisteredClient.client_secret, b.preRegisteredClient.client_secret);
});

test("[fix-launcher] starts every fixture and writes a manifest the gateway can use", async () => {
  const manifestFile = join(dir, "manifest.json");
  const child = spawn("node", ["scripts/fixtures.mjs", "--manifest", manifestFile, "--record-dir", join(dir, "records")], { stdio: "inherit" });
  const exited = new Promise((resolve) => child.once("exit", resolve));
  try {
    for (let i = 0; i < 100 && !existsSync(manifestFile) && child.exitCode === null; i++) {
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    const manifest = JSON.parse(readFileSync(manifestFile, "utf8"));
    const names = ["oauthfix", "keyfix", "cimd", "elsewhere", "conf"];
    assert.deepEqual(Object.keys(JSON.parse(manifest.env.YUGATE_DEV_ORIGINS)), names.map((n) => `https://${n}.test`));
    assert.match(manifest.env.YUGATE_DEV_DOH_URL, /^http:\/\/127\.0\.0\.1:\d+\/dns-query$/);
    assert.ok(manifest.canaries.keyfixKey);
    assert.equal((await fetch(`${manifest.fixtures.cimdfix.url}/modern.json`)).status, 200);
    assert.equal((await fetch(`${manifest.fixtures.elsewhere.control}/requests`)).status, 200);
    assert.match(readFileSync(join(dir, "records", "cimdfix.jsonl"), "utf8"), /"path":"\/modern\.json"/);
  } finally {
    child.kill("SIGTERM");
  }
  assert.equal(await exited, 0);
});
