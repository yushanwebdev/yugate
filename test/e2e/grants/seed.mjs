// Gives a running gateway a grant for `client id`, as if its owner had approved it: the token
// endpoint answers only for grants it has a record of, and some checks need it to reach the library
// (which then fetches the client's metadata) with a client of their choosing.
// Usage: node test/e2e/grants/seed.mjs <wrangler state dir> <client id> <n>
// Prints the refresh token that is current for the seeded grant.
import { createHash } from "node:crypto";
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

const [state, clientId, n] = process.argv.slice(2);
const grantId = `seed${n}`.padEnd(16, "x");
const refreshToken = `owner:${grantId}:${"s".repeat(32)}`;
const now = Date.now();
const dir = join(state, "v3", "do");
for (const name of readdirSync(dir, { recursive: true })) {
  if (!name.endsWith(".sqlite")) continue;
  const db = new DatabaseSync(join(dir, name));
  try {
    db.exec("PRAGMA busy_timeout = 5000");
    if (!db.prepare("SELECT 1 FROM sqlite_master WHERE name = 'grant_meta'").get()) continue;
    db.prepare(
      `INSERT INTO grant_meta (grant_id, grant_ref, client_id, profile_id, client_name, redirect_uri, registration, created_at, last_seen_at)
        VALUES (?, ?, ?, 'default', 'seeded', 'http://127.0.0.1:1/callback', 'cimd', ?, ?)`,
    ).run(grantId, `ref-${grantId}`, clientId, now, now);
    db.prepare("INSERT INTO oauth_kv (k, v, exp, meta) VALUES (?, ?, NULL, NULL)").run(
      `grant:owner:${grantId}`,
      JSON.stringify({
        id: grantId, clientId, userId: "owner", scope: ["mcp"], metadata: { grantRef: `ref-${grantId}` },
        refreshTokenId: createHash("sha256").update(refreshToken).digest("hex"), createdAt: Math.floor(now / 1000),
      }),
    );
    console.log(refreshToken);
    process.exit(0);
  } finally {
    db.close();
  }
}
console.error("no gateway database found");
process.exit(1);
