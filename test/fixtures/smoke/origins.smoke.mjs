// cimdfix, elsewhere and dohfix.
/* global fetch */
import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { startCimdfix } from "../cimdfix.mjs";
import { startDohfix } from "../dohfix.mjs";
import { startElsewhere } from "../elsewhere.mjs";
import { isPublicAnswer } from "./public.mjs";
import { control, requests } from "./helpers.mjs";

let cimd;
let elsewhere;
let doh;
before(async () => {
  [cimd, elsewhere, doh] = await Promise.all([startCimdfix({}), startElsewhere({}), startDohfix({})]);
});
after(() => Promise.all([cimd, elsewhere, doh].map((f) => f?.close())));

const document = async (path) => (await fetch(`${cimd.url}${path}`)).json();

test("[fix-cimdfix-documents] normal, HTML and changeable metadata documents", async () => {
  for (const path of ["/modern.json", "/html.json", "/changeable.json"]) {
    const response = await fetch(`${cimd.url}${path}`);
    assert.equal(response.headers.get("cache-control"), "no-store");
    const body = await response.json();
    assert.equal(body.client_id, `https://cimd.test${path}`);
    assert.ok(body.client_name && body.redirect_uris.length > 0);
    assert.equal(body.token_endpoint_auth_method, "none");
  }
  assert.match((await document("/html.json")).client_name, /<img /);
  const redirect_uris = ["http://127.0.0.1:1234/other"];
  await control(cimd, "PUT", "/documents/changeable.json", { client_name: "Changed", redirect_uris });
  assert.deepEqual((await document("/changeable.json")).redirect_uris, redirect_uris);
  assert.equal((await fetch(`${cimd.url}/missing.json`)).status, 404);
  assert.ok((await requests(cimd)).some((r) => r.path === "/html.json" && r.status === 200));
});

test("[fix-cimdfix-slow] slow documents hang until released", async () => {
  await control(cimd, "POST", "/reset");
  let done = 0;
  const fetches = [1, 2, 3, 4].map((i) => document(`/slow-${i}.json`).then((d) => (done++, d)));
  assert.equal((await control(cimd, "GET", "/barriers/slow/wait?n=4")).status, 200);
  assert.equal(done, 0);
  await control(cimd, "POST", "/barriers/slow/release");
  assert.deepEqual((await Promise.all(fetches)).map((d) => d.client_id), [1, 2, 3, 4].map((i) => `https://cimd.test/slow-${i}.json`));
});

test("[fix-elsewhere-record] answers nothing useful and records everything", async () => {
  const response = await fetch(`${elsewhere.url}/moved?x=1`, { method: "POST", headers: { Authorization: "Bearer leaked" }, body: "secret" });
  assert.equal(response.status, 404);
  assert.equal(await response.text(), "");
  const [entry] = await requests(elsewhere);
  assert.deepEqual(
    [entry.fixture, entry.method, entry.path, entry.query, entry.headers.authorization, entry.body],
    ["elsewhere", "POST", "/moved", "?x=1", "Bearer leaked", "secret"],
  );
});

const lookup = async (name, type = "A") => fetch(`${doh.url}/dns-query?name=${name}&type=${type}`, { headers: { Accept: "application/dns-json" } });
const answer = async (name, type) => (await lookup(name, type)).json();
const data = async (name, type) => ((await answer(name, type)).Answer ?? []).map((a) => a.data);

test("[fix-dohfix-table] answers every case of the Needs list from its table", async () => {
  for (const name of ["oauthfix.test", "keyfix.test", "cimd.test", "elsewhere.test", "conf.test", "public.test"]) {
    assert.ok(isPublicAnswer(await data(name, "A")), name);
  }
  const addresses = {
    "private.test": ["A", "10.0.0.1"],
    "loopback.test": ["A", "127.0.0.1"],
    "linklocal.test": ["A", "169.254.169.254"],
    "mapped.test": ["AAAA", "::ffff:10.0.0.1"],
    "nat64.test": ["AAAA", "64:ff9b::a00:1"],
    "6to4.test": ["AAAA", "2002:a00:1::1"],
    "teredo.test": ["AAAA", "2001:0:4136:e378:8000:63bf:f5ff:fffe"],
  };
  for (const [name, [type, address]] of Object.entries(addresses)) assert.deepEqual(await data(name, type), [address], name);
  assert.deepEqual(await data("cname.test"), ["alias.public.test", "93.184.216.34"]);
  assert.deepEqual(await data("cname-internal.test"), ["metadata.internal", "93.184.216.34"]);
  assert.equal((await answer("servfail.test")).Status, 2);
  assert.equal((await answer("unknown.test")).Status, 3);
  assert.equal((await answer("truncated.test")).TC, true);
  assert.deepEqual(await data("empty.test"), []);
  assert.equal((await lookup("error.test")).status, 500);
});

test("[fix-dohfix-control] the table can be changed and lookups are recorded", async () => {
  await control(doh, "POST", "/reset");
  await control(doh, "PUT", "/table", { "keyfix.test": { a: ["10.1.2.3"], ttl: 0 } });
  const rebound = await answer("keyfix.test");
  assert.deepEqual(rebound.Answer.map((a) => [a.data, a.TTL]), [["10.1.2.3", 0]]);
  await control(doh, "POST", "/reset");
  assert.ok(isPublicAnswer(await data("keyfix.test")));
  const recorded = await requests(doh);
  assert.ok(recorded.some((r) => r.query.includes("name=keyfix.test")));
});
