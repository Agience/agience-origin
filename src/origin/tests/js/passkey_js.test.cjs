/* web/passkey.js: the passkey ceremonies ask for the PRF output that is the person's custody
 * secret (architecture §61), and read it from the assertion. Run under `node --test`. */
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const PASSKEY_JS = path.resolve(__dirname, "..", "..", "web", "passkey.js");
const ctx = vm.createContext({ TextEncoder, Uint8Array, atob, btoa, crypto: globalThis.crypto });
vm.runInContext(fs.readFileSync(PASSKEY_JS, "utf8"), ctx, { filename: PASSKEY_JS });
const run = (code) => vm.runInContext(code, ctx);

test("a sign-in asks the authenticator for the custody PRF output", () => {
  const o = run('requestOptions({ challenge: "AAAA" }, true)');
  const first = o.publicKey.extensions.prf.eval.first;
  assert.equal(new TextDecoder().decode(first), "agience principal custody v1");
});

test("a step-up asks for no PRF output", () => {
  assert.equal(run('requestOptions({ challenge: "AAAA" })').publicKey.extensions, undefined);
});

test("a registered passkey is made with PRF enabled", () => {
  const o = run('creationOptions({ challenge: "AAAA", user: { id: "AAAA" } })');
  assert.deepEqual(Object.keys(o.publicKey.extensions.prf), []);
});

test("the custody secret is the assertion's PRF output, or null with none", () => {
  const out = new Uint8Array(32).fill(7).buffer;
  ctx.withPrf = { getClientExtensionResults: () => ({ prf: { results: { first: out } } }) };
  ctx.withoutPrf = { getClientExtensionResults: () => ({}) };
  assert.equal(run("custodySecret(withPrf)"), Buffer.from(out).toString("base64url"));
  assert.equal(run("custodySecret(withoutPrf)"), null);
});
