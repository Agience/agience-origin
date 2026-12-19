// `web/slip-page.js` under stubbed browser globals: Approve asks the passkey to sign the slip's
// digest exactly as Mantle's slip.challenge computes it, and posts the signed slip to `back` only.
"use strict";
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const WEB = path.join(__dirname, "..", "..", "web");
const SRC = fs.readFileSync(path.join(WEB, "slip-page.js"), "utf8");
const PASSKEY = fs.readFileSync(path.join(WEB, "passkey.js"), "utf8");
// mantle.slip.make("person-1", "deployment", "release-1", ["invoke", "read"],
//                  "2026-12-15T14:00:00+00:00", 1), as Python's json.dumps writes it, base64url;
// and its slip.challenge, computed by Mantle.
const SLIP = "eyJncmFudG9yIjogInBlcnNvbi0xIiwgImdyYW50ZWUiOiAiZGVwbG95bWVudCIsICJvbiI6ICJyZWxlYXNlLTEiLCAiYWN0aW9ucyI6IFsiaW52b2tlIiwgInJlYWQiXSwgInVudGlsIjogIjIwMjYtMTItMTVUMTQ6MDA6MDArMDA6MDAiLCAidXNlcyI6IDEsICJwYXJlbnQiOiBudWxsfQ";
const CHALLENGE = "xWKDEV3KyahW2rjMzcOvylvXrEkiEagB-41PChVBu9U";
const BACK = "https://my.agience.test";

// Only the slip's own block starts hidden, as slip.html writes it.
function el(sel) {
  const classes = new Set(sel === "#slip" ? ["hidden"] : []);
  return {
    textContent: "", className: "", handlers: {},
    classList: { add: (c) => classes.add(c), remove: (c) => classes.delete(c), has: (c) => classes.has(c) },
    addEventListener(ev, fn) { this.handlers[ev] = fn; },
  };
}

function page(slip, getCred, extra = "") {
  const els = {}, posted = [], asked = [];
  const ctx = {
    document: { querySelector: (s) => (els[s] = els[s] || el(s)) },
    location: { search: "?back=" + encodeURIComponent(BACK) + "&slip=" + slip + extra },
    window: { opener: { postMessage: (m, to) => posted.push([m, to]) }, close() {} },
    navigator: { credentials: { get: async (o) => { asked.push(o); return getCred(o); } } },
    setTimeout: () => 0, crypto: globalThis.crypto, TextEncoder, TextDecoder, atob, btoa,
    JSON, Object, Array, Uint8Array, String, URLSearchParams, encodeURIComponent,
  };
  vm.runInNewContext(PASSKEY + "\n" + SRC, ctx);
  return { els, posted, asked, ctx };
}

const bytes = (s) => new TextEncoder().encode(s).buffer;

test("Approve signs the slip's digest as Mantle computes it and posts it to back only", async () => {
  const { els, posted, asked, ctx } = page(SLIP, () => ({ id: "cred-1", response: {
    authenticatorData: bytes("auth"), clientDataJSON: bytes("client"), signature: bytes("sig") } }));
  assert.match(els["#what"].textContent, /deployment may invoke, read on release-1, 1 time\./);
  assert.ok(!els["#slip"].classList.has("hidden"));
  await els["#approveBtn"].handlers.click();
  assert.strictEqual(ctx.bufToB64u(asked[0].publicKey.challenge), CHALLENGE);
  assert.strictEqual(asked[0].publicKey.userVerification, "required");
  assert.strictEqual(posted.length, 1);
  const [m, to] = posted[0];
  assert.strictEqual(to, BACK);
  assert.strictEqual(m.type, "agience.slip-signed");
  assert.strictEqual(m.slip.grantee, "deployment");
  assert.deepStrictEqual(JSON.parse(JSON.stringify(m.slip.sig.webauthn)), { credential_id: "cred-1",
    authenticator_data: ctx.bufToB64u(bytes("auth")), client_data_json: ctx.bufToB64u(bytes("client")),
    signature: ctx.bufToB64u(bytes("sig")) });
  assert.strictEqual(els["#msg"].textContent, "Signed.");
});

// mantle.slip.make(... ["invoke"], ..., 1, does=slip.does("deploy", {"commit": "c4c523ce"}),
//                  from_="2026-12-15T13:00:00+00:00"), base64url, and its slip.challenge.
const REQ = "eyJncmFudG9yIjogInBlcnNvbi0xIiwgImdyYW50ZWUiOiAiZGVwbG95bWVudCIsICJvbiI6ICJyZWxlYXNlLTEiLCAiYWN0aW9ucyI6IFsiaW52b2tlIl0sICJ1bnRpbCI6ICIyMDI2LTEyLTE1VDE0OjAwOjAwKzAwOjAwIiwgInVzZXMiOiAxLCAicGFyZW50IjogbnVsbCwgImRvZXMiOiB7Im9wIjogImRlcGxveSIsICJhcmdzIjogIjc1ZDg1MTM5MjNjYTljODAxZDdjMDZmZDZjODUzZGMyYTdlM2UzMjQxNGFkZDc5OTUwNWU4N2I3ZThiNjg4ODgifSwgImZyb20iOiAiMjAyNi0xMi0xNVQxMzowMDowMCswMDowMCJ9";
const REQ_CHALLENGE = "JMiCcU42XfqZr8ami6ySE529LK8B5sgHx0j532CYAY8";
// slip.challenge(slip.declining(<SLIP above>)), computed by Mantle.
const DECLINE_CHALLENGE = "U782PuG2RB11pZpTNLNxpgiO1jzqHaVutFd1bzMr6G8";
const signs = () => ({ id: "cred-1", response: {
  authenticatorData: bytes("auth"), clientDataJSON: bytes("client"), signature: bytes("sig") } });

test("a slip naming its request and start signs both, as Mantle computes its digest", async () => {
  const { els, posted, asked, ctx } = page(REQ, signs);
  assert.match(els["#request"].textContent, /^For deploy with the arguments 75d8513923ca\.$/);
  assert.match(els["#until"].textContent, /^From 2026-12-15T13:00:00\+00:00 Until /);
  await els["#approveBtn"].handlers.click();
  assert.strictEqual(ctx.bufToB64u(asked[0].publicKey.challenge), REQ_CHALLENGE);
  assert.strictEqual(posted[0][0].slip.does.op, "deploy");
  assert.strictEqual(posted[0][0].slip.from, "2026-12-15T13:00:00+00:00");
});

test("Decline signs the slip's decline, as Mantle's slip.declining makes it", async () => {
  const { els, posted, asked, ctx } = page(SLIP, signs);
  await els["#declineBtn"].handlers.click();
  assert.strictEqual(ctx.bufToB64u(asked[0].publicKey.challenge), DECLINE_CHALLENGE);
  const [m, to] = posted[0];
  assert.strictEqual(to, BACK);
  assert.strictEqual(m.type, "agience.slip-signed");
  assert.deepStrictEqual(JSON.parse(JSON.stringify(m.slip.actions)), []);
  assert.deepStrictEqual(JSON.parse(JSON.stringify(m.slip.does)), { op: "sign",
    args: "c56283115dcac9a856dab8cccdc3afca5bd7ac492211a801fb8d4f0a1541bbd5" });
  assert.strictEqual(els["#msg"].textContent, "Declined.");
});

test("a swipe's answer shows that answer's button alone", () => {
  const yes = page(SLIP, signs, "&answer=approve").els, no = page(SLIP, signs, "&answer=decline").els;
  assert.ok(!yes["#approveBtn"].classList.has("hidden") && yes["#declineBtn"].classList.has("hidden"));
  assert.ok(no["#approveBtn"].classList.has("hidden") && !no["#declineBtn"].classList.has("hidden"));
});

test("a refused passkey posts nothing", async () => {
  const { els, posted } = page(SLIP, () => { throw new Error("NotAllowedError"); });
  await els["#approveBtn"].handlers.click();
  assert.deepStrictEqual(posted, []);
  assert.match(els["#msg"].textContent, /did not sign/);
});

test("a link without a slip shows nothing to approve", () => {
  const { els } = page("bm90LWpzb24", () => null);
  assert.ok(!els["#slip"] || els["#slip"].classList.has("hidden"), "the slip is not shown");
  assert.match(els["#msg"].textContent, /does not carry a slip/);
});
