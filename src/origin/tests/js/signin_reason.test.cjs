// `web/signin-reason.js` under stubbed browser globals: the sign-in pages say why the person is there
// when `?reason=` names it (their session ended, or they signed out), and nothing otherwise.
"use strict";
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const SRC = fs.readFileSync(path.join(__dirname, "..", "..", "web", "signin-reason.js"), "utf8");

function page(search) {
  const classes = new Set(["msg", "ok", "hidden"]);
  const line = { textContent: "", classList: { remove: (c) => classes.delete(c), add: (c) => classes.add(c) } };
  vm.runInNewContext(SRC, {
    document: { getElementById: (id) => (id === "reason" ? line : null) },
    location: { search }, URLSearchParams,
  });
  return { text: line.textContent, shown: !classes.has("hidden") };
}

test("an ended session says so and asks to sign in again", () => {
  const p = page("?reason=session_ended");
  assert.ok(p.shown);
  assert.match(p.text, /session ended/i);
  assert.match(p.text, /sign in again/i);
});

test("a sign-out says the person signed out", () => {
  const p = page("?reason=signed_out&return=x");
  assert.ok(p.shown);
  assert.match(p.text, /signed out/i);
});

test("no reason, or one it does not know, shows nothing", () => {
  for (const s of ["", "?return=x", "?reason=", "?reason=<b>hi</b>", "?reason=constructor", "?reason=__proto__", "?reason=toString"]) {
    const p = page(s);
    assert.strictEqual(p.shown, false, s);
    assert.strictEqual(p.text, "", s);
  }
});
