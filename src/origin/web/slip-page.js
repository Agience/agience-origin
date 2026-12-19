/* A permission slip, signed with the person's own passkey on Origin's own page: the one signing
 * screen every surface opens (an app's request, the phone Inbox, a chat's Approve).
 *
 * The app opens this page with the slip's body (`slip`, base64url JSON) and `back`, its own
 * origin, which Origin checked before serving the page. The page shows what the slip permits, the
 * request it names and when it holds. Approve asks the passkey for an assertion whose challenge is
 * the slip's digest (Mantle's `slip.challenge`: SHA-256 of the body as compact JSON with sorted
 * keys, base64url), with the person verified; Decline signs, the same way, the slip's decline
 * (Mantle's `slip.declining`: it permits nothing and names the request, else the slip itself).
 * Either signed slip is posted to `back` alone. Origin stores nothing: the assertion is the
 * signature, checked offline by anyone from the keys Origin publishes. Needs passkey.js
 * (b64uToBuf, bufToB64u). */
(function () {
  const $ = function (s) { return document.querySelector(s); }, msg = $("#msg");
  function show(t, cls) { msg.className = "msg " + (cls || "muted"); msg.textContent = t || ""; }
  /* Mantle's slip.FIELDS, always signed; and slip.CONDITIONS, signed when set. */
  const FIELDS = ["grantor", "grantee", "on", "actions", "until", "uses", "parent"];
  const CONDITIONS = ["does", "from", "revokes"];
  const q = new URLSearchParams(location.search);
  const back = (q.get("back") || "").replace(/\/+$/, "");

  /* Python's json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=False). */
  function canonical(v) {
    if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
    if (v && typeof v === "object") {
      return "{" + Object.keys(v).sort().map(function (k) {
        return JSON.stringify(k) + ":" + canonical(v[k]);
      }).join(",") + "}";
    }
    return JSON.stringify(v === undefined ? null : v);
  }
  function body(s) {
    const out = {};
    FIELDS.forEach(function (k) { out[k] = s[k] === undefined ? null : s[k]; });
    CONDITIONS.forEach(function (k) { if (s[k] !== undefined && s[k] !== null) out[k] = s[k]; });
    return out;
  }
  async function sha256(text) {
    return crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  }
  async function hex(text) {
    return Array.from(new Uint8Array(await sha256(text))).map(function (b) {
      return b.toString(16).padStart(2, "0");
    }).join("");
  }
  async function declining(s) {
    const request = s.does || { op: "sign", args: await hex(canonical(body(s))) };
    return body({ grantor: s.grantor, grantee: s.grantee, on: s.on, actions: [], until: s.until,
                  does: request });
  }

  let slip = null;
  try {
    slip = body(JSON.parse(new TextDecoder().decode(b64uToBuf(q.get("slip") || ""))));
  } catch (e) { slip = null; }
  if (!slip || !slip.grantor || !slip.grantee || !slip.on || !Array.isArray(slip.actions)) {
    show("This link does not carry a slip.", "err");
    return;
  }
  $("#what").textContent = slip.revokes
    ? "This ends the slip " + String(slip.revokes).slice(0, 12) + ", and every slip handed on from it."
    : slip.grantee + " may " + slip.actions.join(", ") + " on " + slip.on +
      (slip.uses ? ", " + slip.uses + " time" + (slip.uses === 1 ? "" : "s") : "") + ".";
  $("#request").textContent = slip.does
    ? "For " + slip.does.op + " with the arguments " + String(slip.does.args).slice(0, 12) + "." : "";
  $("#until").textContent = (slip.from ? "From " + slip.from + " " : "") + "Until " + slip.until + ".";
  /* A surface that asked for one answer (a swipe) shows that answer's button alone. */
  const only = q.get("answer");
  if (slip.revokes || only === "approve") $("#declineBtn").classList.add("hidden");
  if (only === "decline") $("#approveBtn").classList.add("hidden");
  $("#slip").classList.remove("hidden");

  function answer(message) {
    if (window.opener && back) window.opener.postMessage(message, back);
  }
  async function sign(s) {
    show("Waiting for your passkey…");
    let cred;
    try {
      cred = await navigator.credentials.get({ publicKey: {
        challenge: b64uToBuf(bufToB64u(await sha256(canonical(body(s))))),
        userVerification: "required", timeout: 120000,
      } });
    } catch (e) { cred = null; }
    if (!cred) { show("The passkey did not sign it.", "err"); return; }
    const signed = Object.assign({}, s, { sig: { webauthn: {
      credential_id: cred.id,
      authenticator_data: bufToB64u(cred.response.authenticatorData),
      client_data_json: bufToB64u(cred.response.clientDataJSON),
      signature: bufToB64u(cred.response.signature),
    } } });
    ["#approveBtn", "#declineBtn", "#cancelBtn"].forEach(function (b) { $(b).classList.add("hidden"); });
    show(s === slip ? "Signed." : "Declined.", "ok");
    answer({ type: "agience.slip-signed", slip: signed });
    setTimeout(function () { window.close(); }, 600);
  }
  $("#cancelBtn").addEventListener("click", function () {
    answer({ type: "agience.slip-cancelled" });
    window.close();
  });
  $("#approveBtn").addEventListener("click", function () { return sign(slip); });
  $("#declineBtn").addEventListener("click", async function () { return sign(await declining(slip)); });
})();
