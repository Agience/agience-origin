/* Agience Origin — the step-up that joins a first provider sign-in to the account it claims.
 * Needs app.js (post, get, qs) and passkey.js (requestOptions, assertionJSON). */
const $ = (s) => document.querySelector(s);
const msg = $("#msg");
function show(t, cls) { msg.className = "msg " + (cls || "muted"); msg.textContent = t || ""; }
const claim = qs("claim") || "";
const base = "/auth/link-claim/" + encodeURIComponent(claim);

function done(r) {
  if (r.ok && r.data && r.data.redirect) { location.replace(r.data.redirect); return; }
  show(r.detail || ("Could not confirm (" + r.status + ")"), "err");
}

(async function () {
  const r = await get(base);
  if (!r.ok) { $("#lead").textContent = r.detail || "This sign-in has expired. Sign in again."; return; }
  const d = r.data;
  // textContent only: the provider label is operator configuration.
  $("#lead").textContent = "An account already uses this email. Confirm it is yours to sign in to it with "
    + d.provider + " from now on.";
  if (d.passkey) $("#passkeyBtn").classList.remove("hidden");
  if (d.code) $("#sendBtn").classList.remove("hidden");
  if (d.passkey && d.code) $("#sep").classList.remove("hidden");
  if (!d.passkey && !d.code) show("This account has no passkey and this node sends no email codes, so it cannot be confirmed here.", "err");
})();

$("#passkeyBtn").onclick = async () => {
  const b = $("#passkeyBtn"); b.disabled = true; show("Waiting for your passkey…");
  try {
    const o = await post(base + "/passkey-options", {});
    if (!o.ok) { show(o.detail || "No passkey challenge", "err"); return; }
    const cred = await navigator.credentials.get(requestOptions(o.data));
    done(await post(base + "/passkey", { credential: assertionJSON(cred), challenge: o.data.challenge }));
  } catch (e) {
    show("The passkey was not used.", "err");
  } finally { b.disabled = false; }
};

$("#sendBtn").onclick = async () => {
  const b = $("#sendBtn"); b.disabled = true;
  const r = await post(base + "/code", {});
  b.disabled = false;
  if (!r.ok) { show(r.detail || ("Could not send a code (" + r.status + ")"), "err"); return; }
  $("#codeForm").classList.remove("hidden");
  $("#code").focus();
  show("A code is on its way to " + (r.data.email || "the account's address") + ".", "muted");
};

$("#codeForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const b = $("#verifyBtn"); b.disabled = true; show("Checking…");
  done(await post(base + "/verify", { code: $("#code").value.trim() }));
  b.disabled = false;
});
