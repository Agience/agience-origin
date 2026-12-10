// Why the person is on a sign-in page, when whatever sent them here said so in `?reason=`: their
// session ended (the app's token stopped working), or they signed out. Shown in the page's
// #reason line; any other reason, or none, shows nothing.
(() => {
  const SAID = {
    session_ended: "Your session ended. Sign in again to go on.",
    signed_out: "You signed out.",
  };
  const reason = new URLSearchParams(location.search).get("reason") || "";
  const said = Object.hasOwn(SAID, reason) ? SAID[reason] : "";  // never an inherited key such as "constructor"
  const line = document.getElementById("reason");
  if (said && line) { line.textContent = said; line.classList.remove("hidden"); }
})();
