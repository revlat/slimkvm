"use strict";
// slimkvm account menu, loaded by app.js when "Account" is opened the first time:
// change the password, switch the two-factor login (TOTP) on or off.
(() => {
const $ = (id) => document.getElementById(id);

function msg(text, ok = false) {
  $("account-msg").textContent = text;
  $("account-msg").classList.toggle("ok", ok);
}
async function post(what, body = {}) {
  const r = await fetch(`/api/account/${what}`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  if (r.status === 401) { location.replace("/login?expired"); throw new Error("login required"); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || r.statusText);
  return j;
}
const val = (id) => $(id).value;
const clear = (...ids) => ids.forEach((id) => { $(id).value = ""; });
async function run(fn) {
  msg("…");
  try { await fn(); } catch (e) { msg(e.message); }
}

function show(on, managed) {
  $("account-managed").hidden = !managed;
  $("account").querySelectorAll("section input, section button").forEach((el) => { el.disabled = managed; });
  $("account").classList.toggle("totp", on);   // shows the code field for the password change
  $("totp-state").textContent = on ? "On: the login asks for a code from the app." : "Off: the login asks only for the password.";
  $("totp-start").hidden = on;
  $("totp-off").hidden = !on;
  $("totp-setup").hidden = true;
}
async function refresh() {
  const r = await fetch("/api/state");
  if (r.ok) { const a = (await r.json()).account; show(a.totp, a.managed); }
}

$("pw-save").onclick = () => run(async () => {
  await post("password", { old: val("pw-old"), code: val("pw-code"), new: val("pw-new"), repeat: val("pw-repeat") });
  clear("pw-old", "pw-code", "pw-new", "pw-repeat");
  msg("Password changed. Other sessions are logged out.", true);
});

$("totp-start").onclick = () => run(async () => {
  const k = await post("totp/new");
  $("totp-secret").textContent = k.secret.replace(/(.{4})/g, "$1 ").trim();
  const qr = $("totp-qr");
  qr.replaceChildren();
  if (k.svg) {   // from python3-qrcode on the host; without it only the key is shown
    const svg = new DOMParser().parseFromString(k.svg, "image/svg+xml").documentElement;
    if (svg.nodeName === "svg") qr.append(document.importNode(svg, true));
  }
  $("totp-setup").hidden = false;
  $("totp-start").hidden = true;
  msg("");
});

$("totp-confirm").onclick = () => run(async () => {
  await post("totp/on", { password: val("totp-pw"), code: val("totp-code") });
  clear("totp-pw", "totp-code");
  $("totp-qr").replaceChildren(); $("totp-secret").textContent = "";
  show(true, false);
  msg("Two-factor login is on. Keep the app; without it, see the README (forgot password).", true);
});

$("totp-disable").onclick = () => run(async () => {
  if (!confirm("Switch the two-factor login off? Then the password alone logs in.")) { msg(""); return; }
  await post("totp/off", { password: val("off-pw"), code: val("off-code") });
  clear("off-pw", "off-code");
  show(false, false);
  msg("Two-factor login is off.", true);
});

window.slimkvmAccount = { refresh };
refresh();
})();
