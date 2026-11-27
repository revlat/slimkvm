"use strict";
// slimkvm page: shows the H.264 video (WebCodecs), sends keyboard and mouse over a WebSocket,
// pauses the picture for OCR (web/ocr.js, loaded on first use) and drives the optional relay.
const $ = (id) => document.getElementById(id);
const area = $("screen"), img = $("stream");
let ws = null, paused = false, hostName = "the target", totpOn = false;

function send(msg) {
  if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(msg));
}

function connect() {
  ws = new WebSocket(`wss://${location.host}/ws`);
  ws.onopen = showLink;
  ws.onmessage = (e) => {
    const m = JSON.parse(e.data);
    if (m.t === "p") {
      $("typed").textContent = m.busy ? "still typing the last text – wait, or Stop"
        : m.stopped ? "stopped" : m.skipped ? `typing; ${m.skipped} characters skipped (not on this layout)` : "typing…";
    }
    if (m.t === "locked") markLocked();
  };
  ws.onclose = () => { showLink(); setTimeout(connect, 2000); };
}

// --- connection: without the server the picture is old and keys go nowhere: say so, over the picture
let pollOk = true;
function showLink() {
  const live = pollOk && ws && ws.readyState <= WebSocket.OPEN;   // connecting counts, a failure shows soon
  $("offline").hidden = live;
  if (!live) $("video").classList.remove("ok");
}

// --- hint: how to control the target, and while controlling how to stop
function showHint() {
  $("hint").textContent = document.activeElement === area
    ? "Controlling the target – click outside the picture to release"
    : "Click into the picture to control the target";
}
area.addEventListener("focus", showHint);
area.addEventListener("blur", showHint);
setInterval(() => send({ t: "ping" }), 30000);

// --- idle lock: watching keeps the session; keys, mouse and buttons need it active. After a while without
// input the server refuses them until the password (and code) is entered again – the picture goes on.
let session = null, sessionAt = 0;
function idleLeft() {
  if (!session || session.idle_left === null) return null;
  return Math.max(0, session.idle_left - Math.floor((Date.now() - sessionAt) / 1000));
}
function showSession() {
  const left = idleLeft(), bar = $("lockbar"), wasHidden = $("unlock").hidden;
  bar.hidden = left === null || left > 120;
  if (bar.hidden) return;
  $("idlewarn").hidden = left === 0;
  $("unlock").hidden = left !== 0;
  $("unlock-local").hidden = session.sso;
  $("unlock-reload").hidden = !session.sso;
  $("unlock-code").hidden = !totpOn;
  $("idletime").textContent = `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
  if (left === 0 && wasHidden && !session.sso) {
    area.blur();               // the keys go to the password field, not (refused) to the target
    $("unlock-pw").focus();
  }
}
function markLocked() {
  if (session) { session.idle_left = 0; sessionAt = Date.now(); }
  showSession();
}
setInterval(showSession, 1000);
$("keep").onclick = async () => {
  try { await fetch("/api/touch", { method: "POST" }); } catch (e) { /* offline: the bar over the picture says so */ }
  poll();
};
$("unlock-reload").onclick = () => location.reload();
$("unlock").onsubmit = async (e) => {
  e.preventDefault();
  let r;
  try {
    r = await fetch("/api/unlock", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password: $("unlock-pw").value, code: $("unlock-code").value.trim() }) });
  } catch (err) {
    $("unlock-msg").textContent = "No connection to the KVM – try again";
    return;
  }
  if (r.status === 401) return location.replace("/login?expired");
  const res = await r.json().catch(() => ({}));
  $("unlock-msg").textContent = r.ok ? "" : res.error || `Error ${r.status}`;
  if (!r.ok) return;
  $("unlock-pw").value = $("unlock-code").value = "";
  await poll();
  area.focus();
};

// --- video: H.264 access units over a WebSocket, decoded by the browser (WebCodecs)
const ctx = img.getContext("2d");
let vws = null, decoder = null, codec = null, waitKey = true, frames = 0, fps = 0;

function codecFromSps(au) {
  // avc1.PPCCLL from the SPS (NAL type 7): profile, constraints, level
  for (let i = 0; i + 6 < au.length; i++) {
    if (au[i] === 0 && au[i + 1] === 0 && au[i + 2] === 1 && (au[i + 3] & 0x1f) === 7) {
      return "avc1." + [au[i + 4], au[i + 5], au[i + 6]].map((b) => b.toString(16).padStart(2, "0")).join("");
    }
  }
  return null;
}
function setupDecoder(c) {
  if (decoder && decoder.state !== "closed") decoder.close();
  decoder = new VideoDecoder({
    output: (frame) => {
      if (paused) { frame.close(); return; }   // keep the frozen picture
      if (img.width !== frame.displayWidth || img.height !== frame.displayHeight) {
        img.width = frame.displayWidth; img.height = frame.displayHeight;
      }
      ctx.drawImage(frame, 0, 0);
      frame.close();
      frames++;
    },
    error: (e) => { console.warn("decoder", e); codec = null; },
  });
  decoder.configure({ codec: c, optimizeForLatency: true });   // no description: Annex B
  codec = c;
  waitKey = true;
}
function onAccessUnit(data) {
  const key = data[0] === 1, au = data.subarray(1);
  if (key) {
    const c = codecFromSps(au);
    if (c && c !== codec) setupDecoder(c);
  }
  if (!decoder || decoder.state !== "configured") return;
  if (!key && (waitKey || decoder.decodeQueueSize > 3)) { waitKey = true; return; }   // behind: skip to next keyframe
  waitKey = false;
  decoder.decode(new EncodedVideoChunk({ type: key ? "key" : "delta", timestamp: performance.now() * 1000, data: au }));
}
function connectVideo() {
  if (document.hidden || paused) return;   // nobody looks: let ffmpeg stop
  vws = new WebSocket(`wss://${location.host}/ws/video`);
  vws.binaryType = "arraybuffer";
  vws.onmessage = (e) => onAccessUnit(new Uint8Array(e.data));
  vws.onclose = () => { vws = null; codec = null; setTimeout(connectVideo, 2000); };
}
function stopVideo() {
  if (vws) { vws.onclose = null; vws.close(); vws = null; codec = null; }
}
document.addEventListener("visibilitychange", () => {
  if (document.hidden) stopVideo();
  else if (!vws) connectVideo();
});
setInterval(() => { fps = frames; frames = 0; }, 1000);

// --- status
function videoError(line) {
  // ffmpeg's last line, in words (the line itself is in the tooltip)
  // Format problems first: "Invalid argument" must not count as VA-API ("va" is in "Invalid")
  const known = [[/No such file or directory/i, "capture device missing (cable, [video] device)"],
                 [/Device or resource busy|\bbusy\b/i, "capture device busy (another program?)"],
                 [/Invalid argument|not supported|Could not find codec|Unknown input format/i,
                  "capture format not supported (input_format, resolution)"],
                 [/\bVA-?API\b|\blibva\b|vaInitialize|hwupload|\bh264_vaapi\b/i, "GPU encoder failed (VA-API driver: vainfo)"]];
  for (const [re, text] of known) if (re.test(line)) return text;
  return line.length > 60 ? line.slice(0, 57) + "…" : line;
}
async function poll() {
  try {
    const r = await fetch("/api/state");
    if (r.status === 401) return location.replace("/login?expired");
    const s = await r.json();
    pollOk = true;
    session = s.session; sessionAt = Date.now();
    if (s.name && s.name !== hostName) {
      hostName = s.name;
      $("host").textContent = hostName;
      document.title = `${hostName} – slimkvm`;
    }
    if (s.version) $("host").title = `The machine this KVM controls (slimkvm ${s.version})`;
    totpOn = !!(s.account && s.account.totp);
    showSession();
    $("logout").textContent = s.user ? `Log out ${s.user}` : "Log out";   // signed in through the SSO proxy
    const v = s.video, h = s.hid, ok = v.running && fps > 0;
    $("video").textContent = !window.VideoDecoder ? "Browser cannot decode H.264 (no WebCodecs)"
      : paused ? `Video ${img.width}×${img.height} paused` : ok ? `Video ${img.width}×${img.height} ${fps} fps` : v.error ? `Video: ${videoError(v.error)}` : "Video: starting";
    $("video").title = v.error && !ok ? `ffmpeg: ${v.error}` : "";
    $("video").classList.toggle("ok", ok && !paused);
    $("video").classList.toggle("warn", paused);   // on purpose, not a fault: yellow, not red
    // No answer with the adapter there: mostly the target is off (the CH9329 lives on its USB power)
    $("hid").textContent = h.ok ? (h.usb ? "Keyboard" + (h.leds.caps ? " (Caps)" : "") : "Keyboard: target not connected")
      : h.device ? "Keyboard: no answer – target off?" : "Keyboard: no adapter";
    $("hid").title = !h.ok && h.device ? "The CH9329 does not answer: the target is off or its USB has no power (else: wiring, baud)" : "";
    $("hid").classList.toggle("ok", h.ok && h.usb);
    $("hid").classList.toggle("warn", !h.ok && !!h.device);
    showQuality(v);
    showRelay(s.relay);
    ocrLangs = s.ocr || [];
    $("ocr").disabled = !ocrLangs.length || ocrLoading;
    if (!ocrLangs.length) $("ocr").title = "No OCR model on the host for the languages in [ocr] lang";
  } catch (e) {
    pollOk = false;
  }
  showLink();
}
setInterval(poll, 3000);

// --- quality: one stream for everyone, switching restarts it (high = config, medium, low)
function showQuality(v) {
  const sel = $("quality");
  if (!v.qualities) return;
  if (!sel.options.length) {
    for (const [name, label] of Object.entries(v.qualities)) sel.append(new Option(label, name));
  }
  if (document.activeElement !== sel) sel.value = v.quality;
}
$("quality").onchange = async (e) => {
  const r = await fetch("/api/video/quality", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ quality: e.target.value }) });
  if (r.status === 401) return location.replace("/login?expired");
  if (r.status === 423) markLocked();
  else if (!r.ok) $("video").textContent = `Quality: ${(await r.json().catch(() => ({}))).error || r.status}`;
  e.target.blur();
  if (!paused) { stopVideo(); connectVideo(); }   // at once instead of after the reconnect delay
};

// --- keyboard: physical key codes, the target's layout applies
area.addEventListener("keydown", (e) => {
  if (paused) { if (e.key === "Escape") ocrModule.resume(); return; }   // paused: Ctrl+C etc. stay in the browser
  e.preventDefault();
  if (!e.repeat) send({ t: "k", c: e.code, d: true });   // the target repeats on its own
});
area.addEventListener("keyup", (e) => { if (paused) return; e.preventDefault(); send({ t: "k", c: e.code, d: false }); });
area.addEventListener("blur", () => send({ t: "r" }));

// --- mouse: absolute position 0..4095 within the visible picture
let mouse = null, buttons = 0, frame = false;
function pos(e) {
  const r = img.getBoundingClientRect();
  const nw = img.width, nh = img.height;
  const scale = Math.min(r.width / nw, r.height / nh);
  const w = nw * scale, h = nh * scale;
  const x = (e.clientX - r.left - (r.width - w) / 2) / w;
  const y = (e.clientY - r.top - (r.height - h) / 2) / h;
  const clamp = (v) => Math.round(Math.min(1, Math.max(0, v)) * 4095);
  return { x: clamp(x), y: clamp(y) };
}
function flush() {
  frame = false;
  if (mouse) send({ t: "m", ...mouse, b: buttons });
  mouse = null;
}
img.addEventListener("pointermove", (e) => {
  if (paused || document.activeElement !== area) return;
  mouse = pos(e);
  if (!frame) { frame = true; requestAnimationFrame(flush); }
});
img.addEventListener("pointerdown", (e) => {
  if (paused) return;
  if (document.activeElement !== area) { area.focus(); return; }   // first click only focuses
  e.preventDefault();
  buttons = e.buttons & 7;
  send({ t: "m", ...pos(e), b: buttons });
});
img.addEventListener("pointerup", (e) => { if (paused) return; buttons = e.buttons & 7; send({ t: "m", ...pos(e), b: buttons }); });
img.addEventListener("contextmenu", (e) => e.preventDefault());
img.addEventListener("wheel", (e) => {
  if (paused) return;
  e.preventDefault();
  if (e.deltaY) send({ t: "m", ...pos(e), b: buttons, w: e.deltaY < 0 ? 1 : -1 });
}, { passive: false });

// --- toolbar
$("keys").addEventListener("click", async (e) => {
  // Key combinations the browser or the system would catch. Only the dangerous ones ask first.
  const b = e.target.closest("button[data-keys]");
  if (!b) return;
  if (b.dataset.ask && !await askConfirm({ title: `Send ${b.textContent} to ${hostName}?`, text: `This ${b.dataset.ask}.`,
                                           ok: `Send ${b.textContent}` })) return;
  const keys = b.dataset.keys.split(" ");
  keys.forEach((c) => send({ t: "k", c, d: true }));
  keys.reverse().forEach((c) => send({ t: "k", c, d: false }));
  $("keys").open = false;
  area.focus();   // keyboard and mouse go to the target again (crosshair cursor, blue frame)
});
$("type").onclick = () => {
  $("typed").textContent = "…";
  send({ t: "p", s: $("text").value, l: $("layout").value });
};
$("stoptype").onclick = () => send({ t: "x" });
$("shot").onclick = () => img.toBlob((b) => {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(b);
  a.download = `screen-${new Date().toISOString().slice(0, 19).replace(/:/g, "-")}.png`;
  a.click();
  URL.revokeObjectURL(a.href);
});
$("full").onclick = async () => {
  await document.documentElement.requestFullscreen();
  // Chrome: also capture Alt+Tab, Esc, Super ... while in fullscreen
  if (navigator.keyboard?.lock) await navigator.keyboard.lock().catch(() => {});
  area.focus();
};


// --- OCR: web/ocr.js, loaded on the first click. It only uses this interface.
function loadScript(src) {
  return new Promise((ok, fail) => {
    const s = document.createElement("script");
    s.src = src; s.onload = ok; s.onerror = () => fail(new Error(`cannot load ${src}`));
    document.head.append(s);
  });
}
window.slimkvmPage = {
  $, img, area, loadScript,
  pause() { paused = true; stopVideo(); },
  resume() { paused = false; connectVideo(); },
};
let ocrLangs = [], ocrModule = null, ocrLoading = false;
$("ocr").onclick = async () => {
  if (!ocrModule) {
    ocrLoading = true; $("ocr").disabled = true;
    try {
      await loadScript("/ocr.js");
      ocrModule = window.slimkvmOCR;
    } finally {
      ocrLoading = false; $("ocr").disabled = !ocrLangs.length;
    }
  }
  if (paused) ocrModule.resume(); else ocrModule.pause(ocrLangs);
};

// --- dropdowns in the header ("Type text", "Account"): close on a click elsewhere or with Esc
function closeDropdowns(except) {
  for (const d of document.querySelectorAll("header details[open]")) if (!d.contains(except)) d.open = false;
}
document.addEventListener("pointerdown", (e) => closeDropdowns(e.target));
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDropdowns(null); });

// --- account menu (password, two-factor login): web/account.js, loaded when it is opened the first time
$("account").addEventListener("toggle", () => {
  if (!$("account").open) return;
  if (window.slimkvmAccount) window.slimkvmAccount.refresh();
  else loadScript("/account.js");
});

// --- relay on the target's power button (optional): a menu with press, hold (hard off) and power cycle.
// The host runs each action to its end on its own; the page only shows what it is doing.
const RELAY = {
  press: { label: "Press the power button", ok: "Press",
           text: (t) => `Presses the power button for ${t.press} s: switches it on, or shuts it down cleanly.` },
  hold: { label: "Hold the power button", ok: "Switch off hard",
          text: (t) => `Holds the power button for ${t.hold} s: switches it off HARD, like pulling the plug.\nUnsaved data is lost.` },
  cycle: { label: "Power cycle", ok: "Power cycle",
           text: (t) => `Switches it off HARD (${t.hold} s), waits, then switches it on again.\nUnsaved data is lost.` },
};
const STEP = { press: "pressing", hold: "holding", off: "off, waiting" };
let relayInfo = null, relayFast = null;
function showRelay(r) {
  relayInfo = r;
  $("relay").hidden = !r;
  if (!r) return;
  const busy = !!r.active;
  $("relay").classList.toggle("busy", busy);
  $("relay-label").textContent = busy && r.phase
    ? `⏻ ${RELAY[r.active].ok}: ${STEP[r.phase.step] || r.phase.step} ${Math.ceil(r.phase.left)} s`
    : "⏻ Power";
  for (const b of $("relay").querySelectorAll("button[data-action]")) {
    b.disabled = !r.ok || busy || !(b.dataset.action in r.actions);
    b.title = r.ok ? "" : `Relay not connected${r.error ? `: ${r.error}` : ""}`;
  }
  // while something runs, follow it closely; for everyone watching, not only who started it
  if (busy && !relayFast) relayFast = setInterval(poll, 500);
  if (!busy && relayFast) { clearInterval(relayFast); relayFast = null; }
}
function askConfirm({ title, text, ok, code = false }) {
  // A real dialog instead of confirm()/prompt(): the machine's name, what happens, the code field when needed.
  // Enter in the code field confirms; without a code the focus is on Cancel (a reflex Enter does nothing).
  const d = $("confirm");
  $("cf-title").textContent = title;
  $("cf-text").textContent = text;
  $("cf-ok").textContent = ok;
  $("cf-code").hidden = !code;
  $("cf-code").required = code;
  $("cf-code").value = "";
  return new Promise((done) => {
    d.onclose = () => { done(d.returnValue === "ok" ? { code: $("cf-code").value.trim() } : null); area.focus(); };
    d.returnValue = "";
    d.showModal();
    (code ? $("cf-code") : $("cf-cancel")).focus();
  });
}
$("cf-code").addEventListener("keydown", (e) => {   // Enter in the code field: confirm (never Cancel)
  if (e.key === "Enter" && e.target.value.trim()) { e.preventDefault(); $("confirm").close("ok"); }
});
function askPower(action) {
  const a = RELAY[action];
  return askConfirm({ title: `${a.label}: ${hostName}?`, text: a.text(relayInfo.actions), ok: a.ok, code: totpOn });
}
$("relay").addEventListener("click", async (e) => {
  const b = e.target.closest("button[data-action]");
  if (!b || !relayInfo || !relayInfo.ok) return;
  const action = b.dataset.action;
  $("relay").open = false;
  const answer = await askPower(action);
  if (!answer) return;
  $("relay-msg").textContent = "";
  try {
    const res = await fetch(`/api/relay/${action}`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code: answer.code }) });
    if (res.status === 401) return location.replace("/login?expired");
    if (res.status === 423) markLocked();
    if (!res.ok) {
      $("relay-msg").textContent = (await res.json().catch(() => ({}))).error || `Error ${res.status}`;
      $("relay").open = true;
    }
  } catch (err) {
    $("relay-msg").textContent = err.message;
    $("relay").open = true;
  }
  poll();
});

connect();
connectVideo();
poll();
showHint();
