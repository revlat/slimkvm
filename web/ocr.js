"use strict";
// slimkvm OCR, loaded by app.js on the first click on "⏸ OCR". Talks to the page only through
// window.slimkvmPage ($, img, area, pause/resume of the video, loadScript), offers pause() and resume().
(() => {
const page = window.slimkvmPage, { $, img, area } = page;

// Freeze the picture, recognise its text in the browser, lay the words invisibly over the picture
// to be selected and copied. The video stream is closed meanwhile (ffmpeg stops).
// tesseract.js does not run in this page: /ocr/host.js (web/ocr-host.js) is a worker with its own
// strict CSP that runs it; this page only sends it picture strips. Code and the language model (console,
// see dev/vendor-console-ocr.sh) come from this host.
// Measured with a real target console (Linux fbcon through the capture card, Firefox on an i5-8250U,
// errors against the kernel log it showed):
// - tesseract's page layout analysis (psm 3) splits console lines into columns: 18 % wrong characters.
//   One uniform block (psm 6): 7 %. Plus 2x upscaling, levels and a threshold: 5.6 %, 3.2 s.
// - Cut into horizontal strips at rows without text, one worker each, in parallel: 4 strips are about 3.5x
//   faster than one and read better (short strips with a white margin). More than 4: no gain.
// - Left with deu+eng: the console font's slashed zero is often read as 8, 9 or 6. The console model
//   (console-ocr, trained on exactly this preparation) gets 0.4 % wrong on a real console instead of 6 %;
//   umlauts lose their dots when tesseract splits the lines itself (13 %). So the rows of the character grid
//   are spread apart first (ocrGrid, ocrSpread): 0.1 % wrong, umlauts 0 %; generated test screens (BIOS,
//   GRUB, documents, colours) 2.2 -> 1.9 %. Without a grid (frames, GUIs) the picture is read as it is.
const OCR_SCALE = 2;
const OCR_WORKERS = Math.max(1, Math.min(4, (navigator.hardwareConcurrency || 2) - 1));
const OCR_MIN_STRIP = 150 * OCR_SCALE;   // px: below this, cutting costs more than it saves
const OCR_PAD = 10;          // white margin around each strip
const layer = $("ocrlayer");
let ocrLangs = [], ocrHost = null, ocrLoaded = false, ocrCall = 0, ocrRun = 0, ocrRows = null, paused = false;
const ocrWaiting = new Map();   // call id -> {ok, fail}
let ocrProgress = null;   // workerId -> 0..1 while recognising, for the progress display

function ocrInfo(text, busy = false) {
  const info = $("ocrinfo");
  info.replaceChildren();
  if (busy) { const sp = document.createElement("span"); sp.className = "spinner"; info.append(sp); }
  info.append(text);
}
function ocrShowProgress() {
  if (!ocrProgress) return;
  const vals = Object.values(ocrProgress.workers);
  const pct = Math.round(100 * vals.reduce((a, v) => a + v, 0) / ocrProgress.strips);
  ocrInfo(`Reading text… ${pct} %`, true);
  $("ocrbar").style.width = `${pct}%`;
}
function ocrHostCall(msg) {
  // One OCR host worker, kept for the next pauses; answers carry the call id
  if (!ocrHost) {
    ocrHost = new Worker("/ocr/host.js");
    ocrHost.onmessage = (e) => {
      const m = e.data;
      if (m.t === "progress") {   // per tesseract worker; only the recognition itself is shown as percent
        if (ocrProgress) { ocrProgress.workers[m.worker] = m.progress; ocrShowProgress(); }
        return;
      }
      const w = ocrWaiting.get(m.id);
      ocrWaiting.delete(m.id);
      if (w) (m.t === "error" ? w.fail(new Error(m.message)) : w.ok(m));
    };
    ocrHost.onerror = (e) => {
      for (const w of ocrWaiting.values()) w.fail(new Error(e.message || "OCR worker failed to start"));
      ocrWaiting.clear();
      ocrHost = null; ocrLoaded = false;
    };
  }
  const id = ++ocrCall;
  return new Promise((ok, fail) => {
    ocrWaiting.set(id, { ok, fail });
    ocrHost.postMessage({ ...msg, id, langs: ocrLangs, workers: OCR_WORKERS, base: `${location.origin}/ocr` });
  });
}

function ocrStrips(ink, n) {
  // Cut at the row with the least text near each even split (rows with no text at all, usually)
  let top = 0, bot = ink.length - 1;
  while (top < bot && !ink[top]) top++;
  while (bot > top && !ink[bot]) bot--;
  n = Math.max(1, Math.min(n, Math.floor((bot - top + 1) / OCR_MIN_STRIP)));
  const cuts = [top], step = (bot - top) / n, win = Math.round(step / 4);
  for (let k = 1; k < n; k++) {
    const t = Math.round(top + step * k);
    let best = t;
    for (let y = t - win; y <= t + win; y++) {
      if (ink[y] < ink[best] || (ink[y] === ink[best] && Math.abs(y - t) < Math.abs(best - t))) best = y;
    }
    cuts.push(best);
  }
  cuts.push(bot + 1);
  return cuts.slice(0, -1).map((y, i) => ({ top: y, height: cuts[i + 1] - y })).filter((r) => r.height > 0);
}

function ocrGrid(ink) {
  // Row height and offset of a character grid, from the dark pixels per row: folding the rows by the right
  // height leaves a nearly empty row (between character rows). null if none fits (pictures, frames, GUIs).
  let top = 0, bot = ink.length - 1;
  while (top < bot && !ink[top]) top++;
  while (bot > top && !ink[bot]) bot--;
  const len = bot - top + 1;
  let best = null;
  for (let h = 8 * OCR_SCALE; h <= 64 * OCR_SCALE && len >= 3 * h; h++) {
    const fold = new Float64Array(h), n = Math.floor(len / h) * h;
    for (let i = 0; i < n; i++) fold[i % h] += ink[top + i];
    let min = Infinity, sum = 0;
    for (let k = 0; k < h; k++) { sum += fold[k]; min = Math.min(min, fold[k]); }
    const ratio = min / Math.max(sum / h, 1);
    if (!best || ratio < best.ratio - 0.02) best = { ratio, h, fold, min, mean: sum / h };   // smallest that fits
  }
  if (!best || best.ratio > 0.1) return null;
  // Cut where the nearly empty rows begin (the longest run of them, around the end of the fold): right below
  // the descenders of the row above. Inside that run sit the dots of capital umlauts (Ä Ö Ü), so cutting at
  // just any empty-looking row would cut them off.
  const { h, fold } = best, limit = best.min + 0.01 * best.mean;
  let run = 0, longest = 0, end = 0;
  for (let i = 0; i < 2 * h; i++) {
    run = fold[i % h] <= limit ? run + 1 : 0;
    if (run > longest && run <= h) { longest = run; end = i; }
  }
  return { ratio: best.ratio, h, off: (top + end - longest + 1) % h };
}

function ocrSpread(c, ink, grid) {
  // The grid rows with a white gap of half a row between them: console lines have no gap, and tesseract's
  // own line finding cuts off the dots of umlauts that touch the line above (13 % of the umlauts wrong on a
  // real console, 0 % spread apart). map: where each row is in both pictures, to put the words back.
  const starts = [0];
  for (let y = grid.off || grid.h; y < c.height; y += grid.h) starts.push(y);
  const gap = grid.h >> 1, bands = [];
  starts.forEach((a, i) => {
    const b = i + 1 < starts.length ? starts[i + 1] : c.height;
    let n = 0;
    for (let y = a; y < b; y++) n += ink[y];
    if (n > 4) bands.push({ a, h: b - a });
  });
  const out = document.createElement("canvas");
  out.width = c.width; out.height = Math.max(1, bands.reduce((s, r) => s + r.h + gap, 0));
  const g = out.getContext("2d"), ink2 = new Uint32Array(out.height), map = [];
  g.fillStyle = "#fff"; g.fillRect(0, 0, out.width, out.height);
  let sy = 0;
  for (const r of bands) {
    g.drawImage(c, 0, r.a, c.width, r.h, 0, sy, c.width, r.h);
    ink2.set(ink.subarray(r.a, r.a + r.h), sy);
    map.push({ sy, a: r.a });
    sy += r.h + gap;
  }
  return { canvas: out, ink: ink2, map };
}

function unspread(y, map) {
  // A y in the spread picture back to the original
  let lo = 0, hi = map.length - 1;
  while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (map[mid].sy <= y) lo = mid; else hi = mid - 1; }
  return map.length ? map[lo].a + (y - map[lo].sy) : y;
}

function toPng(canvas) {
  return new Promise((ok, fail) => canvas.toBlob((b) => (b ? ok(b) : fail(new Error("cannot encode the picture"))), "image/png"));
}

function ocrCrop(c, r) {
  const k = document.createElement("canvas");
  k.width = c.width + 2 * OCR_PAD; k.height = r.height + 2 * OCR_PAD;
  const g = k.getContext("2d");
  g.fillStyle = "#fff"; g.fillRect(0, 0, k.width, k.height);
  g.drawImage(c, 0, r.top, c.width, r.height, OCR_PAD, OCR_PAD, c.width, r.height);
  return k;
}

function toRows(lines) {
  // Rows by position, not by tesseract's blocks: a word joins a row if its vertical centre is close to
  // the row's average centre (less than half the row's average height away)
  const words = lines.flat().sort((a, b) => (a.y + a.h / 2) - (b.y + b.h / 2));
  const rows = [];
  for (const w of words) {
    const c = w.y + w.h / 2, row = rows[rows.length - 1];
    if (row && Math.abs(c - row.c) < row.h / 2) {
      row.words.push(w);
      const n = row.words.length;
      row.c += (c - row.c) / n; row.h += (w.h - row.h) / n;
    } else rows.push({ c, h: w.h, words: [w] });
  }
  return rows.map((r) => r.words.sort((a, b) => a.x - b.x));
}

function rowText(words, left) {
  // Gaps (and indentation from the leftmost row) become spaces by character width,
  // so columns (ls -l, ip a, tables) stay aligned
  const cw = words.reduce((a, w) => a + w.w, 0) / Math.max(1, words.reduce((a, w) => a + w.t.length, 0));
  let out = " ".repeat(Math.max(0, Math.round((words[0].x - left) / cw))), end = null;
  for (const w of words) {
    // Boxes end at the ink, not at the character cell: gaps under two characters are one space
    if (end !== null) { const gap = (w.x - end) / cw; out += " ".repeat(gap < 2 ? 1 : Math.round(gap)); }
    out += w.t; end = w.x + w.w;
  }
  return out;
}
function ocrText(rows) {
  const left = Math.min(...rows.map((r) => r[0].x));
  return rows.map((r) => rowText(r, left)).join("\n");
}

function ocrCanvas() {
  // Grayscale, upscaled, dark background inverted, then levels and a threshold: black text on white
  const c = document.createElement("canvas");
  c.width = img.width * OCR_SCALE; c.height = img.height * OCR_SCALE;
  const g = c.getContext("2d");
  g.imageSmoothingQuality = "high";
  g.drawImage(img, 0, 0, c.width, c.height);
  const d = g.getImageData(0, 0, c.width, c.height), p = d.data;
  let sum = 0;
  for (let i = 0; i < p.length; i += 4) { p[i] = (p[i] * 77 + p[i + 1] * 150 + p[i + 2] * 29) >> 8; sum += p[i]; }
  const invert = sum / (p.length / 4) < 128, n = p.length / 4, hist = new Uint32Array(256);
  for (let i = 0; i < p.length; i += 4) { if (invert) p[i] = 255 - p[i]; hist[p[i]]++; }
  // Levels: the darkest 0.5 % become black, the background (most common value) white; then a threshold
  let lo = 0, acc = 0, bg = 0;
  while (lo < 255 && acc + hist[lo] < n * 0.005) acc += hist[lo++];
  for (let v = 1; v < 256; v++) if (hist[v] > hist[bg]) bg = v;
  // Little text (a login prompt: under 0.5 % ink) would put the black point into the background, and its
  // noise would become text all over the picture: keep it well below the background
  lo = Math.min(lo, Math.max(0, bg - 64));
  const hi = Math.max(lo + 1, bg - 8);
  const ink = new Uint32Array(c.height);   // dark pixels per row, to find where to cut
  for (let i = 0; i < p.length; i += 4) {
    const v = p[i + 1] = p[i + 2] = p[i] = (p[i] - lo) * 255 / (hi - lo) < 160 ? 0 : 255;
    if (!v) ink[(i >> 2) / c.width | 0]++;
  }
  g.putImageData(d, 0, 0);
  return { canvas: c, ink };
}

function showText() {
  layer.replaceChildren();
  if (!ocrRows) return;
  // Same place as the picture inside the canvas element (object-fit: contain)
  const r = img.getBoundingClientRect(), m = area.getBoundingClientRect();
  const scale = Math.min(r.width / img.width, r.height / img.height);
  const w = img.width * scale, h = img.height * scale;
  Object.assign(layer.style, { left: `${r.left - m.left + (r.width - w) / 2}px`, top: `${r.top - m.top + (r.height - h) / 2}px`,
                               width: `${w}px`, height: `${h}px` });
  const k = scale / OCR_SCALE, measure = document.createElement("canvas").getContext("2d");
  for (const row of ocrRows) {
    const div = document.createElement("div");
    for (const word of row) {
      // One span per word, stretched to its box, so the selection matches the picture
      const s = document.createElement("span"), size = Math.max(1, word.h * k);
      measure.font = `${size}px sans-serif`;
      const natural = measure.measureText(word.t).width || 1;
      s.textContent = word.t;
      Object.assign(s.style, { left: `${word.x * k}px`, top: `${word.y * k}px`, fontSize: `${size}px`,
                               lineHeight: `${size}px`, transform: `scaleX(${(word.w * k) / natural})` });
      word.el = s;
      div.append(s);
    }
    layer.append(div);
  }
}

// Copy: build the text from the selected words ourselves (rows, spaces), not from the DOM order
document.addEventListener("copy", (e) => {
  if (!paused || !ocrRows) return;
  const sel = window.getSelection();
  const rows = ocrRows.map((row) => row.filter((w) => w.el && sel.containsNode(w.el, true))).filter((r) => r.length);
  if (!rows.length) return;
  e.clipboardData.setData("text/plain", ocrText(rows));
  e.preventDefault();
});
window.addEventListener("resize", () => { if (paused) showText(); });

async function pause(langs) {
  const run = ++ocrRun;
  ocrLangs = langs;
  paused = true;
  page.pause();
  area.classList.add("paused");
  $("ocr").textContent = "▶ Live"; $("ocr").classList.add("active");
  layer.hidden = false;
  $("ocrstatus").hidden = false;
  try {
    const prep = ocrCanvas(), grid = ocrGrid(prep.ink);
    const { canvas, ink, map } = grid ? ocrSpread(prep.canvas, prep.ink, grid) : { ...prep, map: null };
    const t0 = performance.now(), first = !ocrLoaded;
    ocrInfo(first ? "Loading text recognition…" : "Reading text…", true);
    if (first) { await ocrHostCall({ t: "load" }); ocrLoaded = true; }
    const t1 = performance.now();
    if (run !== ocrRun) return;
    const strips = ocrStrips(ink, OCR_WORKERS);
    const blobs = await Promise.all(strips.map((r) => toPng(ocrCrop(canvas, r))));
    ocrProgress = { strips: strips.length, workers: {} };
    $("ocrbar").style.width = "0"; $("ocrbar").hidden = false;
    ocrShowProgress();
    const res = await ocrHostCall({ t: "read", strips: blobs });
    if (run !== ocrRun) return;   // back to live meanwhile
    ocrProgress = null; $("ocrbar").hidden = true;
    const lines = [];
    res.strips.forEach((stripLines, i) => {
      const dx = -OCR_PAD, dy = strips[i].top - OCR_PAD;   // back to picture coordinates
      for (const line of stripLines) {
        lines.push(line.map((w) => ({ ...w, x: w.x + dx, y: map ? unspread(w.y + dy, map) : w.y + dy })));
      }
    });
    ocrRows = toRows(lines);
    showText();
    const n = lines.reduce((a, line) => a + line.length, 0);
    const secs = `${((performance.now() - t1) / 1000).toFixed(1)} s` + (first ? `, loading ${((t1 - t0) / 1000).toFixed(1)} s` : "");
    ocrInfo(n ? `${n} words in ${secs} – select, Ctrl+C` : `No text found (${secs})`);
    $("copyall").hidden = !n;
  } catch (e) {
    if (run === ocrRun) { ocrProgress = null; $("ocrbar").hidden = true; ocrInfo(`Text recognition: ${e.message || e}`); }
  }
}

function resume() {
  ocrRun++;   // a running recognition finishes in the worker, its result is dropped
  paused = false;
  ocrRows = null; ocrProgress = null; $("ocrbar").hidden = true;
  layer.hidden = true; layer.replaceChildren();
  window.getSelection().removeAllRanges();
  area.classList.remove("paused");
  $("ocr").textContent = "⏸ OCR"; $("ocr").classList.remove("active");
  $("ocrinfo").textContent = ""; $("copyall").hidden = true; $("ocrstatus").hidden = true;
  page.resume();
  area.focus();
}

$("copyall").onclick = async () => {
  try {
    await navigator.clipboard.writeText(ocrText(ocrRows));
  } catch {
    const t = document.createElement("textarea");
    t.value = ocrText(ocrRows); document.body.append(t); t.select(); document.execCommand("copy"); t.remove();
  }
  $("ocrinfo").textContent = "Copied";
};

window.slimkvmOCR = { pause, resume };
})();
