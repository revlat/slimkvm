"use strict";
// slimkvm OCR host: runs tesseract.js inside this worker instead of in the page. Its own CSP (served with
// it, see slimkvm.py ocr_host_csp) lets it load only tesseract.js and start tesseract's own worker: it
// reaches nothing on this server, so a compromised tesseract.js could not type on the target or press
// its power button. The page sends picture strips (PNG blobs) and gets the words back.
importScripts("/ocr/tesseract.min.js");

let workers = null;

function engine(m) {
  // Created on first use (about 4 MB code + the models, then from the browser cache) and kept
  if (!workers) {
    const opts = {
      workerPath: `${m.base}/worker.min.js`,   // own URL, not a blob: it gets its own CSP (WebAssembly)
      corePath: `${m.base}/tesseract-core-simd-lstm.wasm.js`,
      langPath: `${m.base}/lang`, gzip: false, workerBlobURL: false, cacheMethod: "none",   // HTTP cache instead
      logger: (p) => {
        if (p.status === "recognizing text") postMessage({ t: "progress", worker: p.workerId, progress: p.progress });
      },
    };
    const one = () => Tesseract.createWorker(m.langs, Tesseract.OEM.LSTM_ONLY, opts)
      .then(async (w) => { await w.setParameters({ tessedit_pageseg_mode: Tesseract.PSM.SINGLE_BLOCK }); return w; });
    workers = Promise.all(Array.from({ length: m.workers }, one));
    workers.catch(() => { workers = null; });
  }
  return workers;
}

onmessage = async (e) => {
  const m = e.data;
  try {
    const ws = await engine(m);
    if (m.t === "load") return postMessage({ t: "loaded", id: m.id });
    // m.t === "read": one strip per worker, in parallel
    const outs = await Promise.all(m.strips.map((blob, i) => ws[i].recognize(blob, {}, { blocks: true, text: false })));
    const strips = outs.map(({ data }) => {
      const lines = [];
      for (const b of data.blocks || []) for (const p of b.paragraphs) for (const l of p.lines) {
        lines.push(l.words.filter((w) => w.text.trim()).map((w) => ({
          x: w.bbox.x0, y: w.bbox.y0, w: w.bbox.x1 - w.bbox.x0, h: w.bbox.y1 - w.bbox.y0, t: w.text.trim() })));
      }
      return lines;
    });
    postMessage({ t: "result", id: m.id, strips });
  } catch (err) {
    postMessage({ t: "error", id: m.id, message: String((err && err.message) || err) });
  }
};
