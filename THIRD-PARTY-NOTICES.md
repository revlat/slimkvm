# Third-party notices

slimkvm itself is MIT licensed (see LICENSE). It ships third-party components used only for text
recognition (OCR) in the browser and only loaded when OCR is used:

| Component | Version | License | Where |
|---|---|---|---|
| [tesseract.js](https://github.com/naptha/tesseract.js) | 7.0.0 | Apache-2.0 | `web/vendor/tesseract/tesseract.min.js`, `worker.min.js`, license: `LICENSE` |
| [tesseract.js-core](https://github.com/naptha/tesseract.js-core) – the [Tesseract OCR](https://github.com/tesseract-ocr/tesseract) engine (Apache-2.0) and [Leptonica](http://www.leptonica.org/) (BSD-2-Clause) compiled to WebAssembly | 7.0.0 | Apache-2.0 | `web/vendor/tesseract/tesseract-core-simd-lstm.wasm.js`, license: `LICENSE.tesseract.js-core` |
| Libraries bundled into the minified files: regenerator-runtime (MIT), buffer (MIT), ieee754 (BSD-3-Clause), zlib.js (MIT) | – | as listed | `web/vendor/tesseract/*.min.js.LICENSE.txt` |
| [console-ocr](https://github.com/revlat/console-ocr) – OCR model for console fonts, derived from `eng.traineddata` of [tessdata_best](https://github.com/tesseract-ocr/tessdata_best) | f39a6b1 | Apache-2.0 | `web/vendor/console-ocr/console.traineddata`, license: `LICENSE`, `NOTICE` |

The tesseract.js files are unchanged, except that the `sourceMappingURL` line was removed
(`dev/vendor-tesseract-js.sh` fetches them from the npm registry and checks their sha512). The model is unchanged
(`dev/vendor-console-ocr.sh` fetches it from a pinned commit and checks its sha256). The Apache License 2.0 is in
`web/vendor/tesseract/LICENSE` and `web/vendor/console-ocr/LICENSE`.

Not shipped, but used from the system (installed by Debian's package manager, under their own licenses):
Python 3, FFmpeg (called as a separate program), OpenSSL, python3-qrcode, the VA-API drivers, and optional
further Tesseract language models (`tesseract-ocr-*` packages).
