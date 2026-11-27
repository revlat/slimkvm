#!/bin/sh
# Fetch tesseract.js (OCR in the browser) into web/vendor/tesseract/. Pinned versions, checked against
# the sha512 the npm registry publishes. Run on a dev machine, the files are committed; the kvm host
# never downloads anything. The console OCR model: dev/vendor-console-ocr.sh; other languages: Debian's tesseract-ocr-*.
set -eu
cd "$(dirname "$0")/.."
JS=7.0.0
JS_SHA512=exPBkd+z+wM1BuMkx/Bjv43OeLBxhL5kKWsz/9JY+DXcXdiBjiAch0V49QR3oAJqCaL5qURE0vx9Eo+G5YE7mA==
CORE=7.0.0
CORE_SHA512=WnNH518NzmbSq9zgTPeoF8c+xmilS8rFIl1YKbk/ptuuc7p6cLNELNuPAzcmsYw450ca6bLa8j3t0VAtq435Vw==

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fetch() {   # name version sha512
    curl -fsS -o "$tmp/$1.tgz" "https://registry.npmjs.org/$1/-/$1-$2.tgz"
    got=$(openssl dgst -sha512 -binary "$tmp/$1.tgz" | base64 -w0)
    [ "$got" = "$3" ] || { echo "$1 $2: sha512 mismatch" >&2; exit 1; }
    mkdir -p "$tmp/$1" && tar -xzf "$tmp/$1.tgz" -C "$tmp/$1"
}
fetch tesseract.js "$JS" "$JS_SHA512"
fetch tesseract.js-core "$CORE" "$CORE_SHA512"

out=web/vendor/tesseract
rm -rf "$out" && mkdir -p "$out"
# Without the sourceMappingURL line, so the browser does not ask for .map files we do not ship
for f in tesseract.min.js worker.min.js; do
    sed '/^\/\/# sourceMappingURL=/d' "$tmp/tesseract.js/package/dist/$f" > "$out/$f"
done
# Only the SIMD + LSTM build: every browser with WebCodecs has WebAssembly SIMD
cp "$tmp/tesseract.js-core/package/tesseract-core-simd-lstm.wasm.js" "$out/"
cp "$tmp/tesseract.js/package/LICENSE.md" "$out/LICENSE"
# The licenses of what the minified bundles contain (the bundles point to these files), and of the core
for f in "$tmp"/tesseract.js/package/dist/*.LICENSE.txt; do [ -e "$f" ] && cp "$f" "$out/"; done
for f in LICENSE LICENSE.md; do
    [ -e "$tmp/tesseract.js-core/package/$f" ] && cp "$tmp/tesseract.js-core/package/$f" "$out/LICENSE.tesseract.js-core"
done
cat > "$out/VERSION" <<EOF
tesseract.js $JS (sha512-$JS_SHA512)
tesseract.js-core $CORE (sha512-$CORE_SHA512)
From registry.npmjs.org via dev/vendor-tesseract-js.sh. Apache-2.0: LICENSE (tesseract.js),
LICENSE.tesseract.js-core (the Tesseract engine compiled to WebAssembly); the libraries bundled into the
minified files: *.min.js.LICENSE.txt.
EOF
ls -la "$out"
