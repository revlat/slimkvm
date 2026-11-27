#!/bin/sh
# Fetch the OCR model for console fonts (console-ocr) into web/vendor/console-ocr/. Pinned to a commit and
# checked against its sha256. Run on a dev machine, the files are committed; the kvm host never downloads
# anything. https://github.com/revlat/console-ocr: Tesseract's eng fine-tuned on console, BIOS and GRUB fonts.
set -eu
cd "$(dirname "$0")/.."
COMMIT=f39a6b15860d369896b7d10ddeb4b4406f4470ca
SHA256=667d206999b70ba0868b9f08e394a148716fac5742bdbfdccf44088ea2d2c568   # model/console.traineddata (integer)
base=https://raw.githubusercontent.com/revlat/console-ocr/$COMMIT

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for f in model/console.traineddata LICENSE NOTICE; do curl -fsS -o "$tmp/${f##*/}" "$base/$f"; done
echo "$SHA256  $tmp/console.traineddata" | sha256sum -c --quiet || { echo "console.traineddata: sha256 mismatch" >&2; exit 1; }

out=web/vendor/console-ocr
rm -rf "$out" && mkdir -p "$out"
cp "$tmp/console.traineddata" "$tmp/LICENSE" "$tmp/NOTICE" "$out/"
cat > "$out/VERSION" <<EOV
console-ocr $COMMIT, model/console.traineddata (sha256 $SHA256)
From github.com/revlat/console-ocr via dev/vendor-console-ocr.sh. Apache-2.0: LICENSE, NOTICE (derived from
eng.traineddata of tesseract-ocr/tessdata_best).
EOV
ls -la "$out"
