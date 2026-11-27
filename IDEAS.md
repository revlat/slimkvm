# Ideas and wishes

Not planned yet, to be decided one by one. Suggestions welcome (an issue with what you would use it for).

## Users and login

- **Two roles** ("watch" and "control + power") from a group in the SSO header, and a note who is
  controlling right now. Effort: medium.
- **Passkeys / WebAuthn** (YubiKey, phishing-resistant) besides or instead of TOTP. Needs signature
  checks the standard library lacks (python3-cryptography) plus CBOR/COSE parsing: ~250 lines, not
  "slim". Effort: large.

## Operation

- **Debian package: built** (`packaging/build-deb.sh`, CI on Forgejo and GitHub, see ADVANCED.md). Open:
  releases from `v*` tags with the `.deb` and `SHA256SUMS` attached (on one platform
  only), a changelog; later an APT repository (GitHub Pages) so that `apt upgrade` brings updates; signed
  tags; lintian (informative first); `/usr/lib/slimkvm` instead of `/opt` if it should ever go into Debian.
- **Split slimkvm.py** (about 1200 lines): `sessions.py` (Session, Sessions, lock_key) and `check.py` (check,
  picture_test, config_warnings), as a commit of its own without changes in behaviour.
- **Docker image: not planned.** A container loses the systemd sandbox (IPAddressAllow, SystemCallFilter, …),
  needs every device passed in (capture card, render node, serial port, hidraw – and again after replugging),
  numeric group IDs, and a SIGTERM-aware PID 1: worse than install.sh or a .deb.
- **CI:** done for tests, flake8, JavaScript syntax and the package's life cycle. Open: install.sh in a
  container with a real systemd.
- **Uninstall** script / role state. Effort: small.

## Using it

- **Shopping list with wiring sketch:** 2–3 tested combinations (capture card, CH9329 module, isolated
  USB-UART, relay) with search terms, prices and how to reach the front panel header. After the
  hardware tests.
- **German user interface:** string table in JS and for the server's messages, chosen by
  `navigator.language`. Effort: medium.
- **More self check in `check --devices`:** list the `/dev/v4l/by-id`, `/dev/serial/by-id` paths to paste
  into the config, the capture formats (the test picture is done). Effort: small.
- **Name the skipped characters** of "Type text". Effort: small.
- **Accessibility:** visible labels instead of placeholders, `aria-live` for messages, reasons for
  disabled buttons as text. Effort: small.
- **Header:** groups (status | input | tools | account/power), fixed width for the status, rarely used
  tools in a "…" menu, compact header on small screens. Effort: medium.
- **Phones:** on-screen keyboard button (hidden input that forwards keys), tap to click, panels within
  the screen width. Effort: large.
- **OCR preparation for colours:** web/ocr.js turns the picture into brightness, so dark blue and red text on
  black (nearly as dark as the background) disappear completely, whatever the model. Distance to the
  background colour instead of brightness would keep them; the console model then has to be trained on the
  new preparation. console-ocr's `test-color` measures what it costs today. Effort: small, plus a retraining.

## Hardware and checks

- **Picture check in the service** (not only in `check --devices`): a short ffmpeg run daily would catch
  a broken driver without anybody running the check, but wakes GPU and capture card. Not done: more state
  in the service for little gain; run `check --devices` from a timer if wanted.
- **CH9329 power from the target's USB:** check whether the port is powered while the target is off and
  in the early BIOS (keyboard at power-on); otherwise a powered hub or the isolated adapter's 5 V.
