# Contributing

Small on purpose: Python standard library, Debian packages, one page. A change that adds a dependency or
a lot of code needs a good reason; one that removes some is welcome.

- **Tests, no hardware needed:** `python3 -m unittest discover -s tests` (about 30 s). `tests/test_http.py`
  starts real servers on 127.0.0.1 with a throwaway certificate and fakes for the capture card, the
  keyboard module and the relay. A bug fix comes with a test that fails without it.
- **Fuzzing, after changes to request, WebSocket or API handling:** `python3 dev/fuzz.py` (about 5 minutes,
  `--slow` adds slow clients). It runs local servers like the tests and reports exceptions and a server that
  stops answering; exit code 1 on a finding.
- **Style:** `flake8` (settings in `setup.cfg`). JavaScript: plain browser JS, no build step, no framework;
  `"use strict"`, `const`/`let`, the page must work under the strict CSP (no inline scripts or styles).
- **Files:** a new file that has to be installed goes into `MANIFEST` (`packaging/stage.sh` puts it in place for
  install.sh and the package; an automated install reads it too, ADVANCED.md). Host setup (user, config, certificate, systemd) is in `slimkvm-setup`, shared by
  install.sh and the package.
- **CI:** `ci/test.sh` (tests, flake8, JS syntax) and `ci/deb.sh` (the package's life cycle in a container) run on every
  push, on Forgejo and GitHub alike (ADVANCED.md, Debian package). `packaging/build-deb.sh` builds the
  package locally too.
- **Security relevant parts** (auth.py, `identify()`/`guarded()` in slimkvm.py, sso.py, ca.py, the CSPs,
  systemd/): explain the threat in the commit message; tests for the bad case, not only the good one.
- **Hardware:** reports of capture cards, CH9329 modules and relay boards that work (or not) are as
  valuable as code: open an issue with the model, `lsusb`, and what `slimkvm.py check --devices` says.
- Commit messages in English, the first line says what changes.
