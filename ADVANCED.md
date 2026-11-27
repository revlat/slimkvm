# slimkvm – advanced

Everything beyond the [installation](README.md#installation): configuration in detail, optional parts and the
automated install. None of it is needed for a working KVM.

## Configuration

`/etc/slimkvm/slimkvm.conf` (root:slimkvm, 0640), after changes `sudo systemctl restart slimkvm`.
All keys with comments: `slimkvm.conf.example`.

| Section | Keys |
|---|---|
| `[server]` | `listen`, `port`, `allow` (default: private ranges), `cert`, `key`, `hsts_seconds` (0 = off), `hsts_subdomains`, `client_ca` (mTLS, optional), `client_revoked`, `session_hours` (8), `idle_minutes` (30), `name` (shown on the page and in the authenticator app; default: host name), `state` (default `/var/lib/slimkvm`) |
| `[video]` | `device`, `input_format`, `resolution`, `capture_fps`, `fps`, `bitrate`, `maxrate` (= quality High), `medium`, `low`, `encoder`, `render_device`, `libva_driver` |
| `[hid]` | `device`, `baud` (CH9329 default 9600) |
| `[ocr]` | `lang` (default `console`, shipped; others: installed `tesseract-ocr-<lang>` packages, joined with `+`), `tessdata` |
| `[sso]` | `header`, `groups_header`, `allowed_groups`, `trusted_proxies`, `forwarded_for`, `local_login`, `logout_url` – section missing: no SSO |
| `[relay]` | `type` (`hid`, `lcus`, `modbus`), `device`, `channel`, `baud`, `parity`, `address`, `press_seconds`, `hold_seconds`, `cycle_off_seconds` – section missing: no power menu |

## Login data on the host

Instead of the page and the setup code, also what the Ansible role does:

```sh
sudo python3 /opt/slimkvm/slimkvm.py auth set-password            # asks twice
python3 /opt/slimkvm/slimkvm.py auth new-totp kvm                 # new key + QR code for the app (no root needed)
sudo python3 /opt/slimkvm/slimkvm.py auth set-totp                # paste the key
sudo python3 /opt/slimkvm/slimkvm.py auth status
```

With `--managed` (Ansible: always) the page shows the login data as managed and refuses changes;
`auth release` hands them back to the page. slimkvm picks up changes without a restart.

## Optional parts

- **OCR model:** slimkvm ships `console` ([console-ocr](https://github.com/revlat/console-ocr), Tesseract's
  `eng` fine-tuned on console, BIOS and GRUB fonts, with umlauts): on a real console 0.4 % wrong characters,
  `deu+eng` 6 %. For other languages install `tesseract-ocr-<lang>` and add it to `[ocr] lang`, e.g.
  `console+eng` (slightly better on proportional document text, worse on consoles). Each language costs time.
- **Power relay:** see below.
- **Notifications:** slimkvm writes `event: ...` lines (logins, setup, account changes, relay, broken parts)
  to the journal. `slimkvm-events` (own service, outside the sandbox) calls
  `$SLIMKVM_NOTIFY "<title>" "<text>" <priority 1-10>` for each. Put `SLIMKVM_NOTIFY=/path/to/script`
  into `/etc/slimkvm/events.env` and `sudo systemctl enable --now slimkvm-events`. Example for ntfy:
  ```sh
  #!/bin/sh
  curl -fsS -m 10 -H "Title: $1" -H "Priority: $(( $3 > 7 ? 5 : 3 ))" -d "$2" https://ntfy.example/kvm >/dev/null
  ```
  Watching (`view start`/`view end`), keyboard/mouse use (`input start`: the first input, again after 5 minutes
  without any) and quality changes are events too, but below the default `SLIMKVM_NOTIFY_MIN=3`; set
  `SLIMKVM_NOTIFY_MIN=2` in `events.env` for "somebody watches" and "keyboard/mouse in use".
- **Events for journald, syslog, a SIEM:** each event is one line `event: <kind> <what> <who> [detail]` (who:
  the address, `user@address` with SSO) and carries journal fields: `SLIMKVM_KIND`, `SLIMKVM_WHAT`,
  `SLIMKVM_WHO`, `SLIMKVM_USER`, `SLIMKVM_ADDR`, `SLIMKVM_DETAIL`, `PRIORITY` 4 for failures. For example
  `journalctl -u slimkvm -o json SLIMKVM_KIND=login`, or rsyslog's imjournal. fail2ban (backend `systemd`,
  `journalmatch = _SYSTEMD_UNIT=slimkvm.service`) can match `^event: (?:login|setup) failed (?:\S+@)?<HOST>`;
  slimkvm locks addresses itself already (3 wrong attempts: 5 minutes, then longer). Behind an SSO proxy, ban
  on the proxy: the connections come from there.
- **Own certificate:** see "Certificate (Let's Encrypt)".
- **Allowed addresses:** `[server] allow` in the config, default: all private ranges; the host itself
  (localhost) always may connect (`slimkvm.py check`, a local proxy). Add a VPN outside the private ranges
  (Tailscale: `100.64.0.0/10`), or narrow it to your admin network and VPN:
  `allow = 192.168.1.0/24 10.8.0.0/24 100.64.0.0/10`. Others: the connection is closed right away (the browser
  shows a connection error) and the journal says `refused 100.101.1.2: not in [server] allow` (at most hourly
  per address). Behind a trusted SSO proxy `allow` applies to the client address the proxy passes on
  (`X-Forwarded-For`), not to the proxy: such clients get a short 403. A typo in `allow` stops slimkvm with a
  message instead of restarting again and again. `check --devices` shows the setting.
  Around it, systemd keeps the service away from the internet (`IPAddressAllow`: private ranges and
  100.64.0.0/10). A global IPv6 network of your LAN has to go into both – slimkvm warns at the start and in
  `check --devices` when an `allow` entry lies outside systemd's list: `sudo systemctl edit slimkvm`
  ```ini
  [Service]
  IPAddressAllow=2001:db8:1234:5678::/64
  ```
  and in `allow`.

## Monitoring

- slimkvm checks itself every minute. Each part is `ok`, `failed` or – the keyboard only – `silent`: the
  serial adapter is there but the CH9329 does not answer, which usually means the target is off or its
  USB has no power (shown yellow on the page, not a fault). A part that stays `failed` for 5 minutes –
  capture device gone or ffmpeg failing again and again, serial adapter gone, relay device gone – is
  reported once as an event ("PROBLEM: keyboard not working for 5 minutes"), and again when it works.
- The server certificate is reported daily from 14 days before it expires.
- `https://<host>/healthz` – without login, for Uptime Kuma, Nagios & co.: `200 {"ok": true, "video": "ok",
  "keyboard": "silent", "relay": "ok"}`, `503` only when a part `failed`. Nothing else is revealed.
- `sudo python3 /opt/slimkvm/slimkvm.py check --devices` – the same on the command line plus a test picture:
  it encodes a second of the real picture with the GPU, so a driver broken by an update shows up (the
  service itself only notices that while somebody watches). Exit code 1 on a failure; `install.sh` runs it.
- `slimkvm-events` remembers where it was in the journal (events while it restarts are not lost), tries a
  notification twice and writes a failed one to its own journal (`journalctl -u slimkvm-events`).
- A dead host cannot report itself: check its port 443 from another machine.
- **The clock:** two-factor codes need the host's clock within 30 s. A host without RTC battery needs NTP
  (`timedatectl`); without network after a power cut its clock may be off and codes fail.

## Power relay

Relay boards have no common protocol; slimkvm speaks three (`[relay] type = ...`):

| `type` | Boards | Protocol | Settings |
|---|---|---|---|
| `hid` | USB HID "USBRelay1/2/4/8", USB ID `16c0:05df` (dcttech, ucreatefun) | HID feature reports `FF n` / `FD n` | `device = /dev/usbrelay` (udev rule from `install.sh`) |
| `lcus` | LC Technology "LCUS-1/2/4/8" (CH340), the most common serial ones | `A0 n 01 sum` / `A0 n 00 sum` | `baud` (9600) |
| `modbus` | Modbus RTU relay boards (RS485, e.g. via a USB adapter): the one real standard | function 05 "write single coil", coil = `channel` - 1 | `baud` (9600), `parity` (none), `address` (1) |

- **Tested with real hardware: none yet.** The protocols follow the manufacturers' documentation and
  common practice; clones sometimes differ (speed). Please report what works and what does not.
- **Why only these three:** the most common boards (HID, LCUS) and the one real standard (Modbus). Boards
  switched by a control line (DTR/RTS) or by a bit mask differ in polarity from clone to clone; the wrong
  one would hold the power button – a hard off – already when slimkvm starts. Others on request, once
  somebody can test them.
- **Wiring:** the relay's COM and NO (normally open) terminals parallel to the target's power button.
  Relay energised = button pressed; slimkvm assumes this for every type.
- **Test without wiring first:** press the power button in the menu, listen for the click and check that
  the relay is open afterwards (LED off).
- Serial devices: `/dev/serial/by-id/...`. Two CH340 adapters without a serial number (CH9329 cable and
  relay) get the same by-id name: then use `/dev/serial/by-path/...` (bound to the USB port).
- `hid`: `lsusb` must show `16c0:05df` (other ID: change `/etc/udev/rules.d/90-slimkvm-relay.rules`),
  `ls -l /dev/usbrelay` shows group `slimkvm`.
- **The menu:** "Press the power button" (`press_seconds`), "Hold" (`hold_seconds`, hard off) and "Power
  cycle" (hold, `cycle_off_seconds` off, press). The host runs each to its end on its own – closing the
  browser or losing the VPN in between does not leave the target off – and the menu shows its progress
  to everybody watching. One action at a time. Stopping slimkvm (restart, update) waits for a running
  action (`TimeoutStopSec=400`) and opens the relay in any case; opening is retried on a USB hiccup.
- slimkvm opens the relay again whatever happens and switches it off when it starts. "Power" shuts the target down cleanly if it handles the
  power key (systemd default).

## Certificate (Let's Encrypt)

By default slimkvm uses a self-signed certificate. A trusted one, e.g. from Let's Encrypt with `lego`
(Debian package), needs the host's name in DNS and one of two checks:

- **HTTP:** Let's Encrypt fetches a file on port 80. `lego` answers itself during the check, so nothing else
  has to listen there. For a host inside your network, forward `/.well-known/acme-challenge/` of its name
  from your public web server to the host's port 80.
- **DNS:** a TXT record at your DNS provider (`lego dnshelp` lists them, with the token they need). No port,
  works for hosts nobody can reach, and allows a wildcard (`*.example.org`): Let's Encrypt certificates are
  public (Certificate Transparency logs), a wildcard does not reveal the single names.

```sh
sudo apt install lego
# HTTP check (port 80 reachable for Let's Encrypt):
sudo lego --accept-tos --email you@example.org --path /etc/lego --domains kvm.example.org --http run
# or DNS check, e.g. Hetzner DNS:
sudo HETZNER_API_KEY=... lego --accept-tos --email you@example.org --path /etc/lego --domains kvm.example.org --dns hetzner run
# hand it to slimkvm (also after every "lego ... renew --days 30", e.g. from a daily timer):
sudo install -m 0644 -g slimkvm /etc/lego/certificates/kvm.example.org.crt /etc/slimkvm/tls.crt
sudo install -m 0640 -g slimkvm /etc/lego/certificates/kvm.example.org.key /etc/slimkvm/tls.key
sudo systemctl reload slimkvm      # reads the new certificate without a restart
```

**HSTS** (`hsts_seconds`, e.g. 31536000 = 1 year) once the certificate is trusted: the browser then insists on
HTTPS and offers no "accept the risk" button for certificate errors of this name. If a renewal fails unnoticed
and the certificate expires, the browser cannot reach slimkvm any more (SSH still can) – so get notified about
failed renewals before switching it on.

A daily timer that renews and then hands the certificate over does all of it.
With SSO the certificate belongs to the proxy (Caddy) instead; with mTLS behind a proxy the proxy checks the
client certificates (`slimkvm.py ca revoke` then does not apply there).

## Single sign-on (optional)

A reverse proxy with an identity provider (Authelia, Authentik, Keycloak through oauth2-proxy, …) logs the
users in, with its own second factor, and passes the user name in a header. slimkvm then needs no login of
its own, writes the user into every event ("Login … from alice@192.168.1.77") and shows it on the page.

```ini
[sso]
trusted_proxies = 127.0.0.1 ::1     # the proxy's addresses: the header is believed from nowhere else
allowed_groups = kvm                # optional: only members of these groups (Remote-Groups)
logout_url = https://auth.example.org/logout
#local_login = no                   # default yes: slimkvm's own login stays as a fallback
```

Example with Caddy and Authelia on the same host (slimkvm then listens on localhost only). Tested end to end
in Firefox with Caddy 2.11.9 and Authelia 4.39.28: login at Authelia, slimkvm with the user, WebSockets,
OCR, groups, logout.

```
# /etc/slimkvm/slimkvm.conf: [server] listen = 127.0.0.1, port = 8443
kvm.example.org {
    forward_auth 127.0.0.1:9091 {
        uri /api/authz/forward-auth
        copy_headers Remote-User Remote-Groups
    }
    reverse_proxy https://127.0.0.1:8443 {
        transport http {
            tls_insecure_skip_verify        # slimkvm's self-signed certificate, on localhost
        }
    }
}
```

- The proxy must pass WebSockets (Caddy and Traefik do; nginx: `Upgrade`/`Connection` headers) and
  `X-Forwarded-Host` (all three do by default): towards an HTTPS upstream Caddy sets `Host` to
  `127.0.0.1:8443`, so slimkvm takes the browser's host name from `X-Forwarded-Host` of a trusted proxy
  (needed for the origin check and the OCR workers' policies). The proxy must also remove
  `Remote-User`/`Remote-Groups` sent by clients (Authelia/Authentik/oauth2-proxy overwrite them; checked:
  a client-sent `Remote-User: alice` with another user's login stays that other user).
- Authelia: `session.cookies` with your domain and `authelia_url`, forward auth endpoint
  `/api/authz/forward-auth` (Authelia 4.38+); groups come in `Remote-Groups` (comma separated).
- Sessions: loading the page through the proxy gives the user a slimkvm session (cookie). It ends after
  `session_hours`, and at once when a request comes without the user or outside `allowed_groups`: the open
  WebSockets end with it. After a logout at the proxy no request comes through at all, so slimkvm also
  locks the input 3 minutes after the last request through the proxy (the page asks every few seconds;
  hidden tabs less often) and after `idle_minutes` without input. "Reload to continue" goes through the
  proxy again, the picture keeps running meanwhile.
- **Keep the fallback safe:** with `local_login = yes` (default) slimkvm's own login also answers on its own
  port. Either let slimkvm listen on `127.0.0.1` only, or set `local_login = no` (emergency access then by
  SSH: `slimkvm.py auth` and the config), or switch on two-factor login for the local account. slimkvm warns
  at the start (journal) and in `check --devices` when none of that is the case.
- Lockout, connection limits and logs use the client address from `X-Forwarded-For` (the last entry,
  appended by the trusted proxy); the proxy itself only counts against the total limit.
- The power menu still asks for slimkvm's own TOTP code if that is switched on (with `local_login = no`
  there is none: then the proxy's second factor is all); the Account menu manages the local (fallback) login.
- Not together with mTLS unless the proxy presents a client certificate to slimkvm.

## Client certificates (mTLS, optional)

With mTLS only devices with a certificate from your own small CA get through the TLS handshake: anybody
else in the network does not even see the login page (password and two-factor login stay as they are).
A stolen session cookie alone is not enough either. slimkvm brings the CA tools (openssl underneath):

1. On the host, create the CA and a certificate per device:
   ```sh
   sudo python3 /opt/slimkvm/slimkvm.py ca init
   sudo python3 /opt/slimkvm/slimkvm.py ca issue laptop        # asks for an export password
   ```
2. Copy `/etc/slimkvm/ca/clients/laptop.p12` to the device (then delete the copy) and import it:
   Firefox: Settings → Privacy & Security → Certificates → View Certificates → Your Certificates → Import;
   Chrome/Edge use the system's store (Windows: double-click the file; macOS: Keychain Access; Linux:
   Chrome's own settings). Old macOS/Windows keychains may need `ca issue --legacy`. On a YubiKey (PIV):
   `ykman piv keys import` / `ykman piv certificates import` with the parts of the .p12.
3. Only then switch it on: `client_ca = /etc/slimkvm/client-ca.pem` in `[server]` and restart. The browser asks which certificate to use.

- `sudo python3 /opt/slimkvm/slimkvm.py ca list` shows the certificates; `ca revoke laptop` refuses a lost
  device at once (no restart; reported as an event). Certificates are valid 825 days (`--days`).
- Locked out (certificate lost, mTLS on): remove `client_ca` from the config over SSH and restart.
- The health check (`slimkvm.py check`) works with mTLS on.

## How it works

```
capture card ──YUYV──> ffmpeg (GPU: convert + H.264) ──pipe──> slimkvm.py ──HTTPS/WebSocket──> browser
target <──USB HID── CH9329 <──serial──────────────────────────────┘
```

| File | |
|---|---|
| `slimkvm.py` | HTTPS server: login, setup, account API, sessions, WebSockets for video and input |
| `auth.py` | password and TOTP, kept in `/var/lib/slimkvm/auth.json`, setup code, command line (`slimkvm.py auth`) |
| `ca.py` | optional client certificates (mTLS): a small CA, `slimkvm.py ca` |
| `sso.py` | optional single sign-on: user name from a trusted reverse proxy |
| `video.py` | runs ffmpeg while someone watches, cuts the stream into frames, keyframe cache, skips for slow viewers |
| `ch9329.py` | CH9329 protocol and the serial port; keyboard events keep their order, mouse moves are merged |
| `hid.py` | key codes → HID usages, keymaps for typing text |
| `relay.py` | optional relay on the power button: the board protocols, press/hold/power cycle in the background |
| `slimkvm-events` | forwards slimkvm's events to a notification command |
| `web/` | the page: `app.js`; `ocr.js` and `account.js` loaded on first use; `web/vendor/tesseract/` from `dev/vendor-tesseract-js.sh`, `web/vendor/console-ocr/` (OCR model) from `dev/vendor-console-ocr.sh` |
| `systemd/` | the services with sandboxing, udev rule for the relay |
| `MANIFEST` | the installed files, used by `packaging/stage.sh` (install.sh and the package) and the Ansible role |
| `slimkvm-setup` | sets the host up (user, config, certificate, systemd), for install.sh and the package |
| `packaging/` | `version.sh`, `stage.sh`, `build-deb.sh` and the package's scripts (ADVANCED.md, Debian package) |
| `ci/` | what the CI runs: `test.sh` (tests, flake8, JS syntax), `deb.sh` (package life cycle) |

## Debian package

`packaging/build-deb.sh` builds `dist/slimkvm_<version>_all.deb` with `dpkg-deb` only (no build dependencies):
the files from `MANIFEST` (`packaging/stage.sh`, also used by install.sh), the version from
`packaging/version.sh` – tag `v1.2` gives `1.2`, three commits later `1.2+3.gabc1234`, before the first tag
`0.0+<commits>.g<hash>`, uncommitted changes add `.dirty`; install.sh writes the same into `/opt/slimkvm/VERSION`.
`DEB_MAINTAINER` sets the maintainer field (default: the git author with a placeholder address). The package
carries `md5sums`: `dpkg --verify slimkvm` shows changed files.

- Same files and places as install.sh; the program stays in `/opt/slimkvm` (a package from outside Debian may).
- **First installation:** `postinst` runs `slimkvm-setup --package-install` (user, config, certificate, enable
  and start, health check) and only points to the setup code (dpkg's output is logged).
- **Upgrades** (`--package-upgrade`): a running service is restarted (it waits for a running power action),
  a stopped, disabled or masked one stays so – an upgrade never switches the KVM on. No device check during
  an upgrade (it would take the capture card); run `sudo python3 /opt/slimkvm/slimkvm.py check --devices`.
- **From install.sh:** postinst moves the script's units in `/etc/systemd/system` (they would hide the package's
  ones) to `*.install-sh.bak`. The other way round, install.sh refuses to run over the package.
- **remove** stops and disables the service and keeps `/etc/slimkvm` and `/var/lib/slimkvm`; **purge** deletes
  them – a client CA (mTLS) is copied to `/var/backups/slimkvm-ca.<date>` first, it cannot be made again. The
  system user `slimkvm` stays (Debian's habit).

**CI** (`ci/test.sh`: tests, flake8, JavaScript syntax, `sh -n`; `ci/deb.sh`: the package's life cycle in the
CI's Debian container – install the previous version, upgrade, config kept, `dpkg --verify`, a disabled and a
masked service staying so, purge; a small stand-in for systemctl starts the server like the unit would).
`.forgejo/workflows/ci.yml` runs them on Forgejo, `.github/workflows/ci.yml` on GitHub – the same steps in the
same `node:22-trixie` container, actions pinned to commits (the same on both), `permissions: contents: read`;
only `runs-on` and the artifact action (`upload-artifact` v3 on Forgejo, v4 on GitHub) differ. Each run keeps
the `.deb` and its `SHA256SUMS` as an artifact. Releases with the `.deb` attached (from tags) are planned.

## Automated install (Ansible and the like)

A configuration management tool does what `install.sh` does; nothing else is needed:

1. Install the Debian package, or copy the files listed in `MANIFEST` (source, destination, mode), the same list
   `install.sh` and the package use.
2. Run `/opt/slimkvm/slimkvm-setup` (safe to run again): system user, `/etc/slimkvm` with a config from the
   example, certificate, udev and systemd, then a check that slimkvm answers.
3. Write `/etc/slimkvm/slimkvm.conf` from your variables (keys: Configuration above) and restart `slimkvm`.
4. Login data, optional: pipe `{"password": ..., "totp": ...}` into
   `sudo python3 /opt/slimkvm/slimkvm.py auth apply`. It sets both (rewritten only when they change) and marks
   them managed: the page shows them so and refuses changes; `auth release` hands them back to the page.

The version shown on the page comes from `packaging/version.sh` (git describe), written to `/opt/slimkvm/VERSION`.
The author runs it like this with an Ansible role in a private repository.
