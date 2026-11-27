# Troubleshooting

First steps: `sudo python3 /opt/slimkvm/slimkvm.py check --devices` (which part works, a test picture) and the
log, `sudo journalctl -u slimkvm -n 50 --no-pager | grep -v "GET /"`.

| Symptom | Check |
|---|---|
| "Control locked after a while without input" | 30 minutes without input (`idle_minutes`): password (and code) in the bar under the picture, which kept running |
| "Too many wrong attempts, try again in …" | 3 wrong logins from one address (behind a VPN or NAT: everybody there) lock it for 5 minutes, then 15, 45, at most 60; a day without failures forgets them. In a hurry: `sudo systemctl restart slimkvm` clears all locks |
| "N wrong attempts in this session: logged out" | 5 wrong codes or passwords inside one session (unlock, power, account) end it; log in again |
| "This code was used already" | login and power share the codes: wait for the next one in the app |
| Codes always wrong | the clock of the KVM host or the phone is off (more than 30 s): `timedatectl` (needs NTP or a working RTC) |
| Browser: connection closed or reset (looks like a certificate problem), journal: "refused …: not in [server] allow" | only private networks may connect by default: add your VPN's network to `[server] allow` (Tailscale: `100.64.0.0/10`; ADVANCED.md, Allowed addresses) |
| slimkvm does not start, journal: "config: [server] allow: … is not an address or network" | a typo in the config: fix it over SSH (`sudo nano /etc/slimkvm/slimkvm.conf`), then `sudo systemctl restart slimkvm` (it does not restart by itself on a broken config) |
| Locked yourself out with `allow` | over SSH: correct `[server] allow` (the host itself always may connect), restart |
| `check`: "slimkvm is not running (systemctl: inactive)" | the service is stopped or disabled (an upgrade keeps it so): `sudo systemctl enable --now slimkvm` |
| Back at the login page: "The session has ended" | after `session_hours` (8), or the login data was changed on the host |
| "Connection lost – reconnecting…" over the picture | the page reaches slimkvm no more (network, VPN, service): `sudo python3 /opt/slimkvm/slimkvm.py check` |
| "Video: starting" stays | capture device in the config, `v4l2-ctl --list-devices`; the GPU driver (`vainfo`); no signal from the target? |
| "Video: GPU encoder failed" (ffmpeg's own line in the tooltip) | VA-API driver: `vainfo` must list `VAEntrypointEncSlice`; after a driver update `check --devices` shows it too |
| Picture black in your own tests with ffmpeg | some capture cards deliver black for a few seconds after opening: take a later frame (e.g. frame 120) |
| "Keyboard: no answer – target off?" (yellow) | the serial adapter is there, the CH9329 does not answer: usually the target is off or its USB unpowered; otherwise power of the CH9329 (README, Hardware), cable, `baud`; `dev/ch9329-probe.py` tries all speeds |
| "Keyboard: no adapter" | the `[hid] device` does not exist: `ls /dev/serial/by-id/` |
| "still typing the last text" | a long text takes time at 9600 baud (~40 characters/s): wait, or Stop in "Type text" |
| "Keyboard: target not connected" | the CH9329 answers, but the target has not enumerated it (USB side) |
| Power menu entries disabled | the `device` in `[relay]` does not exist: `ls -l` it, for `hid` also `lsusb` (ADVANCED.md, Power relay) |
| OCR button disabled | no model for the languages in `[ocr] lang`: `console` comes with slimkvm, others need `tesseract-ocr-<lang>` |

## Forgot the password or lost the authenticator app

On the host, either set a new password (and switch the second factor off):

```sh
sudo python3 /opt/slimkvm/slimkvm.py auth set-password
sudo python3 /opt/slimkvm/slimkvm.py auth clear-totp
```

or start over with a new setup code: `sudo python3 /opt/slimkvm/slimkvm.py auth reset`, then `/setup`.
Managed (`auth apply`, e.g. from Ansible): change it where it is managed, or `auth release` to hand it back to the page.
