#!/usr/bin/python3 -Es
"""slimkvm: small IP-KVM. HTTPS + login, H.264 video (ffmpeg) and a CH9329 (keyboard/mouse).

Text recognition (OCR) of the paused picture runs in the browser (tesseract.js, served from here).
Optional relay on the target's power button (relay.py: hid, lcus, modbus): press, hold, power cycle.
Self check every minute (events, /healthz without login).

Optional single sign-on through a reverse proxy that passes the user name (sso.py).
Password and optional second factor (TOTP) are set and changed on the page (auth.py); a fresh install
asks for a one-time setup code first. Events (logins, relay, account changes) go to the journal as
"event: ..." lines; slimkvm-events forwards them to any notification command.

Usage:
  slimkvm.py --config /etc/slimkvm/slimkvm.conf   run the server
  slimkvm.py auth ...                             login data on the command line (see auth.py)
  slimkvm.py check [--config ...] [--wait S]      does the running slimkvm answer? (installers use it)
  slimkvm.py check --devices                      ... and do capture card, keyboard module, relay, GPU work?
  slimkvm.py ca ...                               optional client certificates (mTLS, see ca.py)
"""

import argparse
import base64
import configparser
import hashlib
import html
import http.server
import ipaddress
import json
import os
import queue
import re
import secrets
import select
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.parse

import auth
import ca
import ch9329
import hid
import relay
import sso
import video

WEB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
STATIC = {"/": "index.html", "/app.js": "app.js", "/ocr.js": "ocr.js", "/account.js": "account.js",
          "/style.css": "style.css", "/login": "login.html", "/setup": "setup.html"}
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css"}
# OCR in the browser: tesseract.js (web/vendor/tesseract, see dev/vendor-tesseract-js.sh) and the model for
# console fonts (web/vendor/console-ocr, dev/vendor-console-ocr.sh); other languages from [ocr] tessdata
VENDOR = os.path.join(WEB, "vendor", "tesseract")
OCR_MODELS = os.path.join(WEB, "vendor", "console-ocr")
OCR_FILES = {"/ocr/tesseract.min.js", "/ocr/worker.min.js", "/ocr/tesseract-core-simd-lstm.wasm.js"}
OCR_LANG = re.compile(r"^/ocr/lang/([a-z_]+)\.traineddata$")
HOST_RE = sso.HOST   # a host name or [IPv6], with an optional port


def ocr_host_csp(host):
    """The OCR host worker (web/ocr-host.js) runs tesseract.js away from the page: it may load
    tesseract.js and start tesseract's worker, and reach nothing else (no fetch, no WebSocket)."""
    if not host or not HOST_RE.match(host):
        return "default-src 'none'"
    base = f"https://{host}/ocr/"
    return f"default-src 'none'; script-src {base}tesseract.min.js; worker-src {base}worker.min.js"


def worker_csp(host):
    """Only the OCR worker may compile WebAssembly; the page keeps its strict policy. The worker reads
    the target's screen, so it may load its core and fetch the language models, nothing else on this
    server (not the input WebSocket, not the relay): CSP sources with a path need the full origin."""
    if not host or not HOST_RE.match(host):
        return "default-src 'none'"
    base = f"https://{host}/ocr/"
    return (f"default-src 'none'; script-src {base}tesseract-core-simd-lstm.wasm.js 'wasm-unsafe-eval'; "
            f"connect-src {base}lang/")


CACHE = {"Cache-Control": "private, max-age=604800"}   # big and rarely changing: let the browser keep them
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
                               "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    # Not "no-referrer": then browsers send "Origin: null" on our own POSTs
    "Referrer-Policy": "same-origin",
    "Cache-Control": "no-store",
}
COOKIE = "__Host-slimkvm"   # __Host-: only this host and path /, no other host of the domain can set it
WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
LOGIN_MESSAGES = {"wrong": "Wrong password or code.", "expired": "The session has ended. Please log in again.",
                  "used": "This code was used already: wait for the next one in the app."}
# Lockout per address (login, setup code): after 3 wrong attempts 5 minutes, after 3 more 15, then 45, 60 (at most).
# A successful login resets it. Kept in memory: a restart of slimkvm clears it.
LOCK_AFTER, LOCK_FIRST, LOCK_FACTOR = 3, 300, 3
LOCK_MAX, LOCK_FORGET = 3600, 86400   # never longer than an hour; a day without failures forgets them
# Inside a session (unlock, power code, account): wrong attempts count for the session, not the address
# (several people behind one VPN or NAT address must not lock each other out); this many end the session.
SESSION_WRONG_MAX = 5
INPUT_PAUSE = 300   # s without keys or mouse: the next input is an "input start" event again
SSO_ALIVE = 180   # SSO: input locks this long after the last request through the proxy (hidden tabs poll slowly)
STOP_WAIT = 380   # stopping waits this long for a running power action (slimkvm.service: TimeoutStopSec=400)


def lock_message(seconds):
    minutes = -(-int(seconds) // 60)
    h, m = divmod(minutes, 60)
    wait = f"{minutes} minutes" if minutes < 60 else f"{h} h {m} min" if m else f"{h} h"
    return f"Too many wrong attempts, try again in {wait}."


TOTP_INPUT = ('<input name="code" placeholder="Code from the app" inputmode="numeric" pattern="[0-9 ]{6,7}" '
              'maxlength="7" autocomplete="one-time-code" required>')
MAX_PASTE = 4000
MAX_POST = 4096
# Connections at the same time (a slow client could otherwise hold threads and file handles forever)
MAX_CONN_PER_IP, MAX_CONN = 16, 64
# Self check: a part that stays broken this long is reported once (event "health failed <part>"), and again
# when it works. So a broken grabber or keyboard module shows up before the day it is needed.
HEALTH_EVERY, HEALTH_AFTER = 60, 300
CERT_WARN_DAYS = 14   # report the server certificate (daily) when it expires sooner
# Who may connect ([server] allow): by default localhost and the private ranges. Anything else (Tailscale
# 100.64.0.0/10, other VPNs, global IPv6) has to be listed; refused addresses are logged.
ALLOW_DEFAULT = "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 fc00::/7 fe80::/10"
ALLOW_ALWAYS = "127.0.0.0/8 ::1"   # the host itself (slimkvm.py check, a local proxy), whatever allow says
# systemd's IPAddressAllow in slimkvm.service (a test keeps them equal): the outer limit, never the internet.
# An allow entry outside of it is dropped by systemd before slimkvm sees it: warned about at the start.
SYSTEMD_ALLOW = "127.0.0.0/8 ::1 169.254.0.0/16 fe80::/10 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 fc00::/7"
EX_CONFIG = 78   # exit code for a broken config: slimkvm.service does not restart on it (RestartPreventExitStatus)


def parse_networks(text):
    """Networks from a [server] allow value; ValueError names the bad entry."""
    nets = []
    for n in text.replace(",", " ").replace("localhost", "127.0.0.0/8 ::1").split():
        try:
            nets.append(ipaddress.ip_network(n, strict=False))
        except ValueError:
            raise ValueError(f"[server] allow: {n!r} is not an address or network (e.g. 192.168.1.0/24)") from None
    return nets


def outside_systemd(nets):
    fence = parse_networks(SYSTEMD_ALLOW)
    return [n for n in nets if not any(n.version == f.version and n.subnet_of(f) for f in fence)]


CONFIG, STATE = "/etc/slimkvm/slimkvm.conf", "/var/lib/slimkvm"   # defaults (systemd: StateDirectory=slimkvm)
VERSION_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "VERSION")   # written by the installer


def cookie(token, clear=False):
    return f"{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict" + ("; Max-Age=0" if clear else "")


def read_version():
    try:
        with open(VERSION_FILE) as f:
            return f.read().strip() or "unknown"
    except OSError:
        return "unknown"


JOURNAL_SOCKET = "/run/systemd/journal/socket"
WARN_WHAT = {"failed", "locked", "denied", "revoked", "expires", "ended"}


def event_fields(words):
    """Journal fields of an event: the line as MESSAGE, plus SLIMKVM_KIND/WHAT/WHO/USER/ADDR/DETAIL for
    journalctl -o json, rsyslog or a SIEM. WHO is user@address with SSO, else the address (or the host name)."""
    words = [str(w).replace("\n", " ") for w in words if w != ""]
    f = {"MESSAGE": "event: " + " ".join(words), "SYSLOG_IDENTIFIER": "slimkvm",
         "PRIORITY": "4" if len(words) > 1 and words[1] in WARN_WHAT else "6"}
    for key, value in zip(("KIND", "WHAT", "WHO"), words):
        f["SLIMKVM_" + key] = value
    if len(words) > 2:
        user, _, addr = words[2].rpartition("@")
        if user:
            f["SLIMKVM_USER"] = user
        if sso.addr(addr) is not None:
            f["SLIMKVM_ADDR"] = addr
    if len(words) > 3:
        f["SLIMKVM_DETAIL"] = " ".join(words[3:])
    return f


def journal_stderr():
    """True if stderr is the journal (systemd sets JOURNAL_STREAM=<device>:<inode> of it) and not redirected."""
    try:
        dev, ino = (int(x) for x in os.environ["JOURNAL_STREAM"].split(":"))
        st = os.fstat(2)
        return sys.stderr is sys.__stderr__ and (st.st_dev, st.st_ino) == (dev, ino)
    except (KeyError, ValueError, OSError):
        return False


def event(*words):
    """One event: "event: <kind> <what> <who> [detail]" for slimkvm-events, fail2ban and people. Under systemd
    it goes to the journal with structured fields (native protocol, no extra package), else to stderr."""
    f = event_fields(words)
    if journal_stderr() and os.path.exists(JOURNAL_SOCKET):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
                s.sendto("".join(f"{k}={v}\n" for k, v in f.items()).encode(), JOURNAL_SOCKET)
            return
        except OSError:
            pass
    sys.stderr.write(f["MESSAGE"] + "\n")


def lock_key(ip):
    """Lockout per address; IPv6 per /64 (one host usually owns a whole /64 and could rotate through it)."""
    a = sso.addr(ip)
    if a is None:
        return ip
    return str(ipaddress.ip_network(f"{a}/64", strict=False)) if a.version == 6 else str(a)


class Session:
    __slots__ = ("expires", "last_input", "user", "seen", "fails", "pending")

    def __init__(self, expires, now, user):
        self.expires, self.last_input, self.user, self.seen = expires, now, user, now
        self.fails = 0          # wrong codes/passwords within this session (unlock, power, account)
        self.pending = None     # TOTP key shown in the account menu, not yet confirmed


class Sessions:
    """A session ends after `hours`. Watching keeps it, so a long boot or fsck can be followed. Input
    (keys, mouse, buttons, settings) also needs it to be active: after `idle_minutes` without input it is
    locked until the password (and code) is entered again on the page – the picture goes on meanwhile.
    Sessions of single sign-on users carry the user name. Their input also locks when no request came
    through the proxy for SSO_ALIVE seconds (logged out there: the proxy lets nothing through any more);
    reloading the page through the proxy gives a fresh session."""

    def __init__(self, hours, idle_minutes=30):
        self.ttl, self.idle = hours * 3600, idle_minutes * 60
        self._s = {}       # token -> Session
        self._fails = {}   # address (lock_key) -> [count, locked_until, last failure]
        self._lock = threading.Lock()

    def new(self, user=None):
        token = secrets.token_urlsafe(32)
        with self._lock:
            now = time.time()
            self._s = {t: e for t, e in self._s.items() if e.expires > now}
            self._s[token] = Session(now + self.ttl, now, user)
        return token

    def _get(self, token, now):
        entry = self._s.get(token) if token else None
        if entry and entry.expires <= now:
            del self._s[token]
            return None
        return entry

    def get(self, token):
        """The Session (to read or set `pending`), or None."""
        with self._lock:
            return self._get(token, time.time())

    def valid(self, token):
        return self.get(token) is not None

    def user(self, token):
        e = self.get(token)
        return e.user if e else None

    def seen(self, token):
        """A request of this SSO user came through the proxy."""
        with self._lock:
            if e := self._get(token, time.time()):
                e.seen = time.time()

    def _input_left(self, e, now):
        left = [e.last_input + self.idle - now] if self.idle else []
        if e.user is not None:
            left.append(e.seen + SSO_ALIVE - now)
        return max(0, int(min(left))) if left else None

    def idle_left(self, token, now=None):
        """Seconds until input locks (0: locked), None without a limit or session."""
        now = now or time.time()
        with self._lock:
            e = self._get(token, now)
            return self._input_left(e, now) if e else None

    def touch(self, token):
        """Input: resets the idle time. False if the session is gone or locked (input refused)."""
        with self._lock:
            now = time.time()
            e = self._get(token, now)
            if not e or self._input_left(e, now) == 0:
                return False
            e.last_input = now
            return True

    def unlock(self, token):
        with self._lock:
            if e := self._get(token, time.time()):
                e.last_input, e.fails = time.time(), 0
            return e is not None

    def info(self, token):
        now = time.time()
        with self._lock:
            e = self._get(token, now)
            if not e:
                return None
            return {"expires_in": int(e.expires - now), "idle_left": self._input_left(e, now), "sso": e.user is not None}

    def wrong(self, token):
        """A wrong code or password inside the session. True if that was one too many: the session ends."""
        with self._lock:
            e = self._get(token, time.time())
            if not e:
                return True
            e.fails += 1
            if e.fails >= SESSION_WRONG_MAX:
                del self._s[token]
                return True
            return False

    def drop(self, token):
        with self._lock:
            self._s.pop(token, None)

    def drop_others(self, keep):
        """After a password change: log out everywhere else."""
        with self._lock:
            self._s = {t: e for t, e in self._s.items() if t == keep}

    def drop_all(self):
        with self._lock:
            self._s = {}

    # --- lockout of an address (login, setup code)
    def locked(self, ip):
        """Seconds the address is still locked (0: not locked)."""
        with self._lock:
            return max(0, int(self._fails.get(lock_key(ip), (0, 0, 0))[1] - time.time() + 0.999))

    def failed(self, ip):
        """Counts a wrong attempt; every LOCK_AFTER of them lock the address, each time LOCK_FACTOR
        times longer, at most LOCK_MAX. A day without failures forgets them. True if this one locked it."""
        key, now = lock_key(ip), time.time()
        with self._lock:
            self._fails = {k: f for k, f in self._fails.items() if now - f[2] < LOCK_FORGET or f[1] > now}
            count, until, _ = self._fails.get(key, (0, 0, 0))
            count += 1
            lock = count % LOCK_AFTER == 0
            if lock:
                until = now + min(LOCK_MAX, LOCK_FIRST * LOCK_FACTOR ** (count // LOCK_AFTER - 1))
            self._fails[key] = (count, until, now)
            return lock

    def succeeded(self, ip):
        with self._lock:
            self._fails.pop(lock_key(ip), None)


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "slimkvm"
    sys_version = ""
    sid = None        # this request's session (set by identify)
    new_cookie = None  # a session started by this request (SSO): sent with the answer

    # --- helpers
    def log_message(self, fmt, *args):
        sys.stderr.write(f"{self.who()} {fmt % args}\n")

    # --- who is it: behind a trusted SSO proxy the real client address and the user name
    @property
    def client_ip(self):
        s = self.server.sso
        if s and getattr(self, "headers", None):
            return s.client_ip(self.client_address[0], self.headers)
        return self.client_address[0]

    def sso_user(self):
        """(name, allowed) from a trusted SSO proxy, else (None, False)."""
        s = self.server.sso
        return s.user(self.client_address[0], self.headers) if s and getattr(self, "headers", None) else (None, False)

    def public_host(self):
        """The host name the browser used. Behind a trusted SSO proxy from X-Forwarded-Host: proxies like Caddy
        set Host to the upstream (127.0.0.1:8443) when they talk HTTPS to slimkvm."""
        s = self.server.sso
        return s.public_host(self.client_address[0], self.headers) if s else self.headers.get("Host")

    def who(self):
        """For logs and events: user@address with SSO, else the address."""
        name, ok = self.sso_user()
        return f"{name}@{self.client_ip}" if name and ok else self.client_ip

    def proxied_refused(self):
        """Behind a trusted proxy the connection comes from the proxy: [server] allow applies to the client
        address it passes on. True (and answered 403) if that one is not allowed."""
        s, peer = self.server.sso, self.client_address[0]
        if not (s and s.trusted(peer)) or self.server.allowed(self.client_ip):
            return False
        self.server.refused(self.client_ip, f" (via proxy {peer})")
        self.send(403, b"This address may not use this KVM ([server] allow).")
        return True

    def identify(self, path):
        """The one place that decides who this request is: sets self.sid to a valid session or None.
        Behind a trusted SSO proxy the proxy's user gets a session of its own, which every later request
        and the WebSockets check like any other: it ends after session_hours or as soon as a request comes
        without the user or outside the allowed groups, and its input locks after idle_minutes or SSO_ALIVE
        without a request through the proxy (logged out there). New SSO sessions only on the page itself."""
        ses, token, s = self.server.sessions, self.token(), self.server.sso
        self.sid, self.new_cookie = None, None
        name, ok = self.sso_user()
        e = ses.get(token)   # one look at the session, then decide
        if name:
            if not ok:
                ses.drop(token)
                return
            if e and e.user == name and not (path == "/" and ses.idle_left(token) == 0):
                ses.seen(token)
                self.sid = token
                return
            ses.drop(token)
            if path != "/":   # not for every stylesheet or monitoring request: only loading the page logs in
                return
            self.sid = self.new_cookie = ses.new(user=name)   # also: reloading the page unlocks
            event("login", "sso", self.who())
            return
        if e and e.user is not None:   # an SSO session, but this request did not come through the proxy
            ses.drop(token)
            return
        if s and not s.local_login:
            return
        self.sid = token if e else None

    def authed(self):
        return self.server.sessions.valid(self.sid)

    def guarded(self, kind, check, on_wrong=None, failed="failed", detail="", in_session=False):
        """One password/code check: None if it passed, else (status, message). `check` returns False or raises
        auth.WrongCredentials for wrong input, which counts: for login and setup code against the address
        (lockout), inside a session (unlock, power code, account) against the session. Other auth.AuthError
        (a code used already, passwords that differ) only give their message."""
        ip, ses = self.client_ip, self.server.sessions
        with self.server.auth_gate:   # one check at a time: the lockout holds, scrypt cannot fill memory
            if not in_session and (left := ses.locked(ip)):
                return 429, lock_message(left)
            try:
                ok, message = check() is not False, on_wrong or "Wrong password or code."
            except auth.WrongCredentials as e:
                ok, message = False, str(e)
            except auth.AuthError as e:
                return 400, str(e)
            if ok:
                if not in_session:
                    ses.succeeded(ip)
                return None
            event(kind, failed, self.who(), detail)
            if in_session:
                if ses.wrong(self.sid):
                    event("session", "ended", self.who(), kind)
                    return 401, f"{SESSION_WRONG_MAX} wrong attempts in this session: logged out."
                return 403, message
            if ses.failed(ip):
                event("login", "locked", self.who())
                return 429, lock_message(ses.locked(ip))
            return 403, message

    def send(self, code, body=b"", ctype="text/plain; charset=utf-8", extra=None):
        self.send_response(code)
        for k, v in {**HEADERS, **self.server.hsts, **(extra or {})}.items():
            self.send_header(k, v)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def end_headers(self):
        if self.new_cookie:
            self.send_header("Set-Cookie", cookie(self.new_cookie))
            self.new_cookie = None
        super().end_headers()

    def redirect(self, to, extra=None):
        self.send(303, extra={"Location": to, **(extra or {})})

    def token(self):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == COOKIE:
                return v
        return None

    def same_origin(self):
        """POST and WebSocket must come from our own page (no cross-site requests).
        Browsers set Sec-Fetch-Site themselves; older ones only send Origin."""
        site = self.headers.get("Sec-Fetch-Site")
        if site is not None:
            return site == "same-origin"
        origin = self.headers.get("Origin")
        return origin is not None and urllib.parse.urlsplit(origin).netloc == self.public_host()

    # --- routes
    def do_GET(self):
        self.server.sync_auth()   # picks up changes from the command line / Ansible
        path = urllib.parse.urlsplit(self.path).path
        a = self.server.auth
        if self.proxied_refused():
            return
        self.identify(path)
        name, ok = self.sso_user()
        if name and not ok:   # the proxy knows the user, but not in an allowed group
            return self.send(403, f"{name} may not use this KVM (not in an allowed group).".encode())
        if path in ("/login", "/setup") and name:
            return self.redirect("/")
        if path in ("/login", "/setup") and self.server.sso and not self.server.sso.local_login:
            return self.send(403, b"Log in through the single sign-on (the proxy in front of slimkvm).")
        if path in ("/login", "/setup"):
            if not a.configured and path == "/login":
                return self.redirect("/setup")
            if a.configured and path == "/setup":
                return self.redirect("/login")
            query = urllib.parse.urlsplit(self.path).query
            left = self.server.sessions.locked(self.client_ip)
            message = lock_message(left) if query == "locked" and left else LOGIN_MESSAGES.get(query, "")
            return self.static(path, message, TOTP_INPUT if a.totp else "")
        if path == "/style.css":   # the login page needs it too
            return self.static(path)
        if path == "/healthz":     # for monitoring, without login: only which part works, nothing else
            h = self.server.health()
            return self.send_json(200 if h["ok"] else 503, h)
        if not self.authed():
            return self.redirect("/login") if path == "/" else self.send(401, b"login required")
        if path in STATIC:
            return self.static(path)
        if path == "/api/state":
            state = {"video": {**self.server.video.state(), "quality": self.server.quality,
                               "qualities": {k: q["label"] for k, q in self.server.qualities.items()}},
                     "hid": self.server.hid.state(),
                     "account": {"totp": bool(a.totp), "managed": a.managed},
                     "name": self.server.name, "version": self.server.version, "user": name if ok else None,
                     "session": self.server.sessions.info(self.sid),
                     "ocr": self.server.ocr_langs(),
                     "relay": self.server.relay.state() if self.server.relay else None}
            return self.send(200, json.dumps(state).encode(), "application/json")
        if path == "/ocr/host.js":   # own code: no long caching
            return self.ocr_file(os.path.join(WEB, "ocr-host.js"), "text/javascript",
                                 {"Content-Security-Policy": ocr_host_csp(self.public_host()),
                                  "Cache-Control": "no-store"})
        if path in OCR_FILES:
            return self.ocr_file(os.path.join(VENDOR, path[len("/ocr/"):]), "text/javascript",
                                 {"Content-Security-Policy": worker_csp(self.public_host())}
                                 if path == "/ocr/worker.min.js" else {})
        if (m := OCR_LANG.match(path)) and m.group(1) in self.server.ocr_langs():
            return self.ocr_file(self.server.ocr_model(m.group(1)), "application/octet-stream")
        if path == "/ws":
            return self.input_ws()
        if path == "/ws/video":
            return self.video_ws()
        self.send(404, b"not found")

    def do_POST(self):
        self.server.sync_auth()
        path = urllib.parse.urlsplit(self.path).path
        # Always read the body first, otherwise it would be parsed as the next request
        if self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            return self.send(501, b"chunked bodies are not supported")
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length < 0:   # read(-1) would read until the client closes: unlimited memory
            self.close_connection = True
            return self.send(400, b"bad Content-Length")
        if length > MAX_POST:
            self.close_connection = True
            return self.send(413, b"too large")
        body = self.rfile.read(length)
        if self.proxied_refused():
            return
        if not self.same_origin():
            return self.send(403, b"bad origin")
        self.identify(path)
        sso_local_off = self.server.sso and not self.server.sso.local_login
        if path in ("/login", "/setup") and sso_local_off:
            return self.send(403, b"Log in through the single sign-on.")
        if path == "/login":
            return self.login(body)
        if path == "/setup":
            return self.setup_password(body)
        if path == "/logout":
            self.server.sessions.drop(self.sid)
            event("logout", "ok", self.who())
            name, ok = self.sso_user()
            target = (self.server.sso.logout_url or "/") if name and ok else "/login"
            self.new_cookie = None
            return self.redirect(target, {"Set-Cookie": cookie("", clear=True)})
        if path.startswith("/api/"):
            if not self.authed():
                return self.send(401, b"login required")
            if path == "/api/unlock":
                return self.unlock(body)
            if not self.server.sessions.touch(self.sid):
                return self.send_json(423, {"error": "Control is locked after a while without input: unlock it first.",
                                            "locked": True})
            if path == "/api/touch":   # "keep control" on the page
                return self.send_json(200, {"ok": True})
            if path.startswith("/api/relay/"):
                return self.relay_pulse(path[len("/api/relay/"):], body)
            if path.startswith("/api/account/"):
                return self.account(path[len("/api/account/"):], body)
            if path == "/api/video/quality":
                return self.set_quality(body)
        self.send(404, b"not found")

    def set_quality(self, body):
        """For all viewers (the host encodes once). Restarts ffmpeg, the pages reconnect."""
        try:
            name = json.loads(body or b"{}").get("quality")
        except (ValueError, AttributeError):
            name = None
        if not isinstance(name, str) or name not in self.server.qualities:   # a list would not even hash
            return self.send_json(400, {"error": "unknown quality"})
        if name != self.server.quality:
            self.server.set_quality(name)
            event("quality", name, self.who())
        self.send_json(200, {"ok": True, "quality": name})

    def send_json(self, code, obj):
        self.send(code, json.dumps(obj).encode(), "application/json")

    def json_body(self, body):
        try:
            f = json.loads(body or b"{}")
        except ValueError:
            return None
        return f if isinstance(f, dict) else None

    def unlock(self, body):
        """Input locked after idle_minutes: the password (and code) again, without leaving the page."""
        if self.server.sessions.user(self.sid) is not None:
            return self.send_json(409, {"error": "Reload the page to continue (single sign-on)."})
        f = self.json_body(body)
        if f is None:
            return self.send_json(400, {"error": "bad request"})
        if err := self.guarded("unlock", lambda: self.server.auth.check(str(f.get("password", "")), str(f.get("code", ""))),
                               in_session=True):
            return self.send_json(err[0], {"error": err[1]})
        self.server.sessions.unlock(self.sid)
        event("unlock", "ok", self.who())
        self.send_json(200, {"ok": True})

    def account(self, what, body):
        """Change the password, switch the second factor on or off. Wrong passwords count for the lockout."""
        a, sid = self.server.auth, self.sid
        f = self.json_body(body)
        if f is None:
            return self.send_json(400, {"error": "bad request"})
        get = lambda k: str(f.get(k, ""))   # noqa: E731
        if a.managed:
            return self.send_json(403, {"error": auth.MANAGED})
        session = self.server.sessions.get(sid)
        if session is None:   # ended in the meantime (another tab logged out, password changed elsewhere)
            return self.send_json(401, {"error": "login required"})
        if what == "totp/new":   # a new key to add to the app; switched on only with a code from it
            secret = session.pending = auth.new_totp_secret()
            uri = auth.otpauth_uri(secret, self.server.name)
            return self.send_json(200, {"secret": secret, "uri": uri, "svg": auth.qr_svg(uri)})
        if what == "totp/on":
            secret = session.pending
            if not secret:
                return self.send_json(400, {"error": "Start again: no key shown yet."})
            change = lambda: a.enable_totp(secret, get("password"), get("code"))   # noqa: E731
        elif what == "totp/off":
            change = lambda: a.disable_totp(get("password"), get("code"))   # noqa: E731
        elif what == "password":
            change = lambda: a.change_password(get("old"), get("code"), get("new"), get("repeat"))   # noqa: E731
        else:
            return self.send_json(404, {"error": "not found"})
        if err := self.guarded("account", change, in_session=True):
            return self.send_json(err[0], {"error": err[1]})
        if what == "totp/on":
            session.pending = None
        if what == "password":
            self.server.sessions.drop_others(sid)
        event("account", {"totp/on": "totp-on", "totp/off": "totp-off"}.get(what, what), self.who())
        self.send_json(200, {"ok": True})

    def relay_pulse(self, action, body):
        r, a = self.server.relay, self.server.auth
        if not r:
            return self.send_json(404, {"error": "No relay configured."})
        if action not in r.actions:
            return self.send_json(404, {"error": "Unknown action."})
        if a.totp:   # a stolen session alone must not switch the target off: a fresh code from the app
            code = str((self.json_body(body) or {}).get("code", ""))
            if err := self.guarded("relay", lambda: a.totp.check(code), "Wrong code.", failed="denied", detail=action,
                                   in_session=True):
                return self.send_json(err[0], {"error": err[1]})
        who = self.who()

        def done(error):   # the host finishes the action on its own, even if the browser is gone
            if error:
                sys.stderr.write(f"relay {action} failed: {error!r}\n")
                event("relay", "failed", who, action)
        if not r.start(action, who=who, done=done):
            return self.send_json(409, {"error": "Another power action is running."})
        event("relay", action, who)
        self.send_json(202, {"ok": True, "started": action})

    def ocr_file(self, filename, ctype, extra=None):
        try:
            with open(filename, "rb") as f:
                body = f.read()
        except OSError:
            return self.send(404, b"not found")
        self.send(200, body, ctype, {**CACHE, **(extra or {})})

    def static(self, path, message="", totp_input=""):
        name = STATIC[path]
        with open(os.path.join(WEB, name), "rb") as f:
            body = f.read().replace(b"<!--message-->", message.encode()).replace(b"<!--totp-->", totp_input.encode()) \
                .replace(b"<!--name-->", html.escape(self.server.name).encode())
        self.send(200, body, TYPES[os.path.splitext(name)[1]])

    def login(self, body):
        ip = self.client_ip
        form = urllib.parse.parse_qs(body.decode(errors="replace"))
        if not self.server.auth.configured:
            return self.redirect("/setup")
        if err := self.guarded("login", lambda: self.server.auth.check(form.get("password", [""])[0], form.get("code", [""])[0])):
            return self.redirect({429: "/login?locked", 400: "/login?used"}.get(err[0], "/login?wrong"))
        event("login", "ok", ip)
        self.start_session()

    def start_session(self):
        token = self.server.sessions.new()
        self.redirect("/", {"Set-Cookie": cookie(token)})

    def setup_password(self, body):
        """First start: setup code (<state>/setup-code, printed by install.sh) + new password."""
        ip = self.client_ip
        if self.server.auth.configured:
            return self.redirect("/login")
        form = urllib.parse.parse_qs(body.decode(errors="replace"))
        get = lambda k: form.get(k, [""])[0]   # noqa: E731
        err = self.guarded("setup", lambda: self.server.auth.setup(get("code"), get("password"), get("repeat")))
        if err:
            return self.static("/setup", err[1])
        with self.server._sync:   # our own change: keep the new session
            self.server.auth_epoch = self.server.auth.epoch
        event("setup", "done", ip)
        self.start_session()

    # --- WebSockets
    def ws_accept(self):
        key = self.headers.get("Sec-WebSocket-Key")
        if not self.same_origin() or not key or self.headers.get("Upgrade", "").lower() != "websocket":
            self.send(400, b"bad websocket request")
            return False
        # SHA-1 because RFC 6455 says so: it only proves a WebSocket server answered, nothing relies on it
        accept = base64.b64encode(hashlib.sha1(key.encode() + WS_GUID, usedforsecurity=False).digest()).decode()
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        self.close_connection = True
        return True

    def video_ws(self):
        """Server -> browser: one binary message per access unit, first byte 1 = keyframe."""
        if not self.ws_accept():
            return
        viewer = self.server.video.subscribe()
        self.connection.settimeout(10)
        started = time.monotonic()
        event("view", "start", self.who())
        try:
            while self.authed():
                # The page never sends here, except to close
                if select.select([self.connection], [], [], 0)[0] and self.ws_read() is None:
                    break
                if viewer.closed:   # other quality: the page reconnects to the new stream
                    break
                try:
                    key, au = viewer.q.get(timeout=0.5)
                except queue.Empty:
                    continue
                self.ws_frame(0x2, (b"\x01" if key else b"\x00") + au)
        except OSError:
            pass
        finally:
            self.server.video.unsubscribe(viewer)
            event("view", "end", self.who(), f"{time.monotonic() - started:.0f}s")

    def input_ws(self):
        """Browser -> keyboard/mouse."""
        if not self.ws_accept():
            return
        self.connection.settimeout(120)   # the page pings every 30 s
        kbd = hid.Keyboard()
        hid_ = self.server.hid
        last_mouse = (0, 0)
        last_input = None   # for "input start": the first input, or the first after INPUT_PAUSE without any

        def release():   # all keys and buttons up on the target
            kbd.clear()
            hid_.send_keys([kbd.report()])
            hid_.send_mouse(*last_mouse, 0)

        try:
            while (msg := self.ws_read()) is not None:
                if not self.authed():
                    break
                try:
                    m = json.loads(msg)
                    t = m.get("t")
                    if t == "ping":
                        continue
                    if not self.server.sessions.touch(self.sid):   # locked after a while without input:
                        release()                                    # nothing stays pressed
                        self.ws_send(json.dumps({"t": "locked"}))
                        continue
                    if t in ("k", "m", "p"):
                        now = time.monotonic()
                        if last_input is None or now - last_input >= INPUT_PAUSE:
                            event("input", "start", self.who())
                        last_input = now
                    if t == "k" and kbd.set(str(m["c"]), bool(m["d"])):
                        hid_.send_keys([kbd.report()])
                    elif t == "m":
                        last_mouse = (int(m["x"]), int(m["y"]))
                        hid_.send_mouse(*last_mouse, int(m.get("b", 0)), int(m.get("w", 0)))
                    elif t == "r":
                        release()
                    elif t == "p" and m.get("l") in hid.LAYOUTS:
                        reports, skipped = hid.type_text(str(m["s"])[:MAX_PASTE], m["l"])
                        if hid_.send_keys(reports):
                            self.ws_send(json.dumps({"t": "p", "skipped": skipped}))
                        else:
                            self.ws_send(json.dumps({"t": "p", "busy": True}))
                    elif t == "x":   # stop typing
                        hid_.clear_keys()
                        release()
                        self.ws_send(json.dumps({"t": "p", "stopped": True}))
                # not a JSON object, bad fields; deeply nested JSON (RecursionError), Infinity as a number
                except (ValueError, KeyError, TypeError, AttributeError, RecursionError, OverflowError):
                    continue
        except OSError:
            pass
        finally:
            release()   # never leave keys or buttons pressed on the target

    def ws_read(self):
        """Next text message, or None on close. Answers pings itself."""
        r = self.rfile
        while True:
            head = r.read(2)
            if len(head) < 2:
                return None
            fin, op = head[0] & 0x80, head[0] & 0x0F
            masked, n = head[1] & 0x80, head[1] & 0x7F
            if n == 126:
                n = struct.unpack(">H", r.read(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", r.read(8))[0]
            if not masked or not fin or n > 65536:
                return None
            mask = r.read(4)
            if len(mask) < 4:
                return None
            data = bytes(b ^ mask[i % 4] for i, b in enumerate(r.read(n)))
            if op == 0x1:
                return data.decode(errors="replace")
            if op == 0x8:
                return None
            if op == 0x9:
                self.ws_frame(0xA, data)

    def ws_send(self, text):
        self.ws_frame(0x1, text.encode())

    def ws_frame(self, op, data):
        n = len(data)
        if n < 126:
            head = bytes([0x80 | op, n])
        elif n < 65536:
            head = bytes([0x80 | op, 126]) + struct.pack(">H", n)
        else:
            head = bytes([0x80 | op, 127]) + struct.pack(">Q", n)
        self.wfile.write(head + data)
        self.wfile.flush()


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, cfg):
        s = cfg["server"]
        self.cert, self.key = s["cert"], s["key"]
        # HSTS: only with a trusted certificate (Let's Encrypt). The browser then refuses plain HTTP and any
        # certificate warning for this name, without an "accept the risk" button, until max-age runs out.
        hsts = s.getint("hsts_seconds", 0)
        self.hsts = {"Strict-Transport-Security": f"max-age={hsts}"
                     + ("; includeSubDomains" if s.getboolean("hsts_subdomains", False) else "")} if hsts > 0 else {}
        # Optional mTLS: only devices with a client certificate of this CA get through the TLS handshake
        self.client_ca = s.get("client_ca", "")
        self.revoked_path = s.get("client_revoked", ca.REVOKED)
        self._revoked, self._revoked_stamp = set(), None
        self.tls = self.make_tls()
        state = s.get("state", STATE)
        self.auth = auth.Auth(state)
        if s.get("password_hash") or s.get("totp_secret"):
            sys.stderr.write("config: password_hash/totp_secret are no longer used (login data: page, auth.json)\n")
        self.sso = sso.SSO(cfg["sso"]) if cfg.has_section("sso") else None
        self.auth_gate = threading.Lock()   # password and code checks one after another
        self.auth_epoch = self.auth.epoch
        self._sync = threading.Lock()   # sync_auth: compare and act as one step
        self._quality_lock, self._revoked_lock = threading.Lock(), threading.Lock()
        self.name = s.get("name") or socket.gethostname()   # label in the authenticator app
        self.sessions = Sessions(s.getfloat("session_hours", 8), s.getfloat("idle_minutes", 30))
        for w in config_warnings(cfg, self.auth):
            sys.stderr.write(f"warning: {w}\n")
        self.version = read_version()
        self._conns, self._conn_ip, self._conn_lock = {}, {}, threading.Lock()
        try:
            self.allow = parse_networks(s.get("allow", ALLOW_DEFAULT) + " " + ALLOW_ALWAYS)
        except ValueError as e:
            sys.stderr.write(f"config: {e}\n")
            sys.exit(EX_CONFIG)   # no restart loop on a typo: fix the config (over SSH) and start it again
        self._refused, self._refused_lock = {}, threading.Lock()   # address (/64) -> last logged
        v = self.video_cfg = cfg["video"]
        env = {"LIBVA_DRIVER_NAME": v["libva_driver"]} if v.get("libva_driver") else None
        # Quality level chosen on the page, kept in <state>/settings.json
        self.settings_path = os.path.join(state, "settings.json")
        try:
            with open(self.settings_path) as f:
                self.settings = json.load(f)
        except (OSError, ValueError):
            self.settings = {}
        self.qualities = video.qualities(v)
        self.quality = self.settings.get("quality") if self.settings.get("quality") in self.qualities else "high"
        self.video = video.H264(video.ffmpeg_command(v, self.qualities[self.quality]), env)
        self.hid = ch9329.CH9329(cfg["hid"]["device"], cfg["hid"].getint("baud", 9600))
        self.ocr_lang = cfg.get("ocr", "lang", fallback="console")
        self.tessdata = cfg.get("ocr", "tessdata", fallback="/usr/share/tesseract-ocr/5/tessdata")
        r = cfg["relay"] if cfg.has_section("relay") else {}
        sec = lambda key, default, top=30.0: min(top, max(0.1, float(r.get(key, default))))   # noqa: E731
        self.relay = relay.Relay(
            r["device"], int(r.get("channel", 1)), {"press": sec("press_seconds", 0.5), "hold": sec("hold_seconds", 5)},
            cycle_off=sec("cycle_off_seconds", 10, 300),
            kind=r.get("type", "hid"), baud=int(r.get("baud", 9600)), parity=r.get("parity", "none"),
            address=int(r.get("address", 1)),
        ) if r.get("device") else None
        threading.Thread(target=self.watch_health, daemon=True, name="health").start()
        self.address_family = socket.AF_INET6 if ":" in s.get("listen", "") else socket.AF_INET
        super().__init__((s.get("listen", "0.0.0.0"), s.getint("port", 443)), Handler)

    def health(self):
        """Per part "ok", "failed" or, for the keyboard, "silent": the serial adapter is there but the
        CH9329 does not answer – usually the target is off or its USB has no power, not a fault of the KVM.
        Only "failed" makes /healthz answer 503 and is reported."""
        h = self.hid.state()
        parts = {"video": "ok" if self.video.healthy(self.video_cfg["device"]) else "failed",
                 "keyboard": "ok" if h["ok"] else "silent" if h.get("device") else "failed"}
        if self.relay:
            parts["relay"] = "ok" if self.relay.state()["ok"] else "failed"
        return {"ok": "failed" not in parts.values(), **parts}

    def cert_days(self):
        """Days until the server certificate expires (None if openssl cannot read it)."""
        try:
            out = subprocess.run(["openssl", "x509", "-noout", "-enddate", "-in", self.cert],
                                 capture_output=True, text=True, timeout=10).stdout
            return int((ssl.cert_time_to_seconds(out.strip().split("=", 1)[1]) - time.time()) // 86400)
        except (OSError, ValueError, IndexError, subprocess.SubprocessError):
            return None

    def watch_health(self):
        """Every HEALTH_EVERY seconds: parts that stay failed for HEALTH_AFTER are reported once (and again
        when they work); the certificate a day before CERT_WARN_DAYS and less; the list of revoked client
        certificates is reread, so a revocation also ends sessions when nobody connects anew."""
        bad = {}   # part -> [since (monotonic), reported?]
        next_cert = time.monotonic() + 3600
        while True:
            time.sleep(HEALTH_EVERY)
            now = time.monotonic()
            for part, state in self.health().items():
                if part == "ok":
                    continue
                if state == "failed" and part not in bad:
                    bad[part] = [now, False]
                elif state == "failed" and not bad[part][1] and now - bad[part][0] >= HEALTH_AFTER:
                    bad[part][1] = True
                    event("health", "failed", self.name, part)
                elif state != "failed" and part in bad:
                    if bad.pop(part)[1]:
                        event("health", "ok", self.name, part)
            if self.client_ca:
                self.revoked()
            if now >= next_cert:   # an hour after the start, then daily
                days = self.cert_days()
                if days is not None and days < CERT_WARN_DAYS:
                    event("cert", "expires", self.name, days)
                next_cert = now + 86400

    def set_quality(self, name):
        with self._quality_lock:   # two pages switching at the same time: one after the other
            self._set_quality(name)

    def _set_quality(self, name):
        self.quality = self.settings["quality"] = name
        tmp = self.settings_path + ".tmp"
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600), "w") as f:
            json.dump(self.settings, f)
        os.replace(tmp, self.settings_path)
        self.video.restart(video.ffmpeg_command(self.video_cfg, self.qualities[name]))

    def sync_auth(self):
        """Login data changed from outside (command line, Ansible, reset): log everybody out."""
        with self._sync:
            self.auth.refresh()
            if self.auth.epoch != self.auth_epoch:
                self.sessions.drop_all()
                self.auth_epoch = self.auth.epoch
                sys.stderr.write("auth: login data changed on the host, all sessions ended\n")

    # --- connection limits: per address and in total
    def allowed(self, ip):
        a = sso.addr(ip)
        return a is not None and any(a in n for n in self.allow)

    def refused(self, ip, via=""):
        """Log a refused address, at most hourly per address (IPv6: per /64), so it cannot flood the journal."""
        key, now = lock_key(ip), time.monotonic()
        with self._refused_lock:
            if now - self._refused.get(key, -3600) < 3600:
                return
            if len(self._refused) > 1000:
                self._refused = {k: t for k, t in self._refused.items() if now - t < 3600}
            self._refused[key] = now
        sys.stderr.write(f"refused {ip}{via}: not in [server] allow (add its network there, e.g. a VPN)\n")

    def verify_request(self, request, client_address):
        ip = client_address[0]
        if not self.allowed(ip):   # the connection is closed (the browser shows a connection error), logged
            self.refused(ip)
            return False
        # All users come through a trusted SSO proxy: only the total limit applies to it
        per_ip = MAX_CONN if self.sso and self.sso.trusted(ip) else MAX_CONN_PER_IP
        with self._conn_lock:
            if self._conns.get(ip, 0) >= per_ip or sum(self._conns.values()) >= MAX_CONN:
                return False
            self._conns[ip] = self._conns.get(ip, 0) + 1
            self._conn_ip[id(request)] = ip
        return True

    def close_request(self, request):
        with self._conn_lock:
            ip = self._conn_ip.pop(id(request), None)
            if ip is not None:
                self._conns[ip] -= 1
                if not self._conns[ip]:
                    del self._conns[ip]
        super().close_request(request)

    def ocr_model(self, lang):
        """File of an OCR model: shipped with slimkvm (console), else from [ocr] tessdata (Debian:
        tesseract-ocr-<lang>); None if neither has it."""
        if not re.fullmatch(r"[a-z_]+", lang):
            return None
        for d in (OCR_MODELS, self.tessdata):
            if os.path.isfile(path := os.path.join(d, lang + ".traineddata")):
                return path
        return None

    def ocr_langs(self):
        """Configured OCR languages whose model is there."""
        return [lang for lang in self.ocr_lang.split("+") if self.ocr_model(lang)]

    def handle_error(self, request, client_address):
        sys.stderr.write(f"{client_address[0]} error: {sys.exc_info()[1]!r}\n")

    def make_tls(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")   # TLS 1.2: only AEAD with forward secrecy, no CBC
        ctx.load_cert_chain(self.cert, self.key)
        if self.client_ca:
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.load_verify_locations(self.client_ca)
        return ctx

    def reload_tls(self, *_):
        """SIGHUP (systemctl reload slimkvm): read certificate, key and client CA again, e.g. after a renewal.
        New connections use them; a broken new certificate keeps the old one."""
        try:
            self.tls = self.make_tls()
            sys.stderr.write("tls: certificate reloaded\n")
        except (OSError, ssl.SSLError) as e:
            sys.stderr.write(f"tls: reload failed, keeping the old certificate: {e}\n")

    def revoked(self):
        """Fingerprints of revoked client certificates; reread when the file changes (slimkvm.py ca revoke).
        None if the list cannot be read: then every certificate is refused (fail closed). A change ends all
        sessions, so the browser of a revoked device is logged out too, not only refused at the next connect."""
        with self._revoked_lock:   # handshakes and the watcher: one reread, one drop_all
            return self._reread_revoked()

    def _reread_revoked(self):
        try:
            st = os.stat(self.revoked_path)
            stamp = (st.st_mtime_ns, st.st_size)
        except OSError:
            stamp = ("missing",)
        if stamp != self._revoked_stamp:
            try:
                revoked = ca.load_revoked(self.revoked_path)
            except OSError as e:
                revoked = None
                sys.stderr.write(f"mtls: cannot read {self.revoked_path} ({e.strerror}): refusing all client certificates."
                                 f" Restore it (an empty file if nothing was ever revoked: slimkvm.py ca list)\n")
            if self._revoked_stamp is not None:
                self.sessions.drop_all()
                sys.stderr.write("mtls: list of revoked certificates changed, all sessions ended\n")
            self._revoked, self._revoked_stamp = revoked, stamp
        return self._revoked

    def finish_request(self, request, client_address):
        # TLS handshake in the request thread, so a slow client cannot block accept()
        request.settimeout(30)
        try:
            request = self.tls.wrap_socket(request, server_side=True)
        except (ssl.SSLError, OSError):   # also: no or wrong client certificate with mTLS
            request.close()
            return
        if self.client_ca:
            der = request.getpeercert(binary_form=True)
            revoked = self.revoked()
            if not der or revoked is None or ca.fingerprint(der) in revoked:
                cn = dict(x[0] for x in (request.getpeercert() or {}).get("subject", ())).get("commonName", "?")
                event("mtls", "revoked", client_address[0], cn)
                request.close()
                return
        super().finish_request(request, client_address)


def picture_test(cfg):
    """Encode a second of the real picture, the way the service does: catches a broken GPU driver after an
    update, which the service only notices while somebody watches. Skipped while somebody watches."""
    v = cfg["video"]
    cmd = video.ffmpeg_command(v, frames=25)
    if os.geteuid() == 0:   # not as root: ffmpeg decodes what the capture card and the target deliver
        cmd = ["runuser", "-u", "slimkvm", "--"] + cmd
    env = dict(os.environ, **({"LIBVA_DRIVER_NAME": v["libva_driver"]} if v.get("libva_driver") else {}))
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=30, env=env)
    except (OSError, subprocess.TimeoutExpired) as e:
        print(f"  picture   FAILED: {e}")
        return False
    err = p.stderr.decode(errors="replace").strip().splitlines()
    if p.returncode and err and "busy" in err[-1].lower():
        print("  picture   skipped: the capture device is in use (somebody watching)")
        return True
    units, _ = video.split_access_units(p.stdout)
    if units and any(5 in video.nal_types(u) for u in units):
        print(f"  picture   ok: {len(units)} frames encoded ({len(p.stdout) // 1024} KB)")
        return True
    print(f"  picture   FAILED: {err[-1] if err else 'no frames'} (GPU driver? vainfo; input_format?)")
    return False


def config_warnings(cfg, auth_=None):
    """Settings that work but are risky; shown at the start (journal) and by check --devices."""
    out = []
    s = cfg["server"] if cfg.has_section("server") else {}
    try:
        for n in outside_systemd(parse_networks(s.get("allow", ""))):
            out.append(f"[server] allow: {n} is outside systemd's IPAddressAllow, so systemd drops it before "
                       f"slimkvm sees it: add it there too (sudo systemctl edit slimkvm, see ADVANCED.md)")
    except ValueError as e:
        out.append(str(e))
    if cfg.has_section("sso") and sso.yes(cfg["sso"].get("local_login", "yes")) \
            and s.get("listen", "0.0.0.0") not in ("127.0.0.1", "::1", "localhost"):
        a = auth_ or auth.Auth(s.get("state", STATE))
        if a.configured and not a.totp:
            out.append("single sign-on is on, but slimkvm's own login (local_login) answers on every address "
                       "without a second factor: switch on two-factor login, set local_login = no, or listen = 127.0.0.1")
    return out


def check(argv):
    """Health check after an install or update: the service answers over HTTPS on its port."""
    ap = argparse.ArgumentParser(prog="slimkvm.py check")
    ap.add_argument("--config", default=CONFIG)
    ap.add_argument("--wait", type=float, default=20, help="seconds to keep trying")
    ap.add_argument("--devices", action="store_true", help="also: capture device, keyboard module, relay work")
    args = ap.parse_args(argv)
    cfg = configparser.ConfigParser(interpolation=None)
    cfg.read(args.config)
    listen = cfg.get("server", "listen", fallback="0.0.0.0")
    host = {"0.0.0.0": "127.0.0.1", "::": "::1", "": "127.0.0.1"}.get(listen, listen)
    port = cfg.getint("server", "port", fallback=443)
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE   # the own, maybe self-signed certificate
    deadline, error = time.monotonic() + args.wait, "no answer"
    while True:
        try:
            with ctx.wrap_socket(socket.create_connection((host, port), timeout=5)) as c:
                c.sendall(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                answer = b""
                while chunk := c.recv(4096):
                    answer += chunk
            status = answer.split(b"\r\n")[0].decode(errors="replace")
            if status.startswith("HTTP/1.1 ") and status.split()[1] in ("200", "503"):
                print(f"slimkvm {read_version()} answers on {host}:{port}")
                if not args.devices:
                    return
                health = json.loads(answer.split(b"\r\n\r\n", 1)[1])
                hints = {"video": "FAILED: capture device missing or ffmpeg keeps failing (journalctl -u slimkvm)",
                         "keyboard": "FAILED: no serial adapter at [hid] device (ls /dev/serial/by-id/)",
                         "relay": "FAILED: relay device missing ([relay] device)"}
                for part, state in health.items():
                    if part != "ok":
                        print(f"  {part:9} " + {"ok": "ok", "silent": "no answer from the CH9329: target off, or its"
                                                " USB without power? (else: wiring, baud)"}.get(state, hints.get(part, "FAILED")))
                ok = health["ok"] and picture_test(cfg)
                print(f"  allowed   {cfg.get('server', 'allow', fallback='private networks (default)')}")
                for w in config_warnings(cfg):
                    print(f"  warning: {w}")
                if not ok:
                    sys.exit(1)
                return
            error = f"unexpected answer: {status}"
        except ssl.SSLError as e:
            # mTLS on: the server wants a client certificate, so it answers (that is all we check here)
            if "CERTIFICATE_REQUIRED" in str(e) or "HANDSHAKE_FAILURE" in str(e) or "certificate required" in str(e):
                print(f"slimkvm answers on {host}:{port} (client certificate required"
                      + (", devices not checked" if args.devices else "") + ")")
                return
            error = str(e)
        except OSError as e:
            error = str(e)
        if time.monotonic() > deadline:
            state = subprocess.run(["systemctl", "is-active", "slimkvm"], capture_output=True, text=True).stdout.strip() \
                if os.path.isdir("/run/systemd/system") else ""
            if state in ("inactive", "failed"):
                sys.exit(f"slimkvm is not running (systemctl: {state}): sudo systemctl enable --now slimkvm, "
                         f"its log: journalctl -u slimkvm")
            sys.exit(f"slimkvm does not answer on {host}:{port}: {error}")
        time.sleep(1)


def main():
    if sys.argv[1:2] == ["auth"]:
        return auth.main(sys.argv[2:])
    if sys.argv[1:2] == ["check"]:
        return check(sys.argv[2:])
    if sys.argv[1:2] == ["ca"]:
        return ca.main(sys.argv[2:])
    ap = argparse.ArgumentParser(description="slimkvm server")
    ap.add_argument("--config", default=CONFIG)
    cfg = configparser.ConfigParser(interpolation=None)
    if not cfg.read(ap.parse_args().config):
        sys.exit("config not found")
    signal.signal(signal.SIGHUP, signal.SIG_IGN)   # a reload while starting must not end the process
    server = Server(cfg)
    print(f"slimkvm {server.version} listening on {server.server_address[0]}:{server.server_address[1]}", file=sys.stderr)
    signal.signal(signal.SIGHUP, server.reload_tls)

    def stop(*_):
        # systemctl stop / restart / update: never leave the power button pressed
        if server.relay:
            if server.relay.active:
                sys.stderr.write(f"stopping: waiting for the power action ({server.relay.active}) to finish\n")
            try:
                server.relay.stop(timeout=STOP_WAIT)
            except OSError as e:
                sys.stderr.write(f"stopping: could not open the relay: {e}\n")
        sys.exit(0)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    server.serve_forever()


if __name__ == "__main__":
    main()
