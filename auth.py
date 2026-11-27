"""Login data: password hash and optional TOTP secret in <state>/auth.json.

Set on the page, or on the host with the command line below (also what the Ansible role uses).
First start without a password: slimkvm creates a one-time setup code (<state>/setup-code, readable by
root only, never in the journal). Whoever knows it may choose the password on /setup, so nobody else on the network can take
over a fresh install. Set with --managed (Ansible), the page shows the login data as managed and
refuses to change it. slimkvm reloads auth.json when it changes, no restart needed.

Command line (as root on the host; the state directory defaults to /var/lib/slimkvm):
  slimkvm.py auth status                       configured? two-factor? managed?
  slimkvm.py auth set-password [--managed]     asks for the password (or reads one line from stdin)
  slimkvm.py auth set-totp [--managed]         asks for the key (or reads it from stdin)
  slimkvm.py auth clear-totp [--managed]       two-factor login off
  slimkvm.py auth new-totp [name]              prints a new key with QR code (changes nothing)
  slimkvm.py auth apply                        stdin JSON {"password": ..., "totp": ...}: set both, managed
  slimkvm.py auth release                      no longer managed: changeable on the page again
  slimkvm.py auth reset                        delete the login data: new setup code
"""

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import os
import secrets
import struct
import sys
import threading
import time

MIN_PASSWORD = 12
SETUP_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"   # no 0/O, 1/I


# --- passwords: scrypt$n$r$p$salt$hash
def hash_password(password, n=2 ** 14, r=8, p=1):
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p)
    return f"scrypt${n}${r}${p}${salt.hex()}${h.hex()}"


def check_password(password, stored):
    try:
        kind, n, r, p, salt, h = stored.split("$")
        if kind != "scrypt":   # not assert: python3 -O would drop the check
            return False
        got = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p))
        want = bytes.fromhex(h)
    except (ValueError, AttributeError):
        return False
    return hmac.compare_digest(got, want)


# --- second factor: TOTP (RFC 6238: HMAC-SHA1, 6 digits, 30 s), as authenticator apps do it
def totp_code(secret, counter):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"


def new_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode()


class TOTP:
    """Accepts the current code and its neighbours (clock skew), each code only once."""

    def __init__(self, secret):
        self.secret = secret.replace(" ", "").upper()
        totp_code(self.secret, 0)   # invalid base32 fails here, not at the first login
        self.last = -1
        self._lock = threading.Lock()

    def check(self, code, now=None):
        """True for a fresh valid code. CodeUsed for a valid code that was used already (login and power
        share the codes: logging in and pressing power within 30 s needs the next code) – not a wrong one."""
        code = (code or "").replace(" ", "")
        if not (len(code) == 6 and code.isascii() and code.isdigit()):
            return False
        counter = int((time.time() if now is None else now) // 30)
        with self._lock:
            for c in (counter - 1, counter, counter + 1):
                if hmac.compare_digest(totp_code(self.secret, c), code):
                    if c <= self.last:
                        raise CodeUsed("This code was used already: wait for the next one in the app.")
                    self.last = c
                    return True
        return False


def otpauth_uri(secret, name):
    from urllib.parse import quote
    return f"otpauth://totp/slimkvm:{quote(name)}?secret={secret}&issuer=slimkvm&algorithm=SHA1&digits=6&period=30"


def qr_svg(text):
    """QR code as SVG with Debian's python3-qrcode, or None without it (the page then shows the key)."""
    try:
        import qrcode
        import qrcode.image.svg
    except ImportError:
        return None
    img = qrcode.make(text, image_factory=qrcode.image.svg.SvgPathImage, border=2)
    return img.to_string(encoding="unicode")


class AuthError(Exception):
    """Message for the page."""


class WrongCredentials(AuthError):
    """A wrong password or code: counts for the lockout."""


class CodeUsed(AuthError):
    """A right code that was used already: does not count for the lockout."""


MANAGED = "Managed by the administrator (Ansible): change it there."


def _private_write(path, text, owner_dir):
    """Write a file only its owner may read: through <path>.tmp created with O_EXCL|O_NOFOLLOW (never
    through a symlink someone placed there), handed to the owner of the state directory by file handle
    when written as root, then renamed over the old one (rename does not follow symlinks either)."""
    tmp = path + ".tmp"
    try:
        os.unlink(tmp)   # a leftover or a planted symlink: unlink removes the link, not its target
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        st = os.stat(owner_dir)
        if os.geteuid() == 0 and (st.st_uid, st.st_gid) != (0, 0):
            os.fchown(fd, st.st_uid, st.st_gid)
        os.write(fd, text.encode())
    finally:
        os.close(fd)
    os.replace(tmp, path)


def _private_read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd) as f:
        return f.read()


class Auth:
    def __init__(self, state_dir, announce=True):
        self.state_dir = state_dir
        self.path = os.path.join(state_dir, "auth.json")
        self.code_path = os.path.join(state_dir, "setup-code")
        self._lock = threading.Lock()
        self._announce = announce
        self._stamp = None
        self.data, self.totp, self.setup_code = {}, None, None
        self.refresh()

    def refresh(self):
        """Reload auth.json if it changed on disk (command line, Ansible, deleted for a reset)."""
        try:
            st = os.lstat(self.path)
            stamp = (st.st_mtime_ns, st.st_size, st.st_ino)
        except FileNotFoundError:
            stamp = None
        if stamp == self._stamp and (self.data or stamp is None) and (self.configured or self.setup_code):
            return
        with self._lock:
            self._stamp = stamp
            data = json.loads(_private_read(self.path)) if stamp else {}
            old_totp = self.totp
            self.data = data
            # keep the used-code memory if the key stayed the same
            self.totp = (old_totp if old_totp and old_totp.secret == data.get("totp") else
                         TOTP(data["totp"]) if data.get("totp") else None)
            if self.configured:
                self.setup_code = None
            elif not self.setup_code:
                self._setup_code()

    @property
    def configured(self):
        return bool(self.data.get("password"))

    @property
    def managed(self):
        return bool(self.data.get("managed"))

    @property
    def epoch(self):
        """Changes when the login data is changed from outside (command line, Ansible, reset): then the
        server logs everybody out. -1 = no login data."""
        return self.data.get("epoch", 0) if self.configured else -1

    def _save(self):
        _private_write(self.path, json.dumps(self.data), self.state_dir)
        st = os.lstat(self.path)
        self._stamp = (st.st_mtime_ns, st.st_size, st.st_ino)

    def _drop_setup_code(self):
        self.setup_code = None
        try:
            os.remove(self.code_path)
        except OSError:
            pass

    def _setup_code(self):
        # Kept across restarts until the password is set, so a code shown by the installer stays valid
        try:
            self.setup_code = _private_read(self.code_path).strip()
        except OSError:
            # 8 characters from 32 = 40 bits; guessing is stopped by the growing lockout (slimkvm.Sessions)
            raw = "".join(secrets.choice(SETUP_ALPHABET) for _ in range(8))
            self.setup_code = raw[:4] + "-" + raw[4:]
            _private_write(self.code_path, self.setup_code + "\n", self.state_dir)
        if self._announce:   # the code itself stays out of the journal (readable by group adm)
            sys.stderr.write(f"setup: no password yet. Open https://<this host>/setup with the setup code "
                             f"from {self.code_path} (sudo cat it), also shown by install.sh / Ansible\n")

    @staticmethod
    def _check_new(password, repeat):
        if password != repeat:
            raise AuthError("The new passwords differ.")
        if len(password) < MIN_PASSWORD:
            raise AuthError(f"The password needs at least {MIN_PASSWORD} characters.")

    # --- first start
    def setup(self, code, password, repeat):
        with self._lock:
            if self.configured:
                raise AuthError("Already set up.")
            given = (code or "").strip().upper().replace(" ", "")
            if not (self.setup_code and hmac.compare_digest(given.replace("-", ""), self.setup_code.replace("-", ""))):
                raise WrongCredentials("Wrong setup code.")
            self._check_new(password, repeat)
            self.data = {"password": hash_password(password)}
            self._save()
            self._drop_setup_code()

    # --- login and changes (password, and the code while TOTP is on)
    def check(self, password, code=""):
        """The code is only checked (and used up) after the right password."""
        if not (self.configured and check_password(password, self.data["password"])):
            return False
        return self.totp.check(code) if self.totp else True

    def change_password(self, old, code, new, repeat):
        with self._lock:
            if self.managed:
                raise AuthError(MANAGED)
            if not self.check(old, code):
                raise WrongCredentials("Wrong password or code.")
            self._check_new(new, repeat)
            self.data["password"] = hash_password(new)
            self._save()

    def enable_totp(self, secret, password, code):
        """`secret` from new_totp_secret(), shown to the user; `code` from the app proves it was added."""
        with self._lock:
            if self.managed:
                raise AuthError(MANAGED)
            if self.totp:
                raise AuthError("Two-factor login is already on.")
            if not self.check(password):
                raise WrongCredentials("Wrong password.")
            t = TOTP(secret)
            if not t.check(code):
                raise WrongCredentials("Wrong code: is the app's clock right, was the right key added?")
            self.data["totp"] = t.secret
            self._save()
            self.totp = t

    def disable_totp(self, password, code):
        with self._lock:
            if self.managed:
                raise AuthError(MANAGED)
            if not self.totp:
                raise AuthError("Two-factor login is off.")
            if not self.check(password, code):
                raise WrongCredentials("Wrong password or code.")
            self.data.pop("totp", None)
            self._save()
            self.totp = None

    # --- command line / Ansible: set directly, without the old password. True if something changed.
    def admin_set(self, password=None, totp=None, managed=None):
        """password/totp: None = keep, "" for totp = off. Same values again change nothing."""
        with self._lock:
            data = dict(self.data)
            if password is not None:
                if len(password) < MIN_PASSWORD:
                    raise AuthError(f"The password needs at least {MIN_PASSWORD} characters.")
                if not check_password(password, data.get("password", "")):
                    data["password"] = hash_password(password)
            if totp is not None:
                if totp:
                    data["totp"] = TOTP(totp).secret   # normalised, fails on invalid base32
                else:
                    data.pop("totp", None)
            if managed is not None:
                if managed:
                    data["managed"] = True
                else:
                    data.pop("managed", None)
            if not data.get("password"):
                raise AuthError("Set a password first.")
            if data == self.data:
                return False
            if data.get("password") != self.data.get("password") or data.get("totp") != self.data.get("totp"):
                data["epoch"] = self.data.get("epoch", 0) + 1   # the server logs everybody out
            self.data = data
            self._save()
            self.totp = TOTP(data["totp"]) if data.get("totp") else None
            self._drop_setup_code()
            return True


def _read_secret(prompt, repeat=True):
    if not sys.stdin.isatty():
        return sys.stdin.readline().rstrip("\n")
    value = getpass.getpass(prompt)
    if repeat and value != getpass.getpass("Again: "):
        sys.exit("The entries differ.")
    return value


def main(argv):
    ap = argparse.ArgumentParser(prog="slimkvm.py auth", description="Login data of slimkvm")
    ap.add_argument("--state", default="/var/lib/slimkvm")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("set-password", "set-totp", "clear-totp"):
        sub.add_parser(name).add_argument("--managed", action="store_true", help="lock it on the page")
    sub.add_parser("new-totp").add_argument("name", nargs="?", default="slimkvm")
    for name in ("status", "apply", "release", "reset"):
        sub.add_parser(name)
    args = ap.parse_args(argv)

    if args.cmd == "new-totp":   # local helper, no state needed
        secret = new_totp_secret()
        uri = otpauth_uri(secret, args.name)
        try:
            import qrcode
            q = qrcode.QRCode(border=2)
            q.add_data(uri)
            q.print_ascii(invert=True)
        except ImportError:
            print("(python3-qrcode not installed: add the key by hand)")
        print(f"key:  {secret}\nlink: {uri}")
        return
    if not os.path.isdir(args.state):
        sys.exit(f"{args.state} missing: start slimkvm once (it creates it), or give --state")
    a = Auth(args.state, announce=False)
    try:
        if args.cmd == "status":
            print(json.dumps({"configured": a.configured, "totp": bool(a.totp), "managed": a.managed,
                              "setup_code": a.setup_code is not None}))
            return
        if args.cmd == "reset":
            for p in (a.path, a.code_path):
                if os.path.exists(p):
                    os.remove(p)
            a = Auth(args.state, announce=False)   # creates the new setup code
            print(f"Login data deleted. Setup code: {a.setup_code} (open https://<host>/setup)")
            return
        if args.cmd == "apply":
            f = json.loads(sys.stdin.read())
            changed = a.admin_set(password=f["password"], totp=f.get("totp") or "", managed=True)
        elif args.cmd == "release":
            changed = a.admin_set(managed=False) if a.configured else False
        elif args.cmd == "set-password":
            changed = a.admin_set(password=_read_secret("New password: "), managed=args.managed or None)
        elif args.cmd == "set-totp":
            changed = a.admin_set(totp=_read_secret("Key (base32): ", repeat=False), managed=args.managed or None)
        else:   # clear-totp
            changed = a.admin_set(totp="", managed=args.managed or None)
    except AuthError as e:
        sys.exit(str(e))
    print("changed" if changed else "unchanged")
