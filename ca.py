"""Optional client certificates (mTLS): only devices with a certificate from this CA reach slimkvm at all,
before any login page. A small CA on the host, run with openssl (already a dependency):

  slimkvm.py ca init                 create the CA (/etc/slimkvm/ca/, key readable by root only)
  slimkvm.py ca issue <name>         certificate for one device: <name>.p12 to import into the browser/system
                                     (asks for an export password; --legacy for older macOS/Windows keychains)
  slimkvm.py ca list                 issued certificates: name, valid until, fingerprint, revoked?
  slimkvm.py ca revoke <name>        lost device: refused from now on (no restart needed)

Switch it on afterwards: [server] client_ca = /etc/slimkvm/client-ca.pem.
Issue and import a certificate first, otherwise the browser cannot connect any more (SSH still can).
"""

import argparse
import getpass
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile

ETC = "/etc/slimkvm"
CA_DIR = os.path.join(ETC, "ca")
CA_CERT = os.path.join(ETC, "client-ca.pem")      # what slimkvm reads (no secret)
REVOKED = os.path.join(ETC, "client-revoked")      # sha256 fingerprints, one per line
REVOKED_HEAD = "# sha256 fingerprints of revoked client certificates (slimkvm.py ca revoke)\n"
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")


def fingerprint(der):
    return hashlib.sha256(der).hexdigest()


def fingerprint_of_pem(pem_path):
    der = subprocess.run(["openssl", "x509", "-in", pem_path, "-outform", "DER"],
                         check=True, capture_output=True).stdout
    return fingerprint(der)


def load_revoked(path=REVOKED):
    """The revoked fingerprints. OSError if the file cannot be read: the server then refuses every
    certificate (a lost or unreadable list must not bring revoked ones back)."""
    with open(path) as f:
        return {line.split()[0].lower() for line in f if line.strip() and not line.startswith("#")}


def _revoked_or_empty(path):
    try:
        return load_revoked(path)
    except FileNotFoundError:
        return set()


def _openssl(*args, stdin=None):
    p = subprocess.run(["openssl", *args], input=stdin, capture_output=True, text=True)
    if p.returncode:
        sys.exit(f"openssl {args[0]} failed: {p.stderr.strip()}")
    return p.stdout


def _index(etc):
    path = os.path.join(etc, "ca", "issued.json")
    try:
        with open(path) as f:
            return json.load(f), path
    except OSError:
        return {}, path


def _write(path, text, mode):
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    os.fchmod(fd, mode)   # exactly this mode, whatever the umask (the CA sets a strict one)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(path + ".tmp", path)


def init(etc, days):
    ca_dir, ca_cert = os.path.join(etc, "ca"), os.path.join(etc, "client-ca.pem")
    if os.path.exists(os.path.join(ca_dir, "ca.key")):
        sys.exit(f"CA exists already ({ca_dir}). Remove that folder to start over (all certificates become invalid).")
    os.makedirs(ca_dir, mode=0o700, exist_ok=True)
    os.makedirs(os.path.join(ca_dir, "clients"), mode=0o700, exist_ok=True)
    os.umask(0o077)
    _openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
             "-days", str(days), "-subj", "/CN=slimkvm client CA",
             "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
             "-keyout", os.path.join(ca_dir, "ca.key"), "-out", os.path.join(ca_dir, "ca.pem"))
    with open(os.path.join(ca_dir, "ca.pem")) as f:
        _write(ca_cert, f.read(), 0o644)
    _write(os.path.join(etc, "client-revoked"), REVOKED_HEAD, 0o644)   # must exist: missing = refuse everybody
    print(f"CA created: {ca_cert} (key in {ca_dir}, root only).\nNext: slimkvm.py ca issue <device name>")


def issue(etc, name, days, legacy, password=None):
    if not NAME.match(name):
        sys.exit("Name: letters, digits, . _ - (e.g. laptop, phone-anna)")
    ca_dir = os.path.join(etc, "ca")
    if not os.path.exists(os.path.join(ca_dir, "ca.key")):
        sys.exit("No CA yet: slimkvm.py ca init")
    issued, index_path = _index(etc)
    if name in issued and issued[name]["fingerprint"] not in _revoked_or_empty(os.path.join(etc, "client-revoked")):
        sys.exit(f"{name} exists and is not revoked. Revoke it first, or choose another name.")
    if password is None:
        password = getpass.getpass("Export password for the .p12 (asked when importing): ")
        if len(password) < 8 or password != getpass.getpass("Again: "):
            sys.exit("The passwords differ or are shorter than 8 characters.")
    os.umask(0o077)
    out = os.path.join(ca_dir, "clients", name)
    with tempfile.TemporaryDirectory() as tmp:
        key, csr, ext = (os.path.join(tmp, n) for n in ("key.pem", "req.csr", "ext.cnf"))
        with open(ext, "w") as f:
            f.write("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n")
        _openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", f"/CN={name}",
                 "-keyout", key, "-out", csr)
        _openssl("x509", "-req", "-in", csr, "-CA", os.path.join(ca_dir, "ca.pem"), "-CAkey", os.path.join(ca_dir, "ca.key"),
                 "-CAcreateserial", "-days", str(days), "-extfile", ext, "-out", out + ".pem")
        p12 = ["pkcs12", "-export", "-inkey", key, "-in", out + ".pem", "-certfile", os.path.join(ca_dir, "ca.pem"),
               "-name", f"slimkvm {name}", "-passout", "stdin", "-out", out + ".p12"]
        _openssl(*(p12 + (["-legacy"] if legacy else [])), stdin=password + "\n")
    fp = fingerprint_of_pem(out + ".pem")
    until = _openssl("x509", "-in", out + ".pem", "-noout", "-enddate").strip().split("=", 1)[1]
    issued[name] = {"fingerprint": fp, "until": until}
    _write(index_path, json.dumps(issued, indent=1), 0o600)
    print(f"Certificate for {name}: {out}.p12 (valid until {until})\n"
          f"Copy it to the device (e.g. scp, then delete the copy), import it into the browser or system and\n"
          f"keep the export password. Fingerprint: {fp}")


def list_(etc):
    issued, _ = _index(etc)
    revoked = _revoked_or_empty(os.path.join(etc, "client-revoked"))
    if not issued:
        print("No certificates issued.")
    for name, c in sorted(issued.items()):
        state = "REVOKED" if c["fingerprint"] in revoked else "valid"
        print(f"{name:20} {state:8} until {c['until']}  {c['fingerprint'][:16]}…")


def revoke(etc, name):
    issued, _ = _index(etc)
    if name not in issued:
        sys.exit(f"No certificate named {name} (see: slimkvm.py ca list)")
    path = os.path.join(etc, "client-revoked")
    revoked = _revoked_or_empty(path)
    fp = issued[name]["fingerprint"]
    if fp in revoked:
        print(f"{name} was revoked already.")
        return
    lines = sorted(revoked | {fp})
    _write(path, REVOKED_HEAD + "\n".join(lines) + "\n", 0o644)
    print(f"{name} revoked: slimkvm refuses it from now on.")


def main(argv):
    ap = argparse.ArgumentParser(prog="slimkvm.py ca", description="Client certificates (mTLS) for slimkvm")
    ap.add_argument("--etc", default=ETC, help=argparse.SUPPRESS)   # tests
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init").add_argument("--days", type=int, default=3650)
    p = sub.add_parser("issue")
    p.add_argument("name")
    p.add_argument("--days", type=int, default=825)
    p.add_argument("--legacy", action="store_true", help="older .p12 encryption for old macOS/Windows keychains")
    sub.add_parser("list")
    sub.add_parser("revoke").add_argument("name")
    a = ap.parse_args(argv)
    if a.cmd == "init":
        init(a.etc, a.days)
    elif a.cmd == "issue":
        issue(a.etc, a.name, a.days, a.legacy)
    elif a.cmd == "list":
        list_(a.etc)
    else:
        revoke(a.etc, a.name)
