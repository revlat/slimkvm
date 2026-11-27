#!/usr/bin/python3
"""Fuzz the HTTP, WebSocket and API layer against local slimkvm servers (like tests/test_http.py: TLS with a
throwaway certificate, no capture device, no CH9329). Run it after bigger changes to the request handling:

    python3 dev/fuzz.py              # about 5 minutes
    python3 dev/fuzz.py --slow       # also slow clients (slowloris, half TLS handshakes): about 1 minute more
    python3 dev/fuzz.py -n 5000      # more mutated requests and WebSocket frames

A finding is an exception that reached the server's error log ("<ip> error: ..."), apart from the network
errors a client causes by hanging up, or a server that stops answering. Exit code 1 if there is one.
Pages or data handed out before login are listed in the output: check them by eye.
"""

import argparse
import base64
import configparser
import contextlib
import io
import json
import os
import random
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import slimkvm  # noqa: E402

TLS = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
TLS.check_hostname, TLS.verify_mode = False, ssl.CERT_NONE
PASSWORD = "correct horse battery"
HANGUP = ("ConnectionResetError", "SSLEOFError", "BrokenPipeError", "SSLZeroReturnError", "TimeoutError",
          "SSLV3_ALERT", "UNEXPECTED_EOF", "WRONG_VERSION_NUMBER", "HTTP_REQUEST", "RECORD_LAYER")
findings = []


class Target:
    """One server in a temporary directory, logged in through the setup code."""

    def __init__(self):
        self.dir = tempfile.TemporaryDirectory()
        d = self.dir.name
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-days", "1", "-subj", "/CN=localhost", "-keyout", f"{d}/key.pem", "-out", f"{d}/cert.pem"],
                       check=True, capture_output=True)
        cfg = configparser.ConfigParser()
        cfg.read_dict({"server": {"listen": "127.0.0.1", "port": "0", "cert": f"{d}/cert.pem", "key": f"{d}/key.pem",
                                  "state": d, "name": "fuzzhost"},
                       "video": {"device": f"{d}/no-video"}, "hid": {"device": f"{d}/no-hid"}})
        self.log = io.StringIO()
        with contextlib.redirect_stderr(self.log):
            self.server = slimkvm.Server(cfg)
        self.port = self.server.server_address[1]
        self.host = f"127.0.0.1:{self.port}"
        threading.Thread(target=self._serve, daemon=True).start()
        code = open(os.path.join(d, "setup-code")).read().strip()
        body = urllib.parse.urlencode({"code": code, "password": PASSWORD, "repeat": PASSWORD}).encode()
        r = self.request("POST", "/setup", body, {"Content-Type": "application/x-www-form-urlencoded"})
        self.cookie = None
        for line in r.split(b"\r\n"):
            if line.lower().startswith(b"set-cookie: " + slimkvm.COOKIE.lower().encode() + b"="):
                self.cookie = line.split(b"=", 1)[1].split(b";")[0].decode()
        if not self.cookie:
            sys.exit(f"setup failed: {r[:300]!r}")

    def _serve(self):
        # The handler threads write to sys.stderr: send it to our log for the whole run
        sys.stderr = self.log
        self.server.serve_forever()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.dir.cleanup()

    def conn(self, timeout=5):
        return TLS.wrap_socket(socket.create_connection(("127.0.0.1", self.port), timeout=timeout))

    def raw(self, data, timeout=3):
        """Send bytes, return the first line of the answer (or what went wrong)."""
        try:
            with self.conn(timeout) as s:
                s.sendall(data)
                return s.recv(200).split(b"\r\n")[0].decode(errors="replace") or "(closed)"
        except (OSError, ssl.SSLError) as e:
            return type(e).__name__

    def request(self, method, path, body=b"", headers=None, cookie=None):
        h = {"Host": self.host, "Sec-Fetch-Site": "same-origin", "Content-Length": str(len(body)), "Connection": "close",
             **({"Cookie": f"{slimkvm.COOKIE}={cookie}"} if cookie else {}), **(headers or {})}
        head = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n"
        data = b""
        with self.conn() as s:
            s.sendall(head.encode() + body)
            with contextlib.suppress(OSError, ssl.SSLError):
                while c := s.recv(65536):
                    data += c
        return data

    def status(self, *a, **k):
        try:
            return self.request(*a, **k).split(b"\r\n")[0][9:12].decode() or "closed"
        except (OSError, ssl.SSLError) as e:
            return type(e).__name__

    def healthy(self):
        return self.status("GET", "/healthz") in ("200", "503")

    def logged_in(self):
        return self.status("GET", "/", cookie=self.cookie) == "200"

    def errors(self, since=0):
        """Exceptions in the log after offset `since`, without a client hanging up."""
        lines = self.log.getvalue()[since:].splitlines()
        return [ln.split(" error: ", 1)[1] for ln in lines if " error: " in ln and not any(h in ln for h in HANGUP)]

    # --- WebSocket
    def ws(self, path="/ws"):
        s = self.conn()
        key = base64.b64encode(os.urandom(16)).decode()
        s.sendall((f"GET {path} HTTP/1.1\r\nHost: {self.host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                   f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\nSec-Fetch-Site: same-origin\r\n"
                   f"Cookie: {slimkvm.COOKIE}={self.cookie}\r\n\r\n").encode())
        head = b""
        while b"\r\n\r\n" not in head and (c := s.recv(1)):
            head += c
        if b" 101 " not in head.split(b"\r\n")[0]:
            s.close()
            raise RuntimeError(f"no WebSocket: {head[:80]!r}")
        return s

    def ws_survives(self, s, timeout=3):
        """Ping after what was sent: the pong comes only once the server has read everything before it."""
        try:
            s.settimeout(timeout)
            s.sendall(frame(0x9, b"fuzz-ping"))
            data = b""
            while b"fuzz-ping" not in data and (c := s.recv(4096)):
                data += c
            return b"fuzz-ping" in data
        except (OSError, ssl.SSLError):
            return False


def frame(op, data, mask=True, fin=True, length=None):
    n = len(data) if length is None else length
    m = 0x80 if mask else 0
    head = bytes([(0x80 if fin else 0) | op])
    head += bytes([m | n]) if n < 126 else bytes([m | 126]) + struct.pack(">H", n) if n < 65536 \
        else bytes([m | 127]) + struct.pack(">Q", n)
    if not mask:
        return head + data
    key = os.urandom(4)
    return head + key + bytes(b ^ key[i % 4] for i, b in enumerate(data))


def text(obj):
    return frame(0x1, json.dumps(obj).encode())


def note(what, errors):
    for e in errors:
        findings.append(f"{what}: {e}")
        print(f"    FINDING {what}: {e}")


def check(t, label, since):
    errs = t.errors(since)
    ok = t.healthy()
    print(f"  {label}: server {'answers' if ok else 'DOES NOT ANSWER'}, exceptions: {len(errs)}")
    note(label, errs)
    if not ok:
        findings.append(f"{label}: server does not answer")
    return len(t.log.getvalue())


# ------------------------------------------------------------------------------------------------ phases
HANDCRAFTED = {
    "empty line": b"\r\n",
    "garbage": bytes(random.Random(1).randrange(256) for _ in range(300)),
    "HTTP/0.9": b"GET /healthz\r\n",
    "HTTP/2.0": b"GET / HTTP/2.0\r\nHost: x\r\n\r\n",
    "bad method": b"FOO / HTTP/1.1\r\nHost: x\r\n\r\n",
    "long URI": b"GET /" + b"a" * 70000 + b" HTTP/1.1\r\n\r\n",
    "long header line": b"GET / HTTP/1.1\r\nX: " + b"a" * 70000 + b"\r\n\r\n",
    "200 headers": b"GET / HTTP/1.1\r\n" + b"".join(b"X%d: y\r\n" % i for i in range(200)) + b"\r\n",
    "header without colon": b"GET / HTTP/1.1\r\nnocolon\r\n\r\n",
    "header folding": b"GET / HTTP/1.1\r\nX: a\r\n b\r\n\r\n",
    "null byte in path": b"GET /\x00etc HTTP/1.1\r\nHost: x\r\n\r\n",
    "traversal": b"GET /../../etc/passwd HTTP/1.1\r\nHost: x\r\n\r\n",
    "traversal encoded": b"GET /%2e%2e/%2e%2e/etc/passwd HTTP/1.1\r\nHost: x\r\n\r\n",
    "traversal after file": b"GET /style.css/../../slimkvm.py HTTP/1.1\r\nHost: x\r\n\r\n",
    "absolute URI": b"GET https://evil/ HTTP/1.1\r\nHost: x\r\n\r\n",
    "non-ASCII path": "GET /ä€😀 HTTP/1.1\r\nHost: x\r\n\r\n".encode(),
    "bad UTF-8 header": b"GET / HTTP/1.1\r\nX: \xff\xfe\r\n\r\n",
    "Content-Length -1": b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: -1\r\n\r\n",
    "Content-Length huge": b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: 99999999999999999999\r\n\r\n",
    "Content-Length text": b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: abc\r\n\r\n",
    "Content-Length twice": b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nContent-Length: 50\r\n\r\nabc",
    "Content-Length + chunked": (b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n"
                                 b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
    "chunked": b"POST /login HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    "POST without length": b"POST /login HTTP/1.1\r\nHost: x\r\n\r\n",
    "pipelined": b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n" * 50,
    "WebSocket without login": (b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                                b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"),
    "video without login": (b"GET /ws/video HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                            b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"),
    "long cookie": b"GET / HTTP/1.1\r\nHost: x\r\nCookie: " + slimkvm.COOKIE.encode() + b"=" + b"A" * 5000 + b"\r\n\r\n",
    "broken cookie": b"GET / HTTP/1.1\r\nHost: x\r\nCookie: ;;;=;=\xff\r\n\r\n",
    "spoofed forwarding": b"GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 8.8.8.8\r\nX-Real-IP: 1.2.3.4\r\n\r\n",
    "spoofed SSO user": b"GET / HTTP/1.1\r\nHost: x\r\nRemote-User: admin\r\nX-Forwarded-User: admin\r\n\r\n",
}
BEFORE_LOGIN = ["/", "/ws", "/ws/video", "/api/state", "/api/unlock", "/api/relay/power", "/api/account/totp/new",
                "/ocr/host.js", "/ocr/worker.min.js", "/app.js", "/slimkvm.py", "/../slimkvm.conf", "/setup-code",
                "/auth.json", "/sessions.json"]
OPEN_BEFORE_LOGIN = {"/login", "/setup", "/style.css", "/healthz"}   # meant to be there without login


def http_before_login(t):
    print("HTTP before login")
    since = len(t.log.getvalue())
    for name, data in HANDCRAFTED.items():
        print(f"  {name:26} -> {t.raw(data)[:70]}")
    for path in BEFORE_LOGIN:
        st = t.status("GET", path)
        flag = "  <-- check: open without login" if st == "200" and path not in OPEN_BEFORE_LOGIN else ""
        print(f"  GET {path:22} -> {st}{flag}")
        if flag:
            findings.append(f"GET {path} without login: {st}")
    check(t, "before login", since)


def slow_clients(t):
    print("Slow clients")
    since = len(t.log.getvalue())
    socks = []
    for _ in range(40):
        try:
            s = t.conn(timeout=60)
            s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n")   # never finishes the headers
            socks.append(s)
        except (OSError, ssl.SSLError):
            pass
    print(f"  {len(socks)} slow connections accepted from one address (limit per address), "
          f"another request meanwhile: {'answered' if t.healthy() else 'refused'}")
    t0, closed = time.time(), 0
    for s in socks:
        s.settimeout(45)
        try:
            closed += s.recv(10) == b""
        except (OSError, ssl.SSLError):
            closed += 1
        s.close()
    print(f"  the server closed {closed}/{len(socks)} after {time.time() - t0:.0f} s")
    half = [socket.create_connection(("127.0.0.1", t.port), timeout=60) for _ in range(10)]
    t0 = time.time()
    for s in half:
        s.sendall(b"\x16\x03\x01")   # the start of a TLS ClientHello, then nothing
        with contextlib.suppress(OSError):
            s.recv(10)
        s.close()
    print(f"  half TLS handshakes closed after {time.time() - t0:.0f} s")
    check(t, "slow clients", since)


SEEDS = [
    b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n",
    (b"POST /login HTTP/1.1\r\nHost: x\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded"
     b"\r\nContent-Length: 14\r\n\r\npassword=abcde"),
    (b"GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
     b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"),
    b"POST /setup HTTP/1.1\r\nHost: x\r\nOrigin: https://x\r\nContent-Length: 30\r\n\r\ncode=AAAA-BBBB&password=x&repeat=x",
]
TOKENS = [b"\r\n", b"\n", b"\x00", b"\xff", b":", b" ", b"%", b"%00", b"%ff", b"..", b"/", b"=", b"&", b"\t",
          b"Content-Length: 999999\r\n", b"Transfer-Encoding: chunked\r\n", b"A" * 5000]


def mutate(rnd, b):
    b = bytearray(b)
    for _ in range(rnd.randint(1, 6)):
        i, op = rnd.randrange(len(b) + 1), rnd.randrange(4)
        if op == 0 and b:
            b[min(i, len(b) - 1)] = rnd.randrange(256)
        elif op == 1:
            b[i:i] = rnd.choice(TOKENS)
        elif op == 2 and b:
            del b[i:i + rnd.randint(1, 8)]
        else:
            j = rnd.randrange(len(b) + 1)
            b[i:i] = b[j:j + rnd.randint(1, 40)]
    return bytes(b)


def http_mutated(t, rnd, n):
    print(f"{n} mutated HTTP requests")
    since = len(t.log.getvalue())
    for i in range(n):
        t.raw(mutate(rnd, rnd.choice(SEEDS)), timeout=1)
        if i % 1000 == 999:
            since = check(t, f"after {i + 1}", since)
    check(t, "mutated requests", since)


WS_CASES = {
    "truncated 16-bit length": bytes([0x81, 0xFE, 0x00]),
    "truncated 64-bit length": bytes([0x81, 0xFF, 0, 0, 0]),
    "length 2^63": bytes([0x81, 0xFF]) + struct.pack(">Q", 2 ** 63) + b"mask",
    "length 65537, no data": frame(0x1, b"", length=65537),
    "65536 bytes": frame(0x1, b"a" * 65536),
    "unmasked": frame(0x1, b'{"t":"ping"}', mask=False),
    "fragmented": frame(0x1, b'{"t":', fin=False) + frame(0x0, b'"ping"}'),
    "binary": frame(0x2, b"\x00\x01"),
    "reserved opcode 3": frame(0x3, b"x"),
    "reserved opcode 0xB": frame(0xB, b"x"),
    "RSV bits": bytes([0xF1, 0x80]) + b"mask",
    "big ping": frame(0x9, b"p" * 60000),
    "2000 pings": frame(0x9, b"p") * 2000,
    "close with garbage": frame(0x8, bytes(range(50))),
    "invalid UTF-8": frame(0x1, b"\xff\xfe\xfd"),
    "not JSON": frame(0x1, b"hello"),
    "JSON list": frame(0x1, b"[1,2,3]"),
    "JSON null": frame(0x1, b"null"),
    "nested 30000 deep": frame(0x1, b"[" * 30000 + b"]" * 30000),
    "objects 10000 deep": frame(0x1, b'{"a":' * 10000 + b"1" + b"}" * 10000),
    "mouse 1e400": text({"t": "m", "x": 1e400, "y": 1}),
    "mouse NaN": frame(0x1, b'{"t":"m","x":NaN,"y":1}'),
    "mouse Infinity": frame(0x1, b'{"t":"m","x":Infinity,"y":1}'),
    "mouse 5000 digits": frame(0x1, b'{"t":"m","x":' + b"9" * 5000 + b',"y":1}'),
    "mouse out of range": text({"t": "m", "x": -99999, "y": -1, "b": -1, "w": 10 ** 9}),
    "mouse wrong types": text({"t": "m", "x": "a", "y": [], "b": {}}),
    "mouse missing fields": text({"t": "m"}),
    "unknown key": text({"t": "k", "c": "NoSuchKey" * 100, "d": True}),
    "500 keys down": b"".join(text({"t": "k", "c": f"Key{chr(65 + i % 26)}", "d": True}) for i in range(500)),
    "key as object": text({"t": "k", "c": {"x": 1}, "d": "yes"}),
    "paste 60000": text({"t": "p", "s": "a" * 60000, "l": "de"}),
    "paste bad layout": text({"t": "p", "s": "x", "l": "../../etc"}),
    "paste object": text({"t": "p", "s": {"a": 1}, "l": "de"}),
    "paste odd unicode": text({"t": "p", "s": "\U0001f600\u202e\x00\ud800" * 100, "l": "us"}),
    "stop typing": text({"t": "x"}),
    "unknown type": text({"t": "zzz"}),
    "type as list": text({"t": ["m"]}),
}
# Closing the connection on these is right (RFC 6455 or the size limit), anything else should keep it
WS_MAY_CLOSE = {"truncated 16-bit length", "truncated 64-bit length", "length 2^63", "length 65537, no data",
                "unmasked", "fragmented", "RSV bits", "close with garbage"}


def websocket(t, rnd, n):
    print("WebSocket after login")
    since = len(t.log.getvalue())
    for path, cases in (("/ws", WS_CASES),
                        ("/ws/video", {"video: garbage": bytes(rnd.randrange(256) for _ in range(3000)),
                                       "video: nested JSON": frame(0x1, b"[" * 30000)})):
        for name, payload in cases.items():
            before = len(t.log.getvalue())
            try:
                s = t.ws(path)
                s.sendall(payload)
                alive = t.ws_survives(s)
                s.close()
            except (OSError, ssl.SSLError, RuntimeError) as e:
                print(f"  {name:26} -> {type(e).__name__}: {e}")
                continue
            time.sleep(0.2)
            errs = t.errors(before)
            if not alive and name not in WS_MAY_CLOSE and not path.endswith("video") and not errs:
                errs = ["connection closed although the message is just bad input"]
            print(f"  {name:26} -> {'kept' if alive else 'closed'}{'  <-- ' + errs[0][:60] if errs else ''}")
            note(f"WebSocket {name}", errs)
            since = len(t.log.getvalue())
    if not t.logged_in():
        print("  (session gone after the cases)")
    print(f"  {n} random frame sets")
    reached = 0
    for i in range(n):
        parts = []
        for _ in range(rnd.randint(1, 5)):
            k = rnd.randrange(5)
            if k == 0:
                parts.append(bytes(rnd.randrange(256) for _ in range(rnd.randint(1, 64))))
            elif k == 1:
                parts.append(frame(rnd.randrange(16), bytes(rnd.randrange(256) for _ in range(rnd.randint(0, 200))),
                                   mask=rnd.random() > 0.1, fin=rnd.random() > 0.1))
            elif k == 2:
                msg = {"t": rnd.choice("kmrpx"), "x": rnd.randint(-5, 5000), "y": 3, "c": "KeyA", "d": True, "s": "ab",
                       "l": "de"}
                parts.append(frame(0x1, mutate(rnd, json.dumps(msg).encode())))
            elif k == 3:
                parts.append(frame(0x1, b"", length=rnd.choice([126, 65535, 65536, 65537, 2 ** 32])))
            else:
                parts.append(bytes([rnd.randrange(256), rnd.randrange(256)]))
        try:
            s = t.ws()
            reached += 1
            s.sendall(b"".join(parts))
            t.ws_survives(s, timeout=1)   # wait until the server has read it (or waits for more)
            s.close()
        except (OSError, ssl.SSLError, RuntimeError):
            pass
    print(f"  {reached}/{n} reached the server")
    if reached < n * 0.9:
        findings.append(f"only {reached}/{n} random WebSocket frame sets reached the server")
    check(t, "WebSocket", since)


API = ["/api/unlock", "/api/touch", "/api/video/quality", "/api/relay/power", "/api/relay/cycle", "/api/account/totp/new",
       "/api/account/totp/on", "/api/account/totp/off", "/api/account/password", "/api/account/xyz", "/api/zzz"]
BODIES = {"empty": b"", "nested 4000 deep": b"[" * 4000, "objects 1300 deep": b'{"a":' * 1300, "list": b"[1]",
          "null": b"null", "string": b'"x"', "1e400": b"1e400", "NaN": b"NaN", "bad UTF-8": b"\xff\xfe",
          "not JSON": b"abc", "fields of wrong type": json.dumps({"password": ["x"], "code": {"a": 1}, "quality": [1],
                                                                  "new": 5, "repeat": None}).encode(),
          "4000-byte string": json.dumps({"password": "a" * 4000}).encode(),
          "too long": b"a" * 5000}


def api():
    print("API after login (a new server per path: wrong passwords end the session there, on purpose)")
    for path in API:
        t = Target()
        try:
            answers = {}
            for name, body in BODIES.items():
                before = len(t.log.getvalue())
                st = t.status("POST", path, body, {"Content-Type": "application/json"}, cookie=t.cookie)
                answers.setdefault(st, []).append(name)
                errs = t.errors(before)
                if errs or st not in ("200", "400", "403", "404", "413", "423", "429"):
                    note(f"POST {path} [{name}] -> {st}", errs or [f"unexpected answer {st}"])
            print(f"  {path:24} " + ", ".join(f"{st} x{len(v)}" for st, v in sorted(answers.items()))
                  + ("" if t.healthy() else "  <-- server does not answer"))
        finally:
            t.close()


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("-n", type=int, default=1500, help="mutated HTTP requests, a third of it random WebSocket frame sets")
    p.add_argument("--slow", action="store_true", help="also slow clients (adds about a minute)")
    p.add_argument("--seed", type=int, default=1234)
    a = p.parse_args()
    rnd = random.Random(a.seed)
    t = Target()
    try:
        http_before_login(t)
        if a.slow:
            slow_clients(t)
        websocket(t, rnd, a.n // 3)   # before the mutated requests: those trigger the login lockout
        http_mutated(t, rnd, a.n)
    finally:
        t.close()
    api()
    print(f"\n{len(findings)} finding(s)")
    for f in findings:
        print(f"  - {f}")
    sys.exit(1 if findings else 0)


if __name__ == "__main__":
    main()
