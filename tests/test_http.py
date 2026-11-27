"""The HTTP and WebSocket layer against a real server on 127.0.0.1 (TLS with a throwaway certificate, no
capture device, no CH9329): login, setup, lockout, origin, idle lock, single sign-on, WebSocket frames,
connection limits."""

import base64
import configparser
import contextlib
import http.client
import io
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import auth  # noqa: E402
import ca  # noqa: E402
import relay  # noqa: E402
import slimkvm  # noqa: E402
import video  # noqa: E402

TLS = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
TLS.check_hostname, TLS.verify_mode = False, ssl.CERT_NONE
PASSWORD = "correct horse battery"


class Live(unittest.TestCase):
    sso = None    # [sso] section for the server, or None
    mtls = False  # client certificates: a CA in <dir>/etc, client_ca set

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        d = self.dir.name
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-days", "1", "-subj", "/CN=localhost", "-keyout", f"{d}/key.pem", "-out", f"{d}/cert.pem"],
                       check=True, capture_output=True)
        cfg = configparser.ConfigParser()
        cfg.read_dict({"server": {"listen": "127.0.0.1", "port": "0", "cert": f"{d}/cert.pem", "key": f"{d}/key.pem",
                                  "state": d, "name": "testhost"},
                       "video": {"device": f"{d}/no-video"}, "hid": {"device": f"{d}/no-hid"}})
        if self.sso is not None:
            cfg.read_dict({"sso": self.sso})
        if self.mtls:
            self.etc = f"{d}/etc"
            os.makedirs(self.etc)
            with contextlib.redirect_stdout(io.StringIO()):
                ca.init(self.etc, 30)
                ca.issue(self.etc, "laptop", 30, False, password="testtest1")
            pem = f"{self.etc}/ca/clients/laptop"
            subprocess.run(["openssl", "pkcs12", "-in", pem + ".p12", "-passin", "pass:testtest1", "-nodes",
                            "-nocerts", "-out", pem + ".key"], check=True, capture_output=True)
            self.client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            self.client.check_hostname, self.client.verify_mode = False, ssl.CERT_NONE
            self.client.load_cert_chain(pem + ".pem", pem + ".key")
            cfg.read_dict({"server": {"client_ca": f"{self.etc}/client-ca.pem", "client_revoked": f"{self.etc}/client-revoked"}})
        self.log = io.StringIO()
        quiet = contextlib.redirect_stderr(self.log)
        quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)
        self.server = slimkvm.Server(cfg)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.host = f"127.0.0.1:{self.port}"

    # --- helpers
    def request(self, method, path, body=None, cookie=None, headers=None, json_body=None):
        c = http.client.HTTPSConnection("127.0.0.1", self.port, context=TLS, timeout=10)
        h = {"Sec-Fetch-Site": "same-origin", **(headers or {})}
        if cookie:
            h["Cookie"] = f"{slimkvm.COOKIE}={cookie}"
        if json_body is not None:
            body, h["Content-Type"] = json.dumps(json_body), "application/json"
        elif body is not None:
            h["Content-Type"] = "application/x-www-form-urlencoded"
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        r.text = r.read().decode(errors="replace")
        c.close()
        return r

    @staticmethod
    def cookie_of(r):
        for k, v in r.getheaders():
            if k.lower() == "set-cookie" and v.startswith(slimkvm.COOKIE + "=") and "Max-Age=0" not in v:
                return v.split(";")[0].split("=", 1)[1]
        return None

    def setup_and_login(self):
        code = open(os.path.join(self.dir.name, "setup-code")).read().strip()
        r = self.request("POST", "/setup", f"code={code}&password={PASSWORD}&repeat={PASSWORD}")
        self.assertEqual(r.status, 303)
        return self.cookie_of(r)

    def ws(self, path, cookie=None, headers=None):
        raw = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        s = TLS.wrap_socket(raw)
        h = {"Host": self.host, "Upgrade": "websocket", "Connection": "Upgrade", "Sec-WebSocket-Version": "13",
             "Sec-WebSocket-Key": base64.b64encode(os.urandom(16)).decode(), "Sec-Fetch-Site": "same-origin",
             **({"Cookie": f"{slimkvm.COOKIE}={cookie}"} if cookie else {}), **(headers or {})}
        s.sendall((f"GET {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n").encode())
        f = s.makefile("rb")
        status = f.readline().decode()
        while f.readline() not in (b"\r\n", b""):
            pass
        return s, f, status

    @staticmethod
    def frame(op, data, mask=True, fin=True):
        n = len(data)
        head = bytes([(0x80 if fin else 0) | op])
        m = 0x80 if mask else 0
        head += bytes([m | n]) if n < 126 else bytes([m | 126]) + struct.pack(">H", n) if n < 65536 \
            else bytes([m | 127]) + struct.pack(">Q", n)
        if not mask:
            return head + data
        key = os.urandom(4)
        return head + key + bytes(b ^ key[i % 4] for i, b in enumerate(data))

    @staticmethod
    def read_frame(f):
        try:
            head = f.read(2)
        except ConnectionResetError:   # closed by the server while we were still sending: closed all the same
            return None, None
        if len(head) < 2:
            return None, None
        n = head[1] & 0x7F
        if n == 126:
            n = struct.unpack(">H", f.read(2))[0]
        elif n == 127:
            n = struct.unpack(">Q", f.read(8))[0]
        return head[0] & 0x0F, f.read(n)


class LocalLogin(Live):
    def test_setup_login_logout(self):
        r = self.request("GET", "/")
        self.assertEqual((r.status, r.getheader("Location")), (303, "/login"))
        self.assertEqual(self.request("GET", "/login").getheader("Location"), "/setup")
        r = self.request("POST", "/setup", f"code=WRONG123&password={PASSWORD}&repeat={PASSWORD}")
        self.assertIn("Wrong setup code", r.text)
        cookie = self.setup_and_login()
        self.assertTrue(cookie)
        self.assertEqual(self.request("GET", "/", cookie=cookie).status, 200)
        state = json.loads(self.request("GET", "/api/state", cookie=cookie).text)
        self.assertEqual((state["name"], state["session"]["sso"]), ("testhost", False))
        self.assertEqual(self.request("POST", "/logout", "", cookie=cookie).status, 303)
        self.assertEqual(self.request("GET", "/api/state", cookie=cookie).status, 401)
        r = self.request("POST", "/login", f"password={PASSWORD}")
        self.assertTrue(self.cookie_of(r))
        self.assertIn("event: login ok", self.log.getvalue())

    def test_lockout_after_three_wrong_passwords(self):
        self.setup_and_login()
        for _ in range(2):
            self.assertEqual(self.request("POST", "/login", "password=nope").getheader("Location"), "/login?wrong")
        self.assertEqual(self.request("POST", "/login", "password=nope").getheader("Location"), "/login?locked")
        r = self.request("POST", "/login", f"password={PASSWORD}")   # locked: even the right one waits
        self.assertEqual((r.getheader("Location"), self.cookie_of(r)), ("/login?locked", None))
        self.assertIn("event: login locked", self.log.getvalue())

    def test_cross_site_post_refused(self):
        cookie = self.setup_and_login()
        for h in ({"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"}):
            self.assertEqual(self.request("POST", "/api/touch", "", cookie=cookie, headers=h).status, 403)
        r = self.request("POST", "/login", f"password={PASSWORD}", headers={"Sec-Fetch-Site": "", "Origin": "https://evil"})
        self.assertEqual(r.status, 403)

    def test_bad_bodies(self):
        cookie = self.setup_and_login()
        raw = TLS.wrap_socket(socket.create_connection(("127.0.0.1", self.port), timeout=5))
        raw.sendall(b"POST /api/touch HTTP/1.1\r\nHost: x\r\nContent-Length: 5000\r\n\r\n")   # refused before the body
        self.assertIn(b" 413 ", raw.recv(100))
        raw.close()
        self.assertEqual(self.request("POST", "/api/unlock", "not json", cookie=cookie).status, 400)

    def test_idle_locks_input_not_the_picture(self):
        cookie = self.setup_and_login()
        self.assertEqual(self.request("POST", "/api/touch", "", cookie=cookie).status, 200)
        self.server.sessions._s[cookie].last_input -= 3600   # an hour without input
        self.assertEqual(self.request("POST", "/api/touch", "", cookie=cookie).status, 423)
        self.assertEqual(self.request("POST", "/api/video/quality", json_body={"quality": "low"}, cookie=cookie).status, 423)
        r = self.request("GET", "/api/state", cookie=cookie)                          # watching goes on
        self.assertEqual((r.status, json.loads(r.text)["session"]["idle_left"]), (200, 0))
        self.assertEqual(self.request("GET", "/", cookie=cookie).status, 200)            # reload does not unlock
        self.assertEqual(self.request("POST", "/api/touch", "", cookie=cookie).status, 423)
        self.assertEqual(self.request("POST", "/api/unlock", json_body={"password": "nope"}, cookie=cookie).status, 403)
        self.assertEqual(self.request("POST", "/api/unlock", json_body={"password": PASSWORD}, cookie=cookie).status, 200)
        self.assertEqual(self.request("POST", "/api/touch", "", cookie=cookie).status, 200)

    def test_websocket_input(self):
        cookie = self.setup_and_login()
        s, f, status = self.ws("/ws")   # no session
        self.assertNotIn("101", status)
        s.close()
        s, f, status = self.ws("/ws", cookie, {"Sec-Fetch-Site": "cross-site"})
        self.assertNotIn("101", status)
        s.close()
        s, f, status = self.ws("/ws", cookie)
        self.assertIn("101", status)
        s.sendall(self.frame(0x9, b"hi"))                            # ping -> pong
        self.assertEqual(self.read_frame(f), (0xA, b"hi"))
        self.assertNotIn("event: input start", self.log.getvalue())   # pings are no input
        s.sendall(self.frame(0x1, json.dumps({"t": "p", "s": "ab", "l": "us"}).encode()))
        op, data = self.read_frame(f)
        self.assertEqual(json.loads(data), {"t": "p", "skipped": 0})
        s.sendall(self.frame(0x1, json.dumps({"t": "p", "s": "c", "l": "us"}).encode()))
        self.read_frame(f)
        self.assertEqual(self.log.getvalue().count("event: input start 127.0.0.1"), 1)   # once, not per key
        self.server.sessions._s[cookie].last_input -= 3600                   # idle: input refused, told so
        s.sendall(self.frame(0x1, json.dumps({"t": "k", "c": "KeyA", "d": True}).encode()))
        self.assertEqual(json.loads(self.read_frame(f)[1]), {"t": "locked"})
        s.sendall(self.frame(0x1, b"{}", mask=False))                # unmasked from a client: closed
        self.assertEqual(self.read_frame(f), (None, None))
        s.close()

    def test_websocket_ends_with_the_session(self):
        cookie = self.setup_and_login()
        s, f, status = self.ws("/ws", cookie)
        self.assertIn("101", status)
        self.server.sessions.drop_all()                              # e.g. password reset on the host
        s.sendall(self.frame(0x1, b'{"t":"ping"}'))
        self.assertEqual(self.read_frame(f), (None, None))
        s.close()
        s, f, status = self.ws("/ws", cookie)
        self.assertEqual(json.loads(json.dumps(status.split()[1])), "401")
        s.close()

    def test_broken_messages_keep_the_connection(self):
        cookie = self.setup_and_login()
        s, f, status = self.ws("/ws", cookie)
        self.assertIn("101", status)
        for text in (b"[" * 30000 + b"]" * 30000,                     # deeper than the recursion limit
                     b'{"t":"m","x":Infinity,"y":1}', b'{"t":"m","x":1e400,"y":1}',
                     b"not json", b"null", b'{"t":"m","x":"a"}', b'{"t":"k","c":{},"d":1}'):
            s.sendall(self.frame(0x1, text))
        s.sendall(self.frame(0x9, b"still"))                         # still answering
        self.assertEqual(self.read_frame(f), (0xA, b"still"))
        self.assertNotIn("error", self.log.getvalue())
        s.close()

    def test_oversized_frame_closes(self):
        cookie = self.setup_and_login()
        s, f, status = self.ws("/ws", cookie)
        s.sendall(self.frame(0x1, b"x" * 70000))
        self.assertEqual(self.read_frame(f), (None, None))
        s.close()

    def test_tls12_only_aead_ciphers(self):
        def offered(ciphers):
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
            c.maximum_version = ssl.TLSVersion.TLSv1_2
            c.set_ciphers(ciphers)
            try:
                with c.wrap_socket(socket.create_connection(("127.0.0.1", self.port), timeout=5)) as s:
                    return s.cipher()[0]
            except ssl.SSLError:
                return None
        self.assertIsNone(offered("ECDHE+AES128+SHA:ECDHE+AES256+SHA:ECDHE+AES+SHA256:ECDHE+AES+SHA384"))   # CBC
        self.assertIn("GCM", offered("ECDHE+AESGCM"))

    def test_healthz_without_login(self):
        r = self.request("GET", "/healthz")
        self.assertEqual((r.status, json.loads(r.text)), (503, {"ok": False, "video": "failed", "keyboard": "failed"}))
        open(f"{self.dir.name}/no-video", "w").close()                  # the capture device appears
        open(f"{self.dir.name}/no-hid", "w").close()                    # the serial adapter too, CH9329 silent:
        r = self.request("GET", "/healthz")                              # target off? not a fault of the KVM
        self.assertEqual((r.status, json.loads(r.text)["keyboard"]), (200, "silent"))
        self.server.hid.state = lambda: {"ok": True}                    # and then it answers
        self.assertEqual(json.loads(self.request("GET", "/healthz").text)["keyboard"], "ok")

    def test_config_warning_sso_with_open_local_login(self):
        cfg = configparser.ConfigParser()
        cfg.read_dict({"server": {"listen": "0.0.0.0", "state": self.dir.name}, "sso": {}})
        self.setup_and_login()
        self.assertEqual(len(slimkvm.config_warnings(cfg, self.server.auth)), 1)
        cfg["server"]["listen"] = "127.0.0.1"
        self.assertEqual(slimkvm.config_warnings(cfg, self.server.auth), [])

    def test_health_reported_once_after_a_while(self):
        saved = slimkvm.HEALTH_EVERY, slimkvm.HEALTH_AFTER
        slimkvm.HEALTH_EVERY, slimkvm.HEALTH_AFTER = 0.05, 0.15
        self.addCleanup(lambda: setattr(slimkvm, "HEALTH_EVERY", saved[0]) or setattr(slimkvm, "HEALTH_AFTER", saved[1]))
        threading.Thread(target=self.server.watch_health, daemon=True).start()
        time.sleep(0.5)
        self.assertEqual(self.log.getvalue().count("event: health failed testhost keyboard"), 1)
        self.server.hid.state = lambda: {"ok": True}
        time.sleep(0.2)
        self.assertIn("event: health ok testhost keyboard", self.log.getvalue())

    def test_only_allowed_networks(self):
        self.server.allow = slimkvm.parse_networks("10.0.0.0/8 " + slimkvm.ALLOW_ALWAYS)
        self.assertEqual(self.request("GET", "/login").status, 303)          # localhost: always (check, proxy)
        self.assertFalse(self.server.allowed("192.168.1.5"))
        self.assertFalse(self.server.allowed("100.101.1.2"))                # Tailscale: only when listed
        self.assertTrue(self.server.allowed("::ffff:10.1.2.3"))
        for _ in range(3):
            self.server.refused("2001:db8::1")
        self.server.refused("2001:db8::2")                                   # same /64: not logged again
        self.assertEqual(self.log.getvalue().count("refused 2001:db8::"), 1)

    def test_bad_allow_stops_without_a_restart_loop(self):
        cfg = configparser.ConfigParser()
        cfg.read_dict({"server": {"listen": "127.0.0.1", "port": "0", "cert": f"{self.dir.name}/cert.pem",
                                  "key": f"{self.dir.name}/key.pem", "state": self.dir.name, "allow": "10.0.0.0/33"},
                       "video": {"device": "/nonexistent"}, "hid": {"device": "/nonexistent"}})
        with self.assertRaises(SystemExit) as e:
            slimkvm.Server(cfg)
        self.assertEqual(e.exception.code, slimkvm.EX_CONFIG)
        self.assertIn("'10.0.0.0/33' is not an address or network", self.log.getvalue())

    def test_warning_for_networks_outside_systemd(self):
        cfg = configparser.ConfigParser()
        cfg.read_dict({"server": {"allow": "192.168.1.0/24 2001:db8::/64 100.64.0.0/10", "state": self.dir.name}})
        warnings = slimkvm.config_warnings(cfg, self.server.auth)
        self.assertEqual(len(warnings), 1)
        self.assertIn("2001:db8::/64 is outside systemd", warnings[0])

    def test_connection_limit_per_address(self):
        saved = slimkvm.MAX_CONN_PER_IP
        slimkvm.MAX_CONN_PER_IP = 2
        self.addCleanup(setattr, slimkvm, "MAX_CONN_PER_IP", saved)
        held = [TLS.wrap_socket(socket.create_connection(("127.0.0.1", self.port), timeout=5)) for _ in range(2)]
        time.sleep(0.2)
        with self.assertRaises((ssl.SSLError, OSError)):
            third = TLS.wrap_socket(socket.create_connection(("127.0.0.1", self.port), timeout=5))
            third.sendall(b"GET /login HTTP/1.1\r\nHost: x\r\n\r\n")
            if not third.recv(100):
                raise OSError("closed")
        for h in held:
            h.close()
        time.sleep(0.2)
        self.assertEqual(self.request("GET", "/login").status, 303)


class FakeRelay(relay.Relay):
    """Remembers the switching instead of talking to a device."""
    def _set_feature(self, data):
        self.log = getattr(self, "log", []) + [data[1]]

    def state(self):
        return {"ok": True, "actions": self.actions, "type": "hid", "active": self.active}


class Power(Live):
    def setUp(self):
        super().setUp()
        self.server.relay = FakeRelay(__file__, actions={"press": 0.5, "hold": 0.1}, cycle_off=0.1)   # press: long
        # enough that a second request surely comes while it runs, also on a slow CI runner
        self.cookie = self.setup_and_login()

    def power(self, action, code=None, cookie=None):
        return self.request("POST", f"/api/relay/{action}", json_body={"code": code} if code is not None else {},
                            cookie=cookie or self.cookie)

    def test_press_runs_in_the_background(self):
        r = self.power("press")
        self.assertEqual((r.status, json.loads(r.text)), (202, {"ok": True, "started": "press"}))
        self.assertEqual(self.power("hold").status, 409)                   # one at a time
        self.server.relay.wait(5)
        self.assertEqual(self.server.relay.log[-2:], [relay.ON, relay.OFF])
        self.assertIn("event: relay press", self.log.getvalue())
        self.assertEqual(self.power("reset").status, 404)

    def test_code_required_and_counted_per_session(self):
        secret = auth.new_totp_secret()
        a = self.server.auth
        a.enable_totp(secret, PASSWORD, auth.totp_code(secret, int(time.time() // 30)))
        self.server.auth_epoch = a.epoch
        cookie = self.cookie = self.cookie_of(self.request(               # a code of its own for the login
            "POST", "/login", f"password={PASSWORD}&code={auth.totp_code(secret, int(time.time() // 30) + 1)}"))
        self.assertTrue(cookie)
        r = self.power("hold", "")
        self.assertEqual(r.status, 403)
        used = auth.totp_code(secret, int(time.time() // 30) + 1)            # the one the login used
        r = self.power("hold", used)
        self.assertEqual(r.status, 400)                                      # used: told, not counted
        self.assertIn("used already", json.loads(r.text)["error"])
        for _ in range(slimkvm.SESSION_WRONG_MAX - 2):
            self.assertEqual(self.power("hold", "000000").status, 403)
        r = self.power("hold", "000000")
        self.assertEqual(r.status, 401)                                      # the session ends ...
        self.assertFalse(self.server.sessions.valid(cookie))
        self.assertEqual(self.server.sessions.locked("127.0.0.1"), 0)       # ... the address is not locked
        self.assertIn("event: session ended", self.log.getvalue())
        self.assertEqual(self.server.relay.log, [relay.OFF])                 # only the "off" at the start

    def test_stop_waits_and_opens(self):
        self.power("cycle")
        time.sleep(0.05)
        self.server.relay.stop(timeout=5)
        self.assertIsNone(self.server.relay.active)
        self.assertEqual(self.server.relay.log[-1], relay.OFF)


class Account(Live):
    def test_password_change_logs_out_the_others(self):
        mine = self.setup_and_login()
        other = self.cookie_of(self.request("POST", "/login", f"password={PASSWORD}"))
        new = "another long password"
        r = self.request("POST", "/api/account/password", cookie=mine,
                         json_body={"old": "wrong one", "new": new, "repeat": new})
        self.assertEqual(r.status, 403)
        r = self.request("POST", "/api/account/password", cookie=mine,
                         json_body={"old": PASSWORD, "new": new, "repeat": new + "x"})
        self.assertEqual((r.status, json.loads(r.text)["error"]), (400, "The new passwords differ."))
        r = self.request("POST", "/api/account/password", cookie=mine, json_body={"old": PASSWORD, "new": new, "repeat": new})
        self.assertEqual(r.status, 200)
        self.assertTrue(self.server.sessions.valid(mine))
        self.assertFalse(self.server.sessions.valid(other))

    def test_totp_key_kept_in_the_session(self):
        cookie = self.setup_and_login()
        r = self.request("POST", "/api/account/totp/new", "", cookie=cookie)
        secret = json.loads(r.text)["secret"]
        self.assertEqual(self.server.sessions.get(cookie).pending, secret)
        code = auth.totp_code(secret, int(time.time() // 30))
        r = self.request("POST", "/api/account/totp/on", cookie=cookie, json_body={"password": PASSWORD, "code": code})
        self.assertEqual(r.status, 200)
        self.assertIsNone(self.server.sessions.get(cookie).pending)          # used up; changed on the page: stays


class Video(Live):
    def test_quality_and_stream(self):
        cookie = self.setup_and_login()
        r = self.request("POST", "/api/video/quality", json_body={"quality": "low"}, cookie=cookie)
        self.assertEqual((r.status, self.server.quality), (200, "low"))
        self.assertIn("event: quality low 127.0.0.1", self.log.getvalue())
        self.assertEqual(self.request("POST", "/api/video/quality", json_body={"quality": "x"}, cookie=cookie).status, 400)
        for bad in ([1], {"a": 1}, None, 5):   # found by fuzzing: a list ended the connection (unhashable)
            self.assertEqual(self.request("POST", "/api/video/quality", json_body={"quality": bad}, cookie=cookie).status, 400)
        viewers = []

        class Stream:   # instead of ffmpeg: one keyframe, then nothing
            def subscribe(self):
                v = video.Viewer()
                v.offer(b"\x00\x00\x00\x01\x65abc", True)
                viewers.append(v)
                return v

            def unsubscribe(self, v):
                viewers.remove(v)
        self.server.video = Stream()
        s, f, status = self.ws("/ws/video", cookie)
        self.assertIn("101", status)
        op, data = self.read_frame(f)
        self.assertEqual((op, data[:1], data[1:]), (0x2, b"\x01", b"\x00\x00\x00\x01\x65abc"))
        self.assertIn("event: view start 127.0.0.1", self.log.getvalue())
        self.server.sessions.drop_all()                                       # ends with the session
        self.assertEqual(self.read_frame(f), (None, None))
        s.close()
        time.sleep(0.2)
        self.assertEqual(viewers, [])
        self.assertRegex(self.log.getvalue(), r"event: view end 127\.0\.0\.1 \d+s")


class Typing(Live):
    def test_busy_and_stop(self):
        cookie = self.setup_and_login()
        s, f, status = self.ws("/ws", cookie)
        text = json.dumps({"t": "p", "s": "a" * slimkvm.MAX_PASTE, "l": "us"}).encode()
        answers = []
        for _ in range(3):   # no CH9329 here: nothing is typed away, the third does not fit
            s.sendall(self.frame(0x1, text))
            answers.append(json.loads(self.read_frame(f)[1]))
        self.assertEqual(answers[-1], {"t": "p", "busy": True})
        s.sendall(self.frame(0x1, b'{"t":"x"}'))
        self.assertEqual(json.loads(self.read_frame(f)[1]), {"t": "p", "stopped": True})
        self.assertLessEqual(self.server.hid._keys.qsize(), 1)               # only "all keys up" left
        s.close()


class ClientCertificates(Live):
    mtls = True

    def get(self, ctx):
        try:
            c = http.client.HTTPSConnection("127.0.0.1", self.port, context=ctx, timeout=5)
            c.request("GET", "/login")
            status = c.getresponse().status
            c.close()
            return status
        except (ssl.SSLError, OSError):
            return None

    def test_only_with_a_valid_certificate(self):
        self.assertIsNone(self.get(TLS))                           # no certificate: no connection at all
        self.assertEqual(self.get(self.client), 303)

    def test_revoke_refuses_and_ends_sessions(self):
        self.assertEqual(self.get(self.client), 303)
        token = self.server.sessions.new()
        with contextlib.redirect_stdout(io.StringIO()):
            ca.revoke(self.etc, "laptop")
        self.assertIsNone(self.get(self.client))
        self.assertFalse(self.server.sessions.valid(token))       # its browser is logged out as well
        self.assertIn("event: mtls revoked", self.log.getvalue())

    def test_lost_revocation_list_refuses_everybody(self):
        os.remove(f"{self.etc}/client-revoked")
        self.assertIsNone(self.get(self.client))
        self.assertIn("refusing all client certificates", self.log.getvalue())


class SingleSignOn(Live):
    sso = {"trusted_proxies": "127.0.0.1", "allowed_groups": "kvm", "local_login": "no"}
    USER = {"Remote-User": "anna", "Remote-Groups": "staff,kvm"}

    def test_proxy_user_gets_a_session_of_its_own(self):
        r = self.request("GET", "/", headers=self.USER)
        cookie = self.cookie_of(r)
        self.assertEqual(r.status, 200)
        self.assertTrue(cookie)
        self.assertIn("event: login sso anna@127.0.0.1", self.log.getvalue())
        state = json.loads(self.request("GET", "/api/state", cookie=cookie, headers=self.USER).text)
        self.assertEqual((state["user"], state["session"]["sso"]), ("anna", True))
        r = self.request("GET", "/api/state", cookie=cookie, headers=self.USER)   # same session, no new cookie
        self.assertIsNone(self.cookie_of(r))

    def test_no_local_login(self):
        self.assertEqual(self.request("GET", "/login").status, 403)
        self.assertEqual(self.request("POST", "/login", f"password={PASSWORD}").status, 403)
        self.assertEqual(self.request("GET", "/api/state").status, 401)

    def test_group_removed_ends_the_session_and_its_websocket(self):
        cookie = self.cookie_of(self.request("GET", "/", headers=self.USER))
        s, f, status = self.ws("/ws", cookie, self.USER)
        self.assertIn("101", status)
        r = self.request("GET", "/api/state", cookie=cookie, headers={"Remote-User": "anna", "Remote-Groups": "staff"})
        self.assertEqual(r.status, 403)
        s.sendall(self.frame(0x1, b'{"t":"ping"}'))
        self.assertEqual(self.read_frame(f), (None, None))           # the open WebSocket ends too
        s.close()

    def test_session_cookie_alone_is_not_enough(self):
        cookie = self.cookie_of(self.request("GET", "/", headers=self.USER))
        self.assertEqual(self.request("GET", "/api/state", cookie=cookie).status, 401)   # not through the proxy
        self.assertFalse(self.server.sessions.valid(cookie))                              # and the session is gone
        r = self.request("GET", "/api/state", cookie=cookie, headers=self.USER)            # not a new session for
        self.assertEqual((r.status, self.cookie_of(r)), (401, None))                       # any request ...
        r = self.request("GET", "/", cookie=cookie, headers=self.USER)                     # ... only for the page
        self.assertNotIn(self.cookie_of(r), (None, cookie))

    def test_reload_unlocks_after_idle(self):
        cookie = self.cookie_of(self.request("GET", "/", headers=self.USER))
        self.server.sessions._s[cookie].last_input -= 3600
        r = self.request("POST", "/api/unlock", json_body={"password": "x"}, cookie=cookie, headers=self.USER)
        self.assertEqual(r.status, 409)                               # no local password: reload instead
        r = self.request("GET", "/", cookie=cookie, headers=self.USER)
        fresh = self.cookie_of(r)
        self.assertTrue(fresh and fresh != cookie)
        self.assertEqual(self.request("POST", "/api/touch", "", cookie=fresh, headers=self.USER).status, 200)

    def test_input_locks_when_the_proxy_stops_sending(self):
        cookie = self.cookie_of(self.request("GET", "/", headers=self.USER))
        self.assertEqual(self.request("POST", "/api/touch", "", cookie=cookie, headers=self.USER).status, 200)
        self.server.sessions._s[cookie].seen -= slimkvm.SSO_ALIVE + 1      # logged out at the proxy: silence
        self.assertEqual(self.server.sessions.idle_left(cookie), 0)
        s, f, status = self.ws("/ws", cookie, self.USER)                    # (this request refreshes it again,
        self.server.sessions._s[cookie].seen -= slimkvm.SSO_ALIVE + 1      # so silence once more)
        s.sendall(self.frame(0x1, json.dumps({"t": "k", "c": "KeyA", "d": True}).encode()))
        self.assertEqual(json.loads(self.read_frame(f)[1]), {"t": "locked"})
        s.close()

    def test_no_new_session_for_other_paths(self):
        r = self.request("GET", "/style.css", headers=self.USER)
        self.assertEqual((r.status, self.cookie_of(r)), (200, None))
        self.assertEqual(len(self.server.sessions._s), 0)

    def test_logout_goes_to_the_proxy(self):
        self.server.sso.logout_url = "https://auth.example.org/logout"
        cookie = self.cookie_of(self.request("GET", "/", headers=self.USER))
        r = self.request("POST", "/logout", "", cookie=cookie, headers=self.USER)
        cookies = [v for k, v in r.getheaders() if k.lower() == "set-cookie"]
        self.assertEqual((r.status, r.getheader("Location")), (303, "https://auth.example.org/logout"))
        self.assertEqual(len(cookies), 1)
        self.assertIn("Max-Age=0", cookies[0])

    def test_allow_applies_to_the_client_behind_the_proxy(self):
        self.server.allow = slimkvm.parse_networks("192.168.1.0/24 " + slimkvm.ALLOW_ALWAYS)
        r = self.request("GET", "/", headers={**self.USER, "X-Forwarded-For": "203.0.113.9"})
        self.assertEqual(r.status, 403)                                       # the proxy itself is allowed ...
        self.assertIn("refused 203.0.113.9 (via proxy 127.0.0.1)", self.log.getvalue())   # ... its client not
        r = self.request("GET", "/", headers={**self.USER, "X-Forwarded-For": "192.168.1.20"})
        self.assertEqual(r.status, 200)

    def test_header_from_untrusted_address_ignored(self):
        self.server.sso.proxies = []   # nobody trusted: the header is just a header
        self.assertEqual(self.request("GET", "/api/state", headers=self.USER).status, 401)


if __name__ == "__main__":
    unittest.main()
