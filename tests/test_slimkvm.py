import os
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import auth  # noqa: E402
import ca  # noqa: E402
import ch9329  # noqa: E402
import hid  # noqa: E402
import relay  # noqa: E402
import sso  # noqa: E402
import slimkvm  # noqa: E402
import video  # noqa: E402


class Events(unittest.TestCase):
    def test_fields(self):
        f = slimkvm.event_fields(["login", "failed", "anna@10.0.0.5", "detail with\nnewline"])
        self.assertEqual(f["MESSAGE"], "event: login failed anna@10.0.0.5 detail with newline")
        self.assertEqual((f["SLIMKVM_KIND"], f["SLIMKVM_WHAT"], f["SLIMKVM_USER"], f["SLIMKVM_ADDR"], f["PRIORITY"]),
                         ("login", "failed", "anna", "10.0.0.5", "4"))
        f = slimkvm.event_fields(["health", "ok", "kvm", "keyboard"])   # a host name, not an address
        self.assertEqual((f["SLIMKVM_WHO"], f["SLIMKVM_DETAIL"], f["PRIORITY"]), ("kvm", "keyboard", "6"))
        self.assertNotIn("SLIMKVM_ADDR", f)
        self.assertNotIn("SLIMKVM_USER", f)

    def test_journal_socket(self):
        import socket
        import tempfile
        d = tempfile.mkdtemp()
        path = os.path.join(d, "journal")
        rx = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        rx.bind(path)
        self.addCleanup(rx.close)
        old = slimkvm.JOURNAL_SOCKET, slimkvm.journal_stderr
        slimkvm.JOURNAL_SOCKET, slimkvm.journal_stderr = path, lambda: True   # as under systemd
        try:
            slimkvm.event("view", "start", "192.168.1.9")
        finally:
            slimkvm.JOURNAL_SOCKET, slimkvm.journal_stderr = old
        rx.settimeout(2)
        lines = rx.recv(4096).decode().splitlines()
        self.assertIn("MESSAGE=event: view start 192.168.1.9", lines)
        self.assertIn("SLIMKVM_ADDR=192.168.1.9", lines)
        self.assertIn("SYSLOG_IDENTIFIER=slimkvm", lines)


class Frames(unittest.TestCase):
    def test_get_info(self):
        # Example from the CH9329 datasheet
        self.assertEqual(ch9329.frame(0x01).hex(" "), "57 ab 00 01 00 03")

    def test_keyboard_a(self):
        self.assertEqual(ch9329.keyboard(bytes([0, 0, 4, 0, 0, 0, 0, 0])).hex(" "),
                         "57 ab 00 02 08 00 00 04 00 00 00 00 00 10")

    def test_mouse_abs_clamps(self):
        f = ch9329.mouse_abs(5000, -3, buttons=1, wheel=-1)
        self.assertEqual(f[5:12].hex(" "), "02 01 ff 0f 00 00 ff")

    def test_mouse_rel_buttons_and_wheel(self):
        self.assertEqual(ch9329.mouse_rel(1).hex(" "), "57 ab 00 05 05 01 01 00 00 00 0e")
        self.assertEqual(ch9329.mouse_rel(0, wheel=-200)[5:10].hex(" "), "01 00 00 00 81")


class Keyboard(unittest.TestCase):
    def test_modifiers_and_keys(self):
        k = hid.Keyboard()
        self.assertTrue(k.set("ShiftLeft", True))
        self.assertTrue(k.set("KeyA", True))
        self.assertFalse(k.set("KeyA", True))
        self.assertEqual(k.report(), bytes([2, 0, 4, 0, 0, 0, 0, 0]))
        k.set("KeyA", False)
        k.set("ShiftLeft", False)
        self.assertEqual(k.report(), bytes(8))

    def test_unknown_key_ignored(self):
        self.assertFalse(hid.Keyboard().set("Fn", True))

    def test_six_keys_max(self):
        k = hid.Keyboard()
        for c in "ABCDEFG":
            k.set(f"Key{c}", True)
        self.assertEqual(len(k.keys), 6)


class TypeText(unittest.TestCase):
    def press(self, text, layout):
        reports, skipped = hid.type_text(text, layout)
        return [(r[0], r[2]) for r in reports if r != bytes(8)], skipped

    def test_de(self):
        u = hid.USAGES
        presses, skipped = self.press("zY@ß\\{", "de")
        self.assertEqual(skipped, 0)
        self.assertEqual(presses, [(0, u["KeyY"]), (2, u["KeyZ"]), (0x40, u["KeyQ"]), (0, u["Minus"]),
                                   (0x40, u["Minus"]), (0x40, u["Digit7"])])

    def test_de_dead_key_gets_space(self):
        presses, _ = self.press("^", "de")
        self.assertEqual(presses, [(0, hid.USAGES["Backquote"]), (0, hid.USAGES["Space"])])

    def test_us_and_skipped(self):
        presses, skipped = self.press("z@ä\n", "us")
        self.assertEqual(skipped, 1)
        self.assertEqual(presses, [(0, hid.USAGES["KeyZ"]), (2, hid.USAGES["Digit2"]), (0, hid.USAGES["Enter"])])


class Passwords(unittest.TestCase):
    def test_roundtrip(self):
        h = auth.hash_password("correct horse battery", n=2 ** 10)
        self.assertTrue(auth.check_password("correct horse battery", h))
        self.assertFalse(auth.check_password("wrong", h))
        self.assertFalse(auth.check_password("x", "garbage"))
        kind, rest = h.split("$", 1)
        self.assertFalse(auth.check_password("correct horse battery", "md5$" + rest))   # only scrypt, also with -O
        self.assertFalse(auth.check_password("correct horse battery", h[:-2] + "zz"))   # broken hash: False, no error


class Video(unittest.TestCase):
    AUD = b"\x00\x00\x00\x01\x09\xf0"
    SPS, IDR, P = b"\x00\x00\x00\x01\x67\x42", b"\x00\x00\x01\x65\x88", b"\x00\x00\x01\x41\x9a"

    def test_split_keeps_last_until_next_aud(self):
        stream = self.AUD + self.SPS + self.IDR + self.AUD + self.P + self.AUD + self.P[:2]
        units, rest = video.split_access_units(stream)
        self.assertEqual(len(units), 2)
        self.assertEqual(video.nal_types(units[0]), [9, 7, 5])
        self.assertEqual(video.nal_types(units[1]), [9, 1])
        self.assertTrue(rest.startswith(b"\x00\x00\x01\x09"))

    def test_viewer_waits_for_key_and_skips_when_full(self):
        v = video.Viewer()
        v.offer(b"p", False)
        self.assertTrue(v.q.empty())
        v.offer(b"k", True)
        for _ in range(video.QUEUE + 1):
            v.offer(b"p", False)
        self.assertTrue(v.need_key and v.q.empty())

    def test_vaapi_command(self):
        cmd = video.ffmpeg_command({"device": "/dev/video0"})
        self.assertIn("h264_vaapi", cmd)
        self.assertIn("fps=25,hwupload,scale_vaapi=format=nv12", cmd)
        self.assertEqual(cmd[cmd.index("-g") + 1], "50")


class H264ProcessTest(unittest.TestCase):
    def setUp(self):
        self.saved = video.TICK, video.BACKOFF_FIRST, video.BACKOFF_MAX
        video.TICK, video.BACKOFF_FIRST, video.BACKOFF_MAX = 0.02, 0.1, 0.4
        self.addCleanup(lambda: setattr(video, "TICK", self.saved[0]) or setattr(video, "BACKOFF_FIRST", self.saved[1])
                        or setattr(video, "BACKOFF_MAX", self.saved[2]))

    def test_backoff_when_ffmpeg_dies_without_a_picture(self):
        starts = []
        h = video.H264(["false"])
        real = h._start
        h._start = lambda: (starts.append(time.monotonic()), real())
        h.subscribe()
        time.sleep(1.3)
        gaps = [b - a for a, b in zip(starts, starts[1:])]
        self.assertLess(len(starts), 8)                      # without backoff: about 60
        self.assertGreater(max(gaps), 0.35)                  # waits grow up to BACKOFF_MAX
        self.assertLessEqual(max(gaps), 0.4 + 0.15)

    def test_frames_of_a_stopped_ffmpeg_are_dropped(self):
        h = video.H264(["sleep", "5"])
        v = h.subscribe()
        old = h._proc
        h.restart(["sleep", "5"])
        h._publish(old, b"\x00\x00\x00\x01\x65" + b"x" * 10)    # keyframe from the old process
        self.assertEqual((h.frames, h._gop), (0, []))
        self.assertTrue(v.closed)
        v2 = h.subscribe()
        h._publish(h._proc, b"\x00\x00\x00\x01\x65" + b"x" * 10)
        self.assertEqual(h.frames, 1)
        self.assertFalse(v2.q.empty())
        with h._lock:
            h._stop()

    def test_stop_does_not_hold_the_lock_while_waiting(self):
        h = video.H264(["sh", "-c", "trap '' TERM; sleep 5"])   # ignores SIGTERM: would block 3 s
        h.subscribe()
        time.sleep(0.2)
        t = time.monotonic()
        h.restart(["true"])
        h.state()
        self.assertLess(time.monotonic() - t, 0.5)


class OCRLangs(unittest.TestCase):
    def test_only_installed_and_valid(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            for lang in ("deu", "eng"):
                open(os.path.join(d, lang + ".traineddata"), "w").close()
            srv = slimkvm.Server.__new__(slimkvm.Server)   # without sockets and devices
            srv.tessdata, srv.ocr_lang = d, "deu+fra+eng+../etc"
            self.assertEqual(srv.ocr_langs(), ["deu", "eng"])

    def test_console_model_shipped(self):
        # The console model comes with slimkvm, no package needed; the other languages from tessdata
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "deu.traineddata"), "w").close()
            srv = slimkvm.Server.__new__(slimkvm.Server)
            srv.tessdata, srv.ocr_lang = d, "console+deu"
            self.assertEqual(srv.ocr_langs(), ["console", "deu"])
            self.assertEqual(srv.ocr_model("console"), os.path.join(slimkvm.OCR_MODELS, "console.traineddata"))
            self.assertEqual(srv.ocr_model("deu"), os.path.join(d, "deu.traineddata"))
            self.assertIsNone(srv.ocr_model("../console"))

    def test_routes(self):
        self.assertTrue(slimkvm.OCR_LANG.match("/ocr/lang/deu.traineddata"))
        self.assertFalse(slimkvm.OCR_LANG.match("/ocr/lang/../x.traineddata"))
        for f in slimkvm.OCR_FILES:
            self.assertTrue(os.path.isfile(os.path.join(slimkvm.VENDOR, f[len("/ocr/"):])), f)
        self.assertNotIn("wasm", slimkvm.HEADERS["Content-Security-Policy"])

    def test_ocr_host_csp(self):
        csp = slimkvm.ocr_host_csp("kvm.example.org")
        self.assertIn("script-src https://kvm.example.org/ocr/tesseract.min.js;", csp)
        self.assertIn("worker-src https://kvm.example.org/ocr/worker.min.js", csp)
        self.assertNotIn("connect-src", csp)              # default-src 'none': no fetch, no WebSocket
        self.assertNotIn("'self'", csp)
        self.assertEqual(slimkvm.ocr_host_csp("x y"), "default-src 'none'")

    def test_worker_csp(self):
        csp = slimkvm.worker_csp("kvm.example.org")
        self.assertIn("'wasm-unsafe-eval'", csp)
        self.assertIn("connect-src https://kvm.example.org/ocr/lang/", csp)
        self.assertNotIn("'self'", csp)
        self.assertIn("https://[::1]:8443/ocr/lang/", slimkvm.worker_csp("[::1]:8443"))
        for bad in ("", None, "evil.com; script-src *", "a b", "x'y"):
            self.assertEqual(slimkvm.worker_csp(bad), "default-src 'none'")


class VideoFormats(unittest.TestCase):
    def test_same_gpu_path_for_all_formats(self):
        # MJPEG (USB 2 grabbers) takes the same path: ffmpeg decodes on the CPU and picks the upload format
        # itself, which is cheaper than an explicit format=nv12 (measured 26.11.2026, dev/H264.md)
        for fmt in ("yuyv422", "mjpeg", "nv12"):
            c = video.ffmpeg_command({"device": "/dev/video0", "encoder": "vaapi", "input_format": fmt})
            self.assertEqual(c[c.index("-vf") + 1], "fps=25,hwupload,scale_vaapi=format=nv12")
            self.assertEqual(c[c.index("-input_format") + 1], fmt)


class Quality(unittest.TestCase):
    V = {"device": "/dev/video0", "resolution": "1920x1080", "fps": "25", "bitrate": "4M", "maxrate": "6M", "encoder": "vaapi"}

    def test_levels(self):
        q = video.qualities(self.V)
        self.assertEqual(list(q), ["high", "medium", "low"])
        self.assertEqual(q["high"], {"size": "1920x1080", "fps": "25", "bitrate": "4M", "maxrate": "6M",
                                     "label": "High (1080p, 25 fps, 4Mbit/s)"})
        self.assertEqual(q["medium"]["size"], "1920x1080")
        self.assertEqual(q["low"]["label"], "Low (720p, 15 fps, 1Mbit/s)")
        q2 = video.qualities({**self.V, "low": "960x540 10 600k 900k"})   # overridable in [video]
        self.assertEqual((q2["low"]["size"], q2["low"]["bitrate"]), ("960x540", "600k"))

    def test_commands(self):
        q = video.qualities(self.V)
        high = video.ffmpeg_command(self.V)
        self.assertEqual(high, video.ffmpeg_command(self.V, q["high"]))      # default = high = as before
        self.assertIn("fps=25,hwupload,scale_vaapi=format=nv12", high)
        low = video.ffmpeg_command(self.V, q["low"])
        self.assertIn("fps=15,hwupload,scale_vaapi=w=1280:h=720:format=nv12", low)
        self.assertEqual(low[low.index("-video_size") + 1], "1920x1080")    # still captures 1080p
        self.assertEqual(low[low.index("-b:v") + 1], "1M")
        self.assertEqual(low[low.index("-g") + 1], "30")                    # keyframe every 2 s
        sw = video.ffmpeg_command({**self.V, "encoder": "libx264"}, q["low"])
        self.assertIn("fps=15,scale=1280:720,format=yuv420p", sw)

    def test_restart_disconnects_viewers(self):
        h = video.H264(["true"])
        h._start = lambda: None                                               # no ffmpeg in the test
        a, b = h.subscribe(), h.subscribe()
        h.restart(["false"])
        self.assertTrue(a.closed and b.closed)
        self.assertEqual(h.command, ["false"])
        self.assertEqual(h.state()["viewers"], 0)


def pulse(r, action):
    """Run an action and wait for it (what pulse() did before everything ran in the background)."""
    errors = []
    if not r.start(action, done=errors.append):
        return False
    r.wait(5)
    if errors and errors[0]:
        raise errors[0]
    return True


class FakeRelay(relay.Relay):
    """Records the feature reports instead of talking to /dev/hidraw."""

    def __init__(self, *a, fail_on=False, **k):
        self.sent, self.mask, self.fail_on = [], 0, fail_on
        super().__init__(*a, **k)

    def _set_feature(self, data):
        self.sent.append(data.hex(" "))
        if self.fail_on and data[1] == relay.ON:
            raise OSError(5, "I/O error")
        bit = 1 << (data[2] - 1)
        self.mask = self.mask | bit if data[1] == relay.ON else self.mask & ~bit

    def _get_feature(self):
        return bytes([0]) + b"ABCDE" + bytes([0, 0, self.mask])


class RelayTypes(unittest.TestCase):
    def test_frames(self):
        self.assertEqual(relay.lcus_frame(1, True).hex(" "), "a0 01 01 a2")
        self.assertEqual(relay.lcus_frame(1, False).hex(" "), "a0 01 00 a1")
        self.assertEqual(relay.lcus_frame(2, True).hex(" "), "a0 02 01 a3")
        # The usual example from the Modbus documentation: slave 1, coil 0 on / off
        self.assertEqual(relay.modbus_frame(1, True).hex(" "), "01 05 00 00 ff 00 8c 3a")
        self.assertEqual(relay.modbus_frame(1, False).hex(" "), "01 05 00 00 00 00 cd ca")
        self.assertEqual(relay.modbus_frame(3, True, address=2)[:6].hex(" "), "02 05 00 02 ff 00")

    def _pty_relay(self, **k):
        import pty
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        r = relay.Relay(os.ttyname(slave), actions={"press": 0.01, "hold": 0.02}, **k)

        def sent():
            import select
            out = b""
            while select.select([master], [], [], 0.1)[0]:
                out += os.read(master, 256)
            return out
        return r, sent

    def test_serial_types_over_a_pty(self):
        err, sys.stderr = sys.stderr, open(os.devnull, "w")
        try:
            for kind, extra, on, off in (
                    ("lcus", {}, relay.lcus_frame(1, True), relay.lcus_frame(1, False)),
                    ("modbus", {"address": 5, "baud": 19200},
                     relay.modbus_frame(1, True, 5), relay.modbus_frame(1, False, 5))):
                r, sent = self._pty_relay(kind=kind, **extra)
                self.assertEqual(sent(), off, kind)               # switched off at start
                self.assertTrue(pulse(r, "press"))
                self.assertEqual(sent(), on + off, kind)
                st = r.state()
                self.assertTrue(st["ok"])
                self.assertEqual(st["type"], kind)
        finally:
            sys.stderr.close()
            sys.stderr = err

    def test_dropped_types_refused(self):
        for kind in ("kmtronic", "numato", "icstation", "dtr", "rts"):
            with self.assertRaises(ValueError):
                relay.Relay("/nonexistent", kind=kind)

    def test_parity_and_refused_settings(self):
        from unittest import mock
        seen = []
        with mock.patch.object(relay.termios, "tcsetattr", lambda fd, when, a: seen.append(a[2])):
            import pty
            m, sl = pty.openpty()
            try:
                os.close(relay.open_serial(os.ttyname(sl), 19200, "even"))
            finally:
                os.close(m)
                os.close(sl)
        self.assertTrue(seen[0] & relay.termios.PARENB and not seen[0] & relay.termios.PARODD)

        def refuse(*a):
            raise relay.termios.error(22, "Invalid argument")
        with mock.patch.object(relay.termios, "tcsetattr", refuse):
            import pty
            m, sl = pty.openpty()
            try:
                with self.assertRaises(OSError):            # an OSError now, caught like any device error
                    relay.open_serial(os.ttyname(sl), 9600)
                err, sys.stderr = sys.stderr, open(os.devnull, "w")
                try:
                    relay.Relay(os.ttyname(sl), kind="lcus")    # start does not crash
                finally:
                    sys.stderr.close()
                    sys.stderr = err
            finally:
                os.close(m)
                os.close(sl)

    def test_bad_config(self):
        with self.assertRaises(ValueError):
            relay.Relay("/dev/null", kind="x10")
        with self.assertRaises(ValueError):
            relay.Relay("/dev/null", kind="modbus", parity="mark")


class Relay(unittest.TestCase):
    def test_ioctl_numbers(self):
        # From linux/hidraw.h for a 9-byte buffer
        self.assertEqual(relay.HIDIOCSFEATURE(9), 0xC0094806)
        self.assertEqual(relay.HIDIOCGFEATURE(9), 0xC0094807)

    def test_reports(self):
        self.assertEqual(relay.report(relay.ON, 1).hex(" "), "00 ff 01 00 00 00 00 00 00")
        self.assertEqual(relay.report(relay.OFF, 2).hex(" "), "00 fd 02 00 00 00 00 00 00")

    def test_off_at_start_and_pulse(self):
        r = FakeRelay(__file__, channel=2, actions={"press": 0.01, "hold": 0.02})
        self.assertEqual(r.sent, ["00 fd 02 00 00 00 00 00 00"])   # switched off at start
        self.assertTrue(pulse(r, "press"))
        self.assertEqual(r.sent[1:], ["00 ff 02 00 00 00 00 00 00", "00 fd 02 00 00 00 00 00 00"])
        st = r.state()
        self.assertTrue(st["ok"])
        self.assertFalse(st["on"])
        self.assertFalse(st["active"])

    def test_off_even_if_on_fails(self):
        r = FakeRelay(__file__, actions={"press": 0.01}, fail_on=True)
        with self.assertRaises(OSError):
            pulse(r, "press")
        self.assertTrue(r.sent[-1].startswith("00 fd 01"))
        self.assertTrue(r._busy.acquire(blocking=False))   # lock released

    def test_one_at_a_time(self):
        r = FakeRelay(__file__, actions={"press": 0.01, "hold": 0.3})
        self.assertTrue(r.start("hold"))
        time.sleep(0.05)
        self.assertTrue(r.state()["on"])
        self.assertEqual(r.state()["active"], "hold")
        self.assertFalse(r.start("press"))
        r.wait(5)
        self.assertFalse(r.state()["on"])

    def test_stop_lets_the_action_finish_or_opens(self):
        r = FakeRelay(__file__, actions={"press": 0.01, "hold": 0.2})
        r.start("hold")
        time.sleep(0.05)
        r.stop(timeout=5)                                    # waits for the hold to end
        self.assertFalse(r.state()["on"])
        self.assertEqual(r.sent[-1][3:5], "fd")
        r.start("hold")
        time.sleep(0.05)
        r.stop(timeout=0.01)                                 # does not wait long: opened anyway
        self.assertFalse(r.state()["on"])

    def test_opening_is_retried(self):
        r = FakeRelay(__file__, actions={"press": 0.01})
        real, calls = r._set_feature, []

        def flaky(data):
            calls.append(data[1])
            if data[1] == relay.OFF and calls.count(relay.OFF) == 1:
                raise OSError(5, "I/O error")
            real(data)
        r._set_feature = flaky
        r.release()
        self.assertEqual(calls, [relay.OFF, relay.OFF])

    def test_missing_device_and_unknown_action(self):
        r = FakeRelay("/nonexistent/usbrelay")
        self.assertFalse(r.state()["ok"])
        self.assertEqual(r.state()["actions"], {"press": 0.5, "hold": 5.0, "cycle": 15.5})
        with self.assertRaises(KeyError):
            r.start("reset")

    def test_power_cycle_in_the_background(self):
        r = FakeRelay(__file__, channel=1, actions={"press": 0.05, "hold": 0.1}, cycle_off=0.15)
        r.sent.clear()
        ended = []
        self.assertTrue(r.start("cycle", "test", done=ended.append))
        time.sleep(0.03)
        self.assertEqual((r.state()["active"], r.state()["phase"]["step"]), ("cycle", "hold"))
        self.assertFalse(r.start("press"))                           # one at a time
        time.sleep(0.15)
        self.assertEqual(r.state()["phase"]["step"], "off")
        self.assertFalse(r.state()["on"])                            # really open while waiting
        time.sleep(0.2)
        self.assertEqual(ended, [None])
        self.assertEqual([x[3:5] for x in r.sent], ["ff", "fd", "ff", "fd"])   # hold, open, press, open
        self.assertNotIn("phase", r.state())

    def test_background_error_is_reported(self):
        r = FakeRelay(__file__, actions={"press": 0.01, "hold": 0.01}, fail_on=True)
        ended = []
        r.start("press", done=ended.append)
        time.sleep(0.1)
        self.assertIsInstance(ended[0], OSError)
        self.assertTrue(r._busy.acquire(blocking=False))

    def test_hold_lasts_longer(self):
        r = FakeRelay(__file__, actions={"press": 0.05, "hold": 0.25})
        for action, lo, hi in (("press", 0.05, 0.2), ("hold", 0.25, 0.45)):
            a = time.monotonic()
            pulse(r, action)
            d = time.monotonic() - a
            self.assertTrue(lo <= d < hi, (action, d))


class TOTP(unittest.TestCase):
    SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"   # base32 of "12345678901234567890" (RFC 6238)

    def test_rfc6238_vectors(self):
        for t, code in ((59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (2000000000, "279037")):
            self.assertEqual(auth.totp_code(self.SECRET, t // 30), code)

    def test_window_and_replay(self):
        t = auth.TOTP(self.SECRET.lower()[:16] + " " + self.SECRET.lower()[16:])   # spaces, lower case
        now = 1111111109
        self.assertFalse(t.check("123456", now))
        self.assertTrue(t.check("081804", now))
        with self.assertRaises(auth.CodeUsed):                         # same code again: refused, but not "wrong"
            t.check("081804", now)
        prev = auth.totp_code(self.SECRET, now // 30 - 1)
        with self.assertRaises(auth.CodeUsed):                         # older than the used one: refused
            t.check(prev, now)
        nxt = auth.totp_code(self.SECRET, now // 30 + 1)
        self.assertTrue(t.check(nxt[:3] + " " + nxt[3:], now))        # next step (clock skew), with a space
        self.assertFalse(t.check(auth.totp_code(self.SECRET, now // 30 + 3), now))   # too far ahead
        for bad in ("", None, "12345", "abcdef", "1234567"):
            self.assertFalse(t.check(bad, now))

    def test_bad_secret_fails_at_start(self):
        with self.assertRaises(Exception):
            auth.TOTP("not base32!")


class Account(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.dir = tempfile.TemporaryDirectory()
        self.d = self.dir.name
        self.err = sys.stderr
        sys.stderr = open(os.devnull, "w")   # setup code messages

    def tearDown(self):
        sys.stderr.close()
        sys.stderr = self.err
        self.dir.cleanup()

    def test_first_start_needs_setup_code(self):
        a = auth.Auth(self.d)
        self.assertFalse(a.configured)
        code = open(os.path.join(self.d, "setup-code")).read().strip()
        self.assertRegex(code, r"^[A-HJ-NP-Z2-9]{4}-[A-HJ-NP-Z2-9]{4}$")   # 8 characters, no 0/O/1/I
        self.assertEqual(oct(os.stat(os.path.join(self.d, "setup-code")).st_mode & 0o777), "0o600")
        self.assertEqual(auth.Auth(self.d).setup_code, code)   # same code after a restart
        for bad_code, pw, rep, msg in (("WRONG-CODE", "x" * 12, "x" * 12, "Wrong setup code"),
                                       (code, "short", "short", "at least"),
                                       (code, "x" * 12, "y" * 12, "differ")):
            with self.assertRaisesRegex(auth.AuthError, msg):
                a.setup(bad_code, pw, rep)
        a.setup(code.lower().replace("-", " "), "correct horse battery", "correct horse battery")
        self.assertTrue(a.configured)
        self.assertFalse(os.path.exists(os.path.join(self.d, "setup-code")))
        self.assertEqual(oct(os.stat(os.path.join(self.d, "auth.json")).st_mode & 0o777), "0o600")
        with self.assertRaises(auth.AuthError):
            a.setup(code, "another password", "another password")   # only once
        b = auth.Auth(self.d)   # restart: loaded from auth.json
        self.assertTrue(b.check("correct horse battery"))
        self.assertFalse(b.check("wrong"))

    def test_password_change_and_totp(self):
        a = auth.Auth(self.d)
        a.setup(a.setup_code, "first password!", "first password!")
        with self.assertRaisesRegex(auth.AuthError, "Wrong"):
            a.change_password("bad", "", "second password", "second password")
        a.change_password("first password!", "", "second password", "second password")
        self.assertTrue(a.check("second password"))
        secret = auth.new_totp_secret()
        now_code = lambda: auth.totp_code(secret, int(time.time() // 30))   # noqa: E731
        with self.assertRaisesRegex(auth.AuthError, "Wrong password"):
            a.enable_totp(secret, "bad", now_code())
        with self.assertRaisesRegex(auth.AuthError, "Wrong code"):
            a.enable_totp(secret, "second password", "000000")
        a.enable_totp(secret, "second password", now_code())
        self.assertFalse(a.check("second password"))                  # now needs the code
        b = auth.Auth(self.d)                                          # restart keeps TOTP
        self.assertTrue(b.totp)
        with self.assertRaisesRegex(auth.AuthError, "Wrong"):
            b.change_password("second password", "", "third password!", "third password!")
        with self.assertRaisesRegex(auth.AuthError, "Wrong"):
            b.disable_totp("second password", "123456")
        # a code is used once per instance: take the next step's code for the next action
        b.disable_totp("second password", auth.totp_code(secret, int(time.time() // 30) + 1))
        self.assertTrue(auth.Auth(self.d).check("second password"))

    def test_admin_set_managed_and_reload(self):
        a = auth.Auth(self.d)                       # running service, setup mode
        self.assertTrue(a.setup_code)
        cli = auth.Auth(self.d, announce=False)     # the command line, a second instance
        secret = auth.new_totp_secret()
        self.assertTrue(cli.admin_set(password="from ansible 123", totp=secret, managed=True))
        self.assertFalse(cli.admin_set(password="from ansible 123", totp=secret, managed=True))   # unchanged
        self.assertFalse(os.path.exists(os.path.join(self.d, "setup-code")))
        a.refresh()                                  # the service sees it without a restart
        self.assertTrue(a.configured and a.managed and a.totp)
        self.assertIsNone(a.setup_code)
        code = auth.totp_code(secret, int(time.time() // 30))
        self.assertTrue(a.check("from ansible 123", code))
        for change in (lambda: a.change_password("from ansible 123", code, "x" * 12, "x" * 12),
                       lambda: a.disable_totp("from ansible 123", code),
                       lambda: a.enable_totp(secret, "from ansible 123", code)):
            with self.assertRaisesRegex(auth.AuthError, "Managed"):
                change()
        self.assertTrue(cli.admin_set(managed=False))  # release: the page may change it again
        a.refresh()
        self.assertFalse(a.managed)
        with self.assertRaisesRegex(auth.AuthError, "at least"):
            cli.admin_set(password="short")
        self.assertTrue(cli.admin_set(totp=""))        # two-factor off
        a.refresh()
        self.assertTrue(a.check("from ansible 123"))
        os.remove(os.path.join(self.d, "auth.json"))  # reset
        a.refresh()
        self.assertFalse(a.configured)
        self.assertTrue(a.setup_code and os.path.exists(os.path.join(self.d, "setup-code")))

    def test_command_line(self):
        import io
        import contextlib

        def run(*args, stdin=""):
            out, old_in = io.StringIO(), sys.stdin
            sys.stdin = io.StringIO(stdin)
            try:
                with contextlib.redirect_stdout(out):
                    auth.main(["--state", self.d, *args])
            finally:
                sys.stdin = old_in
            return out.getvalue().strip()
        self.assertIn('"configured": false', run("status"))
        self.assertEqual(run("apply", stdin='{"password": "managed password", "totp": ""}'), "changed")
        self.assertEqual(run("apply", stdin='{"password": "managed password", "totp": ""}'), "unchanged")
        self.assertIn('"managed": true', run("status"))
        self.assertEqual(run("set-password", stdin="another password\n"), "changed")
        self.assertTrue(auth.Auth(self.d).check("another password"))
        self.assertEqual(run("release"), "changed")
        self.assertIn("Setup code:", run("reset"))
        self.assertIn('"setup_code": true', run("status"))
        self.assertIn("key:", run("new-totp", "kvm"))

    def test_lockout_per_ipv6_64_and_forgotten_after_a_day(self):
        from unittest import mock
        sess, now = slimkvm.Sessions(1), [1000.0]
        with mock.patch.object(slimkvm.time, "time", lambda: now[0]):
            for host in ("2001:db8::1", "2001:db8::2", "2001:db8::3"):   # rotating within one /64
                sess.failed(host)
            self.assertEqual(sess.locked("2001:db8::99"), 300)
            self.assertEqual(sess.locked("2001:db8:0:1::1"), 0)           # the next /64: somebody else
            self.assertEqual(slimkvm.lock_key("::ffff:10.0.0.5"), "10.0.0.5")
            sess.failed("10.0.0.5")
            sess.failed("10.0.0.5")
            now[0] += 86400 + 1                                          # a day later: forgotten
            self.assertFalse(sess.failed("10.0.0.5"))
            self.assertFalse(sess.failed("10.0.0.5"))
            self.assertTrue(sess.failed("10.0.0.5"))

    def test_wrong_codes_end_the_session_not_the_address(self):
        sess = slimkvm.Sessions(1)
        t = sess.new()
        for _ in range(slimkvm.SESSION_WRONG_MAX - 1):
            self.assertFalse(sess.wrong(t))
        self.assertTrue(sess.wrong(t))
        self.assertFalse(sess.valid(t))
        self.assertEqual(sess.locked("1.2.3.4"), 0)

    def test_lockout_grows(self):
        from unittest import mock
        sess, now = slimkvm.Sessions(1), [1000.0]
        with mock.patch.object(slimkvm.time, "time", lambda: now[0]):
            expected = [300, 900, 2700, 3600, 3600]    # 5, 15, 45, then at most 60 minutes
            for minutes in expected:
                self.assertFalse(sess.failed("1.2.3.4"))
                self.assertFalse(sess.failed("1.2.3.4"))
                self.assertEqual(sess.locked("1.2.3.4"), 0)            # 2 wrong: not yet
                self.assertTrue(sess.failed("1.2.3.4"))                 # the 3rd locks
                self.assertEqual(sess.locked("1.2.3.4"), minutes)
                self.assertEqual(sess.locked("5.6.7.8"), 0)            # other addresses unaffected
                now[0] += minutes - 1
                self.assertEqual(sess.locked("1.2.3.4"), 1)
                now[0] += 1
                self.assertEqual(sess.locked("1.2.3.4"), 0)
            sess.succeeded("1.2.3.4")                                   # a good login starts over
            for _ in range(3):
                locked = sess.failed("1.2.3.4")
            self.assertTrue(locked)
            self.assertEqual(sess.locked("1.2.3.4"), 300)
        self.assertEqual(slimkvm.lock_message(300), "Too many wrong attempts, try again in 5 minutes.")
        self.assertEqual(slimkvm.lock_message(2700), "Too many wrong attempts, try again in 45 minutes.")
        self.assertEqual(slimkvm.lock_message(8100), "Too many wrong attempts, try again in 2 h 15 min.")
        self.assertEqual(slimkvm.lock_message(24300), "Too many wrong attempts, try again in 6 h 45 min.")
        self.assertEqual(slimkvm.lock_message(3600), "Too many wrong attempts, try again in 1 h.")

    def test_idle_locks_input_but_not_watching(self):
        from unittest import mock
        now = [1000.0]
        with mock.patch.object(slimkvm.time, "time", lambda: now[0]):
            sess = slimkvm.Sessions(8, idle_minutes=30)
            t = sess.new()
            now[0] += 29 * 60
            self.assertEqual(sess.idle_left(t), 60)
            self.assertTrue(sess.touch(t))              # input within 30 min: fine, resets
            now[0] += 31 * 60
            self.assertTrue(sess.valid(t))              # watching goes on ...
            self.assertEqual(sess.idle_left(t), 0)
            self.assertFalse(sess.touch(t))             # ... input is locked
            self.assertTrue(sess.unlock(t))             # password again
            self.assertTrue(sess.touch(t))
            for _ in range(20):                         # input every 25 min keeps it ...
                now[0] += 25 * 60
                sess.touch(t)
            self.assertFalse(sess.valid(t))             # ... but not beyond 8 hours
            self.assertFalse(sess.unlock(t))
            t = sess.new(user="anna")
            self.assertEqual((sess.user(t), sess.info(t)["sso"]), ("anna", True))
            sess.drop_all()
            self.assertFalse(sess.valid(t))

    def test_symlink_planted_by_the_service_user(self):
        a = auth.Auth(self.d)
        target = os.path.join(self.d, "elsewhere")
        for name in ("auth.json.tmp", "setup-code.tmp"):
            os.symlink(target, os.path.join(self.d, name))
        a.admin_set(password="a good long password")   # as root this would have followed the link
        self.assertFalse(os.path.exists(target))
        self.assertFalse(os.path.islink(os.path.join(self.d, "auth.json")))
        os.remove(os.path.join(self.d, "auth.json"))
        os.symlink(target, os.path.join(self.d, "auth.json"))   # auth.json itself a link: not read
        with self.assertRaises(OSError):
            auth.Auth(self.d)

    def test_epoch_only_for_changes_from_outside(self):
        a = auth.Auth(self.d)
        self.assertEqual(a.epoch, -1)
        a.setup(a.setup_code, "first password!", "first password!")
        self.assertEqual(a.epoch, 0)
        a.change_password("first password!", "", "second password", "second password")   # on the page
        self.assertEqual(a.epoch, 0)
        cli = auth.Auth(self.d, announce=False)
        cli.admin_set(password="third password!")
        self.assertEqual(cli.epoch, 1)
        cli.admin_set(password="third password!")                                          # unchanged
        cli.admin_set(managed=True)                                                         # only the flag
        self.assertEqual(cli.epoch, 1)
        cli.admin_set(totp=auth.new_totp_secret())
        self.assertEqual(cli.epoch, 2)
        a.refresh()
        self.assertEqual(a.epoch, 2)

    def test_non_ascii_digits(self):
        self.assertFalse(auth.TOTP(auth.new_totp_secret()).check("١٢٣٤٥٦"))

    def test_sessions_drop_others(self):
        sess = slimkvm.Sessions(1)
        a, b = sess.new(), sess.new()
        sess.drop_others(a)
        self.assertTrue(sess.valid(a))
        self.assertFalse(sess.valid(b))

    def test_qr(self):
        svg = auth.qr_svg(auth.otpauth_uri("JBSWY3DPEHPK3PXP", "kvm"))
        if svg is not None:   # python3-qrcode installed
            self.assertIn("<svg", svg)


class ClientCA(unittest.TestCase):
    def test_init_issue_revoke(self):
        import io
        import contextlib
        import tempfile
        import shutil
        if not shutil.which("openssl"):
            self.skipTest("openssl missing")
        with tempfile.TemporaryDirectory() as etc, contextlib.redirect_stdout(io.StringIO()) as out:
            ca.init(etc, 30)
            self.assertEqual(oct(os.stat(os.path.join(etc, "client-ca.pem")).st_mode & 0o777), "0o644")   # slimkvm reads it
            self.assertEqual(oct(os.stat(os.path.join(etc, "ca", "ca.key")).st_mode & 0o777), "0o600")
            with self.assertRaises(SystemExit):
                ca.init(etc, 30)                                   # never overwrite a CA
            ca.issue(etc, "laptop", 30, False, password="testtest1")
            p12 = os.path.join(etc, "ca", "clients", "laptop.p12")
            self.assertEqual(oct(os.stat(p12).st_mode & 0o777), "0o600")
            with self.assertRaises(SystemExit):
                ca.issue(etc, "laptop", 30, False, password="testtest1")   # exists, not revoked
            with self.assertRaises(SystemExit):
                ca.issue(etc, "../evil", 30, False, password="testtest1")  # bad name
            fp = ca.fingerprint_of_pem(os.path.join(etc, "ca", "clients", "laptop.pem"))
            self.assertEqual(ca.load_revoked(os.path.join(etc, "client-revoked")), set())
            ca.revoke(etc, "laptop")
            self.assertEqual(ca.load_revoked(os.path.join(etc, "client-revoked")), {fp})
            self.assertEqual(oct(os.stat(os.path.join(etc, "client-revoked")).st_mode & 0o777), "0o644")
            ca.issue(etc, "laptop", 30, False, password="testtest1")     # revoked: may be issued again
            ca.list_(etc)
        self.assertIn("laptop", out.getvalue())


class SingleSignOn(unittest.TestCase):
    def test_only_from_trusted_proxies(self):
        s = sso.SSO({"trusted_proxies": "127.0.0.1 ::1 10.0.0.0/24"})
        h = {"Remote-User": "alice"}
        self.assertEqual(s.user("127.0.0.1", h), ("alice", True))
        self.assertEqual(s.user("::ffff:10.0.0.5", h), ("alice", True))      # IPv4-mapped IPv6
        self.assertEqual(s.user("192.168.1.25", h), (None, False))          # anybody else: header ignored
        self.assertEqual(s.user("127.0.0.1", {}), (None, False))
        for bad in ("al ice", "a\r\nX: y", "x" * 65, "../root"):
            self.assertEqual(s.user("127.0.0.1", {"Remote-User": bad}), (None, False))

    def test_groups(self):
        s = sso.SSO({"allowed_groups": "kvm, admins"})
        self.assertEqual(s.user("127.0.0.1", {"Remote-User": "bob", "Remote-Groups": "users,kvm"}), ("bob", True))
        self.assertEqual(s.user("127.0.0.1", {"Remote-User": "eve", "Remote-Groups": "users"}), ("eve", False))
        self.assertEqual(s.user("127.0.0.1", {"Remote-User": "eve"}), ("eve", False))

    def test_public_host(self):
        s = sso.SSO({})
        h = {"Host": "127.0.0.1:8443", "X-Forwarded-Host": "kvm.example.org"}   # Caddy towards an HTTPS upstream
        self.assertEqual(s.public_host("127.0.0.1", h), "kvm.example.org")
        self.assertEqual(s.public_host("192.168.1.9", h), "127.0.0.1:8443")      # not from the proxy: ignored
        self.assertEqual(s.public_host("127.0.0.1", {"Host": "kvm:443", "X-Forwarded-Host": "evil.org; script-src *"}), "kvm:443")
        self.assertEqual(s.public_host("127.0.0.1", {"Host": "kvm:443"}), "kvm:443")

    def test_client_ip(self):
        s = sso.SSO({})
        h = {"X-Forwarded-For": "1.2.3.4, 192.168.1.25"}               # the proxy appended the last one
        self.assertEqual(s.client_ip("127.0.0.1", h), "192.168.1.25")
        self.assertEqual(s.client_ip("192.168.1.99", h), "192.168.1.99")   # not from the proxy: its own address
        self.assertEqual(s.client_ip("127.0.0.1", {"X-Forwarded-For": "garbage"}), "127.0.0.1")
        self.assertEqual(sso.SSO({"forwarded_for": "no"}).client_ip("127.0.0.1", h), "127.0.0.1")
        self.assertFalse(sso.SSO({"local_login": "no"}).local_login)


class Manifest(unittest.TestCase):
    """install.sh, the package and the Ansible role install exactly what MANIFEST lists."""

    def test_complete(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        with open(os.path.join(root, "MANIFEST")) as f:
            rows = [line.split() for line in f if line.strip() and not line.startswith("#")]
        listed = {r[0] for r in rows}
        for src, dest, mode in rows:
            self.assertTrue(os.path.isfile(os.path.join(root, src)), src)
            self.assertIn(mode, ("0644", "0755"))
            self.assertTrue(dest.startswith(("/opt/slimkvm/", "/usr/lib/systemd/system/", "/usr/lib/udev/rules.d/")), dest)
        wanted = {f for f in os.listdir(root) if f.endswith(".py")} | {"slimkvm-events", "slimkvm-setup", "slimkvm.conf.example"}
        wanted |= {"systemd/90-slimkvm-relay.rules"}
        wanted |= {"web/" + f for f in os.listdir(os.path.join(root, "web")) if f.endswith((".html", ".js", ".css"))}
        wanted |= {"systemd/" + f for f in os.listdir(os.path.join(root, "systemd")) if f.endswith(".service")}
        self.assertEqual(wanted - listed, set(), "missing in MANIFEST")


class Consistency(unittest.TestCase):
    """Values that live in two places and have to agree."""
    root = os.path.join(os.path.dirname(__file__), "..")

    def read(self, name):
        with open(os.path.join(self.root, name)) as f:
            return f.read()

    def test_systemd_allow_is_the_known_outer_limit(self):
        unit = self.read("systemd/slimkvm.service")
        line = [x for x in unit.splitlines() if x.startswith("IPAddressAllow=") and x != "IPAddressAllow="][0]
        names = line.split("=", 1)[1].replace("localhost", "127.0.0.0/8 ::1").replace("link-local", "169.254.0.0/16 fe80::/10")
        self.assertEqual({str(n) for n in slimkvm.parse_networks(names)},
                         {str(n) for n in slimkvm.parse_networks(slimkvm.SYSTEMD_ALLOW)})
        # the default for [server] allow lies within it (100.64.0.0/10 only when listed)
        self.assertEqual(slimkvm.outside_systemd(slimkvm.parse_networks(slimkvm.ALLOW_DEFAULT + " " + slimkvm.ALLOW_ALWAYS)), [])

    def test_stop_waits_long_enough_for_the_longest_power_cycle(self):
        unit = self.read("systemd/slimkvm.service")
        timeout = int([x for x in unit.splitlines() if x.startswith("TimeoutStopSec=")][0].split("=")[1])
        longest = 30 + 300 + 30   # hold, cycle_off, press at their maximum (Server.__init__)
        self.assertGreaterEqual(slimkvm.STOP_WAIT, longest)
        self.assertGreater(timeout, slimkvm.STOP_WAIT)
        self.assertIn('RestartPreventExitStatus=%d' % slimkvm.EX_CONFIG, unit)

    def test_every_event_has_a_notification_text(self):
        import re
        code = "".join(self.read(f) for f in ("slimkvm.py", "relay.py"))
        events = set(re.findall(r'event\("(\w+)", "(\w[\w-]*)"', code))
        events |= {(k, w) for k, w in re.findall(r'guarded\("(\w+)".*?failed="(\w+)"', code)}
        events |= {(k, "failed") for k in re.findall(r'self\.guarded\("(\w+)"', code)}
        events.discard(("account", "password"))   # the account event uses a computed name, covered below
        cases = set(re.findall(r'"(\w+) ([\w-]+)"\)', self.read("slimkvm-events")))
        for kind in ("totp-on", "totp-off", "password"):
            self.assertIn(("account", kind), cases)
        for action in relay.Relay("/nonexistent").actions:              # event("relay", action, ...)
            self.assertIn(("relay", action), cases)
        self.assertGreater(len(events), 15)                             # the patterns found the calls
        self.assertEqual({e for e in events if e not in cases}, set(), "events without a text in slimkvm-events")


if __name__ == "__main__":
    unittest.main()
