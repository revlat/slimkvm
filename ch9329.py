"""CH9329 serial-to-USB-HID chip: keyboard and mouse on the target.

The chip's mouse has a relative (report 1) and an absolute part (report 2) with the same buttons and wheel.
Linux maps those only once, for the relative part, and drops them in absolute reports (only X and Y
arrive). So the position goes absolute, buttons and wheel go relative with no movement.

Frame: 57 AB <addr> <cmd> <len> <data...> <sum of all previous bytes & 0xFF>.
The chip answers each command with cmd | 0x80 (or | 0xC0 on error).
"""

import os
import queue
import select
import sys
import termios
import threading
import time

CMD_GET_INFO = 0x01
CMD_KEYBOARD = 0x02
CMD_MOUSE_ABS = 0x04
CMD_MOUSE_REL = 0x05


def frame(cmd, data=b"", addr=0x00):
    f = bytes([0x57, 0xAB, addr, cmd, len(data)]) + bytes(data)
    return f + bytes([sum(f) & 0xFF])


def mouse_abs(x, y, buttons=0, wheel=0):
    """x, y in 0..4095; buttons bit 0 left, 1 right, 2 middle; wheel -127..127 (up > 0)."""
    x, y = max(0, min(4095, int(x))), max(0, min(4095, int(y)))
    wheel = max(-127, min(127, int(wheel))) & 0xFF
    return frame(CMD_MOUSE_ABS, bytes([0x02, buttons & 0x07, x & 0xFF, x >> 8, y & 0xFF, y >> 8, wheel]))


def mouse_rel(buttons=0, dx=0, dy=0, wheel=0):
    """buttons as in mouse_abs; dx, dy, wheel -127..127."""
    def b(v):
        return max(-127, min(127, int(v))) & 0xFF
    return frame(CMD_MOUSE_REL, bytes([0x01, buttons & 0x07, b(dx), b(dy), b(wheel)]))


def keyboard(report):
    return frame(CMD_KEYBOARD, report)


PARITY = {"none": 0, "even": termios.PARENB, "odd": termios.PARENB | termios.PARODD}


def open_serial(device, baud, parity="none"):
    fd = os.open(device, os.O_RDWR | os.O_NOCTTY)
    try:
        a = termios.tcgetattr(fd)
        a[0] = a[1] = a[3] = 0                                     # raw
        a[2] = termios.CS8 | termios.CREAD | termios.CLOCAL | PARITY[parity]
        a[4] = a[5] = getattr(termios, f"B{baud}")
        a[6][termios.VMIN], a[6][termios.VTIME] = 0, 0
        termios.tcsetattr(fd, termios.TCSANOW, a)
    except termios.error as e:   # not an OSError: make it one, so callers handle it like any device error
        os.close(fd)
        raise OSError(e.args[0], f"serial settings refused: {e.args[1]}") from None
    return fd


class CH9329:
    """Writes frames from one thread. Keyboard frames keep their order, mouse moves
    are merged (only the newest is sent), so a slow serial line never lags behind."""

    INFO_EVERY = 5.0

    def __init__(self, device, baud):
        self.device, self.baud = device, baud
        self.info = None          # {"version", "usb", "leds"} from the last answer
        self.info_time = 0.0
        self._keys = queue.Queue(maxsize=20000)
        self._mouse = None
        self._buttons = 0
        self._mouse_lock = threading.Lock()
        self._wake = threading.Event()
        threading.Thread(target=self._run, daemon=True, name="ch9329").start()

    # --- called from request threads
    def send_keys(self, reports):
        """Queue key reports, all or none (half a text could leave a key pressed). False if they do not
        fit: still typing a long text."""
        if self._keys.maxsize - self._keys.qsize() < len(reports):
            return False
        try:
            for r in reports:
                self._keys.put_nowait(keyboard(r))
        except queue.Full:   # mouse frames came in between: very rare, the caller releases the keys
            return False
        finally:
            self._wake.set()
        return True

    def clear_keys(self):
        """Stop typing: drop everything queued (the caller then sends "all keys up")."""
        try:
            while True:
                self._keys.get_nowait()
        except queue.Empty:
            pass

    def send_mouse(self, x, y, buttons, wheel=0):
        with self._mouse_lock:
            # Never merge away a wheel step or a button change: queue it in order, at its position
            if wheel or buttons != self._buttons:
                if self._keys.maxsize - self._keys.qsize() >= 2:   # else a long text is being typed: lost
                    try:
                        self._keys.put_nowait(mouse_abs(x, y))
                        self._keys.put_nowait(mouse_rel(buttons, wheel=wheel))
                        self._mouse, self._buttons = None, buttons
                    except queue.Full:   # key reports came in between: very rare
                        pass
            else:
                self._mouse = (x, y)
        self._wake.set()

    def state(self):
        fresh = self.info and time.monotonic() - self.info_time < 3 * self.INFO_EVERY
        # device: the serial adapter is there. No answer with the adapter there is usually the target
        # being off (the CH9329 is powered from the target's USB), not a fault of the KVM.
        return dict(self.info, ok=True, device=True) if fresh else {"ok": False, "device": os.path.exists(self.device)}

    # --- serial thread
    def _open(self):
        fd = open_serial(self.device, self.baud)
        time.sleep(0.2)   # the first command right after setting the speed gets lost
        termios.tcflush(fd, termios.TCIOFLUSH)
        return fd

    def _run(self):
        """Open, talk, and on any error log it (once per new message) and start over."""
        last = None
        while True:
            fd = None
            try:
                fd = self._open()
                sys.stderr.write(f"ch9329 {self.device}: open at {self.baud} baud\n")
                self._loop(fd)
            except Exception as e:   # termios.error is no OSError; never let this thread die
                self.info = None
                self.clear_keys()   # keys pressed while it was gone must not all be typed when it is back
                if repr(e) != last:
                    sys.stderr.write(f"ch9329 {self.device}: {e!r}\n")
                    last = repr(e)
            finally:
                if fd is not None:
                    os.close(fd)
            time.sleep(2)

    def _loop(self, fd):
        buf = b""
        next_info = 0.0
        opened, seen, warned = time.monotonic(), b"", False
        while True:
            now = time.monotonic()
            if not warned and self.info is None and now - opened > 3 * self.INFO_EVERY:
                sys.stderr.write(f"ch9329 {self.device}: no answer at {self.baud} baud, "
                                 f"received {seen[:32].hex(' ') or 'nothing'}\n")
                warned = True
            if now >= next_info:
                self._write(fd, frame(CMD_GET_INFO))
                next_info = now + self.INFO_EVERY
            try:
                self._write(fd, self._keys.get_nowait())
                sent = True
            except queue.Empty:
                with self._mouse_lock:
                    m, self._mouse = self._mouse, None
                if m:
                    self._write(fd, mouse_abs(*m))
                sent = bool(m)
            if select.select([fd], [], [], 0)[0]:
                data = os.read(fd, 256)
                seen = (seen + data)[-64:]
                buf = self._parse(buf + data)
            if not sent:
                self._wake.wait(0.2)
                self._wake.clear()

    @staticmethod
    def _write(fd, data):
        os.write(fd, data)
        termios.tcdrain(fd)   # wait until it is on the wire, so mouse moves can merge meanwhile

    def _parse(self, buf):
        while True:
            start = buf.find(b"\x57\xab")
            if start < 0:
                return buf[-1:]
            buf = buf[start:]
            if len(buf) < 6 or len(buf) < 6 + buf[4]:
                return buf
            n = buf[4]
            f, buf = buf[:6 + n], buf[6 + n:]
            if sum(f[:-1]) & 0xFF != f[-1]:
                continue
            if f[3] == CMD_GET_INFO | 0x80 and n >= 3:
                self.info = {"version": f[5], "usb": bool(f[6]),
                             "leds": {"num": bool(f[7] & 1), "caps": bool(f[7] & 2), "scroll": bool(f[7] & 4)}}
                self.info_time = time.monotonic()
