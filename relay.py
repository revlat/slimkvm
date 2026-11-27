"""Relay on the target's power button: "press" closes it briefly, "hold" for several seconds (hard off),
"cycle" holds, waits with the target off and presses again (power cycle, one action that the host
finishes on its own, also when the browser disconnects meanwhile).

Relay boards have no common protocol. Supported types ([relay] type = ...), standard library only:

  hid        USB HID "USBRelay1/2/4/8" (16c0:05df, dcttech): feature reports FF n / FD n over hidraw
  lcus       LC Technology "LCUS" (CH340), the most common serial ones: A0 n 01 sum / A0 n 00 sum
  modbus     Modbus RTU (RS485), the one real standard: function 05 "write single coil", coil n-1

Serial types: baud (default 9600), parity (none/even/odd, for modbus), address (modbus, default 1).
Wiring: relay COM + NO (normally open) parallel to the power button, so energised = pressed.
Other boards were dropped on purpose (fewer untested paths; control-line boards with the wrong polarity
would hold the power button already at start). Test without wiring first!
"""

import fcntl
import os
import struct
import sys
import termios
import threading
import time

from ch9329 import PARITY, open_serial

TYPES = ("hid", "lcus", "modbus")

# --- HID ("USBRelay"): 8-byte feature reports on /dev/hidrawN, report ID 0
#   set:  FF n = relay n on, FD n = relay n off (n from 1);  get: byte 7 = bit mask of relays that are on
ON, OFF = 0xFF, 0xFD


def _ioc(direction, nr, size):   # linux/ioctl.h: _IOC(dir, 'H', nr, size)
    return (direction << 30) | (size << 16) | (ord("H") << 8) | nr


def HIDIOCSFEATURE(size):   # _IOWR('H', 0x06, len)
    return _ioc(3, 0x06, size)


def HIDIOCGFEATURE(size):   # _IOWR('H', 0x07, len)
    return _ioc(3, 0x07, size)


def report(cmd, channel=0):
    """Report ID 0 + 8 data bytes."""
    return bytes([0, cmd, channel, 0, 0, 0, 0, 0, 0])


# --- serial protocols: the bytes for "relay `ch` (from 1) on/off"
def lcus_frame(ch, on):
    f = bytes([0xA0, ch, 1 if on else 0])
    return f + bytes([sum(f) & 0xFF])


def modbus_crc(data):
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return struct.pack("<H", crc)


def modbus_frame(ch, on, address=1):
    f = struct.pack(">BBHH", address, 0x05, ch - 1, 0xFF00 if on else 0x0000)
    return f + modbus_crc(f)


class Relay:
    def __init__(self, device, channel=1, actions=None, kind="hid", baud=9600, parity="none", address=1, cycle_off=10.0):
        if kind not in TYPES:
            raise ValueError(f"relay type {kind!r}: one of {', '.join(TYPES)}")
        if parity not in PARITY:
            raise ValueError(f"relay parity {parity!r}: none, even or odd")
        self.device, self.channel, self.kind = device, channel, kind
        self.baud, self.parity, self.address = baud, parity, address
        self.actions = dict(actions or {"press": 0.5, "hold": 5.0})   # name -> seconds closed
        self.cycle_off = cycle_off                                      # cycle: seconds off between hold and press
        if "press" in self.actions and "hold" in self.actions:
            self.actions["cycle"] = self.actions["hold"] + cycle_off + self.actions["press"]
        self._busy = threading.Lock()
        self.phase, self.phase_end = None, 0.0   # what the relay does now ("hold", "off", "press"), until when
        self.active = None
        try:
            self.release()   # never stay closed after a crash or restart
        except OSError:
            pass

    # --- device access per type (overridden in tests)
    def _set_feature(self, data):
        fd = os.open(self.device, os.O_RDWR)
        try:
            fcntl.ioctl(fd, HIDIOCSFEATURE(len(data)), data)
        finally:
            os.close(fd)

    def _get_feature(self):
        fd = os.open(self.device, os.O_RDWR)
        try:
            buf = bytearray(report(0))   # report ID 0, the board fills in the rest
            fcntl.ioctl(fd, HIDIOCGFEATURE(len(buf)), buf)
            return bytes(buf)
        finally:
            os.close(fd)

    def _write_serial(self, data, settle=0.0):
        fd = open_serial(self.device, self.baud, self.parity)
        try:
            os.write(fd, data)
            termios.tcdrain(fd)
            time.sleep(settle)
        finally:
            os.close(fd)

    def _switch(self, on):
        ch = self.channel
        if self.kind == "hid":
            self._set_feature(report(ON if on else OFF, ch))
        elif self.kind == "lcus":
            self._write_serial(lcus_frame(ch, on), 0.05)
        else:   # modbus
            self._write_serial(modbus_frame(ch, on, self.address), 0.05)

    # --- use
    def state(self):
        base = {"ok": False, "actions": self.actions, "type": self.kind}
        if self.active:
            base["phase"] = {"step": self.phase, "left": max(0.0, round(self.phase_end - time.monotonic(), 1))}
        if not os.path.exists(self.device):
            return base
        if self.kind != "hid":   # serial boards: no common way to read the state back
            return {**base, "ok": True, "active": self.active}
        try:
            buf = self._get_feature()
        except OSError as e:
            return {**base, "error": e.strerror or str(e)}
        # Some kernels return the report ID first, some not: the mask is the last data byte
        mask = buf[8] if len(buf) >= 9 else buf[-1]
        return {**base, "ok": True, "active": self.active, "on": bool(mask >> (self.channel - 1) & 1)}

    def steps(self, action):
        a = self.actions
        if action == "cycle":
            return [("hold", a["hold"]), ("off", self.cycle_off), ("press", a["press"])]
        return [(action, a[action])]

    def _close_for(self, seconds, label, who):
        """Close the relay for `seconds`, then open it again whatever happens."""
        try:
            self._switch(True)
            sys.stderr.write(f"relay {label}: closed for {seconds:g} s ({who})\n")
            time.sleep(seconds)
        finally:
            self.release()
            sys.stderr.write(f"relay {label}: open\n")

    def release(self, tries=3):
        """Open the relay; a USB hiccup gets a second and third try (a closed relay holds the button)."""
        for n in range(tries):
            try:
                return self._switch(False)
            except OSError:
                if n == tries - 1:
                    raise
                time.sleep(0.2)

    def _run(self, action, who):
        try:
            for step, seconds in self.steps(action):
                self.phase, self.phase_end = step, time.monotonic() + seconds
                if step == "off":
                    time.sleep(seconds)
                else:
                    self._close_for(seconds, step, who)
        finally:
            self.active, self.phase = None, None
            self._busy.release()

    def start(self, action, who="", done=None):
        """Run the action in the background: the host finishes it whatever the browser does. False if
        another one is running, KeyError for an unknown action. done(error) at the end (None: fine)."""
        self.steps(action)
        if not self._busy.acquire(blocking=False):
            return False
        self.active = action

        def run():
            try:
                self._run(action, who)
            except OSError as e:
                if done:
                    done(e)
                return
            if done:
                done(None)
        threading.Thread(target=run, daemon=True, name="relay").start()
        return True

    def wait(self, timeout):
        """Until the running action is over (True), at most `timeout` seconds (False)."""
        if not self._busy.acquire(timeout=timeout):
            return False
        self._busy.release()
        return True

    def stop(self, timeout):
        """slimkvm is being stopped: let a running action finish (a power cycle cut in its off phase would
        leave the target off), but open the relay in any case."""
        if self.active and not self.wait(timeout):
            sys.stderr.write("relay: action did not finish in time, opening the relay\n")
        self.release()
