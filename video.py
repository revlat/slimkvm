"""H.264 video: ffmpeg reads the capture card and encodes, viewers get access units.

ffmpeg runs only while someone watches. Its output (Annex B with access unit
delimiters) is cut into access units; each viewer gets them through its own queue.
A new viewer first gets the current group of pictures, so it shows a picture at once.
A viewer that falls behind skips ahead to the next keyframe.

Quality levels (chosen on the page, for all viewers, as the host encodes once): "high" is the [video]
section as configured, "medium" and "low" send fewer frames and bits, "low" also scales down.
Switching restarts ffmpeg; the viewers are disconnected and reconnect to the new stream.
"""

import os
import queue
import subprocess
import sys
import threading
import time

AUD = b"\x00\x00\x01\x09"
STOP_AFTER = 5          # seconds without viewers until ffmpeg stops
BACKOFF_FIRST, BACKOFF_MAX = 1, 30   # ffmpeg keeps dying (no device): wait 1, 2, 4 … 30 s between starts
TICK = 1                # how often the watcher looks
QUEUE = 25              # access units per viewer (1 s at 25 fps)


# Defaults for the lower levels: "<width>x<height> <fps> <bitrate> <maxrate>"; "same" = capture resolution.
# Overridable in [video] as medium = ... / low = ...
LEVELS = {"medium": "same 15 2M 3M", "low": "1280x720 15 1M 1500k"}
LABELS = {"high": "High", "medium": "Medium", "low": "Low"}


def qualities(v):
    """name -> {size, fps, bitrate, maxrate, label} from the [video] section."""
    capture = v.get("resolution", "1920x1080")
    out = {"high": {"size": capture, "fps": str(v.get("fps", "25")),
                    "bitrate": v.get("bitrate", "4M"), "maxrate": v.get("maxrate", "6M")}}
    for name, default in LEVELS.items():
        size, fps, bitrate, maxrate = v.get(name, default).split()
        out[name] = {"size": capture if size == "same" else size, "fps": fps, "bitrate": bitrate, "maxrate": maxrate}
    for name, q in out.items():
        q["label"] = f"{LABELS[name]} ({q['size'].split('x')[1]}p, {q['fps']} fps, {q['bitrate']}bit/s)"
    return out


def ffmpeg_command(v, quality=None, frames=None):
    """ffmpeg arguments from the [video] config section and a quality level (default: high); frames: stop
    after that many (check --devices)."""
    q = quality or qualities(v)["high"]
    capture, size, fps = v.get("resolution", "1920x1080"), q["size"], q["fps"]
    scale = size != capture
    w, h = size.split("x")
    common = ["ffmpeg", "-hide_banner", "-nostdin", "-loglevel", "warning", "-protocol_whitelist", "file,pipe"]
    source = ["-f", "v4l2", "-input_format", v.get("input_format", "yuyv422"), "-video_size", capture,
              "-framerate", v.get("capture_fps", "30"), "-i", v["device"]]
    gop = ["-g", str(2 * int(fps)), "-bf", "0"]
    rate = ["-b:v", q["bitrate"], "-maxrate", q["maxrate"], "-bufsize", q["maxrate"]]
    out = (["-frames:v", str(frames)] if frames else []) + ["-flush_packets", "1", "-f", "h264", "pipe:1"]
    if v.get("encoder", "vaapi") == "vaapi":
        # Frames to the GPU, convert there, encode there: almost no CPU
        return (common + ["-init_hw_device", f"vaapi=va:{v.get('render_device', '/dev/dri/renderD128')}",
                          "-filter_hw_device", "va"] + source
                + ["-vf", f"fps={fps},hwupload,scale_vaapi=" + (f"w={w}:h={h}:" if scale else "") + "format=nv12",
                   "-c:v", "h264_vaapi", "-profile:v", "constrained_baseline", "-aud", "1"] + gop + rate + out)
    # Software encoder, for hosts without VA-API (needs a fast CPU)
    return (common + source + ["-vf", f"fps={fps}," + (f"scale={w}:{h}," if scale else "") + "format=yuv420p",
                               "-c:v", "libx264", "-preset", "ultrafast",
                               "-tune", "zerolatency", "-profile:v", "baseline", "-x264-params", "aud=1"]
            + gop + rate + out)


def nal_types(au):
    """NAL unit types in one access unit."""
    types, i = [], 0
    while (i := au.find(b"\x00\x00\x01", i)) >= 0 and i + 3 < len(au):
        types.append(au[i + 3] & 0x1F)
        i += 3
    return types


def split_access_units(buf):
    """Cut complete access units (each starting with an AUD) off the front of buf.
    Returns (units, rest). The last unit stays in rest until the next AUD arrives."""
    units = []
    start = buf.find(AUD)
    if start < 0:
        return units, buf
    while (nxt := buf.find(AUD, start + 4)) >= 0:
        units.append(buf[start:nxt])
        start = nxt
    return units, buf[start:]


class Viewer:
    def __init__(self):
        self.q = queue.Queue(maxsize=QUEUE)
        self.need_key = True
        self.closed = False   # set when the stream changes: the page reconnects

    def close(self):
        self.closed = True

    def offer(self, au, key):
        if self.need_key and not key:
            return
        try:
            self.q.put_nowait((key, au))
            self.need_key = False
        except queue.Full:
            # Too slow: throw the backlog away, continue at the next keyframe
            while not self.q.empty():
                self.q.get_nowait()
            self.need_key = True


class H264:
    def __init__(self, command, env=None):
        self.command, self.env = command, env
        self._viewers = set()
        self._gop = []
        self._lock = threading.Lock()
        self._proc = None
        self._idle_since = None
        self.error = None
        self.frames = 0
        self._fails = 0          # starts in a row without a single frame
        self._next_start = 0.0   # monotonic: not before (backoff)
        self._got_frame = False
        threading.Thread(target=self._watch, daemon=True, name="video-watch").start()

    def subscribe(self):
        v = Viewer()
        with self._lock:
            for key, au in self._gop:
                v.offer(au, key)
            self._viewers.add(v)
            self._idle_since = None
            if not self._running() and time.monotonic() >= self._next_start:
                self._start()
        return v

    def unsubscribe(self, v):
        with self._lock:
            self._viewers.discard(v)
            if not self._viewers:
                self._idle_since = time.monotonic()

    def healthy(self, device):
        """The capture device is there and ffmpeg does not keep failing (a picture is only known while
        somebody watches; check --devices tries one)."""
        return os.path.exists(device) and self._fails < 3

    def state(self):
        with self._lock:
            return {"running": self._running(), "viewers": len(self._viewers), "error": self.error}

    def restart(self, command):
        """New ffmpeg command (other quality): stop the old one, disconnect the viewers (they reconnect
        and start the new one, beginning with a keyframe of the new size)."""
        with self._lock:
            self.command = command
            self._stop()
            for v in self._viewers:
                v.close()
            self._viewers.clear()
            self._idle_since = time.monotonic()

    # --- ffmpeg
    def _running(self):
        return self._proc is not None and self._proc.poll() is None

    def _start(self):
        self._gop = []
        self._got_frame = False
        self.error = None
        env = dict(os.environ, **(self.env or {}))
        self._proc = subprocess.Popen(self.command, stdout=subprocess.PIPE, stdin=subprocess.DEVNULL,
                                      stderr=subprocess.PIPE, env=env)
        threading.Thread(target=self._read, args=(self._proc,), daemon=True, name="video-read").start()
        threading.Thread(target=self._log, args=(self._proc,), daemon=True, name="video-log").start()

    def _stop(self):
        """Called with the lock held: only signal, the waiting happens in its own thread."""
        if self._running():
            self._proc.terminate()
            threading.Thread(target=self._reap, args=(self._proc,), daemon=True, name="video-reap").start()
        self._proc = None
        self._gop = []
        self._fails, self._next_start = 0, 0.0

    @staticmethod
    def _reap(proc):
        try:
            proc.wait(3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

    def _watch(self):
        """Stop ffmpeg when nobody watches, restart it if it died while someone does."""
        while True:
            time.sleep(TICK)
            with self._lock:
                if not self._viewers and self._idle_since and time.monotonic() - self._idle_since > STOP_AFTER:
                    self._stop()
                    self._idle_since = None
                elif self._viewers and not self._running() and time.monotonic() >= self._next_start:
                    if self._proc is not None and not self._got_frame:
                        # died without a single frame: wait longer each time (1, 2, 4 … 30 s)
                        self._fails += 1
                        wait = min(BACKOFF_MAX, BACKOFF_FIRST * 2 ** (self._fails - 1))
                        self._next_start = time.monotonic() + wait
                        sys.stderr.write(f"ffmpeg ended without a picture, next try in {wait:g} s\n")
                        self._proc = None
                        continue
                    self._start()

    def _log(self, proc):
        with proc.stderr:   # closed when ffmpeg is gone (no leaked pipes over many restarts)
            for line in proc.stderr:
                line = line.decode(errors="replace").rstrip()
                self.error = line
                sys.stderr.write(f"ffmpeg: {line}\n")

    def _read(self, proc):
        buf = b""
        with proc.stdout:
            fd = proc.stdout.fileno()
            while chunk := os.read(fd, 1 << 16):
                units, buf = split_access_units(buf + chunk)
                for au in units:
                    self._publish(proc, au)

    def _publish(self, proc, au):
        key = 5 in nal_types(au)
        with self._lock:
            if proc is not self._proc:
                return   # left over from an ffmpeg that was stopped (other quality): old size, drop it
            self.frames += 1
            self._got_frame = True
            self._fails = 0
            if key:
                self._gop = []
            if key or self._gop:
                self._gop.append((key, au))
            for v in self._viewers:
                v.offer(au, key)
