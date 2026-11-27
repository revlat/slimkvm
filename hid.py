"""USB HID usage codes, keyboard report state and keymaps for typing text.

Browser key events carry the physical key (KeyboardEvent.code). They map 1:1 to
HID usages, so the target's own layout decides which character appears. Only
typing text ("paste") needs to know the target's layout.
"""

MODIFIERS = {
    "ControlLeft": 0x01, "ShiftLeft": 0x02, "AltLeft": 0x04, "MetaLeft": 0x08,
    "ControlRight": 0x10, "ShiftRight": 0x20, "AltRight": 0x40, "MetaRight": 0x80,
}

USAGES = {f"Key{c}": 0x04 + i for i, c in enumerate("ABCDEFGHIJKLMNOPQRSTUVWXYZ")}
USAGES.update({f"Digit{d}": 0x1E + i for i, d in enumerate("1234567890")})
USAGES.update({f"F{n}": 0x3A + n - 1 for n in range(1, 13)})
USAGES.update({f"F{n}": 0x68 + n - 13 for n in range(13, 25)})
USAGES.update({f"Numpad{d}": 0x59 + i for i, d in enumerate("1234567890")})
USAGES.update({
    "Enter": 0x28, "Escape": 0x29, "Backspace": 0x2A, "Tab": 0x2B, "Space": 0x2C,
    "Minus": 0x2D, "Equal": 0x2E, "BracketLeft": 0x2F, "BracketRight": 0x30,
    "Backslash": 0x31, "Semicolon": 0x33, "Quote": 0x34, "Backquote": 0x35,
    "Comma": 0x36, "Period": 0x37, "Slash": 0x38, "CapsLock": 0x39,
    "PrintScreen": 0x46, "ScrollLock": 0x47, "Pause": 0x48, "Insert": 0x49,
    "Home": 0x4A, "PageUp": 0x4B, "Delete": 0x4C, "End": 0x4D, "PageDown": 0x4E,
    "ArrowRight": 0x4F, "ArrowLeft": 0x50, "ArrowDown": 0x51, "ArrowUp": 0x52,
    "NumLock": 0x53, "NumpadDivide": 0x54, "NumpadMultiply": 0x55,
    "NumpadSubtract": 0x56, "NumpadAdd": 0x57, "NumpadEnter": 0x58,
    "NumpadDecimal": 0x63, "IntlBackslash": 0x64, "ContextMenu": 0x65,
    "NumpadEqual": 0x67, "IntlRo": 0x87, "IntlYen": 0x89,
})


class Keyboard:
    """Pressed keys -> 8-byte boot keyboard report (modifiers, 0, up to 6 keys)."""

    def __init__(self):
        self.mods = 0
        self.keys = []

    def set(self, code, down):
        """Apply one key event. Returns True if the report changed."""
        if code in MODIFIERS:
            old = self.mods
            self.mods = self.mods | MODIFIERS[code] if down else self.mods & ~MODIFIERS[code]
            return self.mods != old
        usage = USAGES.get(code)
        if usage is None:
            return False
        if down and usage not in self.keys and len(self.keys) < 6:
            self.keys.append(usage)
            return True
        if not down and usage in self.keys:
            self.keys.remove(usage)
            return True
        return False

    def clear(self):
        self.mods, self.keys = 0, []

    def report(self):
        return bytes([self.mods, 0] + self.keys + [0] * (6 - len(self.keys)))


# Keymaps for typing text: key code -> characters for (plain, Shift, AltGr).
# "" means nothing on that level.
_LETTERS = {f"Key{c}": (c.lower(), c) for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ"}

_US = dict(_LETTERS)
_US.update({
    "Digit1": "1!", "Digit2": "2@", "Digit3": "3#", "Digit4": "4$", "Digit5": "5%",
    "Digit6": "6^", "Digit7": "7&", "Digit8": "8*", "Digit9": "9(", "Digit0": "0)",
    "Minus": "-_", "Equal": "=+", "BracketLeft": "[{", "BracketRight": "]}",
    "Backslash": "\\|", "Semicolon": ";:", "Quote": "'\"", "Backquote": "`~",
    "Comma": ",<", "Period": ".>", "Slash": "/?",
})

_DE = dict(_LETTERS)
_DE.update({
    "KeyY": "zZ", "KeyZ": "yY", "KeyQ": ("q", "Q", "@"), "KeyE": ("e", "E", "€"),
    "KeyM": ("m", "M", "µ"),
    "Digit1": "1!", "Digit2": ("2", '"', "²"), "Digit3": ("3", "§", "³"),
    "Digit4": "4$", "Digit5": "5%", "Digit6": "6&", "Digit7": ("7", "/", "{"),
    "Digit8": ("8", "(", "["), "Digit9": ("9", ")", "]"), "Digit0": ("0", "=", "}"),
    "Minus": ("ß", "?", "\\"), "Equal": "´`", "BracketLeft": "üÜ",
    "BracketRight": ("+", "*", "~"), "Semicolon": "öÖ", "Quote": "äÄ",
    "Backslash": "#'", "IntlBackslash": ("<", ">", "|"), "Comma": ",;",
    "Period": ".:", "Slash": "-_", "Backquote": "^°",
})

# Dead keys: the character only appears after a following space.
_DEAD = {"de": "^´`", "us": ""}

_SHIFT, _ALTGR = MODIFIERS["ShiftLeft"], MODIFIERS["AltRight"]


def _build(table):
    chars = {" ": (USAGES["Space"], 0), "\n": (USAGES["Enter"], 0), "\t": (USAGES["Tab"], 0)}
    for code, levels in table.items():
        for char, mods in zip(levels, (0, _SHIFT, _ALTGR)):
            if char:
                chars.setdefault(char, (USAGES[code], mods))
    return chars


LAYOUTS = {"de": _build(_DE), "us": _build(_US)}


def type_text(text, layout):
    """Text -> list of keyboard reports (press and release per character).

    Returns (reports, skipped) where skipped counts characters the layout cannot type.
    """
    chars, dead = LAYOUTS[layout], _DEAD[layout]
    space = USAGES["Space"]
    release = bytes(8)
    reports, skipped = [], 0
    for ch in text.replace("\r\n", "\n"):
        if ch not in chars:
            skipped += 1
            continue
        usage, mods = chars[ch]
        reports += [bytes([mods, 0, usage, 0, 0, 0, 0, 0]), release]
        if ch in dead:
            reports += [bytes([0, 0, space, 0, 0, 0, 0, 0]), release]
    return reports, skipped
