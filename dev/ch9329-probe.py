#!/usr/bin/python3
"""Look for a CH9329: send GET_INFO (0x01) at every baud rate, 3 tries each, and show what comes back.
Stop slimkvm first (it holds the port): sudo systemctl stop slimkvm; sudo python3 dev/ch9329-probe.py [device]"""
import os
import select
import sys
import termios
import time
fd = os.open(sys.argv[1] if len(sys.argv) > 1 else '/dev/ttyUSB0', os.O_RDWR | os.O_NOCTTY)
cmd = bytes([0x57, 0xAB, 0x00, 0x01, 0x00])
cmd += bytes([sum(cmd) & 0xFF])
found = False
for baud in (9600, 115200, 57600, 38400, 19200, 4800, 2400, 1200):
    a = termios.tcgetattr(fd)
    sp = getattr(termios, f'B{baud}')
    a[0] = 0
    a[1] = 0
    a[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
    a[3] = 0
    a[4] = a[5] = sp
    termios.tcsetattr(fd, termios.TCSANOW, a)
    time.sleep(0.2)
    termios.tcflush(fd, termios.TCIOFLUSH)
    for attempt in range(3):
        os.write(fd, cmd)
        termios.tcdrain(fd)
        r = b''
        end = time.time() + 0.8
        while time.time() < end:
            if select.select([fd], [], [], 0.05)[0]:
                r += os.read(fd, 64)
        print(baud, attempt + 1, r.hex(' ') or '-')
        i = r.find(b'\x57\xab\x00\x81')
        if i >= 0 and len(r) >= i + 8:
            r = r[i:]
            print(f'==> CH9329 at {baud} baud: version 0x{r[5]:02x}, target USB {"connected" if r[6] else "NOT connected"}')
            found = True
            break
    if found:
        break
if not found:
    print('==> no answer: is the CH9329 powered by the target? another mode?')
