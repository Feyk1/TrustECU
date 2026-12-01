#!/usr/bin/env python3
"""Load BL2 + the signed image into QEMU SRAM through the gdbstub.

QEMU's ``-device loader,file=...`` registers the image as a ROM blob and
``rom_reset()`` re-copies it on every ``system_reset``. That makes the image area
read-only across resets, so an OTA swap or ``psa_fwu_accept`` write to the primary
slots is lost (see docs/plans/b05-fwu-ns-blocker.md §9.9). This helper instead
writes the image into RAM through the gdbstub (``M`` packets), which is not a ROM
blob, then resets and continues.

Usage (QEMU must be started with ``-S -gdb unix:<sock>,server=on,wait=off``):

    python3 scripts/qemu_load.py --gdb <sock> --monitor <sock> \
        --bl2 build/spe/build-spe/bin/bl2.bin \
        --image build/ns/tfm_s_ns_signed.bin
"""
import argparse
import os
import socket
import sys
import time

BL2_ADDR = 0x10000000
IMAGE_ADDR = 0x10080000
CHUNK = 0x400


def _connect(path: str, timeout: float = 10.0) -> socket.socket:
    end = time.time() + timeout
    while True:
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(timeout)
            s.connect(path)
            return s
        except OSError:
            if time.time() >= end:
                raise SystemExit("cannot connect to %s" % path)
            time.sleep(0.05)


def _send_pkt(s: socket.socket, data) -> None:
    if isinstance(data, str):
        data = data.encode()
    s.sendall(b"$" + data + b"#" + ("%02x" % (sum(data) & 0xFF)).encode())


def _read_pkt(s: socket.socket, timeout: float = 10.0):
    s.settimeout(timeout)
    buf = b""
    while True:
        c = s.recv(1)
        if not c:
            return None
        if c == b"$":
            break
    while b"#" not in buf:
        c = s.recv(1)
        if not c:
            return None
        buf += c
    data = buf[:-1]
    s.recv(2)  # checksum
    s.sendall(b"+")
    return data


def _load(s: socket.socket, addr: int, path: str) -> None:
    with open(path, "rb") as fh:
        blob = fh.read()
    for off in range(0, len(blob), CHUNK):
        piece = blob[off:off + CHUNK]
        _send_pkt(s, "M%x,%x:%s" % (addr + off, len(piece), piece.hex()))
        if _read_pkt(s) != b"OK":
            raise SystemExit("gdbstub write failed at 0x%x" % (addr + off))
    print("loaded %d bytes @0x%x" % (len(blob), addr))


def _monitor(path: str, command: str) -> None:
    m = _connect(path)
    m.recv(8192)
    m.sendall((command + "\n").encode())
    time.sleep(0.3)
    try:
        m.recv(16384)
    except socket.timeout:
        pass
    m.close()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--gdb", required=True, help="QEMU gdbstub unix socket")
    ap.add_argument("--monitor", required=True, help="QEMU monitor unix socket")
    ap.add_argument("--bl2", required=True, help="BL2 binary")
    ap.add_argument("--image", required=True, help="tfm_s_ns_signed.bin")
    args = ap.parse_args()

    g = _connect(args.gdb)
    _send_pkt(g, "?")  # stop reason
    _read_pkt(g)
    _load(g, BL2_ADDR, args.bl2)
    _load(g, IMAGE_ADDR, args.image)
    g.close()

    # Reset to set the secure vector and run BL2 from the freshly written RAM.
    _monitor(args.monitor, "system_reset")
    time.sleep(0.2)
    _monitor(args.monitor, "cont")
    return 0


if __name__ == "__main__":
    sys.exit(main())
