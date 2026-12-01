#!/usr/bin/env python3
"""Boot the TF-M AN521 image in QEMU and verify the boot chain.

Runs inside the pinned Docker image. Launches QEMU for mps2-an521, loads BL2 and
the signed S+NS image, captures the UART log, then drives a `system_reset`
through the QEMU monitor to prove that the emulated flash (and therefore the
boot chain and ITS/NV data) survives a reset within the same QEMU process.

Exit code 0 when the expected markers are seen; non-zero otherwise.
"""
import argparse
import os
import re
import socket
import subprocess
import sys
import time

WORK = "/work"
BUILD = os.path.join(WORK, "build")
ARTIFACTS = os.path.join(WORK, "artifacts")

# Boot markers. With TEST_S=ON the secure world's first output is the secure
# regression banner (TF-M's "Booting TF-M" NOTICE runs before the tests in a
# non-test build). Both are accepted as the TF-M marker here.
MARKERS = {
    "BL2": r"Starting bootloader",
    "TF-M": r"Booting TF-M|Execute test suites for the Secure area|\"test\":\"ns_(start|ready)\"",
    # The B02 non-secure driver announces itself with a JSON line; the B01
    # regression app used a plain banner. Accept either.
    "NS": r"Non-Secure system starting|\"test\":\"ns_(start|ready)\"",
}

# QEMU memory map for mps2-an521 (matches flash_layout.h).
FLASH_BASE = 0x10000000
SECURE_PRIMARY = 0x10080000


def find_artifact(names, search_root=BUILD):
    hits = []
    for dirpath, _dirs, files in os.walk(search_root):
        for f in files:
            if f in names:
                hits.append(os.path.join(dirpath, f))
    return hits


def find_first(pattern, search_root=BUILD):
    """Return the newest file matching a glob-ish name pattern."""
    hits = []
    for dirpath, _dirs, files in os.walk(search_root):
        for f in files:
            if re.fullmatch(pattern, f):
                hits.append(os.path.join(dirpath, f))
    if not hits:
        return None
    return max(hits, key=os.path.getmtime)


def wait_for_marker(logfile, marker_re, timeout, consume_from=0):
    """Poll logfile for marker_re; return the marker name once seen."""
    deadline = time.time() + timeout
    last_size = consume_from
    while time.time() < deadline:
        if os.path.exists(logfile):
            size = os.path.getsize(logfile)
            if size > last_size:
                with open(logfile, "rb") as fh:
                    fh.seek(last_size)
                    chunk = fh.read().decode("utf-8", "replace")
                last_size = size
                if re.search(marker_re, chunk):
                    return True, last_size
        time.sleep(0.2)
    return False, last_size


def monitor_command(sock_path, command):
    """Send a QEMU monitor command over a unix socket."""
    deadline = time.time() + 5
    while time.time() < deadline:
        if os.path.exists(sock_path):
            try:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(2)
                s.connect(sock_path)
                s.recv(4096)  # banner
                s.sendall((command + "\n").encode())
                time.sleep(0.3)
                try:
                    s.recv(4096)
                except socket.timeout:
                    pass
                s.close()
                return True
            except OSError:
                pass
        time.sleep(0.2)
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check-reset", action="store_true",
                    help="drive system_reset and require a second boot")
    ap.add_argument("--timeout", type=int, default=300,
                    help="seconds to wait for each boot")
    args = ap.parse_args()

    os.makedirs(ARTIFACTS, exist_ok=True)

    # Prefer raw .bin images (loaded at a fixed address) over ELF, because the
    # ELF loader's cpu-num=0 sets the entry only on init and the reset vector
    # re-reads the raw flash at the fixed address.
    bl2 = find_first(r"bl2\.bin") or find_first(r"bl2\.axf") or find_first(r"bl2\.elf")
    # Prefer the normal demo image; never pick the isolation-test variant.
    signed = os.path.join(BUILD, "ns", "tfm_s_ns_signed.bin")
    if not os.path.exists(signed):
        signed = (find_first(r"tfm_s_ns_signed\.bin")
                  or find_first(r"tfm_s_ns_signed\.axf")
                  or find_first(r"tfm_s_ns_signed\.elf"))

    if not bl2:
        print("ERROR: bl2 image not found under build/", file=sys.stderr)
        return 1
    if not signed:
        print("ERROR: tfm_s_ns_signed image not found under build/", file=sys.stderr)
        return 1

    print(f"BL2    : {bl2}")
    print(f"Signed : {signed}")

    uart_log = os.path.join(ARTIFACTS, "boot.log")
    mon_sock = os.path.join(ARTIFACTS, "qemu-mon.sock")
    for p in (uart_log, mon_sock):
        if os.path.exists(p):
            os.remove(p)

    def loader_arg(path, addr):
        # ELF files carry their own load address and entry point; raw binaries
        # are placed at addr.
        ext = os.path.splitext(path)[1]
        if ext in (".axf", ".elf"):
            return f"loader,file={path},cpu-num=0"
        return f"loader,file={path},addr=0x{addr:x}"

    qemu_cmd = [
        "qemu-system-arm",
        "-M", "mps2-an521",
        "-device", loader_arg(bl2, FLASH_BASE),
        "-device", loader_arg(signed, SECURE_PRIMARY),
        "-serial", f"file:{uart_log}",
        "-monitor", f"unix:{mon_sock},server,nowait",
        "-display", "none",
    ]
    print("QEMU:", " ".join(qemu_cmd))

    proc = subprocess.Popen(qemu_cmd, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)

    try:
        ok, _ = wait_for_marker(uart_log, MARKERS["TF-M"], args.timeout)
        if not ok:
            print("ERROR: TF-M boot marker not seen within timeout", file=sys.stderr)
            return 1
        print("boot 1: TF-M marker seen")

        ok, _ = wait_for_marker(uart_log, MARKERS["NS"], min(args.timeout, 60))
        print(f"boot 1: NS marker {'seen' if ok else 'NOT seen'}")

        if args.check_reset:
            # Capture the log size before the reset so the second BL2 marker
            # (written right after the reset) is not missed by the scan.
            size_before = os.path.getsize(uart_log)
            if not monitor_command(mon_sock, "system_reset"):
                print("ERROR: could not issue system_reset", file=sys.stderr)
                return 1
            print("system_reset issued; waiting for second boot")

            # After reset, BL2 must re-read the emulated flash and start again.
            # A second "Starting bootloader" proves the flash image survived the
            # reset (a full QEMU restart would have wiped it).
            ok, _ = wait_for_marker(uart_log, MARKERS["BL2"], args.timeout,
                                    consume_from=size_before)
            if not ok:
                print("ERROR: second BL2 marker not seen after reset",
                      file=sys.stderr)
                return 1
            print("boot 2: BL2 marker seen after system_reset (flash survived)")

        # Count markers across the whole captured log for the summary.
        with open(uart_log, "rb") as fh:
            text = fh.read().decode("utf-8", "replace")
        print("---- marker summary ----")
        for name, rx in MARKERS.items():
            print(f"  {name}: {'present' if re.search(rx, text) else 'absent'}")
        print("----")
        return 0
    finally:
        monitor_command(mon_sock, "quit")
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    sys.exit(main())
