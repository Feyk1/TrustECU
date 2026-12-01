#!/usr/bin/env python3
"""B07 A04: a non-secure read of a secure address must fault (no leak).

Boots the secure-read NS variant (build/ns-secureread) under QEMU with
``-d int`` and asserts that the gateway prints ``secure_read_requested`` but
never ``secure_read_leaked``, and that the interrupt log contains a fault.
"""
import argparse
import os
import re
import subprocess
import sys
import time

WORK = "/work"
BUILD = os.path.join(WORK, "build")
ARTIFACTS = os.path.join(WORK, "artifacts")

IMAGE = os.path.join(BUILD, "ns-secureread", "tfm_s_ns_signed.bin")


def find_first(pattern, search_root=BUILD):
    hits = []
    for dirpath, _dirs, files in os.walk(search_root):
        for name in files:
            if re.fullmatch(pattern, name):
                hits.append(os.path.join(dirpath, name))
    if not hits:
        return None
    return max(hits, key=os.path.getmtime)


def wait_for_text(path, needle, timeout):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.exists(path):
            try:
                with open(path, "rb") as fh:
                    if needle in fh.read().decode("utf-8", "replace"):
                        return True
            except OSError:
                pass
        time.sleep(0.1)
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--timeout", type=int, default=30)
    args = ap.parse_args()

    if not os.path.exists(IMAGE):
        print("SKIP: secure-read image not built (run make build)")
        return 0
    bl2 = find_first(r"bl2\.bin")
    if not bl2:
        print("ERROR: bl2 image not found", file=sys.stderr)
        return 1

    os.makedirs(ARTIFACTS, exist_ok=True)
    serial_log = os.path.join(ARTIFACTS, "secure_read.log")
    int_log = os.path.join(ARTIFACTS, "secure_read_int.log")
    for path in (serial_log, int_log):
        if os.path.exists(path):
            os.remove(path)

    proc = subprocess.Popen(
        ["qemu-system-arm", "-M", "mps2-an521",
         "-device", "loader,file=%s,addr=0x10000000" % bl2,
         "-device", "loader,file=%s,addr=0x10080000" % IMAGE,
         "-serial", "file:%s" % serial_log,
         "-display", "none",
         "-d", "int",
         "-D", int_log],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_for_text(serial_log, "secure_read_requested", args.timeout):
            print("ERROR: secure-read test did not start", file=sys.stderr)
            return 1
        time.sleep(1.0)
    finally:
        proc.kill()
        proc.wait(timeout=5)

    with open(serial_log, "rb") as fh:
        serial = fh.read().decode("utf-8", "replace")
    interrupts = ""
    if os.path.exists(int_log):
        with open(int_log, "rb") as fh:
            interrupts = fh.read().decode("utf-8", "replace")

    failures = []
    if "secure_read_leaked" in serial:
        failures.append("NS read the secure address: boundary is broken")
    fault_seen = ("SecureFault" in interrupts or "Data Abort" in interrupts
                  or "HardFault" in interrupts)
    if not fault_seen:
        failures.append("no fault was raised for the secure read")
    exception = None
    for name in ("SecureFault", "Data Abort", "HardFault"):
        if name in interrupts:
            exception = name
            break

    if failures:
        print("SECURE READ TEST FAILED:")
        for failure in failures:
            print("  - " + failure)
        return 1
    print("SECURE READ PASSED: no value leaked; fault=%s" % exception)
    return 0


if __name__ == "__main__":
    sys.exit(main())
