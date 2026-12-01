#!/usr/bin/env python3
"""Negative isolation test: ARoT -> PRoT read must fault (B02).

Boots the isolation-test image (build/ns-isolation). The non-secure driver asks
vehicle_policy (ARoT) to read the start of the PRoT data region. At TF-M
isolation level 2 the MPU must stop the access with a Data Abort; the image
must never report a leaked value.

Evidence:
  - the serial log contains "isolation_requested";
  - the serial log never contains "isolation_leaked";
  - the QEMU `-d int` log contains a Data Abort (exception 4).

Runs inside the pinned Docker image (needs qemu-system-arm).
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

ISOLATION_IMAGE = os.path.join(BUILD, "ns-isolation", "tfm_s_ns_signed.bin")


def find_first(pattern, search_root=BUILD):
    hits = []
    for dirpath, _dirs, files in os.walk(search_root):
        for f in files:
            if re.fullmatch(pattern, f):
                hits.append(os.path.join(dirpath, f))
    if not hits:
        return None
    return max(hits, key=os.path.getmtime)


def wait_for_text(path, needle, timeout):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.exists(path):
            with open(path, "rb") as fh:
                if needle in fh.read().decode("utf-8", "replace"):
                    return True
        time.sleep(0.1)
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--timeout", type=int, default=30)
    args = ap.parse_args()

    if not os.path.exists(ISOLATION_IMAGE):
        print("ERROR: %s not built (build.sh builds it)" % ISOLATION_IMAGE,
              file=sys.stderr)
        return 1
    bl2 = find_first(r"bl2\.bin")
    if not bl2:
        print("ERROR: bl2 image not found", file=sys.stderr)
        return 1

    os.makedirs(ARTIFACTS, exist_ok=True)
    serial_log = os.path.join(ARTIFACTS, "isolation.log")
    int_log = os.path.join(ARTIFACTS, "isolation_int.log")
    for path in (serial_log, int_log):
        if os.path.exists(path):
            os.remove(path)

    qemu_cmd = [
        "qemu-system-arm", "-M", "mps2-an521",
        "-device", "loader,file=%s,addr=0x10000000" % bl2,
        "-device", "loader,file=%s,addr=0x10080000" % ISOLATION_IMAGE,
        "-serial", "file:%s" % serial_log,
        "-display", "none",
        "-d", "int",
        "-D", int_log,
    ]

    proc = subprocess.Popen(qemu_cmd, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    try:
        if not wait_for_text(serial_log, '"isolation_requested"', args.timeout):
            print("ERROR: isolation test did not start", file=sys.stderr)
            return 1
        # Give the fault handler a moment, then stop QEMU.
        time.sleep(1.0)
    finally:
        proc.kill()
        proc.wait(timeout=5)

    with open(serial_log, "rb") as fh:
        serial = fh.read().decode("utf-8", "replace")
    with open(int_log, "rb") as fh:
        interrupts = fh.read().decode("utf-8", "replace")

    failures = []
    if '"isolation_leaked"' in serial:
        failures.append("ARoT read the PRoT value: isolation is broken")
    if "Data Abort" not in interrupts:
        failures.append("no Data Abort was raised for the PRoT read")

    if failures:
        print("ISOLATION TEST FAILED:")
        for failure in failures:
            print("  - " + failure)
        return 1

    print("ISOLATION PASSED: ARoT -> PRoT read raised a Data Abort and no "
          "value leaked.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
