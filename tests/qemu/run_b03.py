#!/usr/bin/env python3
"""End-to-end B03 test: UART JSON gateway, UDS subset and CLI contract.

Boots the signed image with a QEMU unix serial socket, drives the device with
the host contract layer and asserts the CLI-level decisions:
  - 0x22 reads (VIN, version, counters),
  - 0x31 without a session is denied,
  - 0x29 authenticates and returns a CMAC in under one second,
  - 0x31 calibration works once authenticated,
  - replay and forged signatures are denied,
  - malformed JSON does not crash the gateway,
  - the counter persists across system_reset and the host resyncs,
  - signed 0x11 resets the ECU.

Runs inside the pinned Docker image (needs qemu-system-arm).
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

if WORK not in sys.path:
    sys.path.insert(0, WORK)

from host.bridge.api import BridgeSession, next_id  # noqa: E402
from host.common import envelope, models, transport, uds  # noqa: E402


def find_first(pattern, search_root=BUILD):
    hits = []
    for dirpath, _dirs, files in os.walk(search_root):
        for name in files:
            if re.fullmatch(pattern, name):
                hits.append(os.path.join(dirpath, name))
    if not hits:
        return None
    return max(hits, key=os.path.getmtime)


def monitor_command(sock_path, command, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.exists(sock_path):
            try:
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.settimeout(2)
                sock.connect(sock_path)
                sock.recv(4096)
                sock.sendall((command + "\n").encode())
                time.sleep(0.3)
                try:
                    sock.recv(4096)
                except socket.timeout:
                    pass
                sock.close()
                return True
            except OSError:
                pass
        time.sleep(0.2)
    return False


def expect(condition, message, failures):
    if not condition:
        failures.append(message)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--timeout", type=int, default=60)
    args = ap.parse_args()

    os.makedirs(ARTIFACTS, exist_ok=True)
    bl2 = find_first(r"bl2\.bin")
    signed = os.path.join(BUILD, "ns", "tfm_s_ns_signed.bin")
    key = os.path.join(ARTIFACTS, "test-keys", "vehicle-cmd-priv.pem")
    if not bl2 or not os.path.exists(signed):
        print("ERROR: missing bl2 or gateway image under build/", file=sys.stderr)
        return 1
    if not os.path.exists(key):
        print("ERROR: missing command key %s" % key, file=sys.stderr)
        return 1

    serial_sock = os.path.join(ARTIFACTS, "serial.sock")
    mon_sock = os.path.join(ARTIFACTS, "qemu-mon-b03.sock")
    for path in (serial_sock, mon_sock):
        if os.path.exists(path):
            os.remove(path)

    qemu_cmd = [
        "qemu-system-arm", "-M", "mps2-an521",
        "-device", "loader,file=%s,addr=0x10000000" % bl2,
        "-device", "loader,file=%s,addr=0x10080000" % signed,
        "-serial", "unix:%s,server=on,wait=on" % serial_sock,
        "-monitor", "unix:%s,server,nowait" % mon_sock,
        "-display", "none",
    ]

    proc = subprocess.Popen(qemu_cmd, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    wire = None
    failures = []
    try:
        wire = transport.SerialTransport(serial_sock, timeout=10.0)
        wire.connect()
        if wire.wait_for('"test":"ns_ready"', args.timeout) is None:
            print("ERROR: gateway did not become ready", file=sys.stderr)
            return 1
        print("gateway ready")

        session = BridgeSession(wire, key, os.path.join(ARTIFACTS, "event.log"))

        # 1. Counters start at zero.
        counters = session.sync()
        expect(counters is not None and counters["last_counter"] == 0,
               "fresh boot: last_counter != 0", failures)

        # 2. Public reads.
        vin_resp, _ = session.read(models.DID_VIN)
        vin = bytes.fromhex((vin_resp or {}).get("data", "")).decode("ascii", "replace")
        expect(vin == models.DEFAULT_VIN, "VIN read mismatch: %r" % vin, failures)

        sw_resp, _ = session.read(models.DID_SW_VERSION)
        sw = bytes.fromhex((sw_resp or {}).get("data", "")).decode("ascii", "replace")
        expect(sw == models.DEFAULT_SW_VERSION, "SW version mismatch: %r" % sw, failures)

        # 3. A routine without an authenticated session is denied before any
        #    signature verification, so the counter does not advance.
        counter = (counters or {}).get("last_counter", 0) + 1
        signature = envelope.sign_command(session.key, models.CMD_CALIBRATE,
                                          counter, b"TRUSTECU-CAL-001")
        raw = uds.build_signed(next_id(), models.SID_ROUTINE, 0x01, counter,
                               signature, b"TRUSTECU-CAL-001")
        response = wire.request(raw)
        expect((response or {}).get("reason") == models.REASON_NOT_PERMITTED,
               "routine without session was not denied", failures)

        # 4. Auth (0x29) is the signed command; expect a CMAC in under 1 s.
        auth_resp, auth_ms = session.auth(b"TRUSTECU-CAL-001")
        expect((auth_resp or {}).get("reason") == models.REASON_OK,
               "auth did not return VEHICLE_OK", failures)
        expect(auth_ms < 1000, "auth latency >= 1 s (%d ms)" % auth_ms, failures)
        auth_mac = (auth_resp or {}).get("data", "")
        expect(bool(auth_mac), "auth returned an empty CMAC", failures)

        # 5. Calibration routine works once authenticated and is deterministic.
        cal_resp, cal_ms = session.calibrate(b"TRUSTECU-CAL-001")
        expect((cal_resp or {}).get("reason") == models.REASON_OK,
               "calibration did not return VEHICLE_OK", failures)
        expect((cal_resp or {}).get("data", "") == auth_mac,
               "CMAC is not deterministic for the same payload", failures)

        # 6. Replay the exact last signed command.
        replay_resp, _ = session.replay()
        expect((replay_resp or {}).get("reason") == models.REASON_REPLAY,
               "replay did not return REPLAY", failures)

        # 7. Forged signature.
        forge_resp, _ = session.forge(b"TRUSTECU-CAL-001")
        expect((forge_resp or {}).get("reason") == models.REASON_BAD_SIGNATURE,
               "forgery did not return BAD_SIGNATURE", failures)

        # 8. Malformed JSON must not crash the gateway.
        wire.send_raw('{"v":1,"id":"bad","type":"uds"')
        malformed = None
        deadline = time.time() + 5
        while time.time() < deadline:
            line = wire.read_line(1.0)
            if line is None:
                continue
            try:
                parsed = __import__("json").loads(line)
            except ValueError:
                continue
            if parsed.get("type") == "result":
                malformed = parsed
                break
        expect(malformed is not None and malformed.get("status") == "ERROR",
               "malformed JSON did not produce an ERROR result", failures)

        # 9. Counter persistence across system_reset and host resync.
        before = session.state()[0]
        if not monitor_command(mon_sock, "system_reset"):
            failures.append("could not issue system_reset")
        if wire.wait_for('"test":"ns_ready"', args.timeout) is None:
            failures.append("device did not reboot after system_reset")
        session.authenticated = False
        after = session.sync()
        expect(before is not None and after is not None and
               after["last_counter"] == before["last_counter"],
               "last_counter did not persist across reset", failures)
        resync_resp, _ = session.auth(b"TRUSTECU-CAL-001")
        expect((resync_resp or {}).get("reason") == models.REASON_OK,
               "host resync after reset did not return VEHICLE_OK", failures)

        # 10. Signed 0x11 resets the ECU and clears the non-secure session.
        reset_resp, _ = session.reset()
        expect((reset_resp or {}).get("reason") == models.REASON_OK,
               "signed reset did not return VEHICLE_OK", failures)
        if wire.wait_for('"test":"ns_ready"', args.timeout) is None:
            failures.append("device did not reboot after signed reset")
        session.authenticated = False
        counter = (session.sync() or {}).get("last_counter", 0) + 1
        signature = envelope.sign_command(session.key, models.CMD_CALIBRATE,
                                          counter, b"TRUSTECU-CAL-001")
        raw = uds.build_signed(next_id(), models.SID_ROUTINE, 0x01, counter,
                               signature, b"TRUSTECU-CAL-001")
        response = wire.request(raw)
        expect((response or {}).get("reason") == models.REASON_NOT_PERMITTED,
               "session did not reset after 0x11", failures)
    finally:
        monitor_command(mon_sock, "quit")
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        if wire is not None:
            wire.close()

    if failures:
        print("B03 INTEGRATION FAILED:")
        for failure in failures:
            print("  - " + failure)
        return 1

    print("B03 INTEGRATION PASSED: reads, session gate, auth/calibration,")
    print("  replay, forgery, malformed input, persistence/resync and 0x11.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
