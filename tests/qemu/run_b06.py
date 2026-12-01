#!/usr/bin/env python3
"""End-to-end B06 test: initial attestation, nonce, boot seed and the gate.

Boots the signed image with a QEMU unix serial socket, drives the device with
the host verifier and asserts:
  - a token is produced and `check_iat` accepts it (signature + format),
  - the claims match the TF-M dummy provisioning values,
  - the instance ID matches the IAK public key,
  - a wrong nonce and a wrong expected boot seed are rejected,
  - the fail-closed gate blocks sensitive commands until attestation passes,
  - a signed reset closes the gate and the device requires re-attestation.

Runs inside the pinned Docker image (needs qemu-system-arm and check_iat).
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
from host.common import models, transport, uds  # noqa: E402
from host.verifier import expected  # noqa: E402
from host.verifier import iat  # noqa: E402

KEY = os.path.join(ARTIFACTS, "test-keys", "vehicle-cmd-priv.pem")
IAK = os.path.join(ARTIFACTS, "test-keys", "iak-device-pub.pem")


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
    ap.add_argument("--timeout", type=int, default=90)
    args = ap.parse_args()

    os.makedirs(ARTIFACTS, exist_ok=True)
    bl2 = find_first(r"bl2\.bin")
    signed = os.path.join(BUILD, "ns", "tfm_s_ns_signed.bin")
    if not bl2 or not os.path.exists(signed):
        print("ERROR: missing bl2 or gateway image under build/", file=sys.stderr)
        return 1
    if not os.path.exists(KEY):
        print("ERROR: missing command key %s" % KEY, file=sys.stderr)
        return 1
    if not os.path.exists(IAK):
        print("ERROR: missing IAK public key %s" % IAK, file=sys.stderr)
        return 1

    serial_sock = os.path.join(ARTIFACTS, "serial.sock")
    mon_sock = os.path.join(ARTIFACTS, "qemu-mon-b06.sock")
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

        session = BridgeSession(wire, KEY, os.path.join(ARTIFACTS, "event.log"))

        # 1. Counters start at zero (fresh boot).
        counters = session.sync()
        expect(counters is not None and counters["last_counter"] == 0,
               "fresh boot: last_counter != 0", failures)

        # 2. Valid attestation and claim policy.
        claims, resp, lat = session.attest()
        expect(claims is not None, "attestation did not produce verified claims",
               failures)
        if claims is not None:
            expect(iat._as_bytes(claims.get("BOOT_SEED")) ==
                   expected.EXPECTED_BOOT_SEED, "boot seed mismatch", failures)
            expect(iat._as_bytes(claims.get("IMPLEMENTATION_ID")) ==
                   expected.EXPECTED_IMPLEMENTATION_ID,
                   "implementation ID mismatch", failures)
            with open(IAK, "rb") as handle:
                expected_instance = expected.derive_instance_id(handle.read())
            expect(iat._as_bytes(claims.get("INSTANCE_ID")) == expected_instance,
                   "instance ID does not match the IAK public key", failures)
            expect(claims.get("CLIENT_ID") is not None and
                   claims.get("CLIENT_ID") < 0, "client ID is not non-secure",
                   failures)
            components = claims.get("SW_COMPONENTS")
            expect(isinstance(components, list) and len(components) >= 2,
                   "expected SPE/NSPE SW_COMPONENTS from MCUboot", failures)
            expect(str(claims.get("SECURITY_LIFECYCLE")).startswith("sl_secured"),
                   "lifecycle is not secured", failures)

        # 3. Malformed attestation requests are rejected on the device.
        for bad in ({"v": 1, "id": "b1", "type": "attest", "nonce": "00"},
                    {"v": 1, "id": "b2", "type": "attest"}):
            wire.send_line(bad)
            result = None
            deadline = time.time() + 5
            while time.time() < deadline:
                line = wire.read_line(1.0)
                if line is None:
                    continue
                parsed = __import__("json").loads(line)
                if parsed.get("type") == "result" and parsed.get("id") == bad.get("id"):
                    result = parsed
                    break
            expect(result is not None and result.get("status") == "DENY",
                   "malformed attestation request not denied", failures)

        # 4. Direct token verification: wrong nonce and wrong boot seed.
        nonce = os.urandom(32)
        raw = uds.build_attest(next_id(), nonce)
        response = wire.request(raw)
        expect(response is not None and response.get("status") == "OK",
               "attestation request did not return a token", failures)
        token = bytes.fromhex((response or {}).get("data", ""))
        expect(len(token) > 0 and len(token) <= expected.MAX_TOKEN_LEN,
               "token size out of range", failures)
        if token:
            iat.verify_token(token, nonce, IAK)  # must not raise
            try:
                iat.verify_token(token, os.urandom(32), IAK)
                failures.append("a token with a wrong nonce was accepted")
            except iat.AttestationError:
                pass
            try:
                iat.verify_token(token, nonce, IAK,
                                 expected_boot_seed=b"\x00" * 32)
                failures.append("a token with a wrong boot seed was accepted")
            except iat.AttestationError:
                pass

        # 5. Gate blocks a sensitive command when attestation fails.
        session.gate.invalidate()
        session.authenticated = False
        session.expected_boot_seed = b"\x00" * 32
        before = session.state()[0]
        cal_resp, _ = session.calibrate(b"TRUSTECU-CAL-001")
        expect((cal_resp or {}).get("reason") == models.REASON_ATTESTATION_REQUIRED,
               "gate did not block the command on a failed attestation", failures)
        after = session.state()[0]
        expect(before is not None and after is not None and
               after["last_counter"] == before["last_counter"],
               "a blocked command advanced the device counter", failures)

        # 6. Recovery: correct expected values reopen the gate.
        session.expected_boot_seed = None
        session.gate.invalidate()
        session.authenticated = False
        claims2, _, _ = session.attest()
        expect(claims2 is not None, "recovery attestation failed", failures)
        cal_resp2, _ = session.calibrate(b"TRUSTECU-CAL-001")
        expect((cal_resp2 or {}).get("reason") == models.REASON_OK,
               "calibrate after recovery did not return VEHICLE_OK", failures)

        # 7. A signed reset closes the gate and forces re-attestation.
        session.authenticated = False
        reset_resp, _ = session.reset()
        expect((reset_resp or {}).get("reason") == models.REASON_OK,
               "signed reset did not return VEHICLE_OK", failures)
        expect(not session.gate.attested, "reset did not close the gate", failures)
        if wire.wait_for('"test":"ns_ready"', args.timeout) is None:
            failures.append("device did not reboot after signed reset")
        session.authenticated = False
        session.sync()
        cal_resp3, _ = session.calibrate(b"TRUSTECU-CAL-001")
        expect((cal_resp3 or {}).get("reason") == models.REASON_OK,
               "re-attestation after reset did not allow a command", failures)
    finally:
        monitor_command(mon_sock, "quit")
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        if wire is not None:
            wire.close()

    if failures:
        print("B06 INTEGRATION FAILED:")
        for failure in failures:
            print("  - " + failure)
        return 1

    print("B06 INTEGRATION PASSED: token, nonce, boot seed, instance ID,")
    print("  gate fail-closed, recovery and reset re-attestation.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
