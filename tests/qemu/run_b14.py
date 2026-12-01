#!/usr/bin/env python3
"""End-to-end B14 test: measured boot (S/NS image hashes) and fail-closed gate.

Boots the signed image with a QEMU unix serial socket and asserts:
  - the token carries SPE/NSPE SW_COMPONENTS whose MEASUREMENT_VALUE matches the
    build-time manifest (artifacts/measurements.json),
  - the bridge opens the gate and a sensitive command succeeds,
  - a fabricated token with a wrong measurement (signed with the custom IAK, so
    `check_iat` accepts the signature) is rejected by the verifier,
  - a wrong expected value and a missing manifest keep the gate closed.

Runs inside the pinned Docker image (needs qemu-system-arm, check_iat,
compile_token and decompile_token).
"""
import argparse
import os
import re
import socket
import subprocess
import sys
import tempfile
import time

import yaml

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
# B13: the device signs with the custom per-device IAK, so the "wrong
# measurement" negative must be re-signed with the custom private key (a token
# signed by the dummy IAK is itself the B13 "rejected" case).
IAK_PRIV = os.path.join(ARTIFACTS, "test-keys", "iak-device-priv.pem")
MANIFEST = os.path.join(ARTIFACTS, "measurements.json")
TOKEN_TYPE = "PSA-IoT-Profile1-token"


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


def measurement_of(claims, sw_type):
    for component in claims.get("SW_COMPONENTS") or []:
        if component.get("SW_COMPONENT_TYPE") == sw_type:
            return iat._as_bytes(component.get("MEASUREMENT_VALUE"))
    return None


def fabricate_wrong_measurement(token, tmpdir, iak_priv):
    """Re-sign the token with the custom IAK after corrupting the NSPE hash."""
    token_path = os.path.join(tmpdir, "real.cbor")
    with open(token_path, "wb") as handle:
        handle.write(token)

    yaml_path = os.path.join(tmpdir, "claims.yaml")
    subprocess.run(["decompile_token", "-t", TOKEN_TYPE, token_path,
                    "-o", yaml_path], check=True,
                   capture_output=True, text=True)
    with open(yaml_path) as handle:
        claims = yaml.safe_load(handle)

    # decompile_token emits a human lifecycle that compile_token cannot parse
    # back; the compiler wants the raw text form with the 0x prefix.
    lifecycle = claims.get("security_lifecycle")
    if isinstance(lifecycle, str) and lifecycle.startswith("sl_"):
        claims["security_lifecycle"] = "sl_secured_0x%04x" % int(
            lifecycle.rsplit("_", 1)[1], 16)

    for component in claims["sw_components"]:
        if component["sw_component_type"] == "NSPE":
            value = bytearray(component["measurement_value"])
            value[0] ^= 0xFF
            component["measurement_value"] = bytes(value)

    bad_yaml = os.path.join(tmpdir, "bad.yaml")
    with open(bad_yaml, "w") as handle:
        yaml.safe_dump(claims, handle)
    bad_token = os.path.join(tmpdir, "bad.cbor")
    subprocess.run(["compile_token", "-t", TOKEN_TYPE, "-k", iak_priv,
                    "-m", "sign", bad_yaml, "-o", bad_token], check=True,
                   capture_output=True, text=True)
    with open(bad_token, "rb") as handle:
        return handle.read(), bad_token


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--timeout", type=int, default=90)
    args = ap.parse_args()

    os.makedirs(ARTIFACTS, exist_ok=True)
    bl2 = find_first(r"bl2\.bin")
    signed = os.path.join(BUILD, "ns", "tfm_s_ns_signed.bin")
    for label, path in (("bl2", bl2), ("gateway image", signed),
                        ("command key", KEY), ("IAK public", IAK),
                        ("IAK private", IAK_PRIV), ("manifest", MANIFEST)):
        if not path or not os.path.exists(path):
            print("ERROR: missing %s: %s" % (label, path), file=sys.stderr)
            return 1

    serial_sock = os.path.join(ARTIFACTS, "serial.sock")
    mon_sock = os.path.join(ARTIFACTS, "qemu-mon-b14.sock")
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
        if session.expected_measurements is None:
            print("ERROR: bridge failed to load the manifest: %s"
                  % session.measurements_error, file=sys.stderr)
            return 1

        # 1. Valid attestation and the bridge gate.
        claims, _resp, _lat = session.attest()
        expect(claims is not None, "attestation did not produce verified claims",
               failures)
        if claims is not None:
            for sw_type, spec in session.expected_measurements.items():
                expect(measurement_of(claims, sw_type) == spec["measurement_value"],
                       "%s measurement does not match the manifest" % sw_type,
                       failures)
        cal_resp, _ = session.calibrate(b"TRUSTECU-CAL-001")
        expect((cal_resp or {}).get("reason") == models.REASON_OK,
               "calibrate with matching measurements did not return VEHICLE_OK",
               failures)

        # 2. Raw token for the negative cases (known nonce).
        nonce = os.urandom(32)
        raw = uds.build_attest(next_id(), nonce)
        response = wire.request(raw)
        expect(response is not None and response.get("status") == models.STATUS_OK,
               "attestation request did not return a token", failures)
        token = bytes.fromhex((response or {}).get("data", ""))
        if not token:
            print("ERROR: empty token", file=sys.stderr)
            return 1
        iat.verify_token(token, nonce, IAK,
                         expected_measurements=session.expected_measurements)

        # 3. Fabricated token with a wrong measurement, signed with the custom IAK.
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_token, bad_path = fabricate_wrong_measurement(token, tmpdir, IAK_PRIV)
            accepted = subprocess.run(
                ["check_iat", "-t", TOKEN_TYPE, "-k", IAK, "-p", bad_path],
                capture_output=True, text=True)
            expect(accepted.returncode == 0,
                   "check_iat rejected the fabricated token (signature invalid)",
                   failures)
            try:
                iat.verify_token(bad_token, nonce, IAK,
                                 expected_measurements=session.expected_measurements)
                failures.append("a token with a wrong measurement was accepted")
            except iat.AttestationError:
                pass

        # 4. A wrong expected value is rejected.
        wrong = {name: dict(spec)
                 for name, spec in session.expected_measurements.items()}
        wrong["NSPE"]["measurement_value"] = b"\x00" * expected.MEASUREMENT_LEN
        try:
            iat.verify_token(token, nonce, IAK, expected_measurements=wrong)
            failures.append("a token was accepted against a wrong expected value")
        except iat.AttestationError:
            pass

        # 5. Missing manifest keeps the gate closed (fail-closed).
        broken = BridgeSession(wire, KEY, os.path.join(ARTIFACTS, "event.log"),
                               measurements_path="/nonexistent/measurements.json")
        broken_claims, _, _ = broken.attest()
        expect(broken_claims is None, "attestation succeeded without a manifest",
               failures)
        expect(not broken.gate.attested, "gate opened without a manifest", failures)
        blocked, _ = broken.calibrate(b"TRUSTECU-CAL-001")
        expect((blocked or {}).get("reason") == models.REASON_ATTESTATION_REQUIRED,
               "a missing manifest did not block the sensitive command", failures)
    finally:
        monitor_command(mon_sock, "quit")
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        if wire is not None:
            wire.close()

    if failures:
        print("B14 INTEGRATION FAILED:")
        for failure in failures:
            print("  - " + failure)
        return 1

    print("B14 INTEGRATION PASSED: measured boot match, fabricated wrong")
    print("  measurement rejected, wrong expected value and missing manifest")
    print("  keep the gate closed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
