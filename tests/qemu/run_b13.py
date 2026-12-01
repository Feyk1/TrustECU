#!/usr/bin/env python3
"""End-to-end B13 test: custom per-device IAK and public-key registration.

Boots the signed image with a QEMU unix serial socket and asserts:
  - the device signs the token with the custom per-device IAK (not the TF-M
    dummy), and the verifier accepts it against the registered public key,
  - a token re-signed with the dummy IAK is rejected by the verifier,
  - a token verified against a wrong/unregistered public key (the old dummy key
    and a fresh "rotated" key) is rejected,
  - the custom key really differs from the dummy key (identity changed),
  - the fail-closed gate still opens and a sensitive command succeeds.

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
IAK_DUMMY_PUB = os.path.join(ARTIFACTS, "test-keys", "iak-dummy-pub.pem")
# The TF-M dummy IAK private key, used only to fabricate the "rejected" token.
IAK_DUMMY_PRIV = os.path.join(BUILD, "deps", "tf-m", "platform", "ext", "common",
                              "template", "tfm_initial_attestation_key.pem")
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


def fabricate_signed(token, priv, tmpdir):
    """Re-sign an already-valid token with a different private key.

    Decompiles the real token to claims YAML and re-compiles it with the given
    private key, leaving the claims (instance ID, boot seed, measurements)
    untouched. The result is a structurally valid token whose signature was
    produced by ``priv`` instead of the device IAK.
    """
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

    resigned_yaml = os.path.join(tmpdir, "resigned.yaml")
    with open(resigned_yaml, "w") as handle:
        yaml.safe_dump(claims, handle)
    resigned_token = os.path.join(tmpdir, "resigned.cbor")
    subprocess.run(["compile_token", "-t", TOKEN_TYPE, "-k", priv,
                    "-m", "sign", resigned_yaml, "-o", resigned_token],
                   check=True, capture_output=True, text=True)
    with open(resigned_token, "rb") as handle:
        return handle.read()


def write_pub_pem(path, public_key_pem):
    with open(path, "wb") as handle:
        handle.write(public_key_pem)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--timeout", type=int, default=90)
    args = ap.parse_args()

    os.makedirs(ARTIFACTS, exist_ok=True)
    bl2 = find_first(r"bl2\.bin")
    signed = os.path.join(BUILD, "ns", "tfm_s_ns_signed.bin")
    for label, path in (("bl2", bl2), ("gateway image", signed),
                        ("command key", KEY), ("custom IAK public", IAK),
                        ("dummy IAK public", IAK_DUMMY_PUB),
                        ("dummy IAK private", IAK_DUMMY_PRIV)):
        if not path or not os.path.exists(path):
            print("ERROR: missing %s: %s" % (label, path), file=sys.stderr)
            return 1

    serial_sock = os.path.join(ARTIFACTS, "serial.sock")
    mon_sock = os.path.join(ARTIFACTS, "qemu-mon-b13.sock")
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

        # Sanity: the custom key really differs from the dummy key, and the
        # instance ID follows it (the identity changed, B13 acceptance).
        with open(IAK, "rb") as handle:
            custom_pub = handle.read()
        with open(IAK_DUMMY_PUB, "rb") as handle:
            dummy_pub = handle.read()
        expect(custom_pub != dummy_pub,
               "custom IAK public key equals the dummy key", failures)
        expect(expected.derive_instance_id(custom_pub) !=
               expected.derive_instance_id(dummy_pub),
               "custom IAK instance ID equals the dummy instance ID", failures)

        session = BridgeSession(wire, KEY, os.path.join(ARTIFACTS, "event.log"))
        if session.expected_measurements is None:
            print("ERROR: bridge failed to load the manifest: %s"
                  % session.measurements_error, file=sys.stderr)
            return 1

        # 1. Valid attestation with the custom IAK and the registered public key.
        claims, _resp, _lat = session.attest()
        expect(claims is not None,
               "attestation with the custom IAK did not produce claims", failures)
        if claims is not None:
            expect(iat._as_bytes(claims.get("INSTANCE_ID")) ==
                   expected.derive_instance_id(custom_pub),
                   "INSTANCE_ID does not match the registered custom IAK key",
                   failures)
            expect(iat._as_bytes(claims.get("BOOT_SEED")) ==
                   expected.EXPECTED_BOOT_SEED,
                   "BOOT_SEED changed (unexpected: B13 only replaces the IAK)",
                   failures)

        cal_resp, _ = session.calibrate(b"TRUSTECU-CAL-001")
        expect((cal_resp or {}).get("reason") == models.REASON_OK,
               "calibrate with a custom IAK attestation did not return VEHICLE_OK",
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
        iat.verify_token(token, nonce, IAK)  # must not raise

        # 3. A token signed by the dummy IAK is rejected (B13 acceptance).
        with tempfile.TemporaryDirectory() as tmpdir:
            dummy_signed = fabricate_signed(token, IAK_DUMMY_PRIV, tmpdir)
            accepted = subprocess.run(
                ["check_iat", "-t", TOKEN_TYPE, "-k", IAK,
                 "-p", os.path.join(tmpdir, "resigned.cbor")],
                capture_output=True, text=True)
            expect(accepted.returncode != 0,
                   "check_iat accepted a token signed by the dummy IAK",
                   failures)
            try:
                iat.verify_token(dummy_signed, nonce, IAK)
                failures.append("a dummy IAK-signed token was accepted")
            except iat.AttestationError:
                pass

        # 4. A wrong/unregistered public key is rejected (wrong key).
        for label, wrong_key in (("old dummy key", IAK_DUMMY_PUB),):
            try:
                iat.verify_token(token, nonce, wrong_key)
                failures.append("the token was accepted against the %s" % label)
            except iat.AttestationError:
                pass

        # 5. Simulated rotation: a fresh unrelated public key (the "rotated"
        #    registration) must not verify the device token. Real rotation and
        #    revocation (OTP/HSM) are out of scope and documented.
        with tempfile.TemporaryDirectory() as tmpdir:
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.hazmat.primitives import serialization
            rotated = ec.generate_private_key(ec.SECP256R1())
            rotated_pem = rotated.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo)
            rotated_path = os.path.join(tmpdir, "rotated-pub.pem")
            write_pub_pem(rotated_path, rotated_pem)
            try:
                iat.verify_token(token, nonce, rotated_path)
                failures.append("the token was accepted against a rotated key")
            except iat.AttestationError:
                pass
    finally:
        monitor_command(mon_sock, "quit")
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        if wire is not None:
            wire.close()

    if failures:
        print("B13 INTEGRATION FAILED:")
        for failure in failures:
            print("  - " + failure)
        return 1

    print("B13 INTEGRATION PASSED: custom IAK token OK, dummy-signed token")
    print("  rejected, wrong and rotated public keys rejected.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
