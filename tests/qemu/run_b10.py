#!/usr/bin/env python3
"""End-to-end B10 test: UDS 0x29 challenge (0x05) + proof (0x06).

Boots the image with a QEMU unix serial socket and drives the raw contract (the
secure partition is the boundary; the host gate is exercised elsewhere):
  - a fresh challenge allows one execution,
  - the same challenge cannot be reused (consumed),
  - a challenge replaced by a newer one fails,
  - a wrong signature fails,
  - the signature binds the command and the payload,
  - the one-shot v1 path still works as a fallback.
"""

import argparse
import os
import socket
import subprocess
import sys
import time

WORK = "/work"
BUILD = os.path.join(WORK, "build")
ARTIFACTS = os.path.join(WORK, "artifacts")

if WORK not in sys.path:
    sys.path.insert(0, WORK)

from host.common import envelope, models, transport, uds  # noqa: E402

BL2 = os.path.join(BUILD, "spe", "build-spe", "bin", "bl2.bin")
IMAGE = os.path.join(BUILD, "ns", "tfm_s_ns_signed.bin")
KEY = os.path.join(ARTIFACTS, "test-keys", "vehicle-cmd-priv.pem")
PAYLOAD = b"TRUSTECU-CAL-001"
CMD = models.CMD_CALIBRATE


def _id():
    n = [0]

    def make():
        n[0] += 1
        return "b10-%03d" % n[0]

    return make


def expect(response, reason, name, failures):
    got = (response or {}).get("reason")
    if got != reason:
        failures.append("%s: reason %r != %r" % (name, got, reason))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--timeout", type=int, default=60)
    args = ap.parse_args()

    if not os.path.exists(BL2) or not os.path.exists(IMAGE):
        print("ERROR: missing bl2 or image under build/", file=sys.stderr)
        return 1
    os.makedirs(ARTIFACTS, exist_ok=True)

    serial_sock = os.path.join(ARTIFACTS, "serial-b10.sock")
    mon_sock = os.path.join(ARTIFACTS, "qemu-mon-b10.sock")
    for path in (serial_sock, mon_sock):
        if os.path.exists(path):
            os.remove(path)

    proc = subprocess.Popen(
        ["qemu-system-arm", "-M", "mps2-an521",
         "-device", "loader,file=%s,addr=0x10000000" % BL2,
         "-device", "loader,file=%s,addr=0x10080000" % IMAGE,
         "-serial", "unix:%s,server=on,wait=on" % serial_sock,
         "-monitor", "unix:%s,server,nowait" % mon_sock,
         "-display", "none"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    failures = []
    wire = None
    try:
        wire = transport.SerialTransport(serial_sock, timeout=10.0)
        wire.connect()
        if wire.wait_for('"test":"ns_ready"', args.timeout) is None:
            print("ERROR: gateway did not become ready", file=sys.stderr)
            return 1
        print("gateway ready")
        key = envelope.load_private_key(KEY)
        next_id = _id()

        def counter():
            response = wire.request(uds.build_read(next_id(), models.DID_COUNTERS))
            parsed = uds.parse_counters((response or {}).get("data"))
            return (parsed["last_counter"] if parsed else 0) + 1

        def challenge():
            response = wire.request(uds.build_challenge(next_id()))
            if (response or {}).get("reason") != models.REASON_OK:
                return None
            data = bytes.fromhex(response.get("data", ""))
            return data if len(data) == 32 else None

        def proof(ch, ctr, signature, payload):
            return wire.request(uds.build_proof(next_id(), ctr, ch, signature, payload))

        def sign(ch, ctr, payload=PAYLOAD, cmd=CMD):
            return envelope.sign_command_v2(key, cmd, ctr, ch, payload)

        # 1. Fresh challenge succeeds.
        ch = challenge()
        ctr = counter()
        expect(proof(ch, ctr, sign(ch, ctr), PAYLOAD), "VEHICLE_OK",
               "fresh challenge", failures)

        # 2. The same (consumed) challenge cannot be reused.
        ctr = counter()
        expect(proof(ch, ctr, sign(ch, ctr), PAYLOAD), "REPLAY",
               "reused challenge", failures)

        # 3. A challenge replaced by a newer one fails.
        old = challenge()
        challenge()  # replace old
        ctr = counter()
        expect(proof(old, ctr, sign(old, ctr), PAYLOAD), "REPLAY",
               "replaced challenge", failures)

        # 4. Wrong signature fails (consumes the challenge).
        ch = challenge()
        ctr = counter()
        bad = bytearray(sign(ch, ctr))
        bad[0] ^= 0xFF
        expect(proof(ch, ctr, bytes(bad), PAYLOAD), "BAD_SIGNATURE",
               "wrong signature", failures)

        # 5. A valid proof clears the failure state.
        ch = challenge()
        ctr = counter()
        expect(proof(ch, ctr, sign(ch, ctr), PAYLOAD), "VEHICLE_OK",
               "valid after failure", failures)

        # 6. The signature binds the command: a proof for cmd=2 fails cmd=1.
        ch = challenge()
        ctr = counter()
        expect(proof(ch, ctr, sign(ch, ctr, cmd=2), PAYLOAD), "BAD_SIGNATURE",
               "command binding", failures)

        # 7. The signature binds the payload.
        ch = challenge()
        ctr = counter()
        expect(proof(ch, ctr, sign(ch, ctr, payload=b"TRUSTECU-CAL-001"), b"OTHER"),
               "BAD_SIGNATURE", "payload binding", failures)

        # 8. The one-shot v1 fallback still works.
        ctr = counter()
        v1 = envelope.sign_command(key, CMD, ctr, PAYLOAD)
        expect(wire.request(uds.build_signed(next_id(), models.SID_AUTH, 0x01,
                                             ctr, v1, PAYLOAD)),
               "VEHICLE_OK", "one-shot v1 fallback", failures)
    finally:
        if wire is not None:
            wire.close()
        try:
            mon = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            mon.settimeout(2)
            mon.connect(mon_sock)
            mon.recv(4096)
            mon.sendall(b"quit\n")
            mon.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

    if failures:
        for failure in failures:
            print("FAIL:", failure, file=sys.stderr)
        return 1
    print("B10 E2E PASSED: fresh challenge, one-time/replace, wrong sig, "
          "cmd/payload binding and one-shot fallback")
    return 0


if __name__ == "__main__":
    sys.exit(main())
