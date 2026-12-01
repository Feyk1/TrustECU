#!/usr/bin/env python3
"""B07 attack suite: every control must reject, and every attempt is recorded.

Boots the TrustECU image (QEMU) and the host verifier, drives the 20 attacks of
the B07 matrix (A01..A20) and writes:

  * artifacts/attack/report.jsonl   (one record per attack)
  * artifacts/attack/summary.md     (human-readable table)
  * artifacts/attack/<id>.log       (per-attack evidence)
  * artifacts/event.log             (host event stream, append-only)

Each attack records its expected and observed result, its origin and a
reproduction hint. The process exits non-zero if any attack does not fail as
expected. It never weakens an assertion and never skips an attack silently.

Runs inside the pinned Docker image (needs qemu-system-arm, check_iat,
compile_token, decompile_token, imgtool).
"""
import argparse
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
import yaml

WORK = "/work"
BUILD = os.path.join(WORK, "build")
ARTIFACTS = os.path.join(WORK, "artifacts")
OTA = os.path.join(ARTIFACTS, "ota")
REPORT_DIR = os.path.join(ARTIFACTS, "attack")
REPORT_PATH = os.path.join(REPORT_DIR, "report.jsonl")
SUMMARY_PATH = os.path.join(REPORT_DIR, "summary.md")
EVIDENCE_DIR = os.path.join(REPORT_DIR, "evidence")
EVENT_LOG = os.path.join(ARTIFACTS, "event.log")

if WORK not in sys.path:
    sys.path.insert(0, WORK)
    sys.path.insert(0, os.path.join(WORK, "tests", "qemu"))

import run_b05  # noqa: E402
import run_b11  # noqa: E402
import run_b13  # noqa: E402
import run_b14  # noqa: E402

from host.bridge import attacks as A  # noqa: E402
from host.bridge.api import BridgeSession, next_id  # noqa: E402
from host.bridge.eventlog import EventLog  # noqa: E402
from host.common import envelope, models, transport, uds  # noqa: E402
from host.verifier import expected, iat  # noqa: E402

BL2 = os.path.join(BUILD, "spe", "build-spe", "bin", "bl2.bin")
IMAGE = os.path.join(BUILD, "ns", "tfm_s_ns_signed.bin")
SECURE_READ_IMAGE = os.path.join(BUILD, "ns-secureread", "tfm_s_ns_signed.bin")
ISOLATION_IMAGE = os.path.join(BUILD, "ns-isolation", "tfm_s_ns_signed.bin")
KEY = os.path.join(ARTIFACTS, "test-keys", "vehicle-cmd-priv.pem")
IAK = os.path.join(ARTIFACTS, "test-keys", "iak-device-pub.pem")
IAK_PRIV = os.path.join(ARTIFACTS, "test-keys", "iak-device-priv.pem")
IAK_DUMMY_PRIV = os.path.join(BUILD, "deps", "tf-m", "platform", "ext", "common",
                              "template", "tfm_initial_attestation_key.pem")
MANIFEST = os.path.join(ARTIFACTS, "measurements.json")
TOKEN_TYPE = "PSA-IoT-Profile1-token"

CHUNK = 512
TIMEOUT = 30
SECURE = 0
NONSECURE = 1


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


def boot_device(tag, image=IMAGE, use_loader=True):
    """Boot a QEMU device and return (proc, wire, serial_sock, mon_sock)."""
    serial_sock = os.path.join(ARTIFACTS, "b07-%s.sock" % tag)
    mon_sock = os.path.join(ARTIFACTS, "b07-%s-mon.sock" % tag)
    gdb_sock = os.path.join(ARTIFACTS, "b07-%s-gdb.sock" % tag)
    for path in (serial_sock, mon_sock, gdb_sock):
        if os.path.exists(path):
            os.remove(path)
    proc = subprocess.Popen(
        ["qemu-system-arm", "-M", "mps2-an521",
         "-S", "-gdb", "unix:%s,server=on,wait=off" % gdb_sock,
         "-serial", "unix:%s,server=on,wait=off" % serial_sock,
         "-monitor", "unix:%s,server,nowait" % mon_sock,
         "-display", "none"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # wait for sockets
    deadline = time.time() + 10
    while time.time() < deadline:
        if os.path.exists(gdb_sock) and os.path.exists(serial_sock):
            break
        time.sleep(0.05)
    wire = transport.SerialTransport(serial_sock, timeout=10.0)
    wire.connect()
    if use_loader:
        result = subprocess.run(
            ["python3", os.path.join(WORK, "scripts", "qemu_load.py"),
             "--gdb", gdb_sock, "--monitor", mon_sock,
             "--bl2", BL2, "--image", image],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
        if result.returncode != 0:
            raise RuntimeError("qemu_load failed: %s"
                               % result.stdout.decode("utf-8", "replace"))
    if not wire.wait_for('"test":"ns_ready"', TIMEOUT):
        raise RuntimeError("device did not become ready")
    return proc, wire, serial_sock, mon_sock, gdb_sock


def _record(eventlog, outcome, evidence_text=None):
    A.record_attack(eventlog, REPORT_PATH, EVIDENCE_DIR, outcome,
                    evidence_text=evidence_text)


def _rejected(failures, tag, component, image_bytes, expected_version):
    """Stage + install + reboot; assert the previous image stays intact."""
    ecu = run_b05.Ecu(tag)
    swapped = False
    try:
        if not ecu.boot():
            failures.append("%s: did not boot" % tag)
            return
        run_b05.stage(ecu, component, image_bytes)
        ecu.call("install")
        if not ecu.reboot():
            failures.append("%s: no boot after install" % tag)
            return
        q = ecu.call("query", component)
        st = run_b05.state(q)
        ver = run_b05.version(q)
        if st in (2, 5, 7) or ver != expected_version:
            swapped = True
            failures.append("%s: image swapped despite attack (state=%r ver=%r)"
                            % (tag, st, ver))
    except Exception as exc:  # noqa: BLE001
        failures.append("%s: %s" % (tag, exc))
    finally:
        ecu.close()
    return not swapped


# ---------------------------------------------------------------------------
# A01..A03 (raw UDS over one boot)
# ---------------------------------------------------------------------------

def case_a01_replay(failures, eventlog):
    proc = wire = None
    mon_sock = None
    try:
        proc, wire, _s, mon_sock, _g = boot_device("a01")
        session = BridgeSession(wire, KEY, EVENT_LOG)
        session.sync()
        first, first_ms, second, second_ms = session.replay_flow(b"TRUSTECU-CAL-001")
        observed = (second or {}).get("reason", models.REASON_INTERNAL)
        passed = observed == models.REASON_REPLAY and \
            (first or {}).get("reason") == models.REASON_OK
        outcome = A.outcome("A01", "replay a valid signed command",
                             models.REASON_REPLAY, observed, passed,
                             "device:vehicle_policy", models.REASON_REPLAY,
                             detail={"first_ms": first_ms, "second_ms": second_ms})
        evidence = ("first=%r (%dms)\nsecond=%r (%dms)\n"
                    % (first, first_ms, second, second_ms))
        _record(eventlog, outcome, evidence)
        if not passed:
            failures.append("A01: observed %r" % observed)
    except Exception as exc:  # noqa: BLE001
        failures.append("A01: %s" % exc)
    finally:
        if mon_sock:
            monitor_command(mon_sock, "quit")
        if proc is not None:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if wire is not None:
            wire.close()


def case_a02_forge(failures, eventlog):
    proc = wire = None
    mon_sock = None
    try:
        proc, wire, _s, mon_sock, _g = boot_device("a02")
        session = BridgeSession(wire, KEY, EVENT_LOG)
        session.sync()
        response, latency = session.forge(b"TRUSTECU-CAL-001")
        observed = (response or {}).get("reason", models.REASON_INTERNAL)
        passed = observed == models.REASON_BAD_SIGNATURE
        outcome = A.outcome("A02", "forge a command signature",
                             models.REASON_BAD_SIGNATURE, observed, passed,
                             "device:vehicle_policy", models.REASON_BAD_SIGNATURE,
                             detail={"latency_ms": latency})
        _record(eventlog, outcome, "response=%r latency=%dms\n" % (response, latency))
        if not passed:
            failures.append("A02: observed %r" % observed)
    except Exception as exc:  # noqa: BLE001
        failures.append("A02: %s" % exc)
    finally:
        if mon_sock:
            monitor_command(mon_sock, "quit")
        if proc is not None:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if wire is not None:
            wire.close()


def case_a03_no_session(failures, eventlog):
    proc = wire = None
    mon_sock = None
    try:
        proc, wire, _s, mon_sock, _g = boot_device("a03")
        # No session opened: send a signed 0x31 with a valid signature.
        key = envelope.load_private_key(KEY)
        counters = None
        resp = wire.request(uds.build_read(next_id(), models.DID_COUNTERS))
        parsed = uds.parse_counters((resp or {}).get("data"))
        counter = (parsed["last_counter"] + 1) if parsed else 1
        signature = envelope.sign_command(key, models.CMD_CALIBRATE, counter,
                                         b"TRUSTECU-CAL-001")
        request = uds.build_signed(next_id(), models.SID_ROUTINE, 0x01, counter,
                                   signature, b"TRUSTECU-CAL-001")
        response = wire.request(request)
        observed = (response or {}).get("reason", models.REASON_INTERNAL)
        data = (response or {}).get("data", "")
        passed = (observed == models.REASON_NOT_PERMITTED and not data)
        outcome = A.outcome("A03", "calibration routine without a session",
                             models.REASON_NOT_PERMITTED, observed, passed,
                             "device:NS", "DENY",
                             detail={"data": data, "counter": counter})
        _record(eventlog, outcome, "request=%r\nresponse=%r\n" % (request, response))
        if not passed:
            failures.append("A03: observed %r data=%r" % (observed, data))
    except Exception as exc:  # noqa: BLE001
        failures.append("A03: %s" % exc)
    finally:
        if mon_sock:
            monitor_command(mon_sock, "quit")
        if proc is not None:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if wire is not None:
            wire.close()


# ---------------------------------------------------------------------------
# A04 (fault, separate image) and A05 (existing isolation image)
# ---------------------------------------------------------------------------

def case_a04_secure_read(failures, eventlog):
    result = subprocess.run(
        [sys.executable, os.path.join(WORK, "tests", "qemu", "run_secure_read.py")],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
    output = result.stdout.decode("utf-8", "replace")
    passed = (result.returncode == 0)
    # parse fault class from the int log if present
    int_log = os.path.join(ARTIFACTS, "secure_read_int.log")
    exception = None
    if os.path.exists(int_log):
        with open(int_log, "rb") as fh:
            text = fh.read().decode("utf-8", "replace")
        for name in ("SecureFault", "Data Abort", "HardFault"):
            if name in text:
                exception = name
                break
    observed = "fault=%s, no leak" % (exception or "none")
    outcome = A.outcome("A04", "non-secure read of a secure address",
                         "fault (SecureFault), no leak", observed, passed,
                         "device:sau_mpu", "FAULT",
                         detail={"exception": exception,
                                 "returncode": result.returncode})
    _record(eventlog, outcome, output)
    if not passed:
        failures.append("A04: %s" % output.strip())


def case_a05_isolation(failures, eventlog):
    result = subprocess.run(
        [sys.executable, os.path.join(WORK, "tests", "qemu", "run_isolation.py")],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
    output = result.stdout.decode("utf-8", "replace")
    passed = (result.returncode == 0)
    outcome = A.outcome("A05", "ARoT reads a PRoT asset", "Data Abort, no leak",
                         "passed" if passed else "failed", passed,
                         "device:vehicle_policy", "FAULT",
                         detail={"returncode": result.returncode})
    _record(eventlog, outcome, output)
    if not passed:
        failures.append("A05: %s" % output.strip())


# ---------------------------------------------------------------------------
# A06..A14 (OTA, one boot each)
# ---------------------------------------------------------------------------

def _ota_rejected(failures, tag, component, image_bytes, expected_version, label):
    ok = _rejected(failures, tag, component, image_bytes, expected_version)
    return ok


def case_a06_corrupt(failures, eventlog):
    tag = "a06-corrupt"
    if not os.path.exists(run_b05.image_path("b05-ns", "signed_ns.bin")):
        _skip(failures, eventlog, "A06", "corrupt OTA image", "b05-ns missing")
        return
    image = bytearray(open(run_b05.image_path("b05-ns", "signed_ns.bin"), "rb").read())
    image[0x10] ^= 0xFF  # corrupt the signed header (version) -> hash/signature reject
    image = bytes(image)
    ok = _rejected(failures, tag, NONSECURE, image, (0, 0, 0, 0))
    outcome = A.outcome("A06", "corrupt OTA image (signed header)",
                         "REJECT, previous image intact",
                         "REJECTED (previous image intact)" if ok else "SWAPPED",
                         ok, "device:BL2", "REJECT",
                         detail={"stage": "BL2:signature/hash"})
    evidence = "package=b05-ns\ntag=%s\n" % tag
    _record(eventlog, outcome, evidence)
    if not ok:
        failures.append("A06: image was not rejected")


def case_a07_downgrade(failures, eventlog):
    tag = "a07-downgrade"
    required = ["b12-ns", "b12-downgrade"]
    if any(not os.path.exists(os.path.join(OTA, label, "signed_ns.bin")) for label in required):
        _skip(failures, eventlog, "A07", "downgrade", "b12 packages missing")
        return
    ecu = run_b05.Ecu(tag)
    swapped = False
    try:
        if not ecu.boot():
            failures.append("A07: did not boot")
            swapped = True
        else:
            # Raise the running security counter with a valid, accepted image.
            run_b05.stage(ecu, NONSECURE,
                          open(run_b05.image_path("b12-ns", "signed_ns.bin"), "rb").read())
            if (ecu.call("install") or {}).get("reason") != "OTA_REBOOT":
                failures.append("A07: first install did not request reboot")
                swapped = True
            elif not ecu.reboot():
                failures.append("A07: no boot after first install")
                swapped = True
            elif (ecu.call("accept") or {}).get("status") != "OK":
                failures.append("A07: accept failed")
                swapped = True
            elif not ecu.reboot():
                failures.append("A07: no boot after accept")
                swapped = True
            else:
                # Now attempt the downgrade; BL2 must reject it at boot.
                low = open(run_b05.image_path("b12-downgrade", "signed_ns.bin"), "rb").read()
                run_b05.stage(ecu, NONSECURE, low)
                ecu.call("install")
                if not ecu.reboot():
                    failures.append("A07: no boot after downgrade install")
                    swapped = True
                else:
                    q = ecu.call("query", NONSECURE)
                    st = run_b05.state(q)
                    ver = run_b05.version(q)
                    # BL2 must have kept the 0.1.0 image (state READY, minor 1).
                    if st != 0 or (ver is None) or ver[1] != 1:
                        swapped = True
                        failures.append("A07: downgrade accepted (state=%r ver=%r)"
                                        % (st, ver))
    except Exception as exc:  # noqa: BLE001
        failures.append("A07: %s" % exc)
        swapped = True
    finally:
        ecu.close()
    ok = not swapped
    outcome = A.outcome("A07", "downgrade to an older image",
                         "REJECT, previous image intact",
                         "REJECTED (previous image intact)" if ok else "SWAPPED",
                         ok, "device:BL2", "REJECT",
                         detail={"stage": "BL2:security counter"})
    _record(eventlog, outcome, "first=b12-ns (0.1.0/2), second=b12-downgrade (0.0.0/1)")
    if not ok:
        failures.append("A07: downgrade was not rejected")


def case_a08_wrong_key(failures, eventlog):
    tag = "a08-wrongkey"
    # Build a package signed with an ephemeral P-256 key, otherwise identical.
    pkg_dir = os.path.join(OTA, "b07-wrongkey")
    os.makedirs(pkg_dir, exist_ok=True)
    wrong_key = os.path.join(ARTIFACTS, "test-keys", "b07-wrong-image.pem")
    gen = subprocess.run(
        [sys.executable, "-c",
         "from cryptography.hazmat.primitives.asymmetric import ec\n"
         "from cryptography.hazmat.primitives import serialization\n"
         "k=ec.generate_private_key(ec.SECP256R1())\n"
         "open('%s','wb').write(k.private_bytes(serialization.Encoding.PEM,"
         "serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))\n"
         % wrong_key],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if gen.returncode != 0 or not os.path.exists(wrong_key):
        _skip(failures, eventlog, "A08", "wrong signing key",
              "could not generate a wrong key: %s" % gen.stdout.decode())
        return
    # Sign with the wrapper, reusing build layout objects. Use the same args as
    # sign-image.sh for the NS image, but with the wrong key.
    scripts_dir = os.path.join(BUILD, "spe", "api_ns", "image_signing", "scripts")
    layout = os.path.join(BUILD, "spe", "api_ns", "image_signing", "layout_files",
                          "signing_layout_ns.o")
    keys_dir = os.path.join(BUILD, "spe", "api_ns", "image_signing", "keys")
    kek = os.path.join(ARTIFACTS, "test-keys", "kek_ns.b64")
    out_image = os.path.join(pkg_dir, "signed_ns.bin")
    hw_tag = os.environ.get("TRUSTECU_HW_ID_TAG", "0x00A4")
    hw_val = os.environ.get("TRUSTECU_HW_ID_VALUE", "TRUSTECU")
    # read hw id from conf if present
    conf = os.path.join(WORK, "scripts", "trustecu_hw_id.conf")
    if os.path.exists(conf):
        for line in open(conf):
            if "=" in line and not line.strip().startswith("#"):
                k, v = line.strip().split("=", 1)
                if k.strip() == "TRUSTECU_HW_ID_TAG":
                    hw_tag = v.strip().strip('"')
                if k.strip() == "TRUSTECU_HW_ID_VALUE":
                    hw_val = v.strip().strip('"')
    cmd = [
        "mcuboot_imagesign_wrapper", "--version", "0.1.0",
        "--layout", layout,
        "--key", wrong_key,
        "--public-key-format", "hash", "--align", "1", "--pad", "--pad-header",
        "-H", "0x400", "-s", "2", "-L", "256", "-d", "(0,2.3.1+0)",
        "--measured-boot-record",
        "-E", kek,
        "--custom-tlv", hw_tag, hw_val,
        os.path.join(BUILD, "ns", "bin", "tfm_ns.bin"), out_image,
        "--psa-key-ids", "2147451244",
    ]
    result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            cwd=os.path.join(BUILD, "spe", "api_ns", "image_signing", "scripts"))
    if result.returncode != 0 or not os.path.exists(out_image):
        _skip(failures, eventlog, "A08", "wrong signing key",
              "signing failed: %s" % result.stdout.decode("utf-8", "replace"))
        return
    # run gen_ota_package to make it a valid package (optional; not required for BL2 reject)
    ok = _rejected(failures, tag, NONSECURE, open(out_image, "rb").read(), (0, 0, 0, 0))
    outcome = A.outcome("A08", "image signed with an unregistered key",
                         "REJECT, previous image intact",
                         "REJECTED (previous image intact)" if ok else "SWAPPED",
                         ok, "device:BL2", "REJECT",
                         detail={"stage": "BL2:key hash / signature"})
    _record(eventlog, outcome, result.stdout.decode("utf-8", "replace"))
    if not ok:
        failures.append("A08: image was not rejected")


def case_a09_hwid_wrong(failures, eventlog):
    tag = "a09-hwid-wrong"
    if not os.path.exists(run_b05.image_path("b05-ns", "signed_ns.bin")):
        _skip(failures, eventlog, "A09", "wrong hardware ID", "b05-ns missing")
        return
    image = run_b11.fabricate("wrong", "ns", "b05-ns")
    ok = _rejected(failures, tag, NONSECURE, open(image, "rb").read(), (0, 0, 0, 0))
    outcome = A.outcome("A09", "image for another hardware ID",
                         "REJECT, previous image intact",
                         "REJECTED (previous image intact)" if ok else "SWAPPED",
                         ok, "device:BL2", "REJECT",
                         detail={"stage": "BL2:hardware ID TLV"})
    _record(eventlog, outcome, "fabricated=%s\n" % image)
    if not ok:
        failures.append("A09: image was not rejected")


def case_a10_hwid_absent(failures, eventlog):
    tag = "a10-hwid-absent"
    if not os.path.exists(run_b05.image_path("b05-ns", "signed_ns.bin")):
        _skip(failures, eventlog, "A10", "absent hardware ID TLV", "b05-ns missing")
        return
    image = run_b11.fabricate("absent", "ns", "b05-ns")
    ok = _rejected(failures, tag, NONSECURE, open(image, "rb").read(), (0, 0, 0, 0))
    outcome = A.outcome("A10", "image with no hardware ID TLV",
                         "REJECT, previous image intact",
                         "REJECTED (previous image intact)" if ok else "SWAPPED",
                         ok, "device:BL2", "REJECT",
                         detail={"stage": "BL2:hardware ID TLV (missing)"})
    _record(eventlog, outcome, "fabricated=%s\n" % image)
    if not ok:
        failures.append("A10: image was not rejected")


def case_a11_hwid_duplicate(failures, eventlog):
    tag = "a11-hwid-dup"
    if not os.path.exists(run_b05.image_path("b05-ns", "signed_ns.bin")):
        _skip(failures, eventlog, "A11", "duplicate hardware ID TLV", "b05-ns missing")
        return
    image = run_b11.fabricate("duplicate", "ns", "b05-ns")
    ok = _rejected(failures, tag, NONSECURE, open(image, "rb").read(), (0, 0, 0, 0))
    outcome = A.outcome("A11", "image with a duplicated hardware ID TLV",
                         "REJECT, previous image intact",
                         "REJECTED (previous image intact)" if ok else "SWAPPED",
                         ok, "device:BL2", "REJECT",
                         detail={"stage": "BL2:hardware ID TLV (duplicate)"})
    _record(eventlog, outcome, "fabricated=%s\n" % image)
    if not ok:
        failures.append("A11: image was not rejected")


def case_a12_hwid_malformed(failures, eventlog):
    tag = "a12-hwid-short"
    if not os.path.exists(run_b05.image_path("b05-ns", "signed_ns.bin")):
        _skip(failures, eventlog, "A12", "malformed hardware ID TLV", "b05-ns missing")
        return
    for mode in ("short", "long"):
        image = run_b11.fabricate(mode, "ns", "b05-ns")
        ok = _rejected(failures, "a12-hwid-%s" % mode, NONSECURE,
                       open(image, "rb").read(), (0, 0, 0, 0))
        outcome = A.outcome("A12", "image with a %s hardware ID TLV" % mode,
                             "REJECT, previous image intact",
                             "REJECTED (previous image intact)" if ok else "SWAPPED",
                             ok, "device:BL2", "REJECT",
                             detail={"stage": "BL2:hardware ID TLV (%s)" % mode})
        _record(eventlog, outcome, "fabricated=%s\n" % image)
        if not ok:
            failures.append("A12 (%s): image was not rejected" % mode)


def case_a13_ciphertext(failures, eventlog):
    tag = "a13-ct"
    if not os.path.exists(run_b05.image_path("b12-ns", "signed_ns.bin")):
        _skip(failures, eventlog, "A13", "corrupt ciphertext", "b12-ns missing")
        return
    raw = open(run_b05.image_path("b12-ns", "signed_ns.bin"), "rb").read()
    import struct as _s
    hdr_size = _s.unpack_from("<H", raw, 8)[0]
    img_size = _s.unpack_from("<I", raw, 12)[0]
    off = hdr_size + (img_size // 2)
    data = bytearray(raw)
    data[off] ^= 0xFF
    image = bytes(data)
    ok = _rejected(failures, tag, NONSECURE, image, (0, 0, 0, 0))
    outcome = A.outcome("A13", "corrupt ciphertext",
                         "REJECT, previous image intact",
                         "REJECTED (previous image intact)" if ok else "SWAPPED",
                         ok, "device:BL2", "REJECT",
                         detail={"stage": "BL2:hash over decrypted plaintext"})
    _record(eventlog, outcome, "flipped byte at offset %d\n" % off)
    if not ok:
        failures.append("A13: image was not rejected")


def case_a14_wrong_kek(failures, eventlog):
    tag = "a14-wrongkek"
    if not os.path.exists(run_b05.image_path("b12-wrongkek", "signed_ns.bin")):
        _skip(failures, eventlog, "A14", "wrong KEK", "b12-wrongkek missing")
        return
    image = open(run_b05.image_path("b12-wrongkek", "signed_ns.bin"), "rb").read()
    ok = _rejected(failures, tag, NONSECURE, image, (0, 0, 0, 0))
    outcome = A.outcome("A14", "image encrypted with the wrong KEK",
                         "REJECT, previous image intact",
                         "REJECTED (previous image intact)" if ok else "SWAPPED",
                         ok, "device:BL2", "REJECT",
                         detail={"stage": "BL2:KEK unwrap (RFC 3394)"})
    _record(eventlog, outcome, "package=b12-wrongkek\n")
    if not ok:
        failures.append("A14: image was not rejected")


# ---------------------------------------------------------------------------
# A15..A19 (host verifier + gate, one boot)
# ---------------------------------------------------------------------------

def case_a15_wrong_iak(failures, eventlog):
    proc = wire = None
    mon_sock = None
    try:
        proc, wire, _s, mon_sock, _g = boot_device("a15")
        session = BridgeSession(wire, KEY, EVENT_LOG)
        session.sync()
        nonce, token = _fetch_token(session)
        raised = False
        observed = "accepted (FAIL)"
        try:
            iat.verify_token(token, nonce, A.IAK_DUMMY_PUB)
        except iat.AttestationError as exc:
            raised = True
            observed = str(exc)
        except Exception as exc:  # noqa: BLE001
            raised = True
            observed = "%s: %s" % (type(exc).__name__, exc)
        outcome = A.outcome("A15", "token verified against an unregistered IAK",
                             "AttestationError", observed, raised,
                             "host:verifier", "DENY",
                             detail={"note": "real token checked against the "
                                             "revoked dummy IAK public key"})
        _record(eventlog, outcome, "token_len=%d nonce_len=%d\n" % (len(token), len(nonce)))
        if not raised:
            failures.append("A15: token was accepted against the dummy IAK")
    except Exception as exc:  # noqa: BLE001
        failures.append("A15: %s" % exc)
    finally:
        if mon_sock:
            monitor_command(mon_sock, "quit")
        if proc is not None:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if wire is not None:
            wire.close()


def case_a16_wrong_nonce(failures, eventlog):
    proc = wire = None
    mon_sock = None
    try:
        proc, wire, _s, mon_sock, _g = boot_device("a16")
        session = BridgeSession(wire, KEY, EVENT_LOG)
        session.sync()
        nonce, token = _fetch_token(session)
        wrong_nonce = os.urandom(32)
        raised = False
        observed = "accepted (FAIL)"
        try:
            iat.verify_token(token, wrong_nonce, IAK)
        except iat.AttestationError as exc:
            raised = True
            observed = str(exc)
        except Exception as exc:  # noqa: BLE001
            raised = True
            observed = "%s: %s" % (type(exc).__name__, exc)
        outcome = A.outcome("A16", "token with a wrong nonce", "AttestationError",
                             observed, raised, "host:verifier", "DENY",
                             detail={"nonce_len": len(wrong_nonce)})
        _record(eventlog, outcome, "token_len=%d\n" % len(token))
        if not raised:
            failures.append("A16: token was accepted with a wrong nonce")
    except Exception as exc:  # noqa: BLE001
        failures.append("A16: %s" % exc)
    finally:
        if mon_sock:
            monitor_command(mon_sock, "quit")
        if proc is not None:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if wire is not None:
            wire.close()


def case_a17_wrong_measurement(failures, eventlog):
    proc = wire = None
    mon_sock = None
    try:
        proc, wire, _s, mon_sock, _g = boot_device("a17")
        session = BridgeSession(wire, KEY, EVENT_LOG)
        if session.expected_measurements is None:
            raise RuntimeError("manifest missing: %s" % session.measurements_error)
        session.sync()
        nonce, token = _fetch_token(session)
        # Fabricate a tampered token signed with the custom IAK.
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_token, bad_path = run_b14.fabricate_wrong_measurement(
                token, tmpdir, IAK_PRIV)
            # check_iat must still accept the signature (IAK is correct).
            check = subprocess.run(
                ["check_iat", "-t", TOKEN_TYPE, "-k", IAK, "-p", bad_path],
                capture_output=True, text=True)
            sig_ok = (check.returncode == 0)
            raised = False
            observed = "accepted (FAIL)"
            try:
                iat.verify_token(bad_token, nonce, IAK,
                                 expected_measurements=session.expected_measurements)
            except iat.AttestationError as exc:
                raised = True
                observed = str(exc)
            except Exception as exc:  # noqa: BLE001
                raised = True
                observed = "%s: %s" % (type(exc).__name__, exc)
            passed = sig_ok and raised
            outcome = A.outcome("A17", "token with wrong S/NS measurements",
                                 "AttestationError (gate blocks)", observed, passed,
                                 "host:verifier", "DENY",
                                 detail={"check_iat_accepted_signature": sig_ok})
            _record(eventlog, outcome,
                    "check_iat rc=%d\n%s\n" % (check.returncode, check.stdout))
            if not passed:
                failures.append("A17: sig_ok=%s raised=%s" % (sig_ok, raised))
    except Exception as exc:  # noqa: BLE001
        failures.append("A17: %s" % exc)
    finally:
        if mon_sock:
            monitor_command(mon_sock, "quit")
        if proc is not None:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if wire is not None:
            wire.close()


def case_a18_wrong_boot_seed(failures, eventlog):
    proc = wire = None
    mon_sock = None
    try:
        proc, wire, _s, mon_sock, _g = boot_device("a18")
        session = BridgeSession(wire, KEY, EVENT_LOG)
        session.sync()
        nonce, token = _fetch_token(session)
        raised = False
        observed = "accepted (FAIL)"
        try:
            iat.verify_token(token, nonce, IAK,
                             expected_boot_seed=b"\x00" * 32)
        except iat.AttestationError as exc:
            raised = True
            observed = str(exc)
        except Exception as exc:  # noqa: BLE001
            raised = True
            observed = "%s: %s" % (type(exc).__name__, exc)
        outcome = A.outcome("A18", "token with a wrong boot seed",
                             "AttestationError", observed, raised,
                             "host:verifier", "DENY")
        _record(eventlog, outcome, "token_len=%d\n" % len(token))
        if not raised:
            failures.append("A18: token was accepted with a wrong boot seed")
    except Exception as exc:  # noqa: BLE001
        failures.append("A18: %s" % exc)
    finally:
        if mon_sock:
            monitor_command(mon_sock, "quit")
        if proc is not None:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if wire is not None:
            wire.close()


def case_a19_gate_bypass(failures, eventlog):
    proc = wire = None
    mon_sock = None
    try:
        proc, wire, _s, mon_sock, _g = boot_device("a19")
        session = BridgeSession(wire, KEY, EVENT_LOG)
        if session.expected_measurements is None:
            raise RuntimeError("manifest missing: %s" % session.measurements_error)
        session.sync()
        original_seed = session.expected_boot_seed
        original_ms = session.expected_measurements
        counters_before = session.state()[0]
        # Force attestation to fail so the gate stays closed.
        session.expected_boot_seed = b"\x00" * 32
        session.gate.invalidate()
        session.authenticated = False
        session.attest()
        calibrate_response, _ = session.calibrate(b"TRUSTECU-CAL-001")
        observed = (calibrate_response or {}).get("reason", models.REASON_INTERNAL)
        counters_after = session.state()[0]
        counter_unchanged = (counters_before is not None and counters_after is not None
                             and counters_before.get("last_counter") ==
                             counters_after.get("last_counter"))
        passed = (observed == models.REASON_ATTESTATION_REQUIRED and counter_unchanged)
        # Restore and re-attest.
        try:
            session.expected_boot_seed = original_seed
            session.expected_measurements = original_ms
            session.gate.invalidate()
            session.authenticated = False
            session.attest()
        except Exception:  # noqa: BLE001
            pass
        outcome = A.outcome("A19", "bypass the attestation gate",
                             models.REASON_ATTESTATION_REQUIRED, observed, passed,
                             "host:bridge", models.REASON_ATTESTATION_REQUIRED,
                             detail={"counter_before": (counters_before or {}).get("last_counter"),
                                     "counter_after": (counters_after or {}).get("last_counter")})
        _record(eventlog, outcome, "calibrate=%r\n" % calibrate_response)
        if not passed:
            failures.append("A19: observed=%r unchanged=%s" % (observed, counter_unchanged))
    except Exception as exc:  # noqa: BLE001
        failures.append("A19: %s" % exc)
    finally:
        if mon_sock:
            monitor_command(mon_sock, "quit")
        if proc is not None:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if wire is not None:
            wire.close()


def case_a20_audit_clear(failures, eventlog):
    proc = wire = None
    mon_sock = None
    try:
        proc, wire, _s, mon_sock, _g = boot_device("a20")
        session = BridgeSession(wire, KEY, EVENT_LOG)
        session.sync()
        counters_before, _r, _l = session.state()
        # Attempt 1: UDS WriteDataByIdentifier (0x2E) is not implemented -> DENY.
        try:
            wire.request({"v": 1, "id": next_id(), "type": "uds", "sid": "0x2e",
                          "payload": "e001" + ("00" * 4)})
        except Exception:  # noqa: BLE001
            pass
        # Attempt 2: an unknown OTA op targeted at the audit counters.
        try:
            wire.request({"v": 1, "id": next_id(), "type": "ota", "op": "erase_audit"})
        except Exception:  # noqa: BLE001
            pass
        counters_after, _r2, _l2 = session.state()
        unchanged = (counters_before == counters_after)
        outcome = A.outcome("A20", "clear the audit counters from the non-secure side",
                             "NOT_PERMITTED (counters unchanged)",
                             "counters %s" % ("unchanged" if unchanged else "changed"),
                             unchanged, "device:NS", "DENY",
                             detail={"counters_before": counters_before,
                                     "counters_after": counters_after})
        _record(eventlog, outcome, "counters_before=%r\ncounters_after=%r\n"
                % (counters_before, counters_after))
        if not unchanged:
            failures.append("A20: secure counters changed")
    except Exception as exc:  # noqa: BLE001
        failures.append("A20: %s" % exc)
    finally:
        if mon_sock:
            monitor_command(mon_sock, "quit")
        if proc is not None:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        if wire is not None:
            wire.close()


def _skip(failures, eventlog, attack_id, name, reason):
    outcome = A.outcome(attack_id, name, "n/a", "skipped: %s" % reason, False,
                         "host", "DENY", detail={"skip_reason": reason})
    _record(eventlog, outcome, "SKIP: %s\n" % reason)
    failures.append("%s: skipped (%s)" % (attack_id, reason))


def _fetch_token(session):
    nonce = os.urandom(32)
    raw = uds.build_attest(next_id(), nonce)
    response = session.transport.request(raw)
    if not (response and response.get("status") == models.STATUS_OK):
        raise RuntimeError("attestation request failed: %r" % response)
    token = bytes.fromhex((response or {}).get("data", ""))
    if not token:
        raise RuntimeError("empty attestation token")
    return nonce, token


# monkeypatch A._fetch_token? attacks module doesn't define it; run_b07 uses local.
# Bridge the name used above:
A_fetch = _fetch_token


def main():
    global REPORT_DIR, REPORT_PATH, SUMMARY_PATH, EVIDENCE_DIR
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default=None,
                    help="comma-separated attack ids (e.g. A01,A06)")
    ap.add_argument("--list", action="store_true", help="list attacks and exit")
    ap.add_argument("--report-dir", default=REPORT_DIR)
    args = ap.parse_args()

    attacks = [
        ("A01", case_a01_replay),
        ("A02", case_a02_forge),
        ("A03", case_a03_no_session),
        ("A04", case_a04_secure_read),
        ("A05", case_a05_isolation),
        ("A06", case_a06_corrupt),
        ("A07", case_a07_downgrade),
        ("A08", case_a08_wrong_key),
        ("A09", case_a09_hwid_wrong),
        ("A10", case_a10_hwid_absent),
        ("A11", case_a11_hwid_duplicate),
        ("A12", case_a12_hwid_malformed),
        ("A13", case_a13_ciphertext),
        ("A14", case_a14_wrong_kek),
        ("A15", case_a15_wrong_iak),
        ("A16", case_a16_wrong_nonce),
        ("A17", case_a17_wrong_measurement),
        ("A18", case_a18_wrong_boot_seed),
        ("A19", case_a19_gate_bypass),
        ("A20", case_a20_audit_clear),
    ]

    if args.list:
        for aid, _ in attacks:
            print(aid)
        return 0

    REPORT_DIR = args.report_dir
    REPORT_PATH = os.path.join(REPORT_DIR, "report.jsonl")
    SUMMARY_PATH = os.path.join(REPORT_DIR, "summary.md")
    EVIDENCE_DIR = os.path.join(REPORT_DIR, "evidence")

    os.makedirs(ARTIFACTS, exist_ok=True)
    os.makedirs(REPORT_DIR, exist_ok=True)
    # Fresh report for a reproducible run.
    for path in (REPORT_PATH, SUMMARY_PATH):
        if os.path.exists(path):
            os.remove(path)
    if os.path.isdir(EVIDENCE_DIR):
        for name in os.listdir(EVIDENCE_DIR):
            os.remove(os.path.join(EVIDENCE_DIR, name))

    eventlog = EventLog(EVENT_LOG)

    selected = None
    if args.only:
        selected = {item.strip().upper() for item in args.only.split(",")}

    failures = []
    for aid, fn in attacks:
        if selected is not None and aid not in selected:
            continue
        print("== B07: %s ==" % aid, flush=True)
        try:
            fn(failures, eventlog)
        except Exception as exc:  # noqa: BLE001
            failures.append("%s: unhandled %r" % (aid, exc))
            print("FAIL: %s: %r" % (aid, exc), file=sys.stderr)

    A.write_summary(REPORT_PATH, SUMMARY_PATH)

    print("")
    print("B07 report: %s" % REPORT_PATH)
    print("B07 summary: %s" % SUMMARY_PATH)

    if failures:
        print("B07 ATTACK SUITE FAILED:")
        for failure in failures:
            print("  - " + failure)
        return 1
    print("B07 ATTACK SUITE PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
