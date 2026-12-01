#!/usr/bin/env python3
"""End-to-end B11 test: the hardware ID TLV is enforced by BL2, fail-closed.

Boots the image through scripts/qemu_load.py (gdbstub RAM load, so slots persist)
and drives the frozen ``type:"ota"`` contract. The candidate images are fabricated
from the (correctly signed) B05 packages by scripts/fabricate_hw_id_tlv.py, which
rewrites the protected TLV area and re-signs with the test key. BL2's signature and
hash checks therefore pass, and the hardware ID check is the one that rejects.

Cases:
  - correct: a correctly-signed NS candidate installs, goes to TRIAL and accepts,
  - wrong NS: right-length but wrong value -> rejected, previous image intact,
  - absent NS: no HW ID TLV -> rejected,
  - duplicate NS: two HW ID TLVs -> rejected,
  - short NS: truncated value -> rejected,
  - long NS: oversized value -> rejected,
  - crossed S: the secure image carries a wrong ID -> S rejected, NS untouched.

Runs inside the pinned Docker image. The B05 packages are pre-signed on the host by
scripts/test.sh; with no packages the test skips instead of failing.
"""

import os
import socket
import subprocess
import sys

WORK = "/work"
BUILD = os.path.join(WORK, "build")
ARTIFACTS = os.path.join(WORK, "artifacts")
OTA = os.path.join(ARTIFACTS, "ota")
BL2 = os.path.join(BUILD, "spe", "build-spe", "bin", "bl2.bin")
IMAGE = os.path.join(BUILD, "ns", "tfm_s_ns_signed.bin")
LOADER = os.path.join(WORK, "scripts", "qemu_load.py")

IMGT = os.path.join(BUILD, "spe", "api_ns", "image_signing", "scripts")
NS_KEY = os.path.join(BUILD, "spe", "api_ns", "image_signing", "keys",
                      "image_ns_signing_private_key.pem")
S_KEY = os.path.join(BUILD, "spe", "api_ns", "image_signing", "keys",
                     "image_s_signing_private_key.pem")
FABRICATE = os.path.join(WORK, "scripts", "fabricate_hw_id_tlv.py")

CHUNK = 512
TIMEOUT = 30

SECURE = 0
NONSECURE = 1


class Ecu:
    """Minimal QEMU harness over gdbstub + unix sockets (mirrors run_b05)."""

    def __init__(self, tag):
        self.tag = tag
        self.ser = os.path.join(ARTIFACTS, "b11-%s.sock" % tag)
        self.mon = os.path.join(ARTIFACTS, "b11-%s-mon.sock" % tag)
        self.gdb = os.path.join(ARTIFACTS, "b11-%s-gdb.sock" % tag)
        for p in (self.ser, self.mon, self.gdb):
            if os.path.exists(p):
                os.remove(p)
        self.proc = subprocess.Popen(
            ["qemu-system-arm", "-M", "mps2-an521",
             "-S", "-gdb", "unix:%s,server=on,wait=off" % self.gdb,
             "-serial", "unix:%s,server=on,wait=off" % self.ser,
             "-monitor", "unix:%s,server,nowait" % self.mon,
             "-display", "none"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.buf = b""
        self.sock = None

    def _wait_sock(self, path, timeout=10):
        import time
        end = time.time() + timeout
        while time.time() < end:
            if os.path.exists(path):
                return True
            time.sleep(0.05)
        return False

    def boot(self):
        import time
        if not self._wait_sock(self.gdb) or not self._wait_sock(self.ser):
            raise RuntimeError("QEMU sockets did not appear")
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(TIMEOUT)
        self.sock.connect(self.ser)
        result = subprocess.run(
            ["python3", LOADER, "--gdb", self.gdb, "--monitor", self.mon,
             "--bl2", BL2, "--image", IMAGE],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
        if result.returncode != 0:
            raise RuntimeError("qemu_load failed: %s"
                               % result.stdout.decode("utf-8", "replace"))
        return self.wait_ready()

    def _readline(self, timeout):
        import time
        end = time.time() + timeout
        while b"\n" not in self.buf:
            remaining = end - time.time()
            if remaining <= 0:
                return None
            self.sock.settimeout(remaining)
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                return None
            if not chunk:
                return None
            self.buf += chunk
        line, self.buf = self.buf.split(b"\n", 1)
        return line.decode("utf-8", "replace")

    def wait_ready(self, timeout=TIMEOUT):
        import time
        end = time.time() + timeout
        while time.time() < end:
            line = self._readline(end - time.time())
            if line and '"test":"ns_ready"' in line:
                return True
        return False

    def call(self, op, component=None, data=None, offset=None, timeout=20):
        import json
        import time
        req = {"v": 1, "id": "%s-%s" % (self.tag, op), "type": "ota", "op": op}
        if component is not None:
            req["component"] = component
        if data is not None:
            req["data"] = data
        if offset is not None:
            req["offset"] = offset
        rid = req["id"]
        self.sock.sendall((json.dumps(req) + "\n").encode())
        end = time.time() + timeout
        while time.time() < end:
            line = self._readline(end - time.time())
            if line is None:
                continue
            if '"id":"%s"' % rid in line:
                try:
                    return json.loads(line)
                except json.JSONDecodeError:
                    return None
        return None

    def reboot(self):
        import json
        import time
        self.sock.sendall((json.dumps({"v": 1, "id": self.tag + "-rb",
                                       "type": "ota", "op": "reboot"}) + "\n").encode())
        time.sleep(0.5)
        return self.wait_ready()

    def close(self):
        try:
            m = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            m.settimeout(2)
            m.connect(self.mon)
            m.recv(4096)
            m.sendall(b"quit\n")
            m.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def _u32(resp, index):
    try:
        raw = bytes.fromhex(resp["data"])
        return int.from_bytes(raw[index * 4:index * 4 + 4], "little")
    except Exception:
        return None


def state(resp):
    return _u32(resp, 0)


def version(resp):
    return tuple(_u32(resp, i) for i in (1, 2, 3, 4))


def _write_image(ecu, component, image):
    slot = len(image)
    trailer = slot - 0x28
    last = trailer
    while last > 0 and image[last - 1] == 0xFF:
        last -= 1
    for base, blob in ((0, image[:last]), (trailer, image[trailer:])):
        for off in range(0, len(blob), CHUNK):
            piece = blob[off:off + CHUNK]
            resp = ecu.call("write", component, data=piece.hex(), offset=base + off)
            if (resp or {}).get("status") != "OK":
                raise RuntimeError("write(%d)@%d failed: %r"
                                   % (component, base + off, resp))


def stage(ecu, component, image):
    if (ecu.call("start", component) or {}).get("status") != "OK":
        raise RuntimeError("start(%d) failed" % component)
    _write_image(ecu, component, image)
    if (ecu.call("finish", component) or {}).get("status") != "OK":
        raise RuntimeError("finish(%d) failed" % component)


def image_path(label, name):
    return os.path.join(OTA, label, name)


def fabricate(mode, component, reference_label):
    """Fabricate a malformed (or control) signed image into artifacts/ota/."""
    if component == "ns":
        key, name, ref_name = NS_KEY, "signed_ns.bin", "signed_ns.bin"
    else:
        key, name, ref_name = S_KEY, "signed_s.bin", "signed_s.bin"
    label = "b11-%s-%s" % (mode, component)
    out_dir = os.path.join(OTA, label)
    os.makedirs(out_dir, exist_ok=True)
    out = os.path.join(out_dir, name)
    ref = image_path(reference_label, ref_name)
    result = subprocess.run(
        ["python3", FABRICATE, "--imgtool-path", IMGT,
         "--reference", ref, "--key", key, "--mode", mode, "--out", out],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
    if result.returncode != 0:
        raise RuntimeError("fabricate(%s,%s) failed: %s"
                           % (mode, component,
                              result.stdout.decode("utf-8", "replace")))
    return out


def _boot(failures, tag):
    ecu = Ecu(tag)
    if not ecu.boot():
        failures.append("%s: did not boot" % tag)
        ecu.close()
        return None
    return ecu


def expect_rejected(failures, tag, component, image, expected_version):
    """Stage `image` and assert BL2 leaves the previous image in place."""
    ecu = _boot(failures, tag)
    if ecu is None:
        return
    try:
        stage(ecu, component, open(image, "rb").read())
        if (ecu.call("install") or {}).get("reason") != "OTA_REBOOT":
            failures.append("%s: install did not request reboot" % tag)
            return
        if not ecu.reboot():
            failures.append("%s: no boot after install" % tag)
            return
        q = ecu.call("query", component)
        if state(q) != 0 or version(q) != expected_version:
            failures.append("%s: swapped an invalid image (state=%r ver=%r)"
                            % (tag, state(q), version(q)))
    finally:
        ecu.close()


def case_correct(failures):
    ecu = _boot(failures, "correct")
    if ecu is None:
        return
    try:
        stage(ecu, NONSECURE, open(image_path("b05-ns", "signed_ns.bin"), "rb").read())
        if (ecu.call("install") or {}).get("reason") != "OTA_REBOOT":
            failures.append("correct: install did not request reboot")
            return
        if not ecu.reboot():
            failures.append("correct: no boot after install")
            return
        if state(ecu.call("query", NONSECURE)) != 5:
            failures.append("correct: NS not TRIAL after install")
        if (ecu.call("accept") or {}).get("status") != "OK":
            failures.append("correct: accept failed")
    finally:
        ecu.close()


def case_wrong_s(failures):
    """The secure image carries a wrong ID -> rejected, NS stays intact."""
    expect_rejected(failures, "crossed-s", SECURE,
                    fabricate("wrong", "s", "b05-s"), (2, 3, 1, 0))


CASES = [
    ("correct NS OTA", case_correct),
    ("wrong ID (NS)", lambda f: expect_rejected(
        f, "wrong-ns", NONSECURE, fabricate("wrong", "ns", "b05-ns"), (0, 0, 0, 0))),
    ("absent (NS)", lambda f: expect_rejected(
        f, "absent-ns", NONSECURE, fabricate("absent", "ns", "b05-ns"), (0, 0, 0, 0))),
    ("duplicate (NS)", lambda f: expect_rejected(
        f, "dup-ns", NONSECURE, fabricate("duplicate", "ns", "b05-ns"), (0, 0, 0, 0))),
    ("short (NS)", lambda f: expect_rejected(
        f, "short-ns", NONSECURE, fabricate("short", "ns", "b05-ns"), (0, 0, 0, 0))),
    ("long (NS)", lambda f: expect_rejected(
        f, "long-ns", NONSECURE, fabricate("long", "ns", "b05-ns"), (0, 0, 0, 0))),
    ("crossed (S wrong)", case_wrong_s),
]


def main():
    if not os.path.exists(image_path("b05-ns", "signed_ns.bin")):
        print("SKIP: OTA packages missing (run scripts/test.sh to sign them)")
        return 0
    os.makedirs(ARTIFACTS, exist_ok=True)
    failures = []
    for name, fn in CASES:
        print("== B11: %s ==" % name)
        try:
            fn(failures)
        except Exception as exc:  # noqa: BLE001 - keep the suite running
            failures.append("%s: exception: %r" % (name, exc))
    if failures:
        for failure in failures:
            print("FAIL:", failure, file=sys.stderr)
        return 1
    print("B11 E2E PASSED: correct HW ID accepted; wrong/absent/duplicate/"
          "short/long/crossed rejected with the previous image intact")
    return 0


if __name__ == "__main__":
    sys.exit(main())
