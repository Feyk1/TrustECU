"""Host unit tests for the B05 OTA contract, package and manifest bookkeeping.

Pure logic only (no QEMU): request building, query decoding, chunking, package
loading and the measurements manifest update/restore. The device round-trip is
covered by tests/qemu/run_b05.py.
"""

import json
import os
import sys
import tempfile
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from host.bridge.ota import OtaClient, OtaError  # noqa: E402
from host.common import ota  # noqa: E402
from host.verifier.measurements import load_manifest  # noqa: E402


def _u32(value):
    return int(value).to_bytes(4, "little")


def _query_hex(state, version, max_size):
    return b"".join(_u32(v) for v in (state,) + tuple(version) + (max_size,)).hex()


def _write_package(directory, label="t", with_images=True):
    manifest = {
        "schema": 1,
        "algorithm": "SHA256",
        "label": label,
        "components": [
            {"sw_type": "SPE", "measurement_value": "aa" * 32,
             "version": "2.3.1", "security_counter": 1},
            {"sw_type": "NSPE", "measurement_value": "bb" * 32,
             "version": "0.1.0", "security_counter": 2},
        ],
    }
    with open(os.path.join(directory, "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh)
    if with_images:
        for name in ("signed_s.bin", "signed_ns.bin"):
            with open(os.path.join(directory, name), "wb") as fh:
                fh.write(b"\x00" * 8)
    return manifest


class BuildRequestTest(unittest.TestCase):
    def test_component_and_offset(self):
        req = ota.build("id", ota.OP_WRITE, component=1, data_hex="abcd", offset=512)
        self.assertEqual(req["type"], "ota")
        self.assertEqual(req["op"], "write")
        self.assertEqual(req["component"], 1)
        self.assertEqual(req["data"], "abcd")
        self.assertEqual(req["offset"], 512)

    def test_componentless_ops(self):
        req = ota.build("id", ota.OP_INSTALL)
        self.assertNotIn("component", req)
        self.assertNotIn("data", req)

    def test_reject_error(self):
        req = ota.build("id", ota.OP_REJECT, error=7)
        self.assertEqual(req["error"], 7)


class ParseQueryTest(unittest.TestCase):
    def test_ready_secure(self):
        info = ota.parse_query(_query_hex(0, (2, 3, 1, 0), 0x80000))
        self.assertEqual(info["state"], ota.STATE_READY)
        self.assertEqual(info["state_name"], "READY")
        self.assertEqual(info["version"], (2, 3, 1, 0))
        self.assertEqual(info["max_size"], 0x80000)

    def test_trial_nonsecure(self):
        info = ota.parse_query(_query_hex(5, (0, 1, 0, 0), 0x80000))
        self.assertEqual(info["state_name"], "TRIAL")
        self.assertEqual(ota.format_version(info["version"]), "0.1.0")

    def test_short_payload(self):
        self.assertIsNone(ota.parse_query("00" * 8))
        self.assertIsNone(ota.parse_query(None))


class ChunksTest(unittest.TestCase):
    def test_offsets_and_sizes(self):
        image = bytes(range(256)) * 3  # 768 bytes
        pieces = list(ota.chunks(image, size=512))
        self.assertEqual([off for off, _ in pieces], [0, 512])
        self.assertEqual(bytes.fromhex(pieces[0][1]), image[:512])
        self.assertEqual(bytes.fromhex(pieces[1][1]), image[512:])

    def test_invalid_size(self):
        with self.assertRaises(ValueError):
            list(ota.chunks(b"x", size=0))
        with self.assertRaises(ValueError):
            list(ota.chunks(b"x", size=2048))


class PackageTest(unittest.TestCase):
    def test_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write_package(tmp)
            package = ota.load_package(tmp)
            self.assertIn("s", package["images"])
            self.assertIn("ns", package["images"])
            self.assertEqual(package["manifest"]["label"], "t")

    def test_missing_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ota.OtaPackageError):
                ota.load_package(tmp)

    def test_no_images(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write_package(tmp, with_images=False)
            with self.assertRaises(ota.OtaPackageError):
                ota.load_package(tmp)

    def test_measurements_document_is_valid(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = _write_package(tmp)
            document = ota.measurements_document(manifest)
            path = os.path.join(tmp, "measurements.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(document, fh)
            loaded = load_manifest(path)
            self.assertEqual(loaded["SPE"]["measurement_value"], bytes.fromhex("aa" * 32))
            self.assertEqual(loaded["NSPE"]["measurement_value"], bytes.fromhex("bb" * 32))


class FakeSession:
    def __init__(self, measurements_path):
        self.measurements_path = measurements_path

    def reload_measurements(self, path=None):
        if path is not None:
            self.measurements_path = path


class ManifestBookkeepingTest(unittest.TestCase):
    def test_pin_and_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            paths = {"measurements": os.path.join(tmp, "measurements.json")}
            original = ota.measurements_document(
                {"schema": 1, "algorithm": "SHA256", "components": [
                    {"sw_type": "SPE", "measurement_value": "00" * 32, "version": "2.3.1"},
                    {"sw_type": "NSPE", "measurement_value": "11" * 32, "version": "0.0.0"},
                ]})
            with open(paths["measurements"], "w", encoding="utf-8") as fh:
                json.dump(original, fh)
            before = open(paths["measurements"], "rb").read()

            package_dir = os.path.join(tmp, "pkg")
            os.makedirs(package_dir)
            _write_package(package_dir)
            client = OtaClient(FakeSession(paths["measurements"]), package_dir,
                               paths["measurements"])
            client._pin_package_measurements()
            pinned = load_manifest(paths["measurements"])
            self.assertEqual(pinned["NSPE"]["measurement_value"], bytes.fromhex("bb" * 32))

            client._restore_measurements()
            self.assertEqual(open(paths["measurements"], "rb").read(), before)

    def test_component_selection(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write_package(tmp)
            client = OtaClient(FakeSession(os.path.join(tmp, "m.json")), tmp)
            self.assertEqual(client._components("ns"), [ota.COMPONENT_NONSECURE])
            self.assertEqual(client._components("s"), [ota.COMPONENT_SECURE])
            self.assertEqual(client._components("both"),
                             [ota.COMPONENT_SECURE, ota.COMPONENT_NONSECURE])
            with self.assertRaises(OtaError):
                client._components("xx")


if __name__ == "__main__":
    unittest.main()
