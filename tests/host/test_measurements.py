"""Host unit tests for the B14 measured-boot manifest and comparison.

These cover the manifest loader and the SW_COMPONENTS comparison without
invoking `check_iat` or a device. The real signature/format path and the
fabricated negative token are exercised by `tests/qemu/run_b14.py`.
"""

import json
import os
import sys
import tempfile
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from host.verifier import expected  # noqa: E402
from host.verifier import iat  # noqa: E402
from host.verifier import measurements  # noqa: E402


def _b(value):
    """Serialize bytes the way check_iat prints them (``b'<hex>'``)."""
    return "b'%s'" % value.hex().upper()


def _sw(sw_type, measurement, version="1.0.0"):
    return {
        "SW_COMPONENT_TYPE": sw_type,
        "MEASUREMENT_VALUE": _b(measurement),
        "SIGNER_ID": _b(b"\x11" * 32),
        "SW_COMPONENT_VERSION": version,
        "MEASUREMENT_DESCRIPTION": expected.MEASUREMENT_DESCRIPTION,
    }


def _claims(nonce, sw_components):
    return {
        "CHALLENGE": _b(nonce),
        "BOOT_SEED": _b(expected.EXPECTED_BOOT_SEED),
        "IMPLEMENTATION_ID": _b(expected.EXPECTED_IMPLEMENTATION_ID),
        "INSTANCE_ID": _b(b"\x01" + b"\x02" * 32),
        "SECURITY_LIFECYCLE": "sl_secured_3000",
        "CLIENT_ID": -1,
        "PROFILE_ID": expected.EXPECTED_PROFILE_ID,
        "SW_COMPONENTS": sw_components,
    }


def _expected(spe, ns):
    return {
        "SPE": {"measurement_value": spe, "version": "2.3.1"},
        "NSPE": {"measurement_value": ns, "version": "0.0.0"},
    }


class ManifestLoaderTests(unittest.TestCase):
    def setUp(self):
        self.spe = b"\x01" * expected.MEASUREMENT_LEN
        self.ns = b"\x02" * expected.MEASUREMENT_LEN
        self._paths = []

    def tearDown(self):
        for path in self._paths:
            if os.path.exists(path):
                os.unlink(path)

    def _write(self, document):
        handle, path = tempfile.mkstemp(suffix=".json")
        os.close(handle)
        with open(path, "w") as stream:
            json.dump(document, stream)
        self._paths.append(path)
        return path

    def _valid_document(self):
        return {
            "schema": measurements.SUPPORTED_SCHEMA,
            "algorithm": "SHA256",
            "components": [
                {"sw_type": "SPE", "version": "2.3.1",
                 "measurement_value": self.spe.hex()},
                {"sw_type": "NSPE", "version": "0.0.0",
                 "measurement_value": self.ns.hex()},
            ],
        }

    def test_valid_manifest(self):
        loaded = measurements.load_manifest(self._write(self._valid_document()))
        self.assertEqual(loaded["SPE"]["measurement_value"], self.spe)
        self.assertEqual(loaded["NSPE"]["measurement_value"], self.ns)
        self.assertEqual(loaded["SPE"]["version"], "2.3.1")

    def test_rejects_unknown_schema(self):
        document = self._valid_document()
        document["schema"] = 2
        with self.assertRaises(measurements.MeasurementManifestError):
            measurements.load_manifest(self._write(document))

    def test_rejects_unknown_algorithm(self):
        document = self._valid_document()
        document["algorithm"] = "SHA384"
        with self.assertRaises(measurements.MeasurementManifestError):
            measurements.load_manifest(self._write(document))

    def test_rejects_missing_type(self):
        document = self._valid_document()
        document["components"] = [document["components"][0]]
        with self.assertRaises(measurements.MeasurementManifestError):
            measurements.load_manifest(self._write(document))

    def test_rejects_duplicate_type(self):
        document = self._valid_document()
        document["components"].append(dict(document["components"][0]))
        with self.assertRaises(measurements.MeasurementManifestError):
            measurements.load_manifest(self._write(document))

    def test_rejects_short_measurement(self):
        document = self._valid_document()
        document["components"][0]["measurement_value"] = "00" * 31
        with self.assertRaises(measurements.MeasurementManifestError):
            measurements.load_manifest(self._write(document))

    def test_rejects_bad_hex(self):
        document = self._valid_document()
        document["components"][0]["measurement_value"] = "not-hex"
        with self.assertRaises(measurements.MeasurementManifestError):
            measurements.load_manifest(self._write(document))


class MeasurementComparisonTests(unittest.TestCase):
    def setUp(self):
        self.nonce = os.urandom(32)
        self.spe = b"\x0a" * expected.MEASUREMENT_LEN
        self.ns = b"\x0b" * expected.MEASUREMENT_LEN
        self.expected = _expected(self.spe, self.ns)

    def _validate(self, components, expected_measurements):
        iat._validate_claims(
            _claims(self.nonce, components), self.nonce,
            expected.EXPECTED_BOOT_SEED, expected.EXPECTED_IMPLEMENTATION_ID,
            None, expected_measurements)

    def test_matching_measurements_pass(self):
        self._validate([_sw("SPE", self.spe), _sw("NSPE", self.ns)],
                       self.expected)

    def test_wrong_spe_measurement_rejected(self):
        with self.assertRaises(iat.AttestationError):
            self._validate([_sw("SPE", b"\xff" * 32), _sw("NSPE", self.ns)],
                           self.expected)

    def test_wrong_nspe_measurement_rejected(self):
        with self.assertRaises(iat.AttestationError):
            self._validate([_sw("SPE", self.spe), _sw("NSPE", b"\xff" * 32)],
                           self.expected)

    def test_missing_component_rejected(self):
        with self.assertRaises(iat.AttestationError):
            self._validate([_sw("SPE", self.spe)], self.expected)

    def test_short_measurement_rejected(self):
        with self.assertRaises(iat.AttestationError):
            self._validate([_sw("SPE", self.spe[:16]), _sw("NSPE", self.ns)],
                           self.expected)

    def test_no_components_rejected(self):
        with self.assertRaises(iat.AttestationError):
            self._validate([], self.expected)

    def test_order_independent(self):
        self._validate([_sw("NSPE", self.ns), _sw("SPE", self.spe)],
                       self.expected)

    def test_extra_component_tolerated(self):
        self._validate([_sw("SPE", self.spe), _sw("NSPE", self.ns),
                        _sw("BL2", b"\x0c" * 32)], self.expected)

    def test_none_keeps_b06_semantics(self):
        # Without expected measurements the low-level verifier does not compare.
        self._validate([_sw("SPE", b"\xff" * 32)], None)


if __name__ == "__main__":
    unittest.main()
