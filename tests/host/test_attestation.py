"""Host unit tests for the B06 attestation verifier and gate.

These cover the claim policy and the gate state machine without invoking
`check_iat`; the real signature/format verification is exercised by
`tests/qemu/run_b06.py` against a device-produced token.
"""

import os
import sys
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from host.verifier import expected  # noqa: E402
from host.verifier import gate as gate_mod  # noqa: E402
from host.verifier import iat  # noqa: E402


def _b(value):
    """Serialize bytes the way check_iat prints them (``b'<hex>'``)."""
    return "b'%s'" % value.hex().upper()


def _claims(nonce, boot_seed=None, implementation_id=None, instance_id=None,
            lifecycle="sl_secured_3000", client_id=-1, no_measurements=1,
            profile_id=expected.EXPECTED_PROFILE_ID, sw_components=None):
    claims = {
        "CHALLENGE": _b(nonce),
        "BOOT_SEED": _b(boot_seed if boot_seed is not None
                        else expected.EXPECTED_BOOT_SEED),
        "IMPLEMENTATION_ID": _b(implementation_id if implementation_id is not None
                                else expected.EXPECTED_IMPLEMENTATION_ID),
        "INSTANCE_ID": _b(instance_id if instance_id is not None else b"\x01" + b"\x02" * 32),
        "SECURITY_LIFECYCLE": lifecycle,
        "CLIENT_ID": client_id,
        "NO_MEASUREMENTS": no_measurements,
        "PROFILE_ID": profile_id,
    }
    if sw_components is not None:
        claims["SW_COMPONENTS"] = sw_components
    return claims


class DeriveInstanceIdTests(unittest.TestCase):
    def test_length_and_prefix(self):
        pub = os.path.join(_ROOT, "artifacts", "test-keys", "iak-device-pub.pem")
        if not os.path.exists(pub):
            self.skipTest("custom IAK public key not generated; run make build")
        with open(pub, "rb") as handle:
            instance_id = expected.derive_instance_id(handle.read())
        self.assertEqual(len(instance_id), expected.INSTANCE_ID_LEN)
        self.assertEqual(instance_id[0], 0x01)

    def test_deterministic(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import serialization
        key = ec.generate_private_key(ec.SECP256R1())
        pem = key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo)
        self.assertEqual(expected.derive_instance_id(pem),
                         expected.derive_instance_id(pem))


class AsBytesTests(unittest.TestCase):
    def test_decodes_hex(self):
        self.assertEqual(iat._as_bytes("b'07060504'"), b"\x07\x06\x05\x04")

    def test_lowercase(self):
        self.assertEqual(iat._as_bytes("b'aabb'"), b"\xaa\xbb")

    def test_passthrough_non_bytes(self):
        self.assertEqual(iat._as_bytes("sl_secured_3000"), "sl_secured_3000")
        self.assertEqual(iat._as_bytes(1), 1)


class ValidateClaimsTests(unittest.TestCase):
    def setUp(self):
        self.nonce = os.urandom(32)
        self.instance_id = b"\x01" + os.urandom(32)

    def test_valid_claims_pass(self):
        iat._validate_claims(
            _claims(self.nonce, instance_id=self.instance_id), self.nonce,
            expected.EXPECTED_BOOT_SEED, expected.EXPECTED_IMPLEMENTATION_ID,
            self.instance_id)

    def test_wrong_nonce(self):
        with self.assertRaises(iat.AttestationError):
            iat._validate_claims(
                _claims(self.nonce, instance_id=self.instance_id), os.urandom(32),
                expected.EXPECTED_BOOT_SEED, expected.EXPECTED_IMPLEMENTATION_ID,
                self.instance_id)

    def test_wrong_boot_seed(self):
        with self.assertRaises(iat.AttestationError):
            iat._validate_claims(
                _claims(self.nonce, boot_seed=b"\x00" * 32,
                        instance_id=self.instance_id), self.nonce,
                expected.EXPECTED_BOOT_SEED, expected.EXPECTED_IMPLEMENTATION_ID,
                self.instance_id)

    def test_wrong_implementation_id(self):
        with self.assertRaises(iat.AttestationError):
            iat._validate_claims(
                _claims(self.nonce, implementation_id=b"\x00" * 32,
                        instance_id=self.instance_id), self.nonce,
                expected.EXPECTED_BOOT_SEED, expected.EXPECTED_IMPLEMENTATION_ID,
                self.instance_id)

    def test_malformed_instance_id(self):
        with self.assertRaises(iat.AttestationError):
            iat._validate_claims(
                _claims(self.nonce, instance_id=b"\x00" * 33), self.nonce,
                expected.EXPECTED_BOOT_SEED, expected.EXPECTED_IMPLEMENTATION_ID,
                None)

    def test_instance_id_mismatch(self):
        other = b"\x01" + os.urandom(32)
        with self.assertRaises(iat.AttestationError):
            iat._validate_claims(
                _claims(self.nonce, instance_id=self.instance_id), self.nonce,
                expected.EXPECTED_BOOT_SEED, expected.EXPECTED_IMPLEMENTATION_ID,
                other)

    def test_debug_lifecycle_rejected(self):
        with self.assertRaises(iat.AttestationError):
            iat._validate_claims(
                _claims(self.nonce, instance_id=self.instance_id,
                        lifecycle="sl_non_psa_rot_debug_4000"), self.nonce,
                expected.EXPECTED_BOOT_SEED, expected.EXPECTED_IMPLEMENTATION_ID,
                self.instance_id)

    def test_secure_caller_rejected(self):
        with self.assertRaises(iat.AttestationError):
            iat._validate_claims(
                _claims(self.nonce, instance_id=self.instance_id, client_id=2),
                self.nonce, expected.EXPECTED_BOOT_SEED,
                expected.EXPECTED_IMPLEMENTATION_ID, self.instance_id)

    def test_sw_components_accepted_in_b06(self):
        # MCUboot measures the images, so a real token carries SW_COMPONENTS.
        # B06 must accept them (it does not yet pin their hashes; that is B14).
        iat._validate_claims(
            _claims(self.nonce, instance_id=self.instance_id, sw_components=[]),
            self.nonce, expected.EXPECTED_BOOT_SEED,
            expected.EXPECTED_IMPLEMENTATION_ID, self.instance_id)

    def test_wrong_profile_rejected(self):
        with self.assertRaises(iat.AttestationError):
            iat._validate_claims(
                _claims(self.nonce, instance_id=self.instance_id,
                        profile_id="tag:arm.com,2023:psa#tfm"), self.nonce,
                expected.EXPECTED_BOOT_SEED, expected.EXPECTED_IMPLEMENTATION_ID,
                self.instance_id)


class VerifyTokenGuardsTests(unittest.TestCase):
    def test_nonce_must_be_32_bytes(self):
        with self.assertRaises(iat.AttestationError):
            iat.verify_token(b"token", b"short", "/does/not/exist")

    def test_token_must_not_exceed_max(self):
        with self.assertRaises(iat.AttestationError):
            iat.verify_token(b"\x00" * (expected.MAX_TOKEN_LEN + 1),
                             b"\x00" * 32, "/does/not/exist")


class AttestationGateTests(unittest.TestCase):
    def test_closed_by_default(self):
        gate = gate_mod.AttestationGate()
        self.assertFalse(gate.attested)

    def test_record_opens_and_invalidate_closes(self):
        gate = gate_mod.AttestationGate()
        gate.record({"CHALLENGE": "x"})
        self.assertTrue(gate.attested)
        self.assertEqual(gate.claims, {"CHALLENGE": "x"})
        gate.invalidate()
        self.assertFalse(gate.attested)
        self.assertIsNone(gate.claims)

    def test_fail_keeps_closed_and_records_reason(self):
        gate = gate_mod.AttestationGate()
        gate.fail("bad boot seed")
        self.assertFalse(gate.attested)
        self.assertEqual(gate.failure, "bad boot seed")


if __name__ == "__main__":
    unittest.main()
