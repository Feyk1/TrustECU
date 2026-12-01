"""Envelope tests for the TrustECU command contract (B02, host only).

These lock the digest layout and the 64-byte signature format before the same
values are exercised against the real secure partition in QEMU.
"""

import hashlib
import unittest

from cryptography.hazmat.primitives.asymmetric import ec

import vehicle_signing as vs


class EnvelopeTest(unittest.TestCase):
    def setUp(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.pub = self.key.public_key()
        self.payload = b"TRUSTECU-CAL-001"

    def test_sign_verify_round_trip(self):
        sig = vs.sign_command(self.key, 1, 1, self.payload)
        self.assertEqual(len(sig), vs.SIG_LEN)
        self.assertTrue(vs.verify_command(self.pub, 1, 1, self.payload, sig))

    def test_payload_binding(self):
        sig = vs.sign_command(self.key, 1, 1, self.payload)
        self.assertFalse(vs.verify_command(self.pub, 1, 1, self.payload + b"x", sig))

    def test_counter_binding(self):
        sig = vs.sign_command(self.key, 1, 1, self.payload)
        self.assertFalse(vs.verify_command(self.pub, 1, 2, self.payload, sig))

    def test_command_binding(self):
        sig = vs.sign_command(self.key, 1, 1, self.payload)
        self.assertFalse(vs.verify_command(self.pub, 2, 1, self.payload, sig))

    def test_domain_separation(self):
        # Without the domain prefix the digest must change, so a signature
        # for one protocol cannot be replayed into another context.
        no_domain = ((1).to_bytes(4, "little")
                     + (1).to_bytes(4, "little")
                     + self.payload)
        self.assertNotEqual(vs.command_digest(1, 1, self.payload),
                            hashlib.sha256(no_domain).digest())

    def test_rejects_short_signature(self):
        self.assertFalse(vs.verify_command(self.pub, 1, 1, self.payload, b"\x00" * 63))


if __name__ == "__main__":
    unittest.main()
