"""Host tests for the B10 challenge-response envelope (domain TRUSTECU-CMD-v2).

Pure crypto only: the digest binds challenge, cmd, counter and payload, and a
signature is valid only for the exact tuple. The device flow is exercised by
tests/qemu/run_b10.py.
"""

import hashlib
import os
import sys
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

from host.common import envelope  # noqa: E402

CHALLENGE = bytes(range(32))


class ChallengeEnvelopeTest(unittest.TestCase):
    def setUp(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.pub = self.key.public_key()

    def test_digest_binds_fields(self):
        expected = hashlib.sha256(
            b"TRUSTECU-CMD-v2" + CHALLENGE + (1).to_bytes(4, "little")
            + (7).to_bytes(4, "little") + b"payload"
        ).digest()
        self.assertEqual(envelope.command_digest_v2(CHALLENGE, 1, 7, b"payload"),
                         expected)

    def test_v2_differs_from_v1(self):
        self.assertNotEqual(envelope.command_digest_v2(CHALLENGE, 1, 7, b"x"),
                            envelope.command_digest(1, 7, b"x"))

    def test_sign_verify(self):
        signature = envelope.sign_command_v2(self.key, 1, 7, CHALLENGE, b"payload")
        self.assertEqual(len(signature), envelope.SIG_LEN)
        self.assertTrue(envelope.verify_command_v2(
            self.pub, CHALLENGE, 1, 7, b"payload", signature))

    def test_wrong_challenge(self):
        signature = envelope.sign_command_v2(self.key, 1, 7, CHALLENGE, b"payload")
        self.assertFalse(envelope.verify_command_v2(
            self.pub, bytes(32), 1, 7, b"payload", signature))

    def test_wrong_cmd(self):
        signature = envelope.sign_command_v2(self.key, 1, 7, CHALLENGE, b"payload")
        self.assertFalse(envelope.verify_command_v2(
            self.pub, CHALLENGE, 2, 7, b"payload", signature))

    def test_wrong_counter(self):
        signature = envelope.sign_command_v2(self.key, 1, 7, CHALLENGE, b"payload")
        self.assertFalse(envelope.verify_command_v2(
            self.pub, CHALLENGE, 1, 8, b"payload", signature))

    def test_wrong_payload(self):
        signature = envelope.sign_command_v2(self.key, 1, 7, CHALLENGE, b"payload")
        self.assertFalse(envelope.verify_command_v2(
            self.pub, CHALLENGE, 1, 7, b"other", signature))


if __name__ == "__main__":
    unittest.main()
