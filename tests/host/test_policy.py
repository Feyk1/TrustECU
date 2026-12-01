"""Policy reference model for TrustECU vehicle_policy (B02, host only).

This mirrors the decision order and thresholds implemented in
secure/vehicle_policy/tfm_vehicle_policy.c so the intended semantics are
locked independently of the firmware. The QEMU integration test exercises the
real C; this model catches logic drift early and documents the policy.

Reason values match vehicle_reason_t in vehicle_policy_api.h.
"""

import unittest

OK = 0
BAD_SIGNATURE = 1
REPLAY = 2
NOT_PERMITTED = 3
BAD_STATE = 4
RANGE = 5
INTERNAL = 6

CMD_CALIBRATE = 1
PAYLOAD_MIN = 1
PAYLOAD_MAX = 64
MAX_SIG_FAILURES = 3


class Policy:
    def __init__(self):
        self.last_counter = 0
        self.consecutive_failures = 0
        self.allowed = 0
        self.denied = 0

    def execute(self, cmd, counter, payload_len, signature_ok):
        # 1. Signature first: unauthenticated callers learn nothing else.
        if not signature_ok:
            self.consecutive_failures += 1
            self.denied += 1
            if self.consecutive_failures >= MAX_SIG_FAILURES:
                return NOT_PERMITTED
            return BAD_SIGNATURE
        self.consecutive_failures = 0

        # 2. Command allowlist.
        if cmd != CMD_CALIBRATE:
            self.denied += 1
            return NOT_PERMITTED

        # 3. Parameter range.
        if payload_len < PAYLOAD_MIN or payload_len > PAYLOAD_MAX:
            self.denied += 1
            return RANGE

        # 4. Strictly increasing replay counter.
        if counter <= self.last_counter:
            self.denied += 1
            return REPLAY

        # 5-7. Write-before, CMAC, commit (side effect modelled as last update).
        self.last_counter = counter
        self.allowed += 1
        return OK


class PolicyTest(unittest.TestCase):
    def setUp(self):
        self.policy = Policy()

    def test_valid_command(self):
        self.assertEqual(self.policy.execute(CMD_CALIBRATE, 1, 16, True), OK)
        self.assertEqual(self.policy.last_counter, 1)
        self.assertEqual(self.policy.allowed, 1)

    def test_replay_same_counter(self):
        self.assertEqual(self.policy.execute(CMD_CALIBRATE, 1, 16, True), OK)
        self.assertEqual(self.policy.execute(CMD_CALIBRATE, 1, 16, True), REPLAY)

    def test_lower_counter(self):
        self.assertEqual(self.policy.execute(CMD_CALIBRATE, 5, 16, True), OK)
        self.assertEqual(self.policy.execute(CMD_CALIBRATE, 4, 16, True), REPLAY)
        self.assertEqual(self.policy.execute(CMD_CALIBRATE, 0, 16, True), REPLAY)

    def test_bad_signature(self):
        self.assertEqual(self.policy.execute(CMD_CALIBRATE, 1, 16, False),
                         BAD_SIGNATURE)
        self.assertEqual(self.policy.last_counter, 0)

    def test_attempt_limit_then_valid_recovers(self):
        for _ in range(MAX_SIG_FAILURES - 1):
            self.assertEqual(self.policy.execute(CMD_CALIBRATE, 1, 16, False),
                             BAD_SIGNATURE)
        self.assertEqual(self.policy.execute(CMD_CALIBRATE, 1, 16, False),
                         NOT_PERMITTED)
        # A valid signature proves ownership and clears the counter.
        self.assertEqual(self.policy.execute(CMD_CALIBRATE, 1, 16, True), OK)
        self.assertEqual(self.policy.consecutive_failures, 0)

    def test_disallowed_command(self):
        self.assertEqual(self.policy.execute(0x99, 1, 16, True), NOT_PERMITTED)

    def test_payload_range(self):
        self.assertEqual(self.policy.execute(CMD_CALIBRATE, 1, 0, True), RANGE)
        self.assertEqual(self.policy.execute(CMD_CALIBRATE, 2, 65, True), RANGE)
        self.assertEqual(self.policy.execute(CMD_CALIBRATE, 3, 64, True), OK)

    def test_denied_counter(self):
        self.policy.execute(CMD_CALIBRATE, 1, 16, True)
        self.policy.execute(CMD_CALIBRATE, 1, 16, True)
        self.assertEqual(self.policy.denied, 1)


if __name__ == "__main__":
    unittest.main()
