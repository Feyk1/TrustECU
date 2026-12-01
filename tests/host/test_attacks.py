"""Host tests for the B07 attack recorder and report (no QEMU)."""

import json
import os
import sys
import tempfile
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from host.bridge import attacks  # noqa: E402
from host.bridge.eventlog import EventLog  # noqa: E402


class RecorderTests(unittest.TestCase):
    def test_record_writes_evidence_report_and_eventlog(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            report_path = os.path.join(tmpdir, "report.jsonl")
            evidence_dir = os.path.join(tmpdir, "evidence")
            log_path = os.path.join(tmpdir, "event.log")
            eventlog = EventLog(log_path)
            outcome = attacks.outcome(
                "A99", "test attack", "DENY", "DENY", True,
                "host", "DENY", detail={"foo": "bar"})
            attacks.record_attack(eventlog, report_path, evidence_dir, outcome,
                                 evidence_text="hello evidence")
            # evidence file
            evidence_path = os.path.join(evidence_dir, "A99.log")
            self.assertTrue(os.path.exists(evidence_path))
            with open(evidence_path) as handle:
                self.assertEqual(handle.read(), "hello evidence")
            # report line
            self.assertTrue(os.path.exists(report_path))
            with open(report_path) as handle:
                lines = [json.loads(line) for line in handle if line.strip()]
            self.assertEqual(len(lines), 1)
            self.assertEqual(lines[0]["attack"], "A99")
            self.assertTrue(lines[0]["passed"])
            self.assertEqual(lines[0]["evidence"], evidence_path)
            # event log
            with open(log_path) as handle:
                entries = [json.loads(line) for line in handle if line.strip()]
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["source"], "HOST")
            self.assertEqual(entries[0]["event"], "attack.A99")
            self.assertEqual(entries[0]["result"], "DENY")
            self.assertTrue(entries[0]["detail"]["passed"])

    def test_write_summary(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            report_path = os.path.join(tmpdir, "report.jsonl")
            summary_path = os.path.join(tmpdir, "summary.md")
            with open(report_path, "w") as handle:
                handle.write(json.dumps(attacks.outcome(
                    "A01", "replay", "REPLAY", "REPLAY", True,
                    "device:vehicle_policy", "REPLAY")) + "\n")
                handle.write(json.dumps(attacks.outcome(
                    "A02", "forge", "BAD_SIGNATURE", "OK", False,
                    "device:vehicle_policy", "BAD_SIGNATURE")) + "\n")
            attacks.write_summary(report_path, summary_path)
            with open(summary_path) as handle:
                text = handle.read()
            self.assertIn("Total: 2", text)
            self.assertIn("Passed: 1", text)
            self.assertIn("Failed: 1", text)
            self.assertIn("A01", text)
            self.assertIn("A02", text)

    def test_live_actions_known(self):
        self.assertIn("replay", attacks.LIVE_ACTIONS)
        self.assertIn("gate_bypass", attacks.LIVE_ACTIONS)
        self.assertIn("audit_clear", attacks.LIVE_ACTIONS)
        with self.assertRaises(ValueError):
            attacks.run_live_attack(object(), "nope")

    def test_live_replay_returns_an_outcome(self):
        class FakeSession:
            def replay_flow(self, payload):
                return ({"status": "OK", "reason": "VEHICLE_OK"}, 1,
                        {"status": "DENY", "reason": "REPLAY"}, 2)

        result = attacks.run_live_attack(FakeSession(), "replay")
        self.assertEqual(result["attack"], "A01")
        self.assertTrue(result["passed"])
        self.assertEqual(result["result"], "REPLAY")


if __name__ == "__main__":
    unittest.main()