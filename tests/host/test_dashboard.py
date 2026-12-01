"""Host tests for the B04 dashboard API (no QEMU, no browser).

Inject a fake BridgeSession into ``create_app`` and drive it with the FastAPI
TestClient: state, attestation, command dispatch and error paths. Also assert the
state document carries no private key or ITS content.
"""

import os
import sys
import unittest
import unittest.mock

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from fastapi.testclient import TestClient  # noqa: E402

from host.common import models, ota  # noqa: E402
from host.dashboard.app import create_app  # noqa: E402


def _u32(value):
    return int(value).to_bytes(4, "little")


def _query(state, version=(2, 3, 1, 0), max_size=0x80000):
    return b"".join(_u32(v) for v in (state,) + tuple(version) + (max_size,)).hex()


class FakeGate:
    attested = True
    claims = {
        "BOOT_SEED": "b'aa'",
        "INSTANCE_ID": "b'bb'",
        "IMPLEMENTATION_ID": "b'cc'",
        "SECURITY_LIFECYCLE": 0x3000,
        "CLIENT_ID": 1,
        "SW_COMPONENTS": [
            {"SW_COMPONENT_TYPE": "SPE", "MEASUREMENT_VALUE": "b'%s'" % ("11" * 32),
             "SW_COMPONENT_VERSION": "2.3.1"},
            {"SW_COMPONENT_TYPE": "NSPE", "MEASUREMENT_VALUE": "b'%s'" % ("22" * 32),
             "SW_COMPONENT_VERSION": "0.0.0"},
        ],
    }


class FakeTransport:
    def wait_for(self, needle, timeout):
        return "ok"


class FakeSession:
    measurements_path = "artifacts/measurements.json"
    expected_measurements = {
        "SPE": {"measurement_value": bytes.fromhex("11" * 32), "version": "2.3.1"},
        "NSPE": {"measurement_value": bytes.fromhex("22" * 32), "version": "0.0.0"},
    }
    gate = FakeGate()
    transport = FakeTransport()

    def state(self):
        return ({"allowed": 2, "denied": 1, "last_counter": 3},
                {"reason": models.REASON_OK}, 1)

    def read(self, did):
        if did == models.DID_VIN:
            return ({"reason": models.REASON_OK,
                     "data": models.DEFAULT_VIN.encode().hex()}, 1)
        return ({"reason": models.REASON_OK,
                 "data": models.DEFAULT_SW_VERSION.encode().hex()}, 1)

    def ota_request(self, op, component=None, data_hex=None, offset=None, error=None):
        if op == ota.OP_QUERY:
            return ({"reason": models.REASON_OK, "data": _query(0)}, 1)
        return ({"reason": models.REASON_OK, "data": ""}, 1)

    def attest(self, nonce=None):
        return (self.gate.claims, {"reason": models.REASON_OK}, 1)

    def sync(self):
        return {"last_counter": 3}

    def auth(self, payload):
        return ({"status": "OK", "reason": models.REASON_OK, "data": "mac"}, 1)

    def auth_v2(self, payload):
        return self.auth(payload)

    def calibrate(self, payload):
        return self.auth(payload)

    def reset(self, payload=b"reset"):
        return self.auth(payload)

    def forge(self, payload):
        return ({"status": "DENY", "reason": models.REASON_BAD_SIGNATURE}, 1)

    def replay_flow(self, payload):
        return (self.auth(payload)[0], 1,
                {"status": "DENY", "reason": models.REASON_REPLAY}, 1)


class DashboardTest(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(create_app(FakeSession()))

    def test_index_served(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("TrustECU", response.text)

    def test_state(self):
        document = self.client.get("/api/state").json()
        self.assertEqual(document["connection"], "connected")
        self.assertEqual(document["counters"]["last_counter"], 3)
        self.assertEqual(document["vin"], models.DEFAULT_VIN)
        self.assertTrue(document["attestation"]["attested"])
        self.assertEqual(document["ota"]["non_secure"]["state"], "READY")
        self.assertIn("TLV 0x00A4", document["panels"]["hardware_id"])
        self.assertIn("AES-256", document["panels"]["encryption"])
        self.assertIn("SPE", document["measurements"])

    def test_no_private_material(self):
        body = self.client.get("/api/state").text
        self.assertNotIn("PRIVATE KEY", body)
        self.assertNotIn("private_key", body)

    def test_attest(self):
        document = self.client.post("/api/attest").json()
        self.assertTrue(document["ok"])
        self.assertEqual(document["claims"]["instance_id"], "bb")

    def test_command_auth(self):
        document = self.client.post("/api/command", json={"action": "auth"}).json()
        self.assertEqual(document["status"], "OK")
        self.assertEqual(document["reason"], models.REASON_OK)

    def test_command_challenge(self):
        document = self.client.post("/api/command",
                                    json={"action": "challenge"}).json()
        self.assertEqual(document["reason"], models.REASON_OK)

    def test_command_forge(self):
        document = self.client.post("/api/command", json={"action": "forge"}).json()
        self.assertEqual(document["reason"], models.REASON_BAD_SIGNATURE)

    def test_command_replay(self):
        document = self.client.post("/api/command",
                                    json={"action": "force_replay"}).json()
        self.assertEqual(document["second"]["reason"], models.REASON_REPLAY)

    def test_command_unknown(self):
        response = self.client.post("/api/command", json={"action": "nope"})
        self.assertEqual(response.status_code, 400)

    def test_ota_status(self):
        document = self.client.post("/api/ota", json={"action": "status"}).json()
        self.assertEqual(document["secure"]["state"], "READY")

    def test_ota_unknown(self):
        response = self.client.post("/api/ota", json={"action": "nope"})
        self.assertEqual(response.status_code, 400)

    def test_attack_unknown(self):
        response = self.client.post("/api/attack", json={"action": "nope"})
        self.assertEqual(response.status_code, 400)

    def test_attack_report_empty(self):
        import shutil
        path = os.path.join(_ROOT, "artifacts", "attack", "report.jsonl")
        backup = None
        if os.path.exists(path):
            backup = path + ".bak"
            shutil.move(path, backup)
        try:
            document = self.client.get("/api/attack/report").json()
            self.assertFalse(document["available"])
            self.assertEqual(document["attacks"], [])
            self.assertEqual(document["summary"]["total"], 0)
        finally:
            if backup and os.path.exists(backup):
                shutil.move(backup, path)

    @unittest.mock.patch("host.dashboard.app.record_attack")
    @unittest.mock.patch("host.dashboard.app.run_live_attack")
    def test_attack_dispatch(self, mock_run, mock_record):
        mock_run.return_value = {"attack": "A01", "passed": True,
                                "expected": "REPLAY", "observed": "REPLAY",
                                "origin": "device:vehicle_policy", "result": "REPLAY"}
        document = self.client.post("/api/attack",
                                    json={"action": "replay"}).json()
        self.assertTrue(document["passed"])
        self.assertEqual(document["attack"], "A01")
        mock_run.assert_called_once()
        mock_record.assert_called_once()

    @unittest.mock.patch("host.dashboard.app.record_attack")
    @unittest.mock.patch("host.dashboard.app.run_live_attack")
    def test_attack_error(self, mock_run, mock_record):
        mock_run.side_effect = RuntimeError("boom")
        response = self.client.post("/api/attack", json={"action": "replay"})
        self.assertEqual(response.status_code, 500)


if __name__ == "__main__":
    unittest.main()
