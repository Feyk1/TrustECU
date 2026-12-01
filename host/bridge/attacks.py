"""Live attack helpers and B07 evidence recording (B07).

This module holds the *host-side* attack attempts that the dashboard can run
against a live session, plus the small recorder that turns an ``Outcome`` into
an evidence file, an append to ``artifacts/attack/report.jsonl`` and an entry
in ``artifacts/event.log``.

It deliberately reuses the existing bridge/verifier primitives instead of
re-implementing verification. The batch suite (``tests/qemu/run_b07.py``)
covers the device-side attacks that need QEMU/BL2 and calls the same recorder.

Nothing in this module is a security boundary: it is test/tooling that drives
the already-accepted controls (ADR-006, ADR-010, ADR-012, ADR-013, ADR-014).
"""

import json
import os
import sys

WORK = "/work" if os.path.isdir("/work") else os.getcwd()
if WORK not in sys.path:
    sys.path.insert(0, WORK)

from host.bridge.api import next_id  # noqa: E402
from host.common import envelope, models, transport, uds  # noqa: E402
from host.verifier import expected, iat  # noqa: E402

# Paths that exist in the pinned toolchain image. The dashboard runs there.
Outcome = dict

IAK_DUMMY_PUB = os.path.join(WORK, "artifacts", "test-keys", "iak-dummy-pub.pem")
IAK_DEVICE_PUB = os.path.join(WORK, "artifacts", "test-keys", "iak-device-pub.pem")
IAK_DEVICE_PRIV = os.path.join(WORK, "artifacts", "test-keys", "iak-device-priv.pem")
TOKEN_TYPE = "PSA-IoT-Profile1-token"


def outcome(attack, name, expected, observed, passed, origin, result,
             detail=None, evidence=None):
    return {
        "v": 1,
        "attack": attack,
        "name": name,
        "origin": origin,
        "expected": expected,
        "observed": observed,
        "passed": bool(passed),
        "result": result,
        "evidence": evidence,
        "detail": detail or {},
    }


def record_attack(eventlog, report_path, evidence_dir, outcome, evidence_text=None):
    """Persist one attack: evidence file, JSONL report line, event-log entry."""
    attack_id = outcome["attack"]
    evidence_path = None
    if evidence_text is not None:
        os.makedirs(evidence_dir, exist_ok=True)
        evidence_path = os.path.join(evidence_dir, "%s.log" % attack_id)
        with open(evidence_path, "w", encoding="utf-8") as handle:
            handle.write(evidence_text)
    outcome["evidence"] = evidence_path

    directory = os.path.dirname(os.path.abspath(report_path))
    os.makedirs(directory, exist_ok=True)
    with open(report_path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(outcome, separators=(",", ":")) + "\n")

    if eventlog is not None:
        detail = dict(outcome.get("detail") or {})
        detail.update({
            "attack": attack_id,
            "origin": outcome["origin"],
            "expected": outcome["expected"],
            "observed": outcome["observed"],
            "passed": outcome["passed"],
            "evidence": evidence_path,
        })
        eventlog.write("HOST", "attack.%s" % attack_id, outcome["result"], detail)
    return outcome


def write_summary(report_path, summary_path):
    """Regenerate the human-readable attack summary from the JSONL report."""
    outcomes = []
    if os.path.exists(report_path):
        with open(report_path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if line:
                    try:
                        outcomes.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
    passed = sum(1 for item in outcomes if item.get("passed"))
    failed = len(outcomes) - passed
    lines = [
        "# B07 attack suite",
        "",
        "Total: %d  |  Passed: %d  |  Failed: %d" % (len(outcomes), passed, failed),
        "",
        "| ID | Attack | Expected | Observed | Origin | Result |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for item in outcomes:
        lines.append("| %s | %s | %s | %s | %s | %s |" % (
            item.get("attack", "?"),
            item.get("name", ""),
            item.get("expected", ""),
            str(item.get("observed", "")).replace("\n", " ").replace("\r", " "),
            item.get("origin", ""),
            item.get("result", ""),
        ))
    lines.append("")
    with open(summary_path, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines))


# ---------------------------------------------------------------------------
# Live (host + device) attacks
# ---------------------------------------------------------------------------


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


def _attack_replay(session):
    first, first_ms, second, second_ms = session.replay_flow(b"TRUSTECU-CAL-001")
    observed = (second or {}).get("reason", models.REASON_INTERNAL)
    return outcome(
        "A01", "replay a valid signed command", models.REASON_REPLAY,
        observed, observed == models.REASON_REPLAY, "device:vehicle_policy",
        models.REASON_REPLAY,
        detail={"first_ms": first_ms, "second_ms": second_ms})


def _attack_forge(session):
    response, latency = session.forge(b"TRUSTECU-CAL-001")
    observed = (response or {}).get("reason", models.REASON_INTERNAL)
    return outcome(
        "A02", "forge a command signature", models.REASON_BAD_SIGNATURE,
        observed, observed == models.REASON_BAD_SIGNATURE, "device:vehicle_policy",
        models.REASON_BAD_SIGNATURE, detail={"latency_ms": latency})


def _attack_challenge_reuse(session):
    key = session.key
    payload = b"TRUSTECU-CAL-001"
    # Fresh challenge and counter.
    challenge, _resp, _lat = session.challenge()
    if challenge is None:
        return outcome("A03", "reuse a consumed challenge", "REPLAY", "no challenge",
                        False, "device:vehicle_policy", "REPLAY",
                        detail={"note": "challenge request failed"})
    # Read the current counter.
    counters = session.sync()
    counter = (counters or {}).get("last_counter", 0) + 1 if counters else 1
    # First proof succeeds and consumes the challenge.
    signature = envelope.sign_command_v2(key, models.CMD_CALIBRATE, counter,
                                         challenge, payload)
    proof_request = uds.build_proof(next_id(), counter, challenge, signature, payload)
    first = session.transport.request(proof_request)
    # Re-send the *same* proof: the challenge is now consumed -> REPLAY.
    second = session.transport.request(proof_request)
    observed = (second or {}).get("reason", models.REASON_INTERNAL)
    # The first send must have succeeded for the reuse to be meaningful.
    first_ok = (first or {}).get("reason") == models.REASON_OK
    passed = first_ok and observed == models.REASON_REPLAY
    return outcome(
        "A03", "reuse a consumed challenge", models.REASON_REPLAY, observed,
        passed, "device:vehicle_policy", models.REASON_REPLAY,
        detail={"first_reason": (first or {}).get("reason"),
                "second_reason": observed})


def _attack_wrong_iak(session):
    try:
        nonce, token = _fetch_token(session)
    except Exception as exc:  # noqa: BLE001 - report, do not crash
        return outcome("A15", "token signed by the wrong IAK",
                        "AttestationError", str(exc), False,
                        "host:verifier", "DENY", detail={"error": str(exc)})
    # The verifier must reject a token that was signed by the (revoked) dummy IAK.
    # We cannot re-sign here without compile_token; instead verify the real token
    # against the dummy public key, which is a different (unregistered) key.
    raised = False
    observed = "accepted (FAIL)"
    try:
        iat.verify_token(token, nonce, IAK_DUMMY_PUB)
    except iat.AttestationError as exc:
        raised = True
        observed = str(exc)
    except Exception as exc:  # noqa: BLE001
        raised = True
        observed = "%s: %s" % (type(exc).__name__, exc)
    return outcome(
        "A15", "token verified against an unregistered IAK", "AttestationError",
        observed, raised, "host:verifier", "DENY",
        detail={"note": "real token checked against the revoked dummy IAK public key"})


def _attack_wrong_nonce(session):
    try:
        nonce, token = _fetch_token(session)
    except Exception as exc:  # noqa: BLE001
        return outcome("A16", "token with a wrong nonce", "AttestationError",
                        str(exc), False, "host:verifier", "DENY",
                        detail={"error": str(exc)})
    wrong_nonce = os.urandom(32)
    raised = False
    observed = "accepted (FAIL)"
    try:
        iat.verify_token(token, wrong_nonce, IAK_DEVICE_PUB)
    except iat.AttestationError as exc:
        raised = True
        observed = str(exc)
    except Exception as exc:  # noqa: BLE001
        raised = True
        observed = "%s: %s" % (type(exc).__name__, exc)
    return outcome(
        "A16", "token with a wrong nonce", "AttestationError", observed, raised,
        "host:verifier", "DENY", detail={"nonce_len": len(wrong_nonce)})


def _attack_wrong_measurement(session):
    try:
        nonce, token = _fetch_token(session)
    except Exception as exc:  # noqa: BLE001
        return outcome("A17", "token with wrong measurements", "AttestationError",
                        str(exc), False, "host:verifier", "DENY",
                        detail={"error": str(exc)})
    # Flip one byte of the expected NSPE measurement: the real token must not match.
    expected_measurements = getattr(session, "expected_measurements", None)
    if not expected_measurements:
        return outcome("A17", "token with wrong measurements", "AttestationError",
                        "no expected measurements loaded", False, "host:verifier",
                        "DENY", detail={"error": "manifest missing"})
    wrong = {name: dict(spec) for name, spec in expected_measurements.items()}
    if "NSPE" in wrong:
        value = bytearray(wrong["NSPE"]["measurement_value"])
        value[0] ^= 0xFF
        wrong["NSPE"]["measurement_value"] = bytes(value)
    raised = False
    observed = "accepted (FAIL)"
    try:
        iat.verify_token(token, nonce, IAK_DEVICE_PUB,
                         expected_measurements=wrong)
    except iat.AttestationError as exc:
        raised = True
        observed = str(exc)
    except Exception as exc:  # noqa: BLE001
        raised = True
        observed = "%s: %s" % (type(exc).__name__, exc)
    return outcome(
        "A17", "token verified against a wrong expected measurement",
        "AttestationError", observed, raised, "host:verifier", "DENY",
        detail={"note": "expected-value mismatch, no token tampering"})


def _attack_gate_bypass(session):
    original_seed = getattr(session, "expected_boot_seed", None)
    original_measurements = getattr(session, "expected_measurements", None)
    counters_before = None
    try:
        counters_before = session.state()[0]
    except Exception:  # noqa: BLE001
        counters_before = None
    # Force attestation to fail (wrong boot seed) so the gate stays closed.
    session.expected_boot_seed = b"\x00" * 32
    session.gate.invalidate()
    session.authenticated = False
    session.attest()  # expected to fail
    calibrate_response, _ = session.calibrate(b"TRUSTECU-CAL-001")
    observed = (calibrate_response or {}).get("reason", models.REASON_INTERNAL)
    counters_after = None
    try:
        counters_after = session.state()[0]
    except Exception:  # noqa: BLE001
        counters_after = None
    counter_unchanged = (counters_before is not None and counters_after is not None
                         and counters_before.get("last_counter") ==
                         counters_after.get("last_counter"))
    passed = (observed == models.REASON_ATTESTATION_REQUIRED and counter_unchanged)
    # Restore and re-attest so the live session is usable again.
    try:
        session.expected_boot_seed = original_seed
        session.gate.invalidate()
        session.authenticated = False
        session.attest()
    except Exception:  # noqa: BLE001
        pass
    return outcome(
        "A19", "bypass the attestation gate", models.REASON_ATTESTATION_REQUIRED,
        observed, passed, "host:bridge", models.REASON_ATTESTATION_REQUIRED,
        detail={"counter_before": (counters_before or {}).get("last_counter"),
                "counter_after": (counters_after or {}).get("last_counter")})


def _attack_audit_clear(session):
    counters_before = None
    try:
        counters_before, _r, _l = session.state()
    except Exception:  # noqa: BLE001
        counters_before = None
    # Attempt 1: UDS WriteDataByIdentifier (0x2E) is not implemented -> DENY.
    try:
        session.transport.request({
            "v": 1, "id": next_id(), "type": "uds", "sid": "0x2e",
            "payload": "e001" + ("00" * 4),
        })
    except Exception:  # noqa: BLE001
        pass
    # Attempt 2: an unknown OTA op targeted at the audit counters.
    try:
        session.transport.request({
            "v": 1, "id": next_id(), "type": "ota", "op": "erase_audit",
        })
    except Exception:  # noqa: BLE001
        pass
    counters_after = None
    try:
        counters_after, _r, _l = session.state()
    except Exception:  # noqa: BLE001
        counters_after = None
    unchanged = (counters_before is not None and counters_after is not None
                 and counters_before == counters_after)
    return outcome(
        "A20", "clear the audit counters from the non-secure side",
        "NOT_PERMITTED (counters unchanged)", "counters %s"
        % ("unchanged" if unchanged else "changed"), unchanged,
        "device:NS", "DENY",
        detail={"counters_before": counters_before, "counters_after": counters_after})


LIVE_ACTIONS = {
    "replay": _attack_replay,
    "forge": _attack_forge,
    "challenge_reuse": _attack_challenge_reuse,
    "wrong_iak": _attack_wrong_iak,
    "wrong_nonce": _attack_wrong_nonce,
    "wrong_measurement": _attack_wrong_measurement,
    "gate_bypass": _attack_gate_bypass,
    "audit_clear": _attack_audit_clear,
}


def run_live_attack(session, action):
    if action not in LIVE_ACTIONS:
        raise ValueError("unknown live attack %r" % action)
    return LIVE_ACTIONS[action](session)


# Public API of this module:
__all__ = ["Outcome", "outcome", "record_attack", "write_summary", "run_live_attack",
           "LIVE_ACTIONS", "IAK_DUMMY_PUB", "IAK_DEVICE_PUB"]