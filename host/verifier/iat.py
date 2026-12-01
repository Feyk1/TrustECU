"""Host-side Initial Attestation Token verifier (B06).

Runs the pinned `check_iat` tool for signature and structure validation, then
enforces the TrustECU claim policy on the decoded token. Crypto verification is
left to `check_iat`; this module only decides what the claims must be.
"""

import ast
import hmac
import json
import logging
import os
import subprocess
import tempfile

from . import expected

logger = logging.getLogger("trustecu.verifier")

TOKEN_TYPE = "PSA-IoT-Profile1-token"


class AttestationError(Exception):
    """The token failed signature, format or claim validation."""


def _parse_decoded(stdout):
    """Extract the JSON object that ``check_iat -p`` appends to stdout."""
    start = stdout.find("{")
    if start < 0:
        raise AttestationError("check_iat printed no decoded token")
    try:
        return json.loads(stdout[start:])
    except json.JSONDecodeError as exc:
        raise AttestationError("could not parse check_iat output: %s" % exc)


def _as_bytes(value):
    """Decode check_iat's ``b'...'`` serialization of byte strings.

    check_iat hex-encodes byte strings with ``base64.b16encode`` and then
    prints the repr, so ``b'0706...'`` is ASCII hex, not raw bytes.
    """
    if isinstance(value, str) and value.startswith("b'") and value.endswith("'"):
        try:
            parsed = ast.literal_eval(value)
        except (ValueError, SyntaxError):
            return value
        if isinstance(parsed, bytes):
            try:
                return bytes.fromhex(parsed.decode("ascii"))
            except ValueError:
                return parsed
    return value


def _validate_measurements(claims, expected_measurements):
    """Compare ``SW_COMPONENTS`` against the expected manifest (B14).

    ``expected_measurements`` maps ``SW_COMPONENT_TYPE`` to a dict with a
    ``measurement_value`` bytes. The manifest is public (release image hashes),
    so the error names the component; comparisons still use
    ``hmac.compare_digest`` for hygiene.
    """
    components = claims.get("SW_COMPONENTS")
    if not isinstance(components, list) or not components:
        raise AttestationError("token carries no SW_COMPONENTS measurements")

    observed = {}
    for component in components:
        if not isinstance(component, dict):
            raise AttestationError("malformed SW_COMPONENTS entry")
        sw_type = component.get("SW_COMPONENT_TYPE")
        if not isinstance(sw_type, str):
            raise AttestationError("SW_COMPONENTS entry without a type")
        if sw_type in observed:
            raise AttestationError("duplicate SW_COMPONENT_TYPE %r" % sw_type)
        value = _as_bytes(component.get("MEASUREMENT_VALUE"))
        if not isinstance(value, bytes):
            raise AttestationError("malformed MEASUREMENT_VALUE for %r" % sw_type)
        observed[sw_type] = value

    for sw_type, expected_component in expected_measurements.items():
        expected_value = expected_component["measurement_value"]
        actual = observed.get(sw_type)
        if actual is None:
            raise AttestationError("token is missing the %s measurement" % sw_type)
        if len(actual) != len(expected_value):
            raise AttestationError("unexpected %s measurement length" % sw_type)
        if not hmac.compare_digest(actual, expected_value):
            raise AttestationError("unexpected %s measurement" % sw_type)


def _validate_claims(claims, nonce, expected_boot_seed,
                     expected_implementation_id, expected_instance_id,
                     expected_measurements=None):
    challenge = _as_bytes(claims.get("CHALLENGE"))
    if not isinstance(challenge, bytes) or challenge != nonce:
        raise AttestationError("CHALLENGE does not match the request nonce")

    boot_seed = _as_bytes(claims.get("BOOT_SEED"))
    if not isinstance(boot_seed, bytes) or boot_seed != expected_boot_seed:
        raise AttestationError("unexpected BOOT_SEED")

    implementation_id = _as_bytes(claims.get("IMPLEMENTATION_ID"))
    if (not isinstance(implementation_id, bytes) or
            implementation_id != expected_implementation_id):
        raise AttestationError("unexpected IMPLEMENTATION_ID")

    instance_id = _as_bytes(claims.get("INSTANCE_ID"))
    if (not isinstance(instance_id, bytes) or
            len(instance_id) != expected.INSTANCE_ID_LEN or
            instance_id[0] != 0x01):
        raise AttestationError("malformed INSTANCE_ID")
    if (expected_instance_id is not None and
            instance_id != expected_instance_id):
        raise AttestationError("INSTANCE_ID does not match the IAK public key")

    lifecycle = claims.get("SECURITY_LIFECYCLE")
    if not isinstance(lifecycle, str) or not lifecycle.startswith("sl_secured"):
        raise AttestationError("SECURITY_LIFECYCLE is not secured: %r" % lifecycle)

    client_id = claims.get("CLIENT_ID")
    if not isinstance(client_id, int) or client_id >= 0:
        raise AttestationError("CLIENT_ID is not a non-secure caller: %r" % client_id)

    # Measured boot (B14): when the caller provides the expected image hashes,
    # the token's SW_COMPONENTS must match them. `check_iat` has already
    # validated the structure. Without `expected_measurements` this keeps the
    # B06 semantics; the low-level verifier is also used by unit tests that
    # mock claims and by callers that do not pin measurements.
    if expected_measurements is not None:
        _validate_measurements(claims, expected_measurements)

    profile_id = claims.get("PROFILE_ID")
    if profile_id != expected.EXPECTED_PROFILE_ID:
        raise AttestationError("unexpected PROFILE_ID: %r" % profile_id)


def verify_token(token, nonce, iak_pem_path, expected_boot_seed=None,
                 expected_implementation_id=None, expected_instance_id=None,
                 expected_measurements=None):
    """Verify a raw token with check_iat and the TrustECU claim policy.

    Returns the decoded claims dict on success, raises :class:`AttestationError`
    otherwise. ``expected_instance_id`` defaults to the value derived from the
    IAK public key in ``iak_pem_path``. When ``expected_measurements`` is given
    (B14), the token's ``SW_COMPONENTS`` must match it.
    """
    if len(nonce) != expected.NONCE_LEN:
        raise AttestationError("nonce must be 32 bytes")
    if len(token) > expected.MAX_TOKEN_LEN:
        raise AttestationError("token exceeds the maximum size")

    if expected_boot_seed is None:
        expected_boot_seed = expected.EXPECTED_BOOT_SEED
    if expected_implementation_id is None:
        expected_implementation_id = expected.EXPECTED_IMPLEMENTATION_ID
    if expected_instance_id is None:
        with open(iak_pem_path, "rb") as handle:
            expected_instance_id = expected.derive_instance_id(handle.read())

    handle = tempfile.NamedTemporaryFile(suffix=".cbor", delete=False)
    token_path = handle.name
    try:
        handle.write(token)
        handle.close()
        command = ["check_iat", "-t", TOKEN_TYPE, "-k", iak_pem_path,
                   "-p", token_path]
        process = subprocess.run(command, capture_output=True, text=True,
                                 timeout=30)
        if process.returncode != 0:
            detail = (process.stderr or process.stdout).strip()
            raise AttestationError("check_iat rejected the token: %s" % detail)
        claims = _parse_decoded(process.stdout)
    except subprocess.TimeoutExpired as exc:
        raise AttestationError("check_iat timed out") from exc
    finally:
        os.unlink(token_path)

    _validate_claims(claims, nonce, expected_boot_seed,
                     expected_implementation_id, expected_instance_id,
                     expected_measurements)
    return claims
