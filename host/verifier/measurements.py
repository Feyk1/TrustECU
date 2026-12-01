"""Expected measured-boot values for the host verifier (B14).

Loads ``artifacts/measurements.json``, generated at build time by
``scripts/gen_measurements.py`` from the signed images, and turns it into a
lookup keyed by ``SW_COMPONENT_TYPE``. The verifier compares the token's
``SW_COMPONENTS`` measurement values against this spec; the bridge fails closed
if the manifest is missing or invalid.

The manifest is public: it contains the image hashes of the release, not any
secret.
"""

import json

from . import expected

SUPPORTED_SCHEMA = 1
SUPPORTED_ALGORITHM = "SHA256"
REQUIRED_SW_TYPES = expected.REQUIRED_SW_COMPONENTS


class MeasurementManifestError(Exception):
    """The manifest is missing, malformed or does not pin the required images."""


def _decode_hex(value, label):
    if not isinstance(value, str):
        raise MeasurementManifestError("%s must be a hex string" % label)
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise MeasurementManifestError("%s is not valid hex: %s" % (label, exc))
    if len(raw) != expected.MEASUREMENT_LEN:
        raise MeasurementManifestError(
            "%s must be %d bytes" % (label, expected.MEASUREMENT_LEN))
    return raw


def load_manifest(path):
    """Return ``{sw_type: {"measurement_value": bytes, "version": str|None}}``."""
    with open(path, "rb") as handle:
        try:
            document = json.load(handle)
        except json.JSONDecodeError as exc:
            raise MeasurementManifestError("invalid manifest JSON: %s" % exc)

    if document.get("schema") != SUPPORTED_SCHEMA:
        raise MeasurementManifestError("unsupported manifest schema")
    if document.get("algorithm") != SUPPORTED_ALGORITHM:
        raise MeasurementManifestError("unsupported measurement algorithm")

    components = document.get("components")
    if not isinstance(components, list) or not components:
        raise MeasurementManifestError("manifest has no components")

    expected_components = {}
    for index, component in enumerate(components):
        if not isinstance(component, dict):
            raise MeasurementManifestError("component %d is not an object" % index)
        sw_type = component.get("sw_type")
        if not isinstance(sw_type, str) or not sw_type:
            raise MeasurementManifestError("component %d has no sw_type" % index)
        if sw_type in expected_components:
            raise MeasurementManifestError("duplicate sw_type %r" % sw_type)
        expected_components[sw_type] = {
            "measurement_value": _decode_hex(
                component.get("measurement_value"),
                "component %r measurement_value" % sw_type),
            "version": component.get("version"),
        }

    missing = [sw_type for sw_type in REQUIRED_SW_TYPES
               if sw_type not in expected_components]
    if missing:
        raise MeasurementManifestError(
            "manifest missing required types: %s" % ", ".join(missing))

    return expected_components
