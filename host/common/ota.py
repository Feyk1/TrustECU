"""OTA contract helpers for the host tools (B05).

The device exposes a flat ``type:"ota"`` request (frozen in B05) that maps to the
PSA Firmware Update API in the non-secure client. This module builds those
requests, parses the query reply and loads the OTA package emitted by
``scripts/sign-image.sh``. It holds no policy: the bridge decides gating and the
manifest bookkeeping.
"""

import json
import os

COMPONENT_SECURE = 0
COMPONENT_NONSECURE = 1

# PSA FWU component state values.
STATE_READY = 0
STATE_WRITING = 1
STATE_CANDIDATE = 2
STATE_STAGED = 3
STATE_FAILED = 4
STATE_TRIAL = 5
STATE_REJECTED = 6
STATE_UPDATED = 7

STATE_NAMES = {
    STATE_READY: "READY",
    STATE_WRITING: "WRITING",
    STATE_CANDIDATE: "CANDIDATE",
    STATE_STAGED: "STAGED",
    STATE_FAILED: "FAILED",
    STATE_TRIAL: "TRIAL",
    STATE_REJECTED: "REJECTED",
    STATE_UPDATED: "UPDATED",
}

COMPONENT_NAMES = {
    COMPONENT_SECURE: "secure",
    COMPONENT_NONSECURE: "non-secure",
}

# psa_fwu_write accepts at most 1024 bytes; 512 keeps the JSON line (1024 hex)
# well under the gateway's 2048-byte line limit.
CHUNK_SIZE = 512

OP_QUERY = "query"
OP_START = "start"
OP_WRITE = "write"
OP_FINISH = "finish"
OP_INSTALL = "install"
OP_ACCEPT = "accept"
OP_REJECT = "reject"
OP_REBOOT = "reboot"


class OtaPackageError(Exception):
    """The OTA package is missing or malformed."""


def build(req_id, op, component=None, data_hex=None, offset=None, error=None):
    request = {"v": 1, "id": req_id, "type": "ota", "op": op}
    if component is not None:
        request["component"] = int(component)
    if data_hex is not None:
        request["data"] = data_hex
    if offset is not None:
        request["offset"] = int(offset)
    if error is not None:
        request["error"] = int(error)
    return request


def parse_query(data_hex):
    """Decode the 6 x u32 little-endian query reply (state + version + max_size)."""
    raw = bytes.fromhex(data_hex or "")
    if len(raw) < 24:
        return None
    words = [int.from_bytes(raw[i * 4:i * 4 + 4], "little") for i in range(6)]
    return {
        "state": words[0],
        "state_name": STATE_NAMES.get(words[0], "UNKNOWN"),
        "version": (words[1], words[2], words[3], words[4]),
        "max_size": words[5],
    }


def format_version(version):
    return "%d.%d.%d" % (version[0], version[1], version[2])


def chunks(image, size=CHUNK_SIZE):
    """Yield ``(offset, hex_chunk)`` pairs for ``psa_fwu_write``."""
    if size <= 0 or size > 1024:
        raise ValueError("chunk size must be in 1..1024")
    for offset in range(0, len(image), size):
        yield offset, image[offset:offset + size].hex()


SLOT_TRAILER_BYTES = 0x28


def image_segments(image, trailer=SLOT_TRAILER_BYTES):
    """Split a padded signed image into the ``(offset, bytes)`` worth writing.

    The signed image is padded to the slot with 0xFF and the FWU erases the
    secondary slot on ``start``, so the erased padding need not be rewritten.
    Return the content prefix (up to the last non-0xFF byte) and the trailer
    (magic + flags). BL2 only verifies the header, payload, TLVs and the trailer.
    """
    slot = len(image)
    trailer_start = slot - trailer
    last = trailer_start
    while last > 0 and image[last - 1] == 0xFF:
        last -= 1
    return [(0, image[:last]), (trailer_start, image[trailer_start:])]


def load_package(directory):
    """Load ``manifest.json`` + ``signed_{s,ns}.bin`` from an OTA package dir."""
    manifest_path = os.path.join(directory, "manifest.json")
    try:
        with open(manifest_path, "rb") as handle:
            manifest = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise OtaPackageError("cannot read %s: %s" % (manifest_path, exc))
    if manifest.get("schema") != 1:
        raise OtaPackageError("unsupported package schema")
    components = manifest.get("components")
    if not isinstance(components, list) or not components:
        raise OtaPackageError("package manifest has no components")

    images = {}
    for name, filename in (("s", "signed_s.bin"), ("ns", "signed_ns.bin")):
        path = os.path.join(directory, filename)
        if os.path.exists(path):
            with open(path, "rb") as handle:
                images[name] = handle.read()
    if not images:
        raise OtaPackageError("package has no signed images")
    return {"directory": directory, "manifest": manifest, "images": images}


def measurements_document(package_manifest, source="scripts/sign-image.sh"):
    """Turn a package manifest into a B14 measurements manifest.

    ``load_manifest`` ignores the extra ``security_counter``/``label`` fields, so
    the release measurements can be pinned as-is after an install.
    """
    return {
        "schema": package_manifest["schema"],
        "algorithm": package_manifest["algorithm"],
        "components": [
            {
                "sw_type": component["sw_type"],
                "measurement_value": component["measurement_value"],
                "version": component.get("version"),
            }
            for component in package_manifest["components"]
        ],
        "source": source,
    }
