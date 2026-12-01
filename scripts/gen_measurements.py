#!/usr/bin/env python3
"""Generate the expected measured-boot manifest from the signed images (B14).

The measurement in the attestation token is MCUboot's ``IMAGE_TLV_SHA256``: the
SHA-256 over the image header, the image payload and the protected TLV area.
``imgtool`` computes it at signing time and stores it in the image's regular TLV
area; MCUboot reads it back into the boot record, so the token's
``SW_COMPONENTS/MEASUREMENT_VALUE`` equals this TLV value. We extract it from the
exact combined image QEMU boots, so the manifest cannot drift from the deployed
images.

Layout (ADR-005, ``flash_layout.h``): the combined ``tfm_s_ns_signed.bin`` is
loaded at the secure primary slot (``0x10080000``); the secure image starts at
offset 0 and the non-secure image at ``FLASH_S_PARTITION_SIZE`` (``0x80000``).
The defaults are validated on every run and the script fails closed if the
layout changes.

Run from the repository root:
    python3 scripts/gen_measurements.py [combined.bin] [measurements.json]
"""

import argparse
import json
import os
import struct
import sys

IMAGE_MAGIC = 0x96F3B83D
TLV_INFO_MAGIC = 0x6907
TLV_SHA256 = 0x10
SHA256_LEN = 32
DEFAULT_SPE_OFFSET = 0x0
DEFAULT_NS_OFFSET = 0x80000
DEFAULT_COMBINED = "build/ns/tfm_s_ns_signed.bin"
DEFAULT_OUTPUT = "artifacts/measurements.json"
SCHEMA = 1


class ManifestError(Exception):
    """The combined image does not look like the expected signed layout."""


def _u16(data, offset):
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def _parse_image(data, offset, label):
    """Return ``(measurement_hex, version_string)`` for the image at ``offset``."""
    if offset + 32 > len(data):
        raise ManifestError("%s: image header out of bounds" % label)
    if _u32(data, offset) != IMAGE_MAGIC:
        raise ManifestError("%s: bad image magic at 0x%x" % (label, offset))

    header_size = _u16(data, offset + 8)
    protected_size = _u16(data, offset + 10)
    image_size = _u32(data, offset + 12)
    if header_size == 0 or header_size > 0x1000:
        raise ManifestError("%s: implausible header size 0x%x" % (label, header_size))
    if image_size == 0:
        raise ManifestError("%s: empty image payload" % label)

    # The regular TLV area follows the header + payload + protected TLV area.
    regular = offset + header_size + image_size + protected_size
    if regular + 4 > len(data):
        raise ManifestError("%s: TLV area out of bounds" % label)
    if _u16(data, regular) != TLV_INFO_MAGIC:
        raise ManifestError("%s: bad TLV info magic at 0x%x" % (label, regular))

    total = _u16(data, regular + 2)
    position = regular + 4
    end = position + total
    if end > len(data):
        raise ManifestError("%s: TLV area truncated" % label)

    while position + 4 <= end:
        tlv_type = _u16(data, position)
        tlv_len = _u16(data, position + 2)
        position += 4
        if position + tlv_len > end:
            raise ManifestError("%s: TLV length overruns the area" % label)
        if tlv_type == TLV_SHA256:
            if tlv_len != SHA256_LEN:
                raise ManifestError("%s: SHA256 TLV is %d bytes" % (label, tlv_len))
            version = "%d.%d.%d" % (data[offset + 20], data[offset + 21],
                                    _u16(data, offset + 22))
            return data[position:position + tlv_len].hex(), version
        position += tlv_len

    raise ManifestError("%s: no SHA256 TLV found" % label)


def generate(combined_path, spe_offset=DEFAULT_SPE_OFFSET,
             ns_offset=DEFAULT_NS_OFFSET):
    with open(combined_path, "rb") as handle:
        data = handle.read()
    spe_value, spe_version = _parse_image(data, spe_offset, "SPE")
    ns_value, ns_version = _parse_image(data, ns_offset, "NSPE")
    return {
        "schema": SCHEMA,
        "algorithm": "SHA256",
        "source": "scripts/gen_measurements.py",
        "components": [
            {"sw_type": "SPE", "version": spe_version,
             "measurement_value": spe_value},
            {"sw_type": "NSPE", "version": ns_version,
             "measurement_value": ns_value},
        ],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("combined", nargs="?", default=DEFAULT_COMBINED)
    parser.add_argument("output", nargs="?", default=DEFAULT_OUTPUT)
    parser.add_argument("--spe-offset", type=lambda value: int(value, 0),
                        default=DEFAULT_SPE_OFFSET)
    parser.add_argument("--ns-offset", type=lambda value: int(value, 0),
                        default=DEFAULT_NS_OFFSET)
    args = parser.parse_args(argv)

    try:
        manifest = generate(args.combined, args.spe_offset, args.ns_offset)
    except (OSError, ManifestError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1

    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    with open(args.output, "w") as handle:
        json.dump(manifest, handle, indent=2, sort_keys=True)
        handle.write("\n")

    for component in manifest["components"]:
        print("%s %s %s" % (component["sw_type"], component["version"],
                            component["measurement_value"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
