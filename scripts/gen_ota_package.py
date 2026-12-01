#!/usr/bin/env python3
"""Generate the OTA package manifest (B05).

Parses the signed S/NS images in an OTA package directory, extracts the MCUboot
``IMAGE_TLV_SHA256`` (0x10), the image version and the security counter (0x50),
and writes ``manifest.json`` in the same schema as ``artifacts/measurements.json``
(B14) plus a release label. The verifier's ``load_manifest`` accepts this schema
verbatim, so the host can promote the package manifest after an install and
restore it on rollback.

Run inside the pinned image (no extra dependencies):
    python3 scripts/gen_ota_package.py <package_dir> [label]
"""

import json
import os
import struct
import sys

IMAGE_MAGIC = 0x96F3B83D
TLV_INFO_MAGIC = 0x6907
TLV_PROT_INFO_MAGIC = 0x6908
TLV_SHA256 = 0x10
TLV_SEC_CNT = 0x50
SHA256_LEN = 32
SEC_CNT_LEN = 4
SCHEMA = 1


class PackageError(Exception):
    """The signed image does not look like the expected MCUboot layout."""


def _u16(data, offset):
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def _parse_tlvs(data, start, end, label):
    """Return ``{type: [values]}`` for the TLV entries in ``[start, end)``."""
    if end > len(data):
        raise PackageError("%s: TLV area truncated" % label)
    out = {}
    position = start
    while position + 4 <= end:
        tlv_type = _u16(data, position)
        tlv_len = _u16(data, position + 2)
        if tlv_type == 0xFFFF:  # IMAGE_TLV_EOF: TLV area terminator
            break
        if position + 4 + tlv_len > end:
            raise PackageError("%s: TLV overruns the area" % label)
        out.setdefault(tlv_type, []).append(
            data[position + 4:position + 4 + tlv_len])
        position += 4 + tlv_len
    return out


def parse_image(path, label):
    """Return ``{version, security_counter, measurement_value}`` for one image."""
    with open(path, "rb") as handle:
        data = handle.read()

    if len(data) < 32 or _u32(data, 0) != IMAGE_MAGIC:
        raise PackageError("%s: bad image magic" % label)
    header_size = _u16(data, 8)
    protected_size = _u16(data, 10)
    image_size = _u32(data, 12)
    if header_size == 0 or header_size > 0x1000 or image_size == 0:
        raise PackageError("%s: implausible header" % label)

    version = "%d.%d.%d+%d" % (data[20], data[21], _u16(data, 22),
                               _u32(data, 24))

    # The security counter lives in the protected TLV area (magic 0x6908); the
    # SHA-256 measurement lives in the regular TLV area (magic 0x6907).
    protected_start = header_size + image_size
    if _u16(data, protected_start) != TLV_PROT_INFO_MAGIC:
        raise PackageError("%s: bad protected TLV magic at 0x%x"
                           % (label, protected_start))
    protected = _parse_tlvs(data, protected_start + 4,
                            protected_start + protected_size, label)

    regular_start = protected_start + protected_size
    if _u16(data, regular_start) != TLV_INFO_MAGIC:
        raise PackageError("%s: bad regular TLV magic at 0x%x"
                           % (label, regular_start))
    regular_size = _u16(data, regular_start + 2)
    regular = _parse_tlvs(data, regular_start + 4,
                          regular_start + 4 + regular_size, label)

    sha_list = regular.get(TLV_SHA256, [])
    cnt_list = protected.get(TLV_SEC_CNT, [])
    if len(sha_list) != 1:
        raise PackageError("%s: expected one SHA256 TLV, found %d"
                           % (label, len(sha_list)))
    if len(cnt_list) != 1:
        raise PackageError("%s: expected one SEC_CNT TLV, found %d"
                           % (label, len(cnt_list)))
    if len(sha_list[0]) != SHA256_LEN:
        raise PackageError("%s: SHA256 TLV is %d bytes"
                           % (label, len(sha_list[0])))
    if len(cnt_list[0]) != SEC_CNT_LEN:
        raise PackageError("%s: SEC_CNT TLV is %d bytes"
                           % (label, len(cnt_list[0])))

    return {
        "version": version,
        "security_counter": struct.unpack("<I", cnt_list[0])[0],
        "measurement_value": sha_list[0].hex(),
    }


def build(package_dir, label=None):
    if label is None:
        label = os.path.basename(os.path.normpath(package_dir))
    spe = parse_image(os.path.join(package_dir, "signed_s.bin"), "SPE")
    nspe = parse_image(os.path.join(package_dir, "signed_ns.bin"), "NSPE")
    return {
        "schema": SCHEMA,
        "algorithm": "SHA256",
        "label": label,
        "source": "scripts/gen_ota_package.py",
        "components": [
            dict(sw_type="SPE", **spe),
            dict(sw_type="NSPE", **nspe),
        ],
    }


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print("usage: %s <package_dir> [label]" % sys.argv[0], file=sys.stderr)
        return 2
    package_dir = argv[0]
    label = argv[1] if len(argv) > 1 else None
    try:
        manifest = build(package_dir, label)
    except (OSError, PackageError) as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1

    output = os.path.join(package_dir, "manifest.json")
    with open(output, "w") as handle:
        json.dump(manifest, handle, indent=2, sort_keys=True)
        handle.write("\n")

    for component in manifest["components"]:
        print("%s %s counter=%d %s" % (component["sw_type"],
                                       component["version"],
                                       component["security_counter"],
                                       component["measurement_value"]))
    print("manifest: %s" % output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
