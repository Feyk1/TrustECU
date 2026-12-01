#!/usr/bin/env python3
"""Fabricate a signed image with a chosen hardware ID TLV configuration (B11).

``imgtool`` refuses to emit invalid or duplicated TLVs, so the negative test
matrix needs a helper that rewrites the protected TLV area of an already-signed
image and re-signs it with the project's test key. The output is correctly
signed (the ECDSA signature and the ``IMAGE_TLV_SHA256`` both cover the tampered
protected area), so BL2's signature and hash checks pass and the hardware ID
check is the one that rejects the image.

The layout follows MCUboot's multiple-image format (``flash_layout.h``): the
header is ``ih_hdr_size`` bytes, then the payload, then the protected TLV area,
then the unprotected TLV area, then 0xff padding and the boot trailer. The
re-signed image keeps the reference image's version, security counter, key ID,
boot record, dependencies and trailer; only the hardware ID TLV and the two
signing-related TLVs (SHA256 + ECDSA) change.

Runs inside the pinned Docker image (has imgtool and the test keys). The test
keys are already under ``build/`` (gitignored); nothing secret is committed.

Modes:
  correct   exactly one HW ID TLV with the right value (sanity control)
  wrong     one HW ID TLV, right length, wrong value
  absent    no HW ID TLV
  duplicate two HW ID TLVs with the same tag
  short     one HW ID TLV, value shorter than expected
  long      one HW ID TLV, value longer than expected
"""
import argparse
import hashlib
import struct
import sys

TLV_INFO_MAGIC = 0x6907
TLV_PROT_INFO_MAGIC = 0x6908
TLV_SHA256 = 0x10
TLV_ECDSA_SIG = 0x22
# Trailer the OTA writer preserves (matches tests/qemu/run_b05.py: slot - 0x28).
TRAILER_SIZE = 0x28


def u16(data, off):
    return struct.unpack_from('<H', data, off)[0]


def u32(data, off):
    return struct.unpack_from('<I', data, off)[0]


def parse_tlv_area(data, off, protected):
    """Return ``(total_size, [(tag, value_bytes), ...])`` of one TLV area."""
    magic = u16(data, off)
    expected = TLV_PROT_INFO_MAGIC if protected else TLV_INFO_MAGIC
    if magic != expected:
        raise ValueError("bad TLV info magic 0x%04x at 0x%x" % (magic, off))
    total = u16(data, off + 2)
    pos = off + 4
    end = off + total
    tlvs = []
    while pos + 4 <= end:
        tag = u16(data, pos)
        length = u16(data, pos + 2)
        pos += 4
        if pos + length > end:
            raise ValueError("TLV overruns area at 0x%x" % pos)
        tlvs.append((tag, bytes(data[pos:pos + length])))
        pos += length
    if pos != end:
        raise ValueError("TLV area not fully consumed")
    return total, tlvs


def build_tlv_area(tlvs, protected):
    body = b"".join(struct.pack('<HH', tag, len(value)) + value
                    for tag, value in tlvs)
    info = TLV_PROT_INFO_MAGIC if protected else TLV_INFO_MAGIC
    return struct.pack('<HH', info, 4 + len(body)) + body


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--imgtool-path', required=True,
                    help='directory containing the pinned imgtool package')
    ap.add_argument('--reference', required=True,
                    help='signed image carrying the correct hardware ID TLV')
    ap.add_argument('--key', required=True, help='private signing key (PEM)')
    ap.add_argument('--mode', required=True,
                    choices=['correct', 'wrong', 'absent', 'duplicate',
                             'short', 'long'])
    ap.add_argument('--tag', default='0x00A4', help='hardware ID TLV tag')
    ap.add_argument('--value', default='TRUSTECU', help='expected HW ID value')
    ap.add_argument('--out', required=True)
    args = ap.parse_args(argv)

    sys.path.insert(0, args.imgtool_path)
    from imgtool.main import load_key  # noqa: E402  (path is runtime-selected)

    tag = int(args.tag, 0)
    value = args.value.encode('utf-8')

    with open(args.reference, 'rb') as fh:
        data = bytearray(fh.read())

    hdr_size = u16(data, 8)
    prot_size = u16(data, 10)
    img_size = u32(data, 12)
    prot_off = hdr_size + img_size
    _prot_total, prot_tlvs = parse_tlv_area(data, prot_off, True)
    _unprot_total, unprot_tlvs = parse_tlv_area(data, prot_off + prot_size, False)

    if args.mode == 'correct':
        hw = [(tag, value)]
    elif args.mode == 'wrong':
        hw = [(tag, b'W' * len(value))]
    elif args.mode == 'absent':
        hw = []
    elif args.mode == 'duplicate':
        hw = [(tag, value), (tag, value)]
    elif args.mode == 'short':
        hw = [(tag, value[:-1])]
    elif args.mode == 'long':
        hw = [(tag, value + b'X')]
    else:
        raise SystemExit("unknown mode %r" % args.mode)

    # Drop any existing hardware ID TLV, then append the requested one(s).
    new_prot = [t for t in prot_tlvs if t[0] != tag] + hw
    prot_area = build_tlv_area(new_prot, True)
    struct.pack_into('<H', data, 10, len(prot_area))

    # The signature and the SHA256 both cover header + payload + protected TLVs.
    signed_region = bytes(data[:hdr_size]) + bytes(data[hdr_size:hdr_size + img_size]) + prot_area
    digest = hashlib.sha256(signed_region).digest()

    key = load_key(args.key)
    signature = key.sign(signed_region)

    new_unprot = []
    for t, v in unprot_tlvs:
        if t == TLV_SHA256:
            new_unprot.append((t, digest))
        elif t == TLV_ECDSA_SIG:
            new_unprot.append((t, signature))
        else:
            new_unprot.append((t, v))
    unprot_area = build_tlv_area(new_unprot, False)

    slot_size = len(data)
    trailer = bytes(data[slot_size - TRAILER_SIZE:])
    content = signed_region + unprot_area
    padding = b'\xff' * (slot_size - TRAILER_SIZE - len(content))
    result = content + padding + trailer
    if len(result) != slot_size:
        raise SystemExit("size mismatch: %d != %d" % (len(result), slot_size))

    with open(args.out, 'wb') as fh:
        fh.write(result)
    return 0


if __name__ == '__main__':
    sys.exit(main())
