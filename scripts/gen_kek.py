#!/usr/bin/env python3
"""Materialize the NS image KEK used by B12 (AES-256-KW).

The KEK is the upstream TF-M test constant embedded in
build/deps/tf-m/bl2/ext/mcuboot/keys_enc.c (enc_key_ns[32]) -- a test key,
never production material (ADR-008). It is written as raw base64 (the format
imgtool -E expects for AES-KW) so BL2 and the signing side use byte-identical
key material. A distinct "wrong" KEK is also emitted for the B12 negative tests.

Usage: python3 scripts/gen_kek.py <out_dir>
"""
import base64
import hashlib
import os
import sys

# Upstream TF-M test KEK (keys_enc.c, enc_key_ns[32]). Public test material.
KEK_NS = bytes([
    0xd0, 0x0d, 0x0c, 0x00, 0xec, 0xd7, 0xf9, 0xec,
    0x9e, 0xd1, 0xc7, 0x31, 0x60, 0x68, 0xb5, 0xc0,
    0xbf, 0xcb, 0x03, 0x18, 0x3f, 0xfa, 0xf6, 0xc5,
    0xac, 0x71, 0x25, 0xa4, 0x66, 0x6a, 0x1e, 0x2f,
])
# Distinct constant for the "wrong KEK" negative test.
KEK_WRONG = bytes([(0x55 ^ ((i * 37 + 13) & 0xff)) for i in range(32)])


def write_b64(path, raw):
    with open(path, "w") as f:
        f.write(base64.b64encode(raw).decode("ascii") + "\n")


def main():
    if len(sys.argv) != 2:
        print("usage: gen_kek.py <out_dir>", file=sys.stderr)
        return 2
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    write_b64(os.path.join(out, "kek_ns.b64"), KEK_NS)
    write_b64(os.path.join(out, "kek_wrong.b64"), KEK_WRONG)
    print("kek_ns.b64    sha256=%s" % hashlib.sha256(KEK_NS).hexdigest())
    print("kek_wrong.b64 sha256=%s" % hashlib.sha256(KEK_WRONG).hexdigest())
    return 0


if __name__ == "__main__":
    sys.exit(main())