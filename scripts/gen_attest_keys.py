#!/usr/bin/env python3
"""Extract the TF-M dummy Initial Attestation Key public part for the verifier.

TF-M dummy provisioning (`TFM_DUMMY_PROVISIONING=ON`) uses the private key in
platform/ext/common/template/tfm_initial_attestation_key.pem. The host
verifier only ever needs the matching public key; the private key stays inside
the pinned TF-M dependency and is never copied into the repository.

Run from the repository root:
    python3 scripts/gen_attest_keys.py <tfm-root> [output_dir]
"""

import os
import stat
import sys

from cryptography.hazmat.primitives import serialization


DEFAULT_KEY = os.path.join("platform", "ext", "common", "template",
                           "tfm_initial_attestation_key.pem")
PUBLIC_NAME = "iak-dummy-pub.pem"


def main():
    if len(sys.argv) < 2:
        print("usage: %s <tfm-root> [output_dir]" % sys.argv[0], file=sys.stderr)
        return 2
    tfm_root = sys.argv[1]
    out_dir = sys.argv[2] if len(sys.argv) > 2 else "artifacts/test-keys"
    key_path = os.path.join(tfm_root, DEFAULT_KEY)

    with open(key_path, "rb") as handle:
        private_key = serialization.load_pem_private_key(handle.read(),
                                                         password=None)
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo)

    os.makedirs(out_dir, exist_ok=True)
    public_path = os.path.join(out_dir, PUBLIC_NAME)
    with open(public_path, "wb") as handle:
        handle.write(public_pem)
    os.chmod(public_path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP |
             stat.S_IROTH)

    print("dummy IAK public key: %s" % public_path)
    print("source (TF-M dummy IAK): %s" % key_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
