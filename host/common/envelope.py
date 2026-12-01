"""Host-side command envelope (B03).

Canonical implementation of the signed command format frozen in B02:
    SHA-256(b"TRUSTECU-CMD-v1" || u32_le(cmd) || u32_le(counter) || payload)
    ECDSA P-256 over the digest, transmitted as 64-byte r||s.
"""

import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

DOMAIN = b"TRUSTECU-CMD-v1"
DOMAIN_V2 = b"TRUSTECU-CMD-v2"
SIG_LEN = 64
PUBKEY_LEN = 65


def command_digest(cmd, counter, payload):
    return hashlib.sha256(
        DOMAIN + cmd.to_bytes(4, "little") + counter.to_bytes(4, "little") + payload
    ).digest()


def command_digest_v2(challenge, cmd, counter, payload):
    return hashlib.sha256(
        DOMAIN_V2 + challenge + cmd.to_bytes(4, "little")
        + counter.to_bytes(4, "little") + payload
    ).digest()


def load_private_key(path):
    with open(path, "rb") as handle:
        return serialization.load_pem_private_key(handle.read(), password=None)


def sign_command(private_key, cmd, counter, payload):
    digest = command_digest(cmd, counter, payload)
    der = private_key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    r, s = utils.decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def sign_command_v2(private_key, cmd, counter, challenge, payload):
    """Sign the B10 challenge-response digest (domain TRUSTECU-CMD-v2)."""
    digest = command_digest_v2(challenge, cmd, counter, payload)
    der = private_key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    r, s = utils.decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify_command(public_key, cmd, counter, payload, signature):
    if len(signature) != SIG_LEN:
        return False
    digest = command_digest(cmd, counter, payload)
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    der = utils.encode_dss_signature(r, s)
    try:
        public_key.verify(der, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        return True
    except InvalidSignature:
        return False


def verify_command_v2(public_key, challenge, cmd, counter, payload, signature):
    if len(signature) != SIG_LEN:
        return False
    digest = command_digest_v2(challenge, cmd, counter, payload)
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    der = utils.encode_dss_signature(r, s)
    try:
        public_key.verify(der, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        return True
    except InvalidSignature:
        return False
