"""UDS request builders and decoders for the TrustECU contract (B03)."""

import struct

from . import models


def build_read(req_id, did):
    return {
        "v": 1,
        "id": req_id,
        "type": "uds",
        "sid": "0x22",
        "payload": int(did).to_bytes(2, "big").hex(),
    }


def build_attest(req_id, nonce):
    """Attestation request (B06): a fresh 32-byte nonce, token returned in data."""
    return {
        "v": 1,
        "id": req_id,
        "type": "attest",
        "nonce": nonce.hex(),
    }


def build_signed(req_id, sid, sub, counter, signature, payload):
    return {
        "v": 1,
        "id": req_id,
        "type": "uds",
        "sid": "0x%02x" % sid,
        "sub": "0x%02x" % sub,
        "payload": payload.hex(),
        "ctr": int(counter),
        "sig": signature.hex(),
    }


def build_challenge(req_id):
    """UDS 0x29 sub 0x05: request a fresh challenge (B10)."""
    return {
        "v": 1,
        "id": req_id,
        "type": "uds",
        "sid": "0x29",
        "sub": "0x05",
    }


def build_proof(req_id, counter, challenge, signature, payload):
    """UDS 0x29 sub 0x06: proof of ownership over the challenge (B10)."""
    return {
        "v": 1,
        "id": req_id,
        "type": "uds",
        "sid": "0x29",
        "sub": "0x06",
        "payload": payload.hex(),
        "ctr": int(counter),
        "sig": signature.hex(),
        "challenge": challenge.hex(),
    }


def parse_counters(data_hex):
    """Decode the 3 x u32 little-endian payload of DID_COUNTERS."""
    raw = bytes.fromhex(data_hex or "")
    if len(raw) < 12:
        return None
    allowed, denied, last = struct.unpack("<III", raw[:12])
    return {"allowed": allowed, "denied": denied, "last_counter": last}


def nrc_for(reason):
    return models.REASON_TO_NRC.get(reason)
