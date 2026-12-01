"""Constants and reason/NRC mapping shared by the host tools (B03)."""

STATUS_OK = "OK"
STATUS_DENY = "DENY"
STATUS_ERROR = "ERROR"

REASON_OK = "VEHICLE_OK"
REASON_BAD_SIGNATURE = "BAD_SIGNATURE"
REASON_REPLAY = "REPLAY"
REASON_NOT_PERMITTED = "NOT_PERMITTED"
REASON_BAD_STATE = "BAD_STATE"
REASON_RANGE = "RANGE"
REASON_INTERNAL = "INTERNAL"

# OTA (B05) device reasons, produced by the non-secure ota client.
REASON_OTA_REBOOT = "OTA_REBOOT"
REASON_DEPENDENCY_NEEDED = "DEPENDENCY_NEEDED"

# Host-side reason: the fail-closed attestation gate has not been opened, so
# the bridge refused to sign a sensitive command. It has no UDS NRC because it
# is produced by the host before anything reaches the device (ADR-010).
REASON_ATTESTATION_REQUIRED = "ATTESTATION_REQUIRED"

# UDS negative response codes (ADR-004).
REASON_TO_NRC = {
    REASON_BAD_SIGNATURE: 0x35,
    REASON_REPLAY: 0x24,
    REASON_NOT_PERMITTED: 0x22,
    REASON_BAD_STATE: 0x22,
    REASON_RANGE: 0x31,
    REASON_INTERNAL: 0x10,
}

SID_READ_DATA = 0x22
SID_AUTH = 0x29
SID_ROUTINE = 0x31
SID_RESET = 0x11

DID_VIN = 0xF190
DID_SW_VERSION = 0xF195
DID_COUNTERS = 0xE001

CMD_CALIBRATE = 1

DEFAULT_VIN = "TRUSTECU00000001"
DEFAULT_SW_VERSION = "0.1.0-b03"
