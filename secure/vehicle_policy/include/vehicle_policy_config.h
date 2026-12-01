/*
 * TrustECU vehicle_policy -- compile-time configuration.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Only the secure side sees this header. It fixes the vendor ITS UID block,
 * the command allowlist and the policy bounds that B02 freezes.
 */

#ifndef VEHICLE_POLICY_CONFIG_H
#define VEHICLE_POLICY_CONFIG_H

#include <stdint.h>

/*
 * Vendor ITS UID block.
 *
 * PSA Crypto reserves the high UID range for persistent keys (owner encoded in
 * the upper 32 bits). All values below stay in the low 32-bit range used by
 * non-key files, so they cannot collide with a PSA key slot.
 */
#define VEHICLE_POLICY_ITS_UID_LAST_COUNTER    (0x54520001ULL)
#define VEHICLE_POLICY_ITS_UID_PENDING_COUNTER (0x54520002ULL)
#define VEHICLE_POLICY_ITS_UID_CALIBRATION_KEY (0x54520003ULL)

/* Command identifiers accepted by vehicle_execute (allowlist). */
#define VEHICLE_CMD_CALIBRATE   ((uint32_t)1u)

/* Policy bounds. */
#define VEHICLE_POLICY_PAYLOAD_MIN_LEN   1u
#define VEHICLE_POLICY_PAYLOAD_MAX_LEN   64u
#define VEHICLE_POLICY_SIG_LEN           64u   /* ECDSA P-256 r||s */
#define VEHICLE_POLICY_PUBKEY_LEN        65u   /* uncompressed point */
#define VEHICLE_POLICY_CMAC_LEN          16u   /* AES-128-CMAC */
#define VEHICLE_POLICY_DOMAIN             "TRUSTECU-CMD-v1"
/* Domain length without the terminating NUL (the string is 15 characters). */
#define VEHICLE_POLICY_DOMAIN_LEN         (sizeof(VEHICLE_POLICY_DOMAIN) - 1u)

/* Challenge-response domain (B10, ADR-009). */
#define VEHICLE_POLICY_DOMAIN_V2          "TRUSTECU-CMD-v2"
#define VEHICLE_POLICY_DOMAIN_V2_LEN      (sizeof(VEHICLE_POLICY_DOMAIN_V2) - 1u)

/*
 * Simple per-boot rate limit for challenge requests (no reliable timer in
 * QEMU). Generous enough for the demo; bounds RNG use from a looping NS.
 */
#define VEHICLE_POLICY_CHALLENGE_MAX_REQUESTS 4096u

/*
 * Consecutive signature failures before a soft lockout. A valid signature
 * clears the counter, so the owner is never permanently locked out and the
 * demo cannot be bricked (ADR-004).
 */
#define VEHICLE_POLICY_MAX_SIG_FAILURES   3u

/*
 * Test calibration key. This is a demo/test value only and is never returned
 * by the API; it is copied to ITS on first boot and imported as a volatile
 * Crypto key. It is NOT a production key (ADR-008).
 */
#define VEHICLE_POLICY_TEST_CAL_KEY_LEN   16u

#endif /* VEHICLE_POLICY_CONFIG_H */
