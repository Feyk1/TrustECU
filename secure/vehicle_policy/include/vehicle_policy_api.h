/*
 * TrustECU vehicle_policy -- public client API (frozen contract, ADR-003).
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * These signatures are the secure/non-secure contract. The function IDs and
 * the in/out vector packing are an internal detail of vehicle_policy_ipc.h;
 * callers only see this API.
 */

#ifndef VEHICLE_POLICY_API_H
#define VEHICLE_POLICY_API_H

#include <stddef.h>
#include <stdint.h>

#include "psa/error.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    VEHICLE_OK = 0,
    VEHICLE_BAD_SIGNATURE,
    VEHICLE_REPLAY,
    VEHICLE_NOT_PERMITTED,
    VEHICLE_BAD_STATE,
    VEHICLE_RANGE,
    VEHICLE_INTERNAL
} vehicle_reason_t;

/*
 * Verify the command, enforce the counter and the policy, and execute the
 * sensitive operation. The output is the operation result (for example a
 * CMAC), never a key.
 *
 * `sig` is a 64-byte ECDSA P-256 r||s signature over
 * SHA-256("TRUSTECU-CMD-v1" || u32_le(cmd) || u32_le(counter) || payload).
 */
psa_status_t vehicle_execute(uint32_t cmd,
                             uint32_t counter,
                             const uint8_t *payload,
                             size_t payload_len,
                             const uint8_t *sig,
                             size_t sig_len,
                             uint8_t *out,
                             size_t out_size,
                             size_t *out_len,
                             vehicle_reason_t *reason);

/* Return the device command-verification public key (65 bytes, uncompressed). */
psa_status_t vehicle_get_pubkey(uint8_t out[65]);

/* Return audit counters and the last accepted counter for host resync. */
psa_status_t vehicle_get_state(uint32_t *allowed,
                               uint32_t *denied,
                               uint32_t *last_counter);

/* Size of the challenge returned by vehicle_get_challenge (ADR-009). */
#define VEHICLE_POLICY_CHALLENGE_LEN (32u)

/*
 * Request a fresh 32-byte challenge from the secure world (B10, ADR-009). Each
 * call replaces the previous unconsumed challenge; a reboot invalidates it.
 */
psa_status_t vehicle_get_challenge(uint8_t *out, size_t out_size,
                                   size_t *out_len);

/*
 * Challenge-response variant of vehicle_execute. The signature covers
 * SHA-256("TRUSTECU-CMD-v2" || challenge || u32_le(cmd) || u32_le(counter) ||
 * payload). The challenge must be the current unconsumed one and is consumed
 * even on failure (one-time).
 */
psa_status_t vehicle_execute_v2(uint32_t cmd,
                                uint32_t counter,
                                const uint8_t challenge[VEHICLE_POLICY_CHALLENGE_LEN],
                                const uint8_t *payload,
                                size_t payload_len,
                                const uint8_t *sig,
                                size_t sig_len,
                                uint8_t *out,
                                size_t out_size,
                                size_t *out_len,
                                vehicle_reason_t *reason);

#ifdef __cplusplus
}
#endif

#endif /* VEHICLE_POLICY_API_H */
