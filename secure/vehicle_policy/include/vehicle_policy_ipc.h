/*
 * TrustECU vehicle_policy -- internal IPC wire format.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * One connection-based service exposes three functions. The first invec of
 * every call carries the function ID; the remaining vectors depend on it.
 * This header is shared by the partition and the non-secure client only.
 */

#ifndef VEHICLE_POLICY_IPC_H
#define VEHICLE_POLICY_IPC_H

#include <stdint.h>

#define VEHICLE_POLICY_FN_EXECUTE      ((uint32_t)0u)
#define VEHICLE_POLICY_FN_GET_PUBKEY   ((uint32_t)1u)
#define VEHICLE_POLICY_FN_GET_STATE    ((uint32_t)2u)
#define VEHICLE_POLICY_FN_GET_CHALLENGE ((uint32_t)3u)
#define VEHICLE_POLICY_FN_EXECUTE_V2   ((uint32_t)4u)

#define VEHICLE_POLICY_CHALLENGE_LEN   (32u)

/*
 * Function IDs used only by the build-time isolation test
 * (VEHICLE_POLICY_TEST_ISOLATION). Absent from production builds.
 */
#define VEHICLE_POLICY_FN_TEST_PRIV_READ ((uint32_t)0xF0u)

/*
 * in vec 0 for VEHICLE_POLICY_FN_EXECUTE. It packs the function id and the
 * command header so execute uses 3 in vecs + 1 out vec, within the PSA
 * in_len + out_len <= PSA_MAX_IOVEC (4) limit.
 */
typedef struct {
    uint32_t function_id;
    uint32_t cmd;
    uint32_t counter;
} vehicle_execute_request_t;

/* out vec 0 for VEHICLE_POLICY_FN_EXECUTE. */
typedef struct {
    uint32_t reason;
    uint32_t mac_len;
    uint8_t mac[32];
} vehicle_execute_response_t;

/* out vec 0 for VEHICLE_POLICY_FN_GET_STATE. */
typedef struct {
    uint32_t allowed;
    uint32_t denied;
    uint32_t last_counter;
} vehicle_state_t;

/*
 * in vec 0 for VEHICLE_POLICY_FN_EXECUTE_V2 (B10). The 32-byte challenge is
 * packed here so the call still fits in 3 in vecs + 1 out vec: vec 0 carries
 * this struct, vec 1 the payload and vec 2 the signature.
 */
typedef struct {
    uint32_t function_id;
    uint32_t cmd;
    uint32_t counter;
    uint8_t challenge[VEHICLE_POLICY_CHALLENGE_LEN];
} vehicle_execute_v2_request_t;

#endif /* VEHICLE_POLICY_IPC_H */
