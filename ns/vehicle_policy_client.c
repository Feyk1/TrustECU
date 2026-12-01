/*
 * TrustECU non-secure client for vehicle_policy.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Thin wrapper over one connection-based PSA IPC service with three function
 * IDs. It is the non-secure half of the frozen contract in vehicle_policy_api.h.
 */

#include <string.h>

#include "psa/client.h"
#include "psa_manifest/sid.h"

#include "vehicle_policy_api.h"
#include "vehicle_policy_config.h"
#include "vehicle_policy_ipc.h"

#define VEHICLE_SID     TFM_VEHICLE_POLICY_SERVICE_SID
#define VEHICLE_VERSION TFM_VEHICLE_POLICY_SERVICE_VERSION

psa_status_t vehicle_execute(uint32_t cmd,
                             uint32_t counter,
                             const uint8_t *payload,
                             size_t payload_len,
                             const uint8_t *sig,
                             size_t sig_len,
                             uint8_t *out,
                             size_t out_size,
                             size_t *out_len,
                             vehicle_reason_t *reason)
{
    vehicle_execute_request_t request = {
        .function_id = VEHICLE_POLICY_FN_EXECUTE,
        .cmd = cmd,
        .counter = counter,
    };
    vehicle_execute_response_t response;
    psa_invec in_vec[3] = {
        { .base = &request, .len = sizeof(request) },
        { .base = payload, .len = payload_len },
        { .base = sig, .len = sig_len },
    };
    psa_outvec out_vec[1] = {
        { .base = &response, .len = sizeof(response) },
    };
    psa_handle_t handle;
    psa_status_t status;
    size_t copy_len;

    handle = psa_connect(VEHICLE_SID, VEHICLE_VERSION);
    if (!PSA_HANDLE_IS_VALID(handle)) {
        return PSA_HANDLE_TO_ERROR(handle);
    }

    status = psa_call(handle, PSA_IPC_CALL, in_vec, 3, out_vec, 1);
    psa_close(handle);
    if (status != PSA_SUCCESS) {
        return status;
    }

    *reason = (vehicle_reason_t)response.reason;
    copy_len = response.mac_len;
    if (copy_len > out_size) {
        copy_len = out_size;
    }
    if (copy_len > 0) {
        memcpy(out, response.mac, copy_len);
    }
    *out_len = copy_len;
    return PSA_SUCCESS;
}

psa_status_t vehicle_get_challenge(uint8_t *out, size_t out_size,
                                   size_t *out_len)
{
    uint32_t function_id = VEHICLE_POLICY_FN_GET_CHALLENGE;
    psa_invec in_vec[1] = {
        { .base = &function_id, .len = sizeof(function_id) },
    };
    psa_outvec out_vec[1] = {
        { .base = out, .len = out_size },
    };
    psa_handle_t handle;
    psa_status_t status;

    handle = psa_connect(VEHICLE_SID, VEHICLE_VERSION);
    if (!PSA_HANDLE_IS_VALID(handle)) {
        return PSA_HANDLE_TO_ERROR(handle);
    }
    status = psa_call(handle, PSA_IPC_CALL, in_vec, 1, out_vec, 1);
    psa_close(handle);
    if (status != PSA_SUCCESS) {
        return status;
    }
    if (out_len != NULL) {
        *out_len = out_vec[0].len;
    }
    return PSA_SUCCESS;
}

psa_status_t vehicle_execute_v2(uint32_t cmd, uint32_t counter,
                                const uint8_t challenge[VEHICLE_POLICY_CHALLENGE_LEN],
                                const uint8_t *payload, size_t payload_len,
                                const uint8_t *sig, size_t sig_len,
                                uint8_t *out, size_t out_size,
                                size_t *out_len, vehicle_reason_t *reason)
{
    vehicle_execute_v2_request_t request = {
        .function_id = VEHICLE_POLICY_FN_EXECUTE_V2,
        .cmd = cmd,
        .counter = counter,
    };
    vehicle_execute_response_t response;
    psa_invec in_vec[3] = {
        { .base = &request, .len = sizeof(request) },
        { .base = payload, .len = payload_len },
        { .base = sig, .len = sig_len },
    };
    psa_outvec out_vec[1] = {
        { .base = &response, .len = sizeof(response) },
    };
    psa_handle_t handle;
    psa_status_t status;
    size_t copy_len;

    if (challenge == NULL || sig == NULL || reason == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    memcpy(request.challenge, challenge, VEHICLE_POLICY_CHALLENGE_LEN);

    handle = psa_connect(VEHICLE_SID, VEHICLE_VERSION);
    if (!PSA_HANDLE_IS_VALID(handle)) {
        return PSA_HANDLE_TO_ERROR(handle);
    }
    status = psa_call(handle, PSA_IPC_CALL, in_vec, 3, out_vec, 1);
    psa_close(handle);
    if (status != PSA_SUCCESS) {
        return status;
    }

    *reason = (vehicle_reason_t)response.reason;
    copy_len = response.mac_len;
    if (copy_len > out_size) {
        copy_len = out_size;
    }
    if (copy_len > 0) {
        memcpy(out, response.mac, copy_len);
    }
    *out_len = copy_len;
    return PSA_SUCCESS;
}

#ifdef VEHICLE_TEST_ISOLATION
/*
 * Build-only negative test: ask the ARoT partition to read a PRoT address.
 * At isolation level 2 the read must fault; if it returns, isolation failed.
 */
psa_status_t vehicle_test_priv_read(uint8_t *out, size_t out_size,
                                    size_t *out_len)
{
    uint32_t function_id = VEHICLE_POLICY_FN_TEST_PRIV_READ;
    psa_invec in_vec[1] = {
        { .base = &function_id, .len = sizeof(function_id) },
    };
    psa_outvec out_vec[1] = {
        { .base = out, .len = out_size },
    };
    psa_handle_t handle;
    psa_status_t status;

    handle = psa_connect(VEHICLE_SID, VEHICLE_VERSION);
    if (!PSA_HANDLE_IS_VALID(handle)) {
        return PSA_HANDLE_TO_ERROR(handle);
    }
    status = psa_call(handle, PSA_IPC_CALL, in_vec, 1, out_vec, 1);
    psa_close(handle);
    if (status == PSA_SUCCESS && out_len != NULL) {
        *out_len = out_vec[0].len;
    }
    return status;
}
#endif

psa_status_t vehicle_get_pubkey(uint8_t out[65])
{
    uint32_t function_id = VEHICLE_POLICY_FN_GET_PUBKEY;
    psa_invec in_vec[1] = {
        { .base = &function_id, .len = sizeof(function_id) },
    };
    psa_outvec out_vec[1] = {
        { .base = out, .len = VEHICLE_POLICY_PUBKEY_LEN },
    };
    psa_handle_t handle;
    psa_status_t status;

    handle = psa_connect(VEHICLE_SID, VEHICLE_VERSION);
    if (!PSA_HANDLE_IS_VALID(handle)) {
        return PSA_HANDLE_TO_ERROR(handle);
    }
    status = psa_call(handle, PSA_IPC_CALL, in_vec, 1, out_vec, 1);
    psa_close(handle);
    if (status == PSA_SUCCESS && out_vec[0].len != VEHICLE_POLICY_PUBKEY_LEN) {
        return PSA_ERROR_PROGRAMMER_ERROR;
    }
    return status;
}

psa_status_t vehicle_get_state(uint32_t *allowed,
                               uint32_t *denied,
                               uint32_t *last_counter)
{
    uint32_t function_id = VEHICLE_POLICY_FN_GET_STATE;
    vehicle_state_t state;
    psa_invec in_vec[1] = {
        { .base = &function_id, .len = sizeof(function_id) },
    };
    psa_outvec out_vec[1] = {
        { .base = &state, .len = sizeof(state) },
    };
    psa_handle_t handle;
    psa_status_t status;

    handle = psa_connect(VEHICLE_SID, VEHICLE_VERSION);
    if (!PSA_HANDLE_IS_VALID(handle)) {
        return PSA_HANDLE_TO_ERROR(handle);
    }
    status = psa_call(handle, PSA_IPC_CALL, in_vec, 1, out_vec, 1);
    psa_close(handle);
    if (status != PSA_SUCCESS) {
        return status;
    }

    *allowed = state.allowed;
    *denied = state.denied;
    *last_counter = state.last_counter;
    return PSA_SUCCESS;
}
