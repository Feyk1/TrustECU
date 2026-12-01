/*
 * TrustECU vehicle_policy -- secure command authorization partition.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Application RoT (ARoT) partition, IPC model, one connection-based service
 * with three function IDs. It verifies an ECDSA P-256 command signature,
 * enforces the persistent replay counter and the policy, and performs the
 * calibration CMAC in the secure world. Keys never leave the secure side.
 *
 * [HUMAN REVIEW] This file is security-critical: signature verification,
 * counter write-before/commit ordering, policy order and key custody are
 * reviewed line by line before merge.
 */

#include <stdint.h>
#include <string.h>

#include "psa/service.h"
#include "psa/crypto.h"
#include "psa/internal_trusted_storage.h"
#include "psa_manifest/tfm_vehicle_policy.h"
#include "tfm_log_unpriv.h"

#include "vehicle_policy_api.h"
#include "vehicle_policy_config.h"
#include "vehicle_policy_ipc.h"
#include "vehicle_command_pubkey.h"

/* Largest payload accepted at the IPC boundary; the policy limit is smaller,
 * so an oversized but well-formed payload can be rejected with VEHICLE_RANGE
 * instead of a transport error. */
#define VEHICLE_POLICY_PAYLOAD_BUFFER 128u

/* Demo/test calibration key. Not secret, not returned by any API, copied to
 * ITS on first boot and imported as a volatile Crypto key (ADR-008). */
static const uint8_t test_calibration_key[VEHICLE_POLICY_TEST_CAL_KEY_LEN] = {
    0x54, 0x52, 0x55, 0x53, 0x54, 0x45, 0x43, 0x55,  /* "TRUSTECU" */
    0x43, 0x41, 0x4c, 0x4b, 0x45, 0x59, 0x30, 0x31   /* "CALKEY01" */
};

static mbedtls_svc_key_id_t command_key_id;
static mbedtls_svc_key_id_t calibration_key_id;

struct vehicle_policy_state {
    uint32_t last_counter;
    uint32_t allowed;
    uint32_t denied;
    uint32_t consecutive_failures;
};

static struct vehicle_policy_state state;

/* Current unconsumed challenge (secure RAM; a reboot invalidates it). */
static uint8_t current_challenge[VEHICLE_POLICY_CHALLENGE_LEN];
static int challenge_valid;
static uint32_t challenge_requests;

static void put_u32_le(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)(value);
    out[1] = (uint8_t)(value >> 8);
    out[2] = (uint8_t)(value >> 16);
    out[3] = (uint8_t)(value >> 24);
}

static psa_status_t its_get_u32(psa_storage_uid_t uid, uint32_t *value)
{
    size_t length = 0;
    psa_status_t status;

    status = psa_its_get(uid, 0, sizeof(*value), value, &length);
    if (status == PSA_ERROR_DOES_NOT_EXIST) {
        *value = 0;
        return PSA_SUCCESS;
    }
    if (status != PSA_SUCCESS) {
        return status;
    }
    return (length == sizeof(*value)) ? PSA_SUCCESS : PSA_ERROR_DATA_CORRUPT;
}

static psa_status_t its_set_u32(psa_storage_uid_t uid, uint32_t value)
{
    return psa_its_set(uid, sizeof(value), &value, PSA_STORAGE_FLAG_NONE);
}

/* Load the persistent high-watermark. A pending value greater than the
 * committed one means power was lost between the write-before and the commit:
 * roll forward so the counter can never go backwards. */
static psa_status_t load_counters(void)
{
    uint32_t last = 0;
    uint32_t pending = 0;
    psa_status_t status;

    status = its_get_u32(VEHICLE_POLICY_ITS_UID_LAST_COUNTER, &last);
    if (status != PSA_SUCCESS) {
        return status;
    }
    status = its_get_u32(VEHICLE_POLICY_ITS_UID_PENDING_COUNTER, &pending);
    if (status != PSA_SUCCESS) {
        return status;
    }

    if (pending > last) {
        status = its_set_u32(VEHICLE_POLICY_ITS_UID_LAST_COUNTER, pending);
        if (status != PSA_SUCCESS) {
            return status;
        }
        last = pending;
    }

    state.last_counter = last;
    return PSA_SUCCESS;
}

static psa_status_t import_command_key(void)
{
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_status_t status;

    psa_set_key_type(&attributes,
                     PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attributes, 256);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_VERIFY_HASH);
    psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA(PSA_ALG_SHA_256));

    status = psa_import_key(&attributes, vehicle_command_pubkey,
                            VEHICLE_COMMAND_PUBKEY_LEN, &command_key_id);
    psa_reset_key_attributes(&attributes);
    return status;
}

static psa_status_t import_calibration_key(void)
{
    uint8_t key[VEHICLE_POLICY_TEST_CAL_KEY_LEN];
    size_t length = 0;
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_status_t status;

    status = psa_its_get(VEHICLE_POLICY_ITS_UID_CALIBRATION_KEY, 0,
                         sizeof(key), key, &length);
    if (status == PSA_ERROR_DOES_NOT_EXIST) {
        memcpy(key, test_calibration_key, sizeof(key));
        length = sizeof(key);
        status = psa_its_set(VEHICLE_POLICY_ITS_UID_CALIBRATION_KEY,
                             sizeof(key), key, PSA_STORAGE_FLAG_NONE);
    }
    if (status != PSA_SUCCESS) {
        memset(key, 0, sizeof(key));
        return status;
    }
    if (length != sizeof(key)) {
        memset(key, 0, sizeof(key));
        return PSA_ERROR_DATA_CORRUPT;
    }

    psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attributes, 128);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attributes, PSA_ALG_CMAC);

    status = psa_import_key(&attributes, key, sizeof(key), &calibration_key_id);
    psa_reset_key_attributes(&attributes);
    memset(key, 0, sizeof(key));
    return status;
}

static psa_status_t vehicle_policy_init(void)
{
    psa_status_t status;

    status = import_command_key();
    if (status != PSA_SUCCESS) {
        ERROR_UNPRIV_RAW("vehicle_policy: command key import failed (%d)\n",
                         (int)status);
        return status;
    }

    status = import_calibration_key();
    if (status != PSA_SUCCESS) {
        ERROR_UNPRIV_RAW("vehicle_policy: calibration key import failed (%d)\n",
                         (int)status);
        return status;
    }

    status = load_counters();
    if (status != PSA_SUCCESS) {
        ERROR_UNPRIV_RAW("vehicle_policy: counter load failed (%d)\n",
                         (int)status);
        return status;
    }

    INFO_UNPRIV_RAW("vehicle_policy ready (last_counter=%u)\n",
                    (unsigned int)state.last_counter);
    return PSA_SUCCESS;
}

/*
 * Digest: SHA-256("TRUSTECU-CMD-v1" || u32_le(cmd) || u32_le(counter) || payload)
 * Signature: ECDSA P-256 over the digest, 64-byte r||s (PSA format).
 */
static psa_status_t verify_command(uint32_t cmd, uint32_t counter,
                                   const uint8_t *payload, size_t payload_len,
                                   const uint8_t *sig, size_t sig_len)
{
    uint8_t input[VEHICLE_POLICY_DOMAIN_LEN + 8u + VEHICLE_POLICY_PAYLOAD_BUFFER];
    uint8_t digest[32];
    size_t digest_len = 0;
    size_t offset = 0;
    psa_status_t status;

    memcpy(input + offset, VEHICLE_POLICY_DOMAIN, VEHICLE_POLICY_DOMAIN_LEN);
    offset += VEHICLE_POLICY_DOMAIN_LEN;
    put_u32_le(input + offset, cmd);
    offset += 4u;
    put_u32_le(input + offset, counter);
    offset += 4u;
    memcpy(input + offset, payload, payload_len);
    offset += payload_len;

    status = psa_hash_compute(PSA_ALG_SHA_256, input, offset,
                              digest, sizeof(digest), &digest_len);
    if (status != PSA_SUCCESS) {
        return status;
    }
    return psa_verify_hash(command_key_id,
                           PSA_ALG_ECDSA(PSA_ALG_SHA_256),
                           digest, digest_len, sig, sig_len);
}

static psa_status_t compute_calibration_mac(const uint8_t *payload,
                                            size_t payload_len,
                                            uint8_t *mac, size_t mac_size,
                                            size_t *mac_len)
{
    return psa_mac_compute(calibration_key_id, PSA_ALG_CMAC,
                           payload, payload_len, mac, mac_size, mac_len);
}

/*
 * Digest: SHA-256("TRUSTECU-CMD-v2" || challenge || u32_le(cmd) ||
 *               u32_le(counter) || payload)
 */
static psa_status_t verify_command_v2(const uint8_t *challenge,
                                      uint32_t cmd, uint32_t counter,
                                      const uint8_t *payload,
                                      size_t payload_len,
                                      const uint8_t *sig, size_t sig_len)
{
    uint8_t input[VEHICLE_POLICY_DOMAIN_V2_LEN +
                  VEHICLE_POLICY_CHALLENGE_LEN + 8u +
                  VEHICLE_POLICY_PAYLOAD_BUFFER];
    uint8_t digest[32];
    size_t digest_len = 0;
    size_t offset = 0;
    psa_status_t status;

    memcpy(input + offset, VEHICLE_POLICY_DOMAIN_V2,
           VEHICLE_POLICY_DOMAIN_V2_LEN);
    offset += VEHICLE_POLICY_DOMAIN_V2_LEN;
    memcpy(input + offset, challenge, VEHICLE_POLICY_CHALLENGE_LEN);
    offset += VEHICLE_POLICY_CHALLENGE_LEN;
    put_u32_le(input + offset, cmd);
    offset += 4u;
    put_u32_le(input + offset, counter);
    offset += 4u;
    memcpy(input + offset, payload, payload_len);
    offset += payload_len;

    status = psa_hash_compute(PSA_ALG_SHA_256, input, offset,
                              digest, sizeof(digest), &digest_len);
    if (status != PSA_SUCCESS) {
        return status;
    }
    return psa_verify_hash(command_key_id,
                           PSA_ALG_ECDSA(PSA_ALG_SHA_256),
                           digest, digest_len, sig, sig_len);
}

/*
 * Steps 2-7 of the authorization policy shared by vehicle_execute and
 * vehicle_execute_v2 (signature/challenge already checked by the caller):
 * allowlist, range, replay counter, write-before, CMAC, commit.
 */
static vehicle_reason_t run_policy(uint32_t cmd, uint32_t counter,
                                   const uint8_t *payload, size_t payload_len,
                                   vehicle_execute_response_t *response)
{
    size_t mac_len = 0;
    psa_status_t status;

    /* 2. Command allowlist. */
    if (cmd != VEHICLE_CMD_CALIBRATE) {
        state.denied++;
        return VEHICLE_NOT_PERMITTED;
    }

    /* 3. Parameter range. */
    if (payload_len < VEHICLE_POLICY_PAYLOAD_MIN_LEN ||
        payload_len > VEHICLE_POLICY_PAYLOAD_MAX_LEN) {
        state.denied++;
        return VEHICLE_RANGE;
    }

    /* 4. Replay counter: strictly greater than the committed high-watermark. */
    if (counter <= state.last_counter) {
        state.denied++;
        return VEHICLE_REPLAY;
    }

    /* 5. Write the counter before the sensitive operation. */
    status = its_set_u32(VEHICLE_POLICY_ITS_UID_PENDING_COUNTER, counter);
    if (status != PSA_SUCCESS) {
        state.denied++;
        return VEHICLE_INTERNAL;
    }

    /* 6. Sensitive operation: CMAC with the ITS-held calibration key. */
    status = compute_calibration_mac(payload, payload_len,
                                     response->mac, sizeof(response->mac),
                                     &mac_len);
    if (status != PSA_SUCCESS) {
        state.denied++;
        return VEHICLE_INTERNAL;
    }
    response->mac_len = (uint32_t)mac_len;

    /* 7. Commit the high-watermark. */
    status = its_set_u32(VEHICLE_POLICY_ITS_UID_LAST_COUNTER, counter);
    if (status != PSA_SUCCESS) {
        state.denied++;
        return VEHICLE_INTERNAL;
    }
    state.last_counter = counter;
    state.allowed++;
    return VEHICLE_OK;
}

static void vehicle_policy_execute(const psa_msg_t *msg,
                                   const vehicle_execute_request_t *request)
{
    vehicle_execute_response_t response;
    uint8_t payload[VEHICLE_POLICY_PAYLOAD_BUFFER];
    uint8_t sig[VEHICLE_POLICY_SIG_LEN];
    size_t payload_len;
    size_t sig_len;
    vehicle_reason_t reason = VEHICLE_INTERNAL;
    psa_status_t status;

    memset(&response, 0, sizeof(response));

    if (msg->in_size[1] > sizeof(payload) ||
        msg->in_size[2] != VEHICLE_POLICY_SIG_LEN ||
        msg->out_size[0] < sizeof(response)) {
        psa_reply(msg->handle, PSA_ERROR_PROGRAMMER_ERROR);
        return;
    }

    payload_len = msg->in_size[1];
    sig_len = msg->in_size[2];
    (void)psa_read(msg->handle, 1, payload, payload_len);
    (void)psa_read(msg->handle, 2, sig, sig_len);

    /* 1. Signature: unauthenticated callers learn nothing else. */
    status = verify_command(request->cmd, request->counter,
                            payload, payload_len, sig, sig_len);
    if (status != PSA_SUCCESS) {
        if (state.consecutive_failures < UINT32_MAX) {
            state.consecutive_failures++;
        }
        reason = (state.consecutive_failures >= VEHICLE_POLICY_MAX_SIG_FAILURES)
                     ? VEHICLE_NOT_PERMITTED
                     : VEHICLE_BAD_SIGNATURE;
        state.denied++;
        goto respond;
    }
    state.consecutive_failures = 0;

    reason = run_policy(request->cmd, request->counter, payload, payload_len,
                        &response);

respond:
    response.reason = (uint32_t)reason;
    (void)psa_write(msg->handle, 0, &response, sizeof(response));
    psa_reply(msg->handle, PSA_SUCCESS);
}

static void vehicle_policy_get_challenge(const psa_msg_t *msg)
{
    psa_status_t status;

    if (msg->out_size[0] < VEHICLE_POLICY_CHALLENGE_LEN) {
        psa_reply(msg->handle, PSA_ERROR_PROGRAMMER_ERROR);
        return;
    }
    if (challenge_requests >= VEHICLE_POLICY_CHALLENGE_MAX_REQUESTS) {
        /* Simple per-boot rate limit; QEMU has no reliable timer. */
        psa_reply(msg->handle, PSA_ERROR_NOT_SUPPORTED);
        return;
    }
    status = psa_generate_random(current_challenge,
                                 VEHICLE_POLICY_CHALLENGE_LEN);
    if (status != PSA_SUCCESS) {
        psa_reply(msg->handle, status);
        return;
    }
    challenge_valid = 1;
    challenge_requests++;
    (void)psa_write(msg->handle, 0, current_challenge,
                    VEHICLE_POLICY_CHALLENGE_LEN);
    psa_reply(msg->handle, PSA_SUCCESS);
}

static void vehicle_policy_execute_v2(const psa_msg_t *msg,
                                      const vehicle_execute_v2_request_t *request)
{
    vehicle_execute_response_t response;
    uint8_t payload[VEHICLE_POLICY_PAYLOAD_BUFFER];
    uint8_t sig[VEHICLE_POLICY_SIG_LEN];
    size_t payload_len;
    size_t sig_len;
    vehicle_reason_t reason = VEHICLE_INTERNAL;
    psa_status_t status;

    memset(&response, 0, sizeof(response));

    if (msg->in_size[1] > sizeof(payload) ||
        msg->in_size[2] != VEHICLE_POLICY_SIG_LEN ||
        msg->out_size[0] < sizeof(response)) {
        psa_reply(msg->handle, PSA_ERROR_PROGRAMMER_ERROR);
        return;
    }

    payload_len = msg->in_size[1];
    sig_len = msg->in_size[2];
    (void)psa_read(msg->handle, 1, payload, payload_len);
    (void)psa_read(msg->handle, 2, sig, sig_len);

    /* 0. The challenge must be the current unconsumed one. Consume it on any
     * use (success or failure) so it is strictly one-time. */
    if (!challenge_valid ||
        memcmp(request->challenge, current_challenge,
               VEHICLE_POLICY_CHALLENGE_LEN) != 0) {
        reason = VEHICLE_REPLAY;
        state.denied++;
        goto respond;
    }
    challenge_valid = 0;

    /* 1. Signature over the v2 domain (binds challenge, cmd, counter, payload). */
    status = verify_command_v2(request->challenge, request->cmd,
                               request->counter, payload, payload_len,
                               sig, sig_len);
    if (status != PSA_SUCCESS) {
        if (state.consecutive_failures < UINT32_MAX) {
            state.consecutive_failures++;
        }
        reason = (state.consecutive_failures >= VEHICLE_POLICY_MAX_SIG_FAILURES)
                     ? VEHICLE_NOT_PERMITTED
                     : VEHICLE_BAD_SIGNATURE;
        state.denied++;
        goto respond;
    }
    state.consecutive_failures = 0;

    reason = run_policy(request->cmd, request->counter, payload, payload_len,
                        &response);

respond:
    response.reason = (uint32_t)reason;
    (void)psa_write(msg->handle, 0, &response, sizeof(response));
    psa_reply(msg->handle, PSA_SUCCESS);
}

static void vehicle_policy_get_pubkey(const psa_msg_t *msg)
{
    if (msg->out_size[0] < VEHICLE_COMMAND_PUBKEY_LEN) {
        psa_reply(msg->handle, PSA_ERROR_PROGRAMMER_ERROR);
        return;
    }
    (void)psa_write(msg->handle, 0, vehicle_command_pubkey,
                    VEHICLE_COMMAND_PUBKEY_LEN);
    psa_reply(msg->handle, PSA_SUCCESS);
}

static void vehicle_policy_get_state(const psa_msg_t *msg)
{
    vehicle_state_t result;

    if (msg->out_size[0] < sizeof(result)) {
        psa_reply(msg->handle, PSA_ERROR_PROGRAMMER_ERROR);
        return;
    }
    result.allowed = state.allowed;
    result.denied = state.denied;
    result.last_counter = state.last_counter;
    (void)psa_write(msg->handle, 0, &result, sizeof(result));
    psa_reply(msg->handle, PSA_SUCCESS);
}

#ifdef VEHICLE_POLICY_TEST_ISOLATION
extern uint32_t Image$$PT_PSA_ROT_DATA_START$$Base;

/*
 * Negative isolation test (L2 only). Reading the PRoT data region from the
 * ARoT must raise a SecureFault; if control ever returns, the isolation is
 * broken and the value is reported instead of being hidden.
 */
static void vehicle_policy_test_priv_read(const psa_msg_t *msg)
{
    uint32_t leaked;

    leaked = *(volatile uint32_t *)&Image$$PT_PSA_ROT_DATA_START$$Base;
    (void)psa_write(msg->handle, 0, &leaked, sizeof(leaked));
    psa_reply(msg->handle, PSA_SUCCESS);
}
#endif

static void vehicle_policy_dispatch(const psa_msg_t *msg)
{
    /*
     * Read the first in vec exactly once: psa_read advances the read position
     * per vector, so a second read would start past the function id.
     */
    union {
        uint32_t function_id;
        vehicle_execute_request_t execute;
        vehicle_execute_v2_request_t execute_v2;
    } first;
    uint32_t function_id;
    size_t first_len = msg->in_size[0];

    if (first_len < sizeof(uint32_t) ||
        first_len > sizeof(first)) {
        psa_reply(msg->handle, PSA_ERROR_PROGRAMMER_ERROR);
        return;
    }
    (void)psa_read(msg->handle, 0, &first, first_len);
    function_id = first.function_id;

    switch (function_id) {
    case VEHICLE_POLICY_FN_EXECUTE:
        if (first_len != sizeof(vehicle_execute_request_t)) {
            psa_reply(msg->handle, PSA_ERROR_PROGRAMMER_ERROR);
            return;
        }
        vehicle_policy_execute(msg, &first.execute);
        break;
    case VEHICLE_POLICY_FN_GET_PUBKEY:
        vehicle_policy_get_pubkey(msg);
        break;
    case VEHICLE_POLICY_FN_GET_STATE:
        vehicle_policy_get_state(msg);
        break;
    case VEHICLE_POLICY_FN_GET_CHALLENGE:
        vehicle_policy_get_challenge(msg);
        break;
    case VEHICLE_POLICY_FN_EXECUTE_V2:
        if (first_len != sizeof(vehicle_execute_v2_request_t)) {
            psa_reply(msg->handle, PSA_ERROR_PROGRAMMER_ERROR);
            return;
        }
        vehicle_policy_execute_v2(msg, &first.execute_v2);
        break;
#ifdef VEHICLE_POLICY_TEST_ISOLATION
    case VEHICLE_POLICY_FN_TEST_PRIV_READ:
        vehicle_policy_test_priv_read(msg);
        break;
#endif
    default:
        psa_reply(msg->handle, PSA_ERROR_NOT_SUPPORTED);
        break;
    }
}

static void vehicle_policy_handle_message(void)
{
    psa_msg_t msg;
    psa_status_t status;

    status = psa_get(TFM_VEHICLE_POLICY_SERVICE_SIGNAL, &msg);
    if (status != PSA_SUCCESS) {
        return;
    }

    switch (msg.type) {
    case PSA_IPC_CONNECT:
    case PSA_IPC_DISCONNECT:
        psa_reply(msg.handle, PSA_SUCCESS);
        break;
    case PSA_IPC_CALL:
        vehicle_policy_dispatch(&msg);
        break;
    default:
        psa_reply(msg.handle, PSA_ERROR_PROGRAMMER_ERROR);
        break;
    }
}

void vehicle_policy_main(void)
{
    psa_signal_t signals;

    if (vehicle_policy_init() != PSA_SUCCESS) {
        psa_panic();
    }

    while (1) {
        signals = psa_wait(PSA_WAIT_ANY, PSA_BLOCK);
        if ((signals & TFM_VEHICLE_POLICY_SERVICE_SIGNAL) == 0) {
            psa_panic();
        }
        vehicle_policy_handle_message();
        signals &= ~TFM_VEHICLE_POLICY_SERVICE_SIGNAL;
        if (signals != 0) {
            psa_panic();
        }
    }
}
