/*
 * TrustECU gateway -- non-secure UART JSON gateway over vehicle_policy.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Parses the frozen line-based JSON contract, decodes the UDS subset
 * (0x22/0x29/0x31/0x11), enforces the non-secure session gate and forwards
 * signed commands to the secure partition. It never decides authorization:
 * the secure partition verifies signature, counter and policy.
 */

#include "gateway.h"
#include "ota.h"

#include <stdio.h>
#include <string.h>

#include "psa/initial_attestation.h"
#include "psa/update.h"
#include "tfm_platform_api.h"

#include "json.h"
#include "session.h"
#include "uds.h"
#include "vehicle_policy_api.h"

#define GATEWAY_MAX_LINE   2048u
#define GATEWAY_MAX_BYTES  128u

static char line_buffer[GATEWAY_MAX_LINE];
static size_t line_length;
static uint8_t ota_chunk[OTA_MAX_CHUNK];

static int last_ok;
static vehicle_reason_t last_reason;
static char last_mac_hex[2u * 16u + 1u];

static const char vehicle_vin[] = "TRUSTECU00000001";
static const char sw_version[] = "0.1.0-b03";

static int valid_id(const char *value, size_t length)
{
    size_t index;

    if (length == 0 || length > 32) {
        return 0;
    }
    for (index = 0; index < length; index++) {
        char c = value[index];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
        if (!ok) {
            return 0;
        }
    }
    return 1;
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static int hex_decode(const char *value, size_t length, uint8_t *out,
                      size_t out_size, size_t *out_length)
{
    size_t count;
    size_t index;

    if ((length % 2u) != 0u) {
        return -1;
    }
    count = length / 2u;
    if (count > out_size) {
        return -1;
    }
    for (index = 0; index < count; index++) {
        int high = hex_nibble(value[2u * index]);
        int low = hex_nibble(value[2u * index + 1u]);
        if (high < 0 || low < 0) {
            return -1;
        }
        out[index] = (uint8_t)((high << 4) | low);
    }
    *out_length = count;
    return 0;
}

static void hex_encode(const uint8_t *data, size_t length, char *out)
{
    static const char digits[] = "0123456789abcdef";
    size_t index;

    for (index = 0; index < length; index++) {
        out[2u * index] = digits[data[index] >> 4];
        out[2u * index + 1u] = digits[data[index] & 0x0Fu];
    }
    out[2u * length] = '\0';
}

static void put_u32_le(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)value;
    out[1] = (uint8_t)(value >> 8);
    out[2] = (uint8_t)(value >> 16);
    out[3] = (uint8_t)(value >> 24);
}

static int parse_hex_u32(const json_pair_t *pair, uint32_t *out)
{
    size_t index = 0;
    size_t digits = 0;
    uint32_t value = 0;

    if (pair == NULL || pair->is_number) {
        return -1;
    }
    if (pair->value_len >= 2u && pair->value[0] == '0' &&
        (pair->value[1] == 'x' || pair->value[1] == 'X')) {
        index = 2;
    }
    if (index >= pair->value_len) {
        return -1;
    }
    for (; index < pair->value_len; index++) {
        int nibble = hex_nibble(pair->value[index]);
        if (nibble < 0 || digits >= 8u) {
            return -1;
        }
        value = (value << 4) | (uint32_t)nibble;
        digits++;
    }
    *out = value;
    return 0;
}

static const json_pair_t *field(const json_pair_t *pairs, size_t count,
                                const char *key)
{
    const json_pair_t *pair = NULL;

    return (json_find(pairs, count, key, &pair) == 0) ? pair : NULL;
}

static const char *reason_name(vehicle_reason_t reason)
{
    switch (reason) {
    case VEHICLE_OK:
        return "VEHICLE_OK";
    case VEHICLE_BAD_SIGNATURE:
        return "BAD_SIGNATURE";
    case VEHICLE_REPLAY:
        return "REPLAY";
    case VEHICLE_NOT_PERMITTED:
        return "NOT_PERMITTED";
    case VEHICLE_BAD_STATE:
        return "BAD_STATE";
    case VEHICLE_RANGE:
        return "RANGE";
    case VEHICLE_INTERNAL:
    default:
        return "INTERNAL";
    }
}

static const char *status_for(vehicle_reason_t reason)
{
    if (reason == VEHICLE_OK) {
        return "OK";
    }
    if (reason == VEHICLE_INTERNAL) {
        return "ERROR";
    }
    return "DENY";
}

static void respond(const char *id, const char *status, const char *reason,
                    const char *data_hex)
{
    char line[GATEWAY_MAX_LINE];

    if (json_emit_result(line, sizeof(line), id, status, reason, data_hex) < 0) {
        (void)snprintf(line, sizeof(line),
                       "{\"v\":1,\"id\":\"%s\",\"type\":\"result\","
                       "\"status\":\"ERROR\",\"reason\":\"INTERNAL\","
                       "\"data\":\"\"}", id);
    }
    printf("%s\r\n", line);
    (void)fflush(stdout);
}

static vehicle_reason_t secure_calibrate(const uint8_t *payload,
                                         size_t payload_len,
                                         uint32_t counter,
                                         const uint8_t *signature,
                                         size_t signature_len,
                                         uint8_t *mac, size_t *mac_len)
{
    vehicle_reason_t reason = VEHICLE_INTERNAL;
    size_t out_len = 0;
    psa_status_t status;

    status = vehicle_execute(UDS_CMD_CALIBRATE, counter, payload, payload_len,
                             signature, signature_len, mac, 16u, &out_len,
                             &reason);
    if (status != PSA_SUCCESS) {
        *mac_len = 0;
        return VEHICLE_INTERNAL;
    }
    *mac_len = out_len;
    return reason;
}

static vehicle_reason_t secure_calibrate_v2(const uint8_t *challenge,
                                            const uint8_t *payload,
                                            size_t payload_len,
                                            uint32_t counter,
                                            const uint8_t *signature,
                                            size_t signature_len,
                                            uint8_t *mac, size_t *mac_len)
{
    vehicle_reason_t reason = VEHICLE_INTERNAL;
    size_t out_len = 0;
    psa_status_t status;

    status = vehicle_execute_v2(UDS_CMD_CALIBRATE, counter, challenge,
                                payload, payload_len, signature, signature_len,
                                mac, 16u, &out_len, &reason);
    if (status != PSA_SUCCESS) {
        *mac_len = 0;
        return VEHICLE_INTERNAL;
    }
    *mac_len = out_len;
    return reason;
}

static int require_signed(const json_pair_t *pairs, size_t count,
                          uint32_t *counter, uint8_t *signature,
                          size_t *signature_len, uint8_t *payload,
                          size_t *payload_len)
{
    const json_pair_t *counter_pair = field(pairs, count, "ctr");
    const json_pair_t *signature_pair = field(pairs, count, "sig");
    const json_pair_t *payload_pair = field(pairs, count, "payload");

    if (counter_pair == NULL || json_u32(counter_pair, counter) != 0) {
        return -1;
    }
    if (signature_pair == NULL || signature_pair->is_number ||
        hex_decode(signature_pair->value, signature_pair->value_len,
                   signature, 64u, signature_len) != 0 ||
        *signature_len != 64u) {
        return -1;
    }
    *payload_len = 0;
    if (payload_pair != NULL) {
        if (payload_pair->is_number ||
            hex_decode(payload_pair->value, payload_pair->value_len,
                       payload, GATEWAY_MAX_BYTES, payload_len) != 0) {
            return -1;
        }
    }
    return 0;
}

static void handle_read(const json_pair_t *pairs, size_t count, const char *id)
{
    const json_pair_t *payload_pair = field(pairs, count, "payload");
    uint8_t did_bytes[2];
    size_t did_length = 0;
    uint16_t did;

    if (payload_pair == NULL || payload_pair->is_number ||
        hex_decode(payload_pair->value, payload_pair->value_len, did_bytes,
                   sizeof(did_bytes), &did_length) != 0 ||
        did_length != 2u) {
        respond(id, "DENY", "RANGE", NULL);
        return;
    }
    did = (uint16_t)((did_bytes[0] << 8) | did_bytes[1]);

    if (did == UDS_DID_VIN) {
        char hex[sizeof(vehicle_vin) * 2u];
        hex_encode((const uint8_t *)vehicle_vin, strlen(vehicle_vin), hex);
        respond(id, "OK", "VEHICLE_OK", hex);
    } else if (did == UDS_DID_SW_VERSION) {
        char hex[sizeof(sw_version) * 2u];
        hex_encode((const uint8_t *)sw_version, strlen(sw_version), hex);
        respond(id, "OK", "VEHICLE_OK", hex);
    } else if (did == UDS_DID_COUNTERS) {
        uint32_t allowed = 0;
        uint32_t denied = 0;
        uint32_t last = 0;
        uint8_t raw[12];
        char hex[2u * sizeof(raw) + 1u];

        if (vehicle_get_state(&allowed, &denied, &last) != PSA_SUCCESS) {
            respond(id, "ERROR", "INTERNAL", NULL);
            return;
        }
        put_u32_le(&raw[0], allowed);
        put_u32_le(&raw[4], denied);
        put_u32_le(&raw[8], last);
        hex_encode(raw, sizeof(raw), hex);
        respond(id, "OK", "VEHICLE_OK", hex);
    } else {
        respond(id, "DENY", "NOT_PERMITTED", NULL);
    }
}

static int parse_challenge(const json_pair_t *pairs, size_t count,
                           uint8_t *challenge)
{
    const json_pair_t *pair = field(pairs, count, "challenge");
    size_t length = 0;

    if (pair == NULL || pair->is_number ||
        hex_decode(pair->value, pair->value_len, challenge,
                   VEHICLE_POLICY_CHALLENGE_LEN, &length) != 0 ||
        length != VEHICLE_POLICY_CHALLENGE_LEN) {
        return -1;
    }
    return 0;
}

static void handle_challenge(const char *id)
{
    uint8_t challenge[VEHICLE_POLICY_CHALLENGE_LEN];
    char hex[2u * sizeof(challenge) + 1u];
    size_t length = 0;
    psa_status_t status;

    status = vehicle_get_challenge(challenge, sizeof(challenge), &length);
    if (status != PSA_SUCCESS || length != sizeof(challenge)) {
        if (status == PSA_ERROR_NOT_SUPPORTED) {
            respond(id, "DENY", "NOT_PERMITTED", NULL);
        } else {
            respond(id, "ERROR", "INTERNAL", NULL);
        }
        return;
    }
    hex_encode(challenge, sizeof(challenge), hex);
    respond(id, "OK", "VEHICLE_OK", hex);
}

static void handle_proof(const json_pair_t *pairs, size_t count, const char *id)
{
    uint32_t counter = 0;
    uint8_t signature[64];
    size_t signature_len = 0;
    uint8_t payload[GATEWAY_MAX_BYTES];
    size_t payload_len = 0;
    uint8_t challenge[VEHICLE_POLICY_CHALLENGE_LEN];
    uint8_t mac[16];
    size_t mac_len = 0;
    char hex[2u * sizeof(mac) + 1u];
    vehicle_reason_t reason;

    if (parse_challenge(pairs, count, challenge) != 0 ||
        require_signed(pairs, count, &counter, signature, &signature_len,
                       payload, &payload_len) != 0) {
        respond(id, "DENY", "RANGE", NULL);
        return;
    }

    reason = secure_calibrate_v2(challenge, payload, payload_len, counter,
                                 signature, signature_len, mac, &mac_len);
    if (reason == VEHICLE_OK) {
        hex_encode(mac, mac_len, hex);
        session_authenticate();
        last_ok = 1;
        last_reason = VEHICLE_OK;
        (void)memcpy(last_mac_hex, hex, sizeof(last_mac_hex));
        respond(id, "OK", "VEHICLE_OK", hex);
    } else {
        last_ok = 0;
        last_reason = reason;
        last_mac_hex[0] = '\0';
        respond(id, status_for(reason), reason_name(reason), NULL);
    }
}

static void handle_signed(const json_pair_t *pairs, size_t count,
                          const char *id, uint32_t sid)
{
    uint32_t counter = 0;
    uint8_t signature[64];
    size_t signature_len = 0;
    uint8_t payload[GATEWAY_MAX_BYTES];
    size_t payload_len = 0;
    uint8_t mac[16];
    size_t mac_len = 0;
    char hex[2u * sizeof(mac) + 1u];
    vehicle_reason_t reason;
    const json_pair_t *sub_pair = field(pairs, count, "sub");
    uint32_t sub = 0;

    if (sub_pair == NULL || parse_hex_u32(sub_pair, &sub) != 0) {
        respond(id, "DENY", "RANGE", NULL);
        return;
    }

    if (sid == UDS_SID_AUTH) {
        if (sub == UDS_SUB_CHALLENGE) {
            handle_challenge(id);
            return;
        }
        if (sub == UDS_SUB_PROOF) {
            handle_proof(pairs, count, id);
            return;
        }
        if (sub != UDS_SUB_START) {
            respond(id, "DENY", "RANGE", NULL);
            return;
        }
    } else { /* UDS_SID_ROUTINE */
        if (sub == UDS_SUB_RESULTS) {
            respond(id, last_ok ? "OK" : "DENY", reason_name(last_reason),
                    last_ok ? last_mac_hex : NULL);
            return;
        }
        if (sub != UDS_SUB_START) {
            respond(id, "DENY", "RANGE", NULL);
            return;
        }
        if (!session_is_authenticated()) {
            respond(id, "DENY", "NOT_PERMITTED", NULL);
            return;
        }
    }

    if (require_signed(pairs, count, &counter, signature, &signature_len,
                       payload, &payload_len) != 0) {
        respond(id, "DENY", "RANGE", NULL);
        return;
    }

    reason = secure_calibrate(payload, payload_len, counter, signature,
                              signature_len, mac, &mac_len);
    if (reason == VEHICLE_OK) {
        hex_encode(mac, mac_len, hex);
        session_authenticate();
        last_ok = 1;
        last_reason = VEHICLE_OK;
        (void)memcpy(last_mac_hex, hex, sizeof(last_mac_hex));
        respond(id, "OK", "VEHICLE_OK", hex);
    } else {
        last_ok = 0;
        last_reason = reason;
        last_mac_hex[0] = '\0';
        respond(id, status_for(reason), reason_name(reason), NULL);
    }
}

static void handle_attest(const json_pair_t *pairs, size_t count, const char *id)
{
    const json_pair_t *nonce_pair = field(pairs, count, "nonce");
    static uint8_t token[PSA_INITIAL_ATTEST_MAX_TOKEN_SIZE];
    static char hex[2u * PSA_INITIAL_ATTEST_MAX_TOKEN_SIZE + 1u];
    uint8_t nonce[32];
    size_t nonce_len = 0;
    size_t token_len = 0;
    psa_status_t status;

    if (nonce_pair == NULL || nonce_pair->is_number ||
        hex_decode(nonce_pair->value, nonce_pair->value_len,
                   nonce, sizeof(nonce), &nonce_len) != 0 ||
        nonce_len != 32u) {
        respond(id, "DENY", "RANGE", NULL);
        return;
    }

    status = psa_initial_attest_get_token(nonce, nonce_len, token,
                                          sizeof(token), &token_len);
    if (status != PSA_SUCCESS || token_len == 0u || token_len > sizeof(token)) {
        respond(id, "ERROR", "INTERNAL", NULL);
        return;
    }

    hex_encode(token, token_len, hex);
    respond(id, "OK", "VEHICLE_OK", hex);
}

static void handle_reset(const json_pair_t *pairs, size_t count, const char *id)
{
    uint32_t counter = 0;
    uint8_t signature[64];
    size_t signature_len = 0;
    uint8_t payload[GATEWAY_MAX_BYTES];
    size_t payload_len = 0;
    uint8_t mac[16];
    size_t mac_len = 0;
    char hex[2u * sizeof(mac) + 1u];
    vehicle_reason_t reason;
    const json_pair_t *sub_pair = field(pairs, count, "sub");
    uint32_t sub = 0;

    if (!session_is_authenticated()) {
        respond(id, "DENY", "NOT_PERMITTED", NULL);
        return;
    }
    if (sub_pair == NULL || parse_hex_u32(sub_pair, &sub) != 0 ||
        sub != UDS_SUB_START) {
        respond(id, "DENY", "RANGE", NULL);
        return;
    }
    if (require_signed(pairs, count, &counter, signature, &signature_len,
                       payload, &payload_len) != 0) {
        respond(id, "DENY", "RANGE", NULL);
        return;
    }

    reason = secure_calibrate(payload, payload_len, counter, signature,
                              signature_len, mac, &mac_len);
    if (reason != VEHICLE_OK) {
        respond(id, status_for(reason), reason_name(reason), NULL);
        return;
    }

    hex_encode(mac, mac_len, hex);
    respond(id, "OK", "VEHICLE_OK", hex);
    (void)fflush(stdout);
    (void)tfm_platform_system_reset();
}

static const char *ota_reason(psa_status_t status)
{
    switch (status) {
    case PSA_SUCCESS:
        return "VEHICLE_OK";
    case PSA_SUCCESS_REBOOT:
        return "OTA_REBOOT";
    case PSA_ERROR_BAD_STATE:
        return "BAD_STATE";
    case PSA_ERROR_DEPENDENCY_NEEDED:
        return "DEPENDENCY_NEEDED";
    case PSA_ERROR_INVALID_ARGUMENT:
    case PSA_ERROR_DOES_NOT_EXIST:
        return "RANGE";
    case PSA_ERROR_NOT_SUPPORTED:
        return "NOT_PERMITTED";
    default:
        return "INTERNAL";
    }
}

static const char *ota_status(psa_status_t status)
{
    if (status == PSA_SUCCESS || status == PSA_SUCCESS_REBOOT) {
        return "OK";
    }
    if (status == PSA_ERROR_BAD_STATE ||
        status == PSA_ERROR_DEPENDENCY_NEEDED ||
        status == PSA_ERROR_INVALID_ARGUMENT ||
        status == PSA_ERROR_DOES_NOT_EXIST ||
        status == PSA_ERROR_NOT_SUPPORTED) {
        return "DENY";
    }
    return "ERROR";
}

static int op_is(const json_pair_t *pair, const char *name)
{
    size_t length = strlen(name);

    return pair != NULL && !pair->is_number && pair->value_len == length &&
           memcmp(pair->value, name, length) == 0;
}

static void handle_ota(const json_pair_t *pairs, size_t count, const char *id)
{
    const json_pair_t *op_pair = field(pairs, count, "op");
    const json_pair_t *component_pair = field(pairs, count, "component");
    const json_pair_t *offset_pair = field(pairs, count, "offset");
    const json_pair_t *data_pair = field(pairs, count, "data");
    const json_pair_t *error_pair = field(pairs, count, "error");
    uint32_t component = 0;
    uint32_t offset = 0;
    psa_status_t status;

    if (op_pair == NULL || op_pair->is_number) {
        respond(id, "ERROR", "INTERNAL", NULL);
        return;
    }

    /* install / accept / reject / reboot are component-less. */
    if (op_is(op_pair, "install")) {
        status = ota_install();
        respond(id, ota_status(status), ota_reason(status), NULL);
        return;
    }
    if (op_is(op_pair, "accept")) {
        status = ota_accept();
        respond(id, ota_status(status), ota_reason(status), NULL);
        return;
    }
    if (op_is(op_pair, "reject")) {
        uint32_t error = 0;
        if (error_pair != NULL && json_u32(error_pair, &error) != 0) {
            respond(id, "DENY", "RANGE", NULL);
            return;
        }
        status = ota_reject((psa_status_t)error);
        respond(id, ota_status(status), ota_reason(status), NULL);
        return;
    }
    if (op_is(op_pair, "reboot")) {
        (void)ota_reboot();  /* does not return on success */
        respond(id, "ERROR", "INTERNAL", NULL);
        return;
    }

    /* The remaining operations are per component. */
    if (component_pair == NULL || json_u32(component_pair, &component) != 0) {
        respond(id, "DENY", "RANGE", NULL);
        return;
    }
    if (op_is(op_pair, "start")) {
        status = ota_start(component);
        respond(id, ota_status(status), ota_reason(status), NULL);
        return;
    }
    if (op_is(op_pair, "finish")) {
        status = ota_finish(component);
        respond(id, ota_status(status), ota_reason(status), NULL);
        return;
    }
    if (op_is(op_pair, "write")) {
        size_t length = 0;

        if (offset_pair == NULL || json_u32(offset_pair, &offset) != 0 ||
            data_pair == NULL || data_pair->is_number ||
            hex_decode(data_pair->value, data_pair->value_len, ota_chunk,
                       sizeof(ota_chunk), &length) != 0 || length == 0) {
            respond(id, "DENY", "RANGE", NULL);
            return;
        }
        status = ota_write(component, offset, ota_chunk, length);
        respond(id, ota_status(status), ota_reason(status), NULL);
        return;
    }
    if (op_is(op_pair, "query")) {
        uint8_t state = 0;
        uint32_t major = 0;
        uint32_t minor = 0;
        uint32_t patch = 0;
        uint32_t build = 0;
        uint32_t max_size = 0;
        uint8_t raw[24];
        char hex[2u * sizeof(raw) + 1u];

        status = ota_query(component, &state, &major, &minor, &patch, &build,
                           &max_size);
        if (status != PSA_SUCCESS) {
            respond(id, ota_status(status), ota_reason(status), NULL);
            return;
        }
        put_u32_le(&raw[0], (uint32_t)state);
        put_u32_le(&raw[4], major);
        put_u32_le(&raw[8], minor);
        put_u32_le(&raw[12], patch);
        put_u32_le(&raw[16], build);
        put_u32_le(&raw[20], max_size);
        hex_encode(raw, sizeof(raw), hex);
        respond(id, "OK", "VEHICLE_OK", hex);
        return;
    }

    respond(id, "DENY", "NOT_PERMITTED", NULL);
}

static void handle_request(const json_pair_t *pairs, size_t count,
                           const char *id)
{
    const json_pair_t *sid_pair = field(pairs, count, "sid");
    uint32_t sid;

    if (sid_pair == NULL || parse_hex_u32(sid_pair, &sid) != 0) {
        respond(id, "ERROR", "INTERNAL", NULL);
        return;
    }
    switch (sid) {
    case UDS_SID_READ_DATA:
        handle_read(pairs, count, id);
        break;
    case UDS_SID_AUTH:
        handle_signed(pairs, count, id, UDS_SID_AUTH);
        break;
    case UDS_SID_ROUTINE:
        handle_signed(pairs, count, id, UDS_SID_ROUTINE);
        break;
    case UDS_SID_RESET:
        handle_reset(pairs, count, id);
        break;
    default:
        respond(id, "DENY", "NOT_PERMITTED", NULL);
        break;
    }
}

static void process_line(const char *line, size_t length)
{
    json_pair_t pairs[JSON_MAX_PAIRS];
    size_t count = 0;
    const json_pair_t *version;
    const json_pair_t *id_pair;
    const json_pair_t *type;
    char id[33];

    if (json_parse_flat(line, length, pairs, JSON_MAX_PAIRS, &count) != 0) {
        respond("?", "ERROR", "INTERNAL", NULL);
        return;
    }

    version = field(pairs, count, "v");
    id_pair = field(pairs, count, "id");
    type = field(pairs, count, "type");

    if (version == NULL || !version->is_number || version->value_len != 1u ||
        version->value[0] != '1' ||
        id_pair == NULL || id_pair->is_number ||
        !valid_id(id_pair->value, id_pair->value_len) ||
        type == NULL || type->is_number) {
        respond("?", "ERROR", "INTERNAL", NULL);
        return;
    }

    (void)memcpy(id, id_pair->value, id_pair->value_len);
    id[id_pair->value_len] = '\0';

    if (type->value_len == 3u && memcmp(type->value, "uds", 3u) == 0) {
        handle_request(pairs, count, id);
    } else if (type->value_len == 6u &&
               memcmp(type->value, "attest", 6u) == 0) {
        handle_attest(pairs, count, id);
    } else if (type->value_len == 3u && memcmp(type->value, "ota", 3u) == 0) {
        handle_ota(pairs, count, id);
    } else {
        respond(id, "ERROR", "INTERNAL", NULL);
    }
}

void gateway_init(void)
{
    line_length = 0;
    last_ok = 0;
    last_reason = VEHICLE_OK;
    last_mac_hex[0] = '\0';
    session_init();
}

void gateway_feed(uint8_t byte)
{
    if (byte == '\n') {
        if (line_length > 0 && line_buffer[line_length - 1u] == '\r') {
            line_length--;
        }
        process_line(line_buffer, line_length);
        line_length = 0;
    } else if (byte == '\r') {
        /* Ignored; a CRLF or LF both terminate the line. */
    } else if (line_length < sizeof(line_buffer) - 1u) {
        line_buffer[line_length++] = (char)byte;
    } else {
        line_length = 0;
        respond("?", "ERROR", "INTERNAL", NULL);
    }
}
