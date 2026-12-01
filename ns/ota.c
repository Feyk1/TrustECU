/*
 * TrustECU non-secure OTA client.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Maps the UART "ota" operations to the PSA Firmware Update 1.0 API. This file
 * deliberately contains no policy: it bounds the inputs and forwards to FWU.
 * MCUboot verifies the signature, hash, version, security counter and
 * dependencies, and decides trial/rollback.
 */
#include "ota.h"

#include "psa/update.h"

static int valid_component(uint32_t component)
{
    return component <= OTA_MAX_COMPONENT;
}

psa_status_t ota_start(uint32_t component)
{
    if (!valid_component(component)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    /* MCUboot uses the bundled manifest: there is no detached manifest. */
    return psa_fwu_start((psa_fwu_component_t)component, NULL, 0);
}

psa_status_t ota_write(uint32_t component, uint32_t offset,
                       const uint8_t *data, size_t len)
{
    if (!valid_component(component) || data == NULL || len == 0 ||
        len > OTA_MAX_CHUNK) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    return psa_fwu_write((psa_fwu_component_t)component, (size_t)offset,
                         data, len);
}

psa_status_t ota_finish(uint32_t component)
{
    if (!valid_component(component)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    return psa_fwu_finish((psa_fwu_component_t)component);
}

psa_status_t ota_install(void)
{
    /* Returns PSA_SUCCESS_REBOOT when the candidates are staged. */
    return psa_fwu_install();
}

psa_status_t ota_accept(void)
{
    /* Confirms every component currently in TRIAL; no reboot required. */
    return psa_fwu_accept();
}

psa_status_t ota_reject(psa_status_t error)
{
    /* A running trial image is rolled back on the next boot. */
    return psa_fwu_reject(error);
}

psa_status_t ota_reboot(void)
{
    return psa_fwu_request_reboot();
}

psa_status_t ota_query(uint32_t component, uint8_t *state,
                       uint32_t *major, uint32_t *minor, uint32_t *patch,
                       uint32_t *build, uint32_t *max_size)
{
    psa_fwu_component_info_t info;
    psa_status_t status;

    if (!valid_component(component) || state == NULL || major == NULL ||
        minor == NULL || patch == NULL || build == NULL || max_size == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    status = psa_fwu_query((psa_fwu_component_t)component, &info);
    if (status != PSA_SUCCESS) {
        return status;
    }

    *state = info.state;
    *major = info.version.major;
    *minor = info.version.minor;
    *patch = info.version.patch;
    *build = info.version.build;
    *max_size = info.max_size;
    return PSA_SUCCESS;
}
