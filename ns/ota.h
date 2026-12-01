/*
 * TrustECU non-secure OTA client -- thin wrapper over PSA Firmware Update 1.0.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * The verification, the trial/rollback decision and the flash write stay in the
 * secure world (FWU / BL2). This client only stages bytes into the secondary
 * slot and reports component state.
 */
#ifndef NS_OTA_H
#define NS_OTA_H

#include <stddef.h>
#include <stdint.h>

#include "psa/error.h"

/* Component identifiers match FWU_COMPONENT_NUMBER (fwu_config.h). */
#define OTA_COMPONENT_SECURE     0u
#define OTA_COMPONENT_NONSECURE  1u
#define OTA_MAX_COMPONENT        OTA_COMPONENT_NONSECURE

/* psa_fwu_write() accepts at most 1024 bytes; 512 keeps the JSON line small. */
#define OTA_MAX_CHUNK            512u

psa_status_t ota_start(uint32_t component);
psa_status_t ota_write(uint32_t component, uint32_t offset,
                       const uint8_t *data, size_t len);
psa_status_t ota_finish(uint32_t component);
psa_status_t ota_install(void);
psa_status_t ota_accept(void);
psa_status_t ota_reject(psa_status_t error);
psa_status_t ota_reboot(void);

psa_status_t ota_query(uint32_t component, uint8_t *state,
                       uint32_t *major, uint32_t *minor, uint32_t *patch,
                       uint32_t *build, uint32_t *max_size);

#endif /* NS_OTA_H */
