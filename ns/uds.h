/*
 * TrustECU gateway -- UDS constants for the B03 subset.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NS_UDS_H
#define NS_UDS_H

#define UDS_SID_READ_DATA 0x22u
#define UDS_SID_AUTH      0x29u
#define UDS_SID_ROUTINE   0x31u
#define UDS_SID_RESET     0x11u

#define UDS_DID_VIN         0xF190u
#define UDS_DID_SW_VERSION  0xF195u
#define UDS_DID_COUNTERS    0xE001u

#define UDS_SUB_START   0x01u
#define UDS_SUB_RESULTS 0x03u

/* UDS 0x29 challenge-response (B10, ADR-009). */
#define UDS_SUB_CHALLENGE 0x05u
#define UDS_SUB_PROOF     0x06u

#define UDS_CMD_CALIBRATE 1u

#endif /* NS_UDS_H */
