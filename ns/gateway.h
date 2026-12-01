/*
 * TrustECU gateway -- UART line framing and UDS dispatch.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NS_GATEWAY_H
#define NS_GATEWAY_H

#include <stdint.h>

void gateway_init(void);
void gateway_feed(uint8_t byte);

#endif /* NS_GATEWAY_H */
