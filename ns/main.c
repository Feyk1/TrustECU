/*
 * TrustECU non-secure application (B03): UART JSON gateway.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Reads line-based JSON from the console UART, runs the non-secure gateway
 * and forwards signed commands to vehicle_policy. The isolation-test build
 * (`VEHICLE_TEST_ISOLATION`) replaces this loop with the ARoT->PRoT negative
 * test from B02.
 */

#include <stdint.h>
#include <stdio.h>

#include "cmsis_compiler.h"
#include "Driver_USART.h"
#include "target_cfg.h"
#include "tfm_plat_ns.h"
#include "uart_stdout.h"

#include "gateway.h"

#ifdef VEHICLE_TEST_ISOLATION
#include "vehicle_policy_api.h"

psa_status_t vehicle_test_priv_read(uint8_t *out, size_t out_size,
                                    size_t *out_len);
#endif

extern ARM_DRIVER_USART NS_DRIVER_STDIO;

__WEAK int32_t tfm_ns_platform_init(void)
{
    stdio_init();
    return ARM_DRIVER_OK;
}

#ifdef VEHICLE_TEST_ISOLATION
static void run_isolation_test(void)
{
    uint8_t leaked[4] = { 0 };
    size_t leaked_len = 0;

    printf("{\"v\":1,\"test\":\"isolation_requested\"}\r\n");
    (void)fflush(stdout);
    (void)vehicle_test_priv_read(leaked, sizeof(leaked), &leaked_len);
    /* Reaching this line means isolation failed and a value leaked. */
    printf("{\"v\":1,\"test\":\"isolation_leaked\"}\r\n");
    (void)fflush(stdout);
}
#endif

#ifdef VEHICLE_TEST_SECURE_READ
static void run_secure_read_test(void)
{
    volatile uint32_t *secure_addr = (volatile uint32_t *)0x10000000u;
    volatile uint32_t value = 0u;

    printf("{\"v\":1,\"test\":\"secure_read_requested\"}\r\n");
    (void)fflush(stdout);
    value = *secure_addr;
    (void)value;
    /* Reaching this line means the secure boundary leaked. */
    printf("{\"v\":1,\"test\":\"secure_read_leaked\"}\r\n");
    (void)fflush(stdout);
}
#endif

int main(void)
{
    if (tfm_ns_platform_init() != ARM_DRIVER_OK) {
        for (;;) {
        }
    }

#if defined(VEHICLE_TEST_ISOLATION)
    run_isolation_test();
    for (;;) {
    }
#elif defined(VEHICLE_TEST_SECURE_READ)
    run_secure_read_test();
    for (;;) {
    }
#else
    (void)NS_DRIVER_STDIO.Control(ARM_USART_CONTROL_RX, 1);
    gateway_init();
    printf("{\"v\":1,\"test\":\"ns_ready\"}\r\n");
    (void)fflush(stdout);

    for (;;) {
        uint8_t byte;

        if (NS_DRIVER_STDIO.Receive(&byte, 1) == ARM_DRIVER_OK) {
            gateway_feed(byte);
        }
    }
#endif
}
