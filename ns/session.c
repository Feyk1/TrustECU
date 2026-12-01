/*
 * TrustECU gateway -- non-secure session/mode gate.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "session.h"

static int authenticated;

void session_init(void)
{
    authenticated = 0;
}

int session_is_authenticated(void)
{
    return authenticated;
}

void session_authenticate(void)
{
    authenticated = 1;
}
