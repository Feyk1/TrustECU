/*
 * TrustECU gateway -- non-secure session/mode gate.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * This is a non-secure UX gate only. The secure partition still verifies the
 * signature and counter of every command; the session never replaces that.
 */

#ifndef NS_SESSION_H
#define NS_SESSION_H

void session_init(void);
int session_is_authenticated(void);
void session_authenticate(void);

#endif /* NS_SESSION_H */
