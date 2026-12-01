"""Fail-closed attestation gate for the host bridge (B06).

The gate lives on the host because verification is off-device and the host
already holds the command-signing key. It decides whether the bridge may sign
sensitive commands: closed by default, opened only by a token that `check_iat`
accepted and whose claims match the expected values. It never reopens on its
own; a reset or a new connection closes it. See ADR-010.
"""


class AttestationGate:
    def __init__(self):
        self.claims = None
        self.failure = None

    @property
    def attested(self):
        return self.claims is not None

    def record(self, claims):
        """Open the gate with a verified attestation."""
        self.claims = claims
        self.failure = None

    def fail(self, reason):
        """Keep the gate closed and remember why."""
        self.claims = None
        self.failure = reason

    def invalidate(self):
        """Close the gate (new boot / reset / disconnect)."""
        self.claims = None
        self.failure = None
