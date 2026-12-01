"""Host-side helpers for the TrustECU command envelope.

Kept as a thin re-export so the B02 host tests and the vector tooling keep
importing the same names; the canonical implementation lives in
host/common/envelope.py.
"""

import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from host.common.envelope import (  # noqa: E402,F401
    DOMAIN,
    PUBKEY_LEN,
    SIG_LEN,
    command_digest,
    load_private_key,
    sign_command,
    verify_command,
)
