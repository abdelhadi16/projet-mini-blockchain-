"""
ecdsa.py -- backward-compatible entry point for Layer M ECDSA.

The implementation now lives in m4_ecdsa.py and uses the shared curve
arithmetic from m3_curves.py.  This file only re-exports the public API so
that old imports (``from crypto import ecdsa; ecdsa.sign_message(...)``) keep working.

Signatures are now canonical 64-byte ``r || s`` values with RFC 6979
nonces and the low-s rule.  Importing this module has no side effects.
"""

from crypto.m4_ecdsa import *  # noqa: F401,F403
from crypto.m4_ecdsa import __all__ as __all__
