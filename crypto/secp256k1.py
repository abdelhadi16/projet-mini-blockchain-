"""
secp256k1.py -- backward-compatible tuple API over m3_curves.py.

Neila's original file duplicated the secp256k1 parameters and point
operations.  The single implementation is now ``m3_curves.SECP256K1``;
this wrapper keeps the old tuple-based names working for any code that
still imports them, without maintaining a second curve implementation.

New code should import ``SECP256K1`` and ``G_SECP256K1`` directly from
m3_curves.py, or use the high-level functions in m4_ecdsa.py.
"""

from __future__ import annotations

from typing import Any

from crypto.m3_curves import (
    G_SECP256K1,
    N_SECP256K1,
    P_SECP256K1,
    SECP256K1,
    WeierstrassPoint,
)

# Old scalar/coordinate constants (points in the old API are tuples / None).
P = P_SECP256K1
A = SECP256K1.a
B = SECP256K1.b
Gx = G_SECP256K1.x
Gy = G_SECP256K1.y
N = N_SECP256K1
G = (Gx, Gy)

CURVE = SECP256K1


def _to_point(value: Any) -> WeierstrassPoint:
    if isinstance(value, WeierstrassPoint):
        return value
    if value is None:
        return CURVE.infinity
    if isinstance(value, (tuple, list)) and len(value) == 2:
        x, y = value
        return WeierstrassPoint(x, y)
    raise TypeError(f"expected a point tuple (x, y) or None, got {value!r}")


def _from_point(point: WeierstrassPoint) -> tuple[int, int] | None:
    if point.is_infinity:
        return None
    return (point.x, point.y)


def is_on_curve(point: Any) -> bool:
    """Check a tuple point (or None for infinity) against secp256k1."""
    try:
        converted = _to_point(point)
    except (TypeError, ValueError):
        return False
    return CURVE.is_on_curve(converted)


def point_neg(point: Any) -> tuple[int, int] | None:
    """Negate a tuple point; delegated to m3_curves."""
    return _from_point(CURVE.neg(_to_point(point)))


def point_add(first: Any, second: Any) -> tuple[int, int] | None:
    """Add two tuple points; delegated to m3_curves."""
    return _from_point(CURVE.add(_to_point(first), _to_point(second)))


def scalar_mult(k: int, point: Any) -> tuple[int, int] | None:
    """Multiply a tuple point by an integer scalar; delegated to m3_curves."""
    return _from_point(CURVE.mul(k, _to_point(point)))


__all__ = [
    "P",
    "A",
    "B",
    "Gx",
    "Gy",
    "N",
    "G",
    "CURVE",
    "is_on_curve",
    "point_neg",
    "point_add",
    "scalar_mult",
]
