"""
m3_curves.py -- Layer M, Member 2 (Elhadi): elliptic-curve groups.

Implements, on top of Member 1's Field class (math_operations.py):

  * the Weierstrass group   y^2 = x^3 + a*x + b  (secp256k1: a=0, b=7),
  * the (twisted) Edwards group  -x^2 + y^2 = 1 + d*x^2*y^2  (Ed25519),
  * domain parameters of both curves (p, n / ell, cofactors, G and B),
  * 33-byte compressed point encoding for secp256k1 and 32-byte
    little-endian encoding with a sign bit for Ed25519,
  * strict, fail-closed decoding with one dedicated error per failure.

Every point operation uses affine coordinates and Member 1's Field for
all inversions, so no modular arithmetic is re-implemented here.
"""

from __future__ import annotations

from dataclasses import dataclass

from crypto.math_operations import Field

# ---------------------------------------------------------------------------
# Strict decoding errors (one class per failure mode)                      #
# ---------------------------------------------------------------------------


class PointDecodingError(ValueError):
    """Base class for every failure of the strict point decoders."""


class InvalidLengthError(PointDecodingError):
    """The encoded point has the wrong number of bytes."""


class InvalidPrefixError(PointDecodingError):
    """A compressed secp256k1 point does not start with 0x02 or 0x03."""


class InvalidSignBitError(PointDecodingError):
    """Ed25519 sign bit is 1 while x = 0 (non-canonical encoding)."""


class CoordinateOutOfRangeError(PointDecodingError):
    """The encoded coordinate is not smaller than the field prime p."""


class NotOnCurveError(PointDecodingError):
    """The decoded / supplied point does not satisfy the curve equation."""


class NotSquareError(PointDecodingError):
    """The square root needed to rebuild the point does not exist."""


class IdentityPointError(PointDecodingError):
    """The identity (point at infinity) was supplied where a key is expected."""


class SmallOrderPointError(PointDecodingError):
    """The point lies in the small-order (cofactor) subgroup."""


# ---------------------------------------------------------------------------
# Point types                                                               #
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class WeierstrassPoint:
    """Affine point (x, y) on a short Weierstrass curve.

    ``WeierstrassPoint(None, None)`` is the point at infinity O, the identity
    of the group.
    """

    x: int | None
    y: int | None

    @property
    def is_infinity(self) -> bool:
        return self.x is None and self.y is None


@dataclass(frozen=True)
class EdwardsPoint:
    """Affine point (x, y) on the twisted Edwards curve; identity is (0, 1)."""

    x: int
    y: int


# ---------------------------------------------------------------------------
# Generic short Weierstrass curve: y^2 = x^3 + a*x + b over F_p             #
# ---------------------------------------------------------------------------


class WeierstrassCurve:
    """Short Weierstrass group y^2 = x^3 + a*x + b over F_p."""

    def __init__(
        self,
        p: int,
        a: int,
        b: int,
        *,
        order: int | None = None,
        cofactor: int = 1,
        name: str | None = None,
    ) -> None:
        self.p = p
        self.a = a % p
        self.b = b % p
        self.cofactor = cofactor
        self.name = name or f"Weierstrass(p={p}, a={self.a}, b={self.b})"

        # Base field F_p (checks that p is prime with Miller-Rabin).
        self.field = Field(p, name=f"{self.name} base")
        # Scalar field F_n: separate object, used for scalars / signatures.
        if order is not None:
            self.order: int | None = order
            self.scalar_field: Field | None = Field(
                order, name=f"{self.name} scalar"
            )
        else:
            self.order = None
            self.scalar_field = None

        # Every coordinate, hash prefix and length is user facing: 32 bytes
        # for the two real 256-bit curves, shorter for the toy curve.
        self.byte_len = (p.bit_length() + 7) // 8
        self.infinity = WeierstrassPoint(None, None)

    # -- basic predicates ---------------------------------------------------

    def is_on_curve(self, point: WeierstrassPoint) -> bool:
        if point.is_infinity:
            return True
        if point.x is None or point.y is None:
            return False
        if not (0 <= point.x < self.p and 0 <= point.y < self.p):
            return False
        lhs = (point.y * point.y) % self.p
        rhs = (point.x * point.x * point.x + self.a * point.x + self.b) % self.p
        return lhs == rhs

    def validate_point(self, point: WeierstrassPoint) -> None:
        """Raise NotOnCurveError unless ``point`` lies on this curve."""
        if not self.is_on_curve(point):
            raise NotOnCurveError(f"point {point} is not on {self.name}")

    # -- group law ----------------------------------------------------------

    def neg(self, point: WeierstrassPoint) -> WeierstrassPoint:
        if point.is_infinity:
            return self.infinity
        return WeierstrassPoint(point.x, (-point.y) % self.p)

    def double(self, point: WeierstrassPoint) -> WeierstrassPoint:
        """Tangent formula: lambda = (3*x^2 + a) / (2*y)."""
        if point.is_infinity:
            return self.infinity
        if point.y % self.p == 0:
            return self.infinity
        p = self.p
        numerator = (3 * point.x * point.x + self.a) % p
        denominator = (2 * point.y) % p
        lam = numerator * self.field.inv(denominator) % p
        x3 = (lam * lam - 2 * point.x) % p
        y3 = (lam * (point.x - x3) - point.y) % p
        return WeierstrassPoint(x3, y3)

    def add(
        self, first: WeierstrassPoint, second: WeierstrassPoint
    ) -> WeierstrassPoint:
        """Chord-and-tangent group law, with O as the identity."""
        if first.is_infinity:
            return second
        if second.is_infinity:
            return first
        p = self.p
        if first.x == second.x:
            if (first.y + second.y) % p == 0:
                # P + (-P) = O (also covers P = O, handled above)
                return self.infinity
            # P == Q -> tangent / doubling.
            return self.double(first)
        lam = (
            (second.y - first.y)
            * self.field.inv(second.x - first.x)
            % p
        )
        x3 = (lam * lam - first.x - second.x) % p
        y3 = (lam * (first.x - x3) - first.y) % p
        return WeierstrassPoint(x3, y3)

    def mul(self, scalar: int, point: WeierstrassPoint) -> WeierstrassPoint:
        """Double-and-add scalar multiplication for any integer scalar."""
        if not isinstance(scalar, int):
            raise TypeError("scalar must be an int")
        if scalar < 0:
            return self.mul(-scalar, self.neg(point))
        result = self.infinity
        addend = point
        while scalar > 0:
            if scalar & 1:
                result = self.add(result, addend)
            addend = self.double(addend)
            scalar >>= 1
        return result

    def is_small_order(self, point: WeierstrassPoint) -> bool:
        """True when cofactor * point = O (i.e. order divides the cofactor)."""
        return self.mul(self.cofactor, point).is_infinity

    # -- encoding / decoding ------------------------------------------------

    def encode_point(self, point: WeierstrassPoint) -> bytes:
        """SEC1 compressed encoding: prefix 0x02/0x03 + big-endian x.

        The point at infinity has the conventional single byte 0x00.
        """
        if point.is_infinity:
            return b"\x00"
        self.validate_point(point)
        prefix = 0x03 if point.y & 1 else 0x02
        return bytes([prefix]) + point.x.to_bytes(self.byte_len, "big")

    def decode_point(
        self,
        data: bytes,
        *,
        reject_identity: bool = True,
        reject_small_order: bool = True,
    ) -> WeierstrassPoint:
        """Strict, fail-closed decoding of a compressed point.

        Checks, in order: byte length, prefix byte, coordinate < p, existence
        of the square root, the curve equation, identity / small order.
        """
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("encoded point must be bytes-like")
        data = bytes(data)

        if data == b"\x00":
            if reject_identity:
                raise IdentityPointError("the point at infinity is not accepted")
            return self.infinity

        expected = 1 + self.byte_len
        if len(data) != expected:
            raise InvalidLengthError(
                f"expected {expected} bytes, got {len(data)}"
            )

        prefix = data[0]
        if prefix not in (0x02, 0x03):
            raise InvalidPrefixError(f"invalid compressed prefix 0x{prefix:02x}")

        x = int.from_bytes(data[1:], "big")
        if x >= self.p:
            raise CoordinateOutOfRangeError(
                f"x coordinate {x} is not below p = {self.p}"
            )

        rhs = (pow(x, 3, self.p) + self.a * x + self.b) % self.p
        y = self.field.sqrt(rhs)
        if y is None:
            raise NotSquareError(
                f"x^3 + a*x + b is not a square mod p for x = {x}"
            )

        wanted_parity = prefix & 1
        if (y & 1) != wanted_parity:
            y = (-y) % self.p
        if (y & 1) != wanted_parity:
            raise InvalidPrefixError(
                f"prefix 0x{prefix:02x} requests odd y but the root is 0"
            )

        point = WeierstrassPoint(x, y)
        if not self.is_on_curve(point):
            raise NotOnCurveError(f"decoded point {point} is not on {self.name}")
        if reject_small_order and self.is_small_order(point):
            raise SmallOrderPointError(
                f"point {point} of small order is not accepted"
            )
        if reject_identity and point.is_infinity:
            raise IdentityPointError("the point at infinity is not accepted")
        return point


# ---------------------------------------------------------------------------
# Generic twisted Edwards curve: -x^2 + y^2 = 1 + d*x^2*y^2 over F_p        #
# ---------------------------------------------------------------------------


class EdwardsCurve:
    """Twisted Edwards curve -x^2 + y^2 = 1 + d*x^2*y^2 (a = -1)."""

    def __init__(
        self,
        p: int,
        d: int,
        *,
        order: int,
        cofactor: int,
        name: str | None = None,
    ) -> None:
        self.p = p
        self.d = d % p
        self.order = order
        self.cofactor = cofactor
        self.name = name or f"Edwards(p={p}, d={self.d})"

        self.field = Field(p, name=f"{self.name} base")
        self.scalar_field = Field(order, name=f"{self.name} scalar")
        self.identity = EdwardsPoint(0, 1)
        self.byte_len = (p.bit_length() + 7) // 8

    # -- basic predicates ---------------------------------------------------

    def is_on_curve(self, point: EdwardsPoint) -> bool:
        if not (0 <= point.x < self.p and 0 <= point.y < self.p):
            return False
        p = self.p
        x2 = point.x * point.x % p
        y2 = point.y * point.y % p
        return (y2 - x2 - 1 - self.d * x2 % p * y2) % p == 0

    def validate_point(self, point: EdwardsPoint) -> None:
        if not self.is_on_curve(point):
            raise NotOnCurveError(f"point {point} is not on {self.name}")

    # -- group law (complete unified formula, no special cases) -------------

    def add(self, first: EdwardsPoint, second: EdwardsPoint) -> EdwardsPoint:
        """Unified complete addition law for a = -1:

            x3 = (x1*y2 + y1*x2) / (1 + d*x1*x2*y1*y2)
            y3 = (y1*y2 + x1*x2) / (1 - d*x1*x2*y1*y2)

        For Ed25519 both denominators are never zero on any pair of curve
        points (d is a non-square), so no special case is needed, including
        doubling and the identity.
        """
        p = self.p
        x1, y1 = first.x, first.y
        x2, y2 = second.x, second.y

        x1x2 = x1 * x2 % p
        y1y2 = y1 * y2 % p
        dxy = self.d * x1x2 % p * y1y2 % p

        x3 = (x1 * y2 + y1 * x2) % p
        x3 = x3 * self.field.inv((1 + dxy) % p) % p
        y3 = (y1y2 + x1x2) % p
        y3 = y3 * self.field.inv((1 - dxy) % p) % p
        return EdwardsPoint(x3, y3)

    def double(self, point: EdwardsPoint) -> EdwardsPoint:
        # The unified formula is also valid when the two inputs are equal.
        return self.add(point, point)

    def neg(self, point: EdwardsPoint) -> EdwardsPoint:
        return EdwardsPoint((-point.x) % self.p, point.y)

    def mul(self, scalar: int, point: EdwardsPoint) -> EdwardsPoint:
        """Double-and-add scalar multiplication."""
        if not isinstance(scalar, int):
            raise TypeError("scalar must be an int")
        if scalar < 0:
            return self.mul(-scalar, self.neg(point))
        result = self.identity
        addend = point
        while scalar > 0:
            if scalar & 1:
                result = self.add(result, addend)
            addend = self.double(addend)
            scalar >>= 1
        return result

    def cofactor_mul(self, point: EdwardsPoint) -> EdwardsPoint:
        """Multiply by the cofactor (8 for Ed25519).

        This removes any small-order component and lands in the prime-order
        subgroup generated by B.
        """
        return self.mul(self.cofactor, point)

    # Alias with the name used in RFC 8032 descriptions.
    clear_cofactor = cofactor_mul

    def is_small_order(self, point: EdwardsPoint) -> bool:
        """True when cofactor * point = identity (order divides 8)."""
        return self.mul(self.cofactor, point) == self.identity

    # -- encoding / decoding (RFC 8032) -------------------------------------

    def encode_point(self, point: EdwardsPoint) -> bytes:
        """32-byte little-endian encoding of y, bit 255 = least bit of x."""
        self.validate_point(point)
        value = point.y | ((point.x & 1) << 255)
        return value.to_bytes(32, "little")

    def decode_point(
        self,
        data: bytes,
        *,
        reject_identity: bool = True,
        reject_small_order: bool = True,
    ) -> EdwardsPoint:
        """Strict, fail-closed decoding of an encoded Edwards point.

        Checks, in order: byte length, y < p, square root of x^2 exists,
        canonical sign bit, curve equation, identity, small order.
        """
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("encoded point must be bytes-like")
        data = bytes(data)

        if len(data) != 32:
            raise InvalidLengthError(f"expected 32 bytes, got {len(data)}")

        value = int.from_bytes(data, "little")
        sign = (value >> 255) & 1
        y = value & ((1 << 255) - 1)
        if y >= self.p:
            raise CoordinateOutOfRangeError(
                f"y coordinate {y} is not below p = {self.p}"
            )

        p = self.p
        y2 = y * y % p
        denominator = (self.d * y2 + 1) % p
        if denominator == 0:
            raise NotOnCurveError(
                f"denominator d*y^2 + 1 vanishes for y = {y}"
            )
        x2 = (y2 - 1) * self.field.inv(denominator) % p

        if x2 == 0:
            if sign:
                raise InvalidSignBitError(
                    "sign bit is 1 while x = 0 (non-canonical encoding)"
                )
            x = 0
        else:
            x = self.field.sqrt(x2)
            if x is None:
                raise NotSquareError(
                    f"(y^2 - 1)/(d*y^2 + 1) is not a square for y = {y}"
                )
            if (x & 1) != sign:
                x = (-x) % p

        point = EdwardsPoint(x, y)
        if not self.is_on_curve(point):
            raise NotOnCurveError(f"decoded point {point} is not on {self.name}")
        if reject_identity and point == self.identity:
            raise IdentityPointError("the identity point is not accepted")
        if reject_small_order and self.is_small_order(point):
            raise SmallOrderPointError(
                f"point {point} of small order is not accepted"
            )
        return point


# ---------------------------------------------------------------------------
# secp256k1 domain parameters: y^2 = x^3 + 7 over F_p                       #
# ---------------------------------------------------------------------------

P_SECP256K1 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N_SECP256K1 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX_SECP256K1 = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY_SECP256K1 = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
COFACTOR_SECP256K1 = 1

SECP256K1 = WeierstrassCurve(
    P_SECP256K1,
    0,
    7,
    order=N_SECP256K1,
    cofactor=COFACTOR_SECP256K1,
    name="secp256k1",
)
G_SECP256K1 = WeierstrassPoint(GX_SECP256K1, GY_SECP256K1)

# ---------------------------------------------------------------------------
# Ed25519 domain parameters: -x^2 + y^2 = 1 + d*x^2*y^2 over F_p            #
# ---------------------------------------------------------------------------

P_ED25519 = 2**255 - 19
L_ED25519 = 2**252 + 27742317777372353535851937790883648493
D_ED25519 = (-121665 * pow(121666, -1, P_ED25519)) % P_ED25519
BX_ED25519 = 15112221349535400772501151409588531511454012693041857206046113283949847762202
BY_ED25519 = 46316835694926478169428394003475163141307993866256225615783033603165251855960
COFACTOR_ED25519 = 8

ED25519 = EdwardsCurve(
    P_ED25519,
    D_ED25519,
    order=L_ED25519,
    cofactor=COFACTOR_ED25519,
    name="Ed25519",
)
B_ED25519 = EdwardsPoint(BX_ED25519, BY_ED25519)

# Clear aliases for the four Field objects (two per curve, never mixed).
F_P_SECP256K1 = SECP256K1.field
F_N_SECP256K1 = SECP256K1.scalar_field
F_P_ED25519 = ED25519.field
F_L_ED25519 = ED25519.scalar_field
