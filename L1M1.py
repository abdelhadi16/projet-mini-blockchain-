class NotInvertibleError(ValueError, ZeroDivisionError):
    """a has no inverse modulo m (gcd(a, m) != 1). Catchable as ValueError or ZeroDivisionError."""


def _validate_modulus(m):
    if not isinstance(m, int) or m <= 1:
        raise ValueError(f"modulus must be an integer > 1, got {m!r}")

# Basic modular operations

def mod_add(a: int, b: int, m: int) -> int:
    """(a + b) mod m, result in [0, m)."""
    _validate_modulus(m)
    return (a + b) % m


def mod_sub(a: int, b: int, m: int) -> int:
    """(a - b) mod m, result in [0, m) even for negative differences."""
    _validate_modulus(m)
    return (a - b) % m


def mod_mul(a: int, b: int, m: int) -> int:
    """(a * b) mod m, result in [0, m)."""
    _validate_modulus(m)
    return (a * b) % m

def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    # Iterative (no recursion). Loop invariant:
    #   old_r = a_abs*old_s + b_abs*old_t   and   r = a_abs*s + b_abs*t
    sign_a = 1 if a >= 0 else -1
    sign_b = 1 if b >= 0 else -1
    a_abs, b_abs = abs(a), abs(b)

    old_r, r = a_abs, b_abs
    old_s, s = 1, 0
    old_t, t = 0, 1

    while r != 0:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t

    return old_r, old_s * sign_a, old_t * sign_b


def mod_inv(a: int, m: int) -> int:
    """a^-1 mod m in [0, m). Raises NotInvertibleError (a ValueError and a ZeroDivisionError) if gcd(a, m) != 1."""
    _validate_modulus(m)
    g, x, _ = extended_gcd(a % m, m)
    if g != 1:
        raise NotInvertibleError(f"{a} is not invertible mod {m} (gcd = {g})")
    return x % m


def mod_pow(base: int, exp: int, m: int) -> int:
    """a^e mod m by square and multiply w result is always in [0, m)"""
    _validate_modulus(m)
    if exp < 0:
        base = mod_inv(base, m)
        exp = -exp
    result = 1 % m
    base = base % m
    while exp > 0:
        if exp & 1:
            result = (result * base) % m
        base = (base * base) % m
        exp >>= 1
    return result

# Legendre symbol (Euler's criterion)

def legendre(a: int, p: int) -> int:
    """
    Legendre symbol (a/p) ∈ {-1, 0, 1} for a prime number p.
    Euler's criterion: 
    a^((p-1)/2) mod p equals 1 if <a> is a nonzero square, p-1 if <a> is a non square, and 0 when a=0.
    used to decide whether a point decompression will succeed, and to validate that <d> is a non square on Ed25519 (completeness of theaddition formula).
    """
    _validate_modulus(p)
    a %= p
    if a == 0:
        return 0
    r = mod_pow(a, (p - 1) // 2, p)
    return -1 if r == p - 1 else r

# Modular square root 

def _tonelli_shanks(n: int, p: int) -> int:
    """
    tonelli Shanks: square root of n mod odd prime p, given n is a QR=Residu Quadratique.
    fallback branch of mod_sqrt for primes where p % 8 not in {3, 5}.
    raises ValueError only on an impossible internal state (should not happen for valid inputs).
    """
    Q = p - 1
    S = 0
    while Q % 2 == 0:
        Q //= 2
        S += 1

    z = 2
    while legendre(z, p) != -1:
        z += 1

    M = S
    c = mod_pow(z, Q, p)
    t = mod_pow(n, Q, p)
    R = mod_pow(n, (Q + 1) // 2, p)

    while t != 1:
        i = 1
        t2 = (t * t) % p
        while t2 != 1:
            t2 = (t2 * t2) % p
            i += 1
            if i >= M:
                raise ValueError("Tonelli-Shanks failed: no reduction index found")
        b = mod_pow(c, 1 << (M - i - 1), p)
        M = i
        c = (b * b) % p
        t = (t * c) % p
        R = (R * b) % p
    return R


def mod_sqrt(a: int, p: int) -> int | None:
    """
    Square root of a mod prime p, or None if <a> is a non QR.
    three branches (spec):
      - p % 4 == 3 : a^((p+1)/4) (secp256k1's p ≡ 3 mod 4)
      - p % 8 == 5 : Atkin's formula (Ed25519's p ≡ 5 mod 8)
      - otherwise : Tonelli Shanks (general odd prime)
    special cases handled first: p == 2, a == 0, non QR.
    """
    _validate_modulus(p)
    a %= p
    if a == 0:
        return 0
    if p == 2:
        return a   
    
    if p % 4 == 3:
        r = mod_pow(a, (p + 1) // 4, p)
        return r if (r * r) % p == a else None

    if p % 8 == 5:
        x = mod_pow(a, (p + 3) // 8, p)
        x2 = (x * x) % p
        if x2 == a:
            return x
        if x2 == p - a:           
            i = mod_pow(2, (p - 1) // 4, p)
            return (x * i) % p
        return None               

    if legendre(a, p) != 1:
        return None
    return _tonelli_shanks(a, p)
