import random
from crypto.math_basics import (mod_add, mod_sub, mod_mul, mod_inv, mod_pow, mod_sqrt, legendre, NotInvertibleError)



_SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97)
_DETERMINISTIC_BOUND = 3_317_044_064_679_887_385_961_981


def is_prime(n: int, k: int = 40) -> bool:
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    bases = list(_SMALL_PRIMES)
    if n >= _DETERMINISTIC_BOUND:
        rng = random.Random(n)       
        bases += [rng.randrange(2, n - 1) for _ in range(k)]
    for a in bases:
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True

# Field class

class Field:

    def __init__(self, p: int, name: str | None = None, fast: bool = False):
        if not isinstance(p, int) or p <= 1:
            raise ValueError(f"Field modulus must be an integer > 1, got {p!r}")
        if not is_prime(p):
            raise ValueError(f"Field modulus {p} is not prime")
        self.p = p
        self.name = name
        self.fast = fast

    def __repr__(self):
        if self.name:
            return f"Field({self.name}, F_{self.p})"
        return f"Field(F_{self.p})"

    def __eq__(self, other):
        return isinstance(other, Field) and self.p == other.p

    def __hash__(self):
        return hash(self.p)          
    def add(self, a: int, b: int) -> int:
        return (a + b) % self.p

    def sub(self, a: int, b: int) -> int:
        return (a - b) % self.p

    def mul(self, a: int, b: int) -> int:
        return (a * b) % self.p

    def neg(self, a: int) -> int:
        return (-a) % self.p

    def inv(self, a: int) -> int:
        if self.fast:
            a %= self.p
            if a == 0:
                raise NotInvertibleError(f"0 is not invertible mod {self.p}")
            return pow(a, -1, self.p)
        return mod_inv(a, self.p)

    def pow(self, a: int, e: int) -> int:
        return mod_pow(a, e, self.p)

    def sqrt(self, a: int) -> int | None:
        return mod_sqrt(a, self.p)
    
    def is_zero(self, a: int) -> bool:
        return a % self.p == 0

    def legendre(self, a: int) -> int:
        return legendre(a, self.p)

    def is_square(self, a: int) -> bool:
        return self.legendre(a) in (0, 1)
