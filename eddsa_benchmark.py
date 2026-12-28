from statistics import median
from time import perf_counter

from crypto import eddsa

ROUNDS = 50


def median_ms(function, *args) -> float:
    times = []
    for _ in range(ROUNDS):
        start = perf_counter()
        function(*args)
        times.append(perf_counter() - start)
    return median(times) * 1000


def main() -> None:
    seed = bytes(range(32))
    message = b"x" * 61
    public = eddsa.public_key(seed)
    signature = eddsa.sign(seed, message)

    print(f"median of {ROUNDS} runs")
    print(f"public key: {median_ms(eddsa.public_key, seed):.2f} ms")
    print(f"sign:       {median_ms(eddsa.sign, seed, message):.2f} ms")
    print(f"verify:     {median_ms(eddsa.verify, public, message, signature):.2f} ms")


if __name__ == "__main__":
    main()
