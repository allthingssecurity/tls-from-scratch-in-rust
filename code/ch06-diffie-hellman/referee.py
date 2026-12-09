#!/usr/bin/env python3
"""Python is the referee for veil's big numbers. Its integers have no size
limit, and pow(a, e, m) computes a^e mod m, so every answer veil gives can be
checked against Python's. This script makes thousands of cases (random ones,
and awkward ones: powers of two, runs of ff limbs, limbs on the edge),
sends them to `veil calc` in one go and compares every answer.

  python3 referee.py [path/to/veil]   (default: ../veil/target/release/veil)

Fixed seed, so every run checks the same cases. Exit status 1 if any differ.
"""
import os
import platform
import random
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
VEIL = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
    HERE, "..", "veil", "target", "release", "veil")
CASES = 2000            # per operation
rng = random.Random(6)  # chapter 6


def number(max_bits):
    """A random number of up to max_bits bits, often an awkward one."""
    bits = rng.randint(0, max_bits)
    kind = rng.randrange(6)
    if kind == 0:
        return rng.getrandbits(bits)                       # anything
    if kind == 1:
        return 1 << bits                                   # 1000...0
    if kind == 2:
        return (1 << bits) - 1                             # 1111...1
    if kind == 3:                                          # edge limbs
        edges = [0, 1, 2**63, 2**64 - 1, 2**64 - 2, rng.getrandbits(64)]
        n = 0
        for _ in range(max(1, bits // 64)):
            n = (n << 64) | rng.choice(edges)
        return n
    if kind == 4:
        return (1 << bits) + rng.randint(-3, 3) if bits > 2 else bits
    return rng.getrandbits(bits) | (1 << max(bits - 1, 0))  # full length


def nonzero(max_bits):
    n = 0
    while n == 0:
        n = number(max_bits)
    return n


def cases():
    yield "powmod", (5, 13, 23), pow(5, 13, 23)            # the hand example
    yield "powmod", (19, 6, 23), pow(19, 6, 23)            # Alice's secret
    yield "powmod", (8, 15, 23), pow(8, 15, 23)            # Bob's secret
    for _ in range(CASES):
        a, b = number(4096), number(4096)
        yield "add", (a, b), a + b
        a, b = max(a, b), min(a, b)
        yield "sub", (a, b), a - b
        a, b = number(2048), number(2048)
        yield "mul", (a, b), a * b
        a, d = number(4096), nonzero(2048)
        yield "divrem", (a, d), (a // d, a % d)
        a, e, m = number(2048), number(2048), nonzero(2048)
        yield "powmod", (a, e, m), pow(a, e, m)


def main():
    todo = list(cases())
    lines = "".join(f"{op} {' '.join(hex(x) for x in args)}\n"
                    for op, args, _ in todo)
    run = subprocess.run([VEIL, "calc"], input=lines, capture_output=True,
                         text=True, check=True)
    answers = run.stdout.split("\n")
    count, bad, biggest = {}, 0, {}
    for (op, args, want), got in zip(todo, answers):
        want = " ".join(map(str, want)) if isinstance(want, tuple) else str(want)
        count[op] = count.get(op, 0) + 1
        biggest[op] = max(biggest.get(op, 0), *(x.bit_length() for x in args))
        if got != want:
            bad += 1
            if bad <= 5:
                print(f"DIFFERS: {op} {args}: veil {got}, Python {want}")
    print(f"referee: Python {platform.python_version()}, its integers and "
          f"pow(a, e, m)")
    for op, (a, e, m) in [("powmod", (5, 13, 23)), ("powmod", (19, 6, 23)),
                          ("powmod", (8, 15, 23))]:
        i = next(i for i, c in enumerate(todo) if c[1] == (a, e, m))
        print(f"  {a}^{e} mod {m}: veil {answers[i]}, Python {pow(a, e, m)}")
    for op in ("add", "sub", "mul", "divrem", "powmod"):
        print(f"  {op:7} {count[op]:5} cases, inputs up to {biggest[op]} bits")
    total = sum(count.values())
    print(f"{total} cases, {total - bad} equal, {bad} differ")
    sys.exit(1 if bad else 0)


main()
