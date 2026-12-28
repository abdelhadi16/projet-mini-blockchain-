# Mini Blockchain — Team Project

Python implementation of the mathematical layer (finite fields, elliptic
curves, ECDSA) and the system layer (blocks, proof of work, account state,
transactions, validation) from the task split.

## Repository layout

```text
.
├── math_basics.py            Layer M — modular arithmetic (Member 1)
├── math_operations.py        Layer M — primality test and Field class (Member 1)
├── math_utils.py             Layer M — SHA-256/512, HMAC, Merkle trees (Member 1)
├── m3_curves.py              Layer M — secp256k1 + Ed25519 curve groups (Member 2)
├── m3_ecdlp.py               Layer M — BSGS / Pollard rho ECDLP experiment (Member 2)
├── m4_ecdsa.py               Layer M — ECDSA secp256k1, RFC 6979, low-s (Member 3)
├── m4_ecdsa_attacks.py       Layer M — reused/related-nonce attacks, malleability demo
├── m4_ecdsa_benchmark.py     Layer M — ECDSA timings and wire sizes
├── crypto/
│   ├── eddsa.py              Layer M — Ed25519 signatures, RFC 8032 (Hichem)
│   └── signature_schemes.py  Common interface for ECDSA and EdDSA (Hichem)
├── eddsa_nonce_reuse.py      Layer M — EdDSA nonce reuse demo (Hichem)
├── eddsa_benchmark.py        Layer M — EdDSA timings (Hichem)
├── b1_transaction.py         Layer B — signed transactions and wallet (Hichem)
├── b2_block.py               Layer B — 92-byte header, Merkle root, genesis (Member 1)
├── b3_pow.py                 Layer B — difficulty, mining, work, fork choice (Member 1)
├── b3_mining_experiment.py   Layer B — mining-as-geometric-process experiment
├── ecdsa.py                  Compatibility shim re-exporting m4_ecdsa.py
├── secp256k1.py              Compatibility shim delegating to m3_curves.py
├── tests/                    Unit tests (unittest)
│   ├── test_m3.py
│   ├── test_b2_block.py
│   ├── test_b3_pow.py
│   ├── test_m4_ecdsa.py
│   ├── test_math_layer.py
│   ├── test_eddsa.py
│   ├── test_signature_schemes.py
│   ├── test_b1_transaction.py
│   └── test_integration.py
└── results/                  Generated JSON results (committed for the report)
    ├── m3_ecdlp_results.json
    ├── b3_mining_results.json
    ├── m4_ecdsa_results.json
    └── m4_ecdsa_attacks_results.json
```

Core modules stay at the repository root so flat imports such as
`from m3_curves import SECP256K1` and teammate branches keep working.  Tests
and generated results are kept apart from the implementation in `tests/` and
`results/`.  Future teammate modules (`b4_validation.py`,
`b5_state.py`) belong at the root alongside the existing ones.

## Running the tests

From the repository root:

```powershell
python -m unittest discover
python -m unittest discover -v
python -m unittest tests.test_m4_ecdsa -v
```

## Running experiments and benchmarks

Each script writes its JSON output into `results/`:

```powershell
python m3_ecdlp.py                 # 40-bit toy curve (takes ~1.5 min)
python m3_ecdlp.py --small         # quick 14-bit check
python b3_mining_experiment.py
python m4_ecdsa_attacks.py
python m4_ecdsa_benchmark.py
```

Pass `--no-save` where supported to avoid overwriting the committed results.

The EdDSA scripts only print their results:

```powershell
python eddsa_nonce_reuse.py
python eddsa_benchmark.py
```

## ECDSA API (Hichem's transactions / Neila's validation)

```python
from m4_ecdsa import (
    generate_keypair,
    public_key_from_private,
    sign,
    verify,
    split_signature,
)

private_key, public_key = generate_keypair()   # int scalar, 33-byte compressed key
signature = sign(payload, private_key)         # 64 bytes: r || s, RFC 6979, low-s
assert verify(payload, signature, public_key)  # False on any malformed input
r, s = split_signature(signature)              # optional integer view
```

- Public key: 33-byte compressed SEC1 point.
- Signature: 64 bytes, `r || s` (32 bytes big-endian each), always low-s.
- Signing is deterministic: same key and message give the same signature.
- `verify` returns `False` for high-s, bad lengths, bad prefixes, off-curve
  keys, out-of-range `r`/`s`, and the point at infinity.
- `ecdsa.py` re-exports the same API under the old names (`sign_message`,
  `verify_signature`, etc.).
