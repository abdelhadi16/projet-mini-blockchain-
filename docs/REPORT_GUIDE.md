# Report Guide — Mini Blockchain with ECDSA and EdDSA Transactions

**Module:** ARMO M1 SSI — project proposed by Dr Djamila Dahmani
**Sources used for this guide:** `../Description du Projet M1SSI.pdf` (professor's
project description, 2 pages) and `../tasksplitver2didit.docx` (team task split).
**Repository state at the time of writing:** `main` branch (PR #7 merged as
commit `7ff5684`); PR #9 adds four additional attack demos and brings the suite
to **209 unit tests passing**; PR #8 updates this guide to cover them.

This document is a working guide for writing the final report. It lists every
file in the repository, what we implemented, what the professor requires, the
results that must appear in the report, and a page-by-page structure.

---

## 1. What the professor asks for (from the PDF)

### 1.1 Project title and context

**Title:** *Blockchain avec Transactions signées EdDSA et ECDSA* — a minimal
blockchain whose transactions can be signed with either ECDSA (secp256k1, as in
Bitcoin/Ethereum) or EdDSA (Ed25519, as in Solana/Cardano/Stellar), in order to
compare their mathematical foundations, performance and robustness against
implementation errors.

### 1.2 Objectives (PDF section 2)

- Understand and implement elliptic-curve arithmetic over a finite field.
- Implement and compare ECDSA and EdDSA.
- Build a simplified blockchain: transactions, blocks, proof of work, chain
  validation.
- Analyse classic signature attacks, especially nonce-management attacks.

### 1.3 Mathematical foundations to cover (PDF section 3)

- Finite fields `F_p`; Weierstrass curves (`secp256k1: y^2 = x^3 + 7`) and
  twisted Edwards curves (`Ed25519: -x^2 + y^2 = 1 + d x^2 y^2`).
- Group law, scalar multiplication (double-and-add), group order and order of
  the base point.
- ECDLP and its difficulty: Pollard rho, Baby-Step Giant-Step.
- Unified and complete Edwards addition formulas (no special cases).
- Hash functions (SHA-256, SHA-512), Merkle trees.
- Cofactor, small-order subgroups, signature malleability.

### 1.4 Five required steps (PDF section 4 a–e)

| Step | Professor's requirement | Where it is covered in our work |
|---|---|---|
| **a. Étude théorique** | Synthesis of the algebraic structures and correctness proofs of both verification schemes. | `crypto/math_basics.py`, `crypto/math_operations.py`, `crypto/math_utils.py`, `crypto/m3_curves.py`, `benchmarks/m3_ecdlp.py`, `crypto/m4_ecdsa.py`, `crypto/eddsa.py`; proofs to write in report (see §5) |
| **b. Cryptographic layer** | Modular arithmetic, curve operations, keygen, sign, verify for ECDSA and EdDSA, first from scratch, then compared with a reference library. | Own code in `crypto/m3_curves.py`, `crypto/m4_ecdsa.py`, `crypto/eddsa.py`; library cross-checks in `tests/test_m4_ecdsa.py` and `tests/test_eddsa.py`; comparison in `benchmarks/merge_benchmarks.py` / `results/benchmark_summary.*` |
| **c. Blockchain layer** | Transaction format (sender = public key, recipient, amount, nonce/timestamp, signature); blocks, hashing, chaining, Merkle root; simple PoW and full chain validation; both signature schemes in the same network with a scheme-type field. | `blockchain/b1_transaction.py`, `blockchain/b2_block.py`, `blockchain/b3_pow.py`, `blockchain/b4_validation.py`, `blockchain/b5_state.py`, `crypto/signature_schemes.py`; mixed-network tests in `tests/test_b4.py` |
| **d. Security analysis** | Demo of ECDSA nonce reuse/bias key recovery; discussion of `(r, s)` malleability and low-s countermeasure; transaction replay attack and account-nonce protection; discussion of EdDSA's resistance to nonce faults and side channels. | Demos in `attacks/ecdsa_attacks.py`, `attacks/ecdsa_small_nonce.py`, `attacks/eddsa_nonce_reuse.py`, `attacks/eddsa_attacks.py`, `attacks/replay_demo.py`, `attacks/cross_scheme_replay.py`, `attacks/double_spend.py`; results in `results/m4_ecdsa_attacks_results.json`, `results/ecdsa_small_nonce_results.json`, `results/eddsa_attacks_results.json`, `results/b5_replay_results.json`, `results/cross_scheme_replay_results.json`, `results/double_spend_results.json`; validation tamper/replay tests in `tests/test_b4.py`, dedicated attack tests in `tests/test_ecdsa_small_nonce.py`, `tests/test_eddsa_attacks.py`, `tests/test_cross_scheme_replay.py`, `tests/test_double_spend.py`; side-channel discussion still to be written in prose |
| **e. Experimental evaluation** | Compare keygen/sign/verify times, key and signature sizes, and block-validation throughput. | `benchmarks/m4_ecdsa_benchmark.py`, `benchmarks/eddsa_benchmark.py`, `benchmarks/b4_benchmark.py`, `benchmarks/merge_benchmarks.py`; raw JSON in `results/`, charts in `results/charts/`, merged summary in `results/benchmark_summary.md` |

### 1.5 Deliverables (PDF section 5)

1. **Commented source code and GitHub repository**, with unit tests including
   **RFC 6979** and **RFC 8032** test vectors. → Done: PR #7 is merged into
   `main` (`7ff5684`). PR #9 adds the four new attack demos with tests and
   results; PR #8 updates this guide. Both PR #8 and PR #9 still need teammate
   approval and merge into `main` before submission.
2. **Report of 20 to 30 pages** covering theory, design, results and critical
   analysis. → This guide defines its structure; the report itself still has to
   be written and assembled.

---

## 2. Team task split (from `tasksplitver2didit.docx`)

Two layers, four tasks each, one Layer M and one Layer B task per member.
Everyone writes about five pages of the report for their own tasks, including
personal mathematical demonstrations. Member 4 gathers the pieces, writes the
introduction and conclusion, and the whole team proofreads.

| Member | Layer M (mathematics) | Layer B (blockchain system) | Main files | Results / demos |
|---|---|---|---|---|
| **Member 1 — Kenza** | M1/M2/M5: modular arithmetic, finite fields, hashing, Merkle trees | B2/B3: blocks, header, Merkle root, genesis, proof of work, fork choice | `crypto/math_basics.py`, `crypto/math_operations.py`, `crypto/math_utils.py`, `blockchain/b2_block.py`, `blockchain/b3_pow.py`, `benchmarks/b3_mining_experiment.py`, `tests/test_math_layer.py`, `tests/test_b2_block.py`, `tests/test_b3_pow.py` | `results/b3_mining_results.json` |
| **Member 2 — Elhadi** | M3: elliptic curve groups (secp256k1 + Ed25519), encodings, ECDLP | B5: account state, account nonces, replay protection | `crypto/m3_curves.py`, `benchmarks/m3_ecdlp.py`, `blockchain/b5_state.py`, `attacks/replay_demo.py`, `tests/test_m3.py`, `tests/test_b5.py` | `results/m3_ecdlp_results.json`, `results/b5_replay_results.json` |
| **Member 3 — Neila** | M4-ECDSA: ECDSA over secp256k1, RFC 6979, low-s, nonce/malleability attacks | B1: signed transactions carrying either scheme, wallet, stateless checks | `crypto/m4_ecdsa.py`, `crypto/ecdsa.py`, `crypto/secp256k1.py`, `attacks/ecdsa_attacks.py`, `benchmarks/m4_ecdsa_benchmark.py`, `blockchain/b1_transaction.py`, `tests/test_m4_ecdsa.py`, `tests/test_b1_transaction.py` | `results/m4_ecdsa_results.json`, `results/m4_ecdsa_attacks_results.json` |
| **Member 4 — Hichem** | M4-EdDSA: Ed25519/EdDSA, RFC 8032, nonce-fault demo | B4: chain validation, typed errors, fork choice, experimental evaluation | `crypto/eddsa.py`, `attacks/eddsa_nonce_reuse.py`, `benchmarks/eddsa_benchmark.py`, `blockchain/b4_validation.py`, `benchmarks/b4_benchmark.py`, `benchmarks/merge_benchmarks.py`, `tests/test_eddsa.py`, `tests/test_b4.py`, `tests/test_merge_benchmarks.py` | `results/m4_eddsa_results.json`, `results/b4_validation_benchmark_results.json`, `results/benchmark_summary.*`, `results/charts/` |

> **Check the author names before submitting:** `tasksplitver2didit.docx` is
> inconsistent — the overview table says Member 3 = Neila / Member 4 = Hichem,
> while the SYSTEM TASK 3/4 headers say the reverse, and some module docstrings
> use older attributions. Agree once as a team on which name signs each section
> and each mathematical demonstration.

**Additional attack demos (PR #9):** `attacks/ecdsa_small_nonce.py`
(Member 3, M4-ECDSA); `attacks/eddsa_attacks.py` (Member 4, M4-EdDSA);
`attacks/cross_scheme_replay.py` (B1/B4 — Members 3 and 4);
`attacks/double_spend.py` (B4/B5 — Members 4 and 2). Each has its own test file
and result JSON listed in §3, §4 and §5.7; agree who presents each in the
report.

### The eight mathematical demonstrations expected in the report

Each is about one to two pages, written in the member's own words, with a
claim, assumptions, proof, and a small numerical check from the code.

| Member | Layer M demonstration | Layer B demonstration |
|---|---|---|
| 1 | Correctness of extended Euclid, why `Z_p` is a field, square-root formulas, Merkle tamper evidence | Mining as a geometric process (~`2^d` hashes), tamper evidence by induction, cost of rewriting history, cumulative work vs length |
| 2 | Group law (chord-and-tangent), completeness of the Edwards formula, cofactor argument, cost of BSGS and Pollard rho (128-bit security for 256-bit curves) | Conservation of total supply, at-most-once execution of a transaction, why the account nonce must be signed |
| 3 | ECDSA verification correctness (`u1 G + u2 Q = k G`), key recovery from a reused nonce, malleability of `(r, s)` and low-s, why `r = 0` or `s = 0` is refused | Injective payload encoding, impossibility of cross-scheme replay, `tx_id` stability, address collisions (~`2^80` for 160-bit addresses) |
| 4 | EdDSA verification correctness (`S B = (r + k a) B = R + k A`), safety of clamping, `S` and `S + ell` malleability, why derived nonces resist reuse faults | Soundness of chain validation by induction, check ordering and atomic commit, cost model of block validation, why difficulty must be compared with the protocol value |

---

## 3. Repository inventory — every file we have

```text
projet-mini-blockchain-/
├── README.md                  Project overview, API, commands, validation table
├── crypto/
│   ├── math_basics.py         Layer M: modular arithmetic helpers
│   ├── math_operations.py     Layer M: primality test + Field class
│   ├── math_utils.py          Layer M: SHA-256/512, HMAC, Merkle root/proofs
│   ├── m3_curves.py           Layer M: secp256k1 + Ed25519 groups, encodings
│   ├── m4_ecdsa.py            Layer M: ECDSA secp256k1, RFC 6979, low-s
│   ├── eddsa.py               Layer M: Ed25519 / RFC 8032 from scratch
│   ├── signature_schemes.py   Scheme registry: ECDSA = 1, EdDSA = 2
│   ├── ecdsa.py               Backward-compatibility shim over m4_ecdsa.py
│   └── secp256k1.py           Backward-compatibility tuple API over m3_curves.py
├── blockchain/
│   ├── b1_transaction.py      Layer B: Transaction, Wallet, stateless checks
│   ├── b2_block.py            Layer B: 92-byte header, Block, genesis, allocation
│   ├── b3_pow.py              Layer B: difficulty, mining, work, fork choice
│   ├── b4_validation.py       Layer B: 9-check block/chain validation
│   └── b5_state.py            Layer B: balances, account nonces, replay protection
├── benchmarks/
│   ├── m3_ecdlp.py            Layer M: BSGS / Pollard rho experiment
│   ├── b3_mining_experiment.py Layer B: mining-as-geometric-process experiment
│   ├── m4_ecdsa_benchmark.py  ECDSA timings and sizes benchmark
│   ├── eddsa_benchmark.py     EdDSA timings and sizes benchmark (same rules)
│   ├── b4_benchmark.py        Layer B: validation time/throughput benchmark
│   └── merge_benchmarks.py    Merged tables, charts, library comparison, cost model
├── attacks/
│   ├── __init__.py
│   ├── ecdsa_attacks.py       Reused/related nonce key recovery + malleability
│   ├── ecdsa_small_nonce.py   Small/biased nonce brute force from one signature
│   ├── eddsa_nonce_reuse.py   Ed25519 reused-nonce scalar recovery
│   ├── eddsa_attacks.py       Ed25519 S + L malleability + small-order key forgery
│   ├── replay_demo.py         Replay demo: toy ledger vs real ledger vs edited nonce
│   ├── cross_scheme_replay.py Cross-chain replay and cross-scheme relabelling
│   └── double_spend.py        Same-nonce double spend and sequential overspend
├── docs/
│   └── REPORT_GUIDE.md        This document
├── tests/                     Unit tests (unittest, 209 tests total)
│   ├── __init__.py
│   ├── rfc8032_vectors.json   RFC 8032 section 7.1 test vectors (5 vectors)
│   ├── test_math_layer.py     Hashes + Field
│   ├── test_m3.py             Curve parameters, group law, encodings, ECDLP
│   ├── test_m4_ecdsa.py       RFC 6979 vectors, ECDSA, library cross-check, attacks, benchmark
│   ├── test_eddsa.py          RFC 8032 vectors, EdDSA, library cross-check, nonce reuse, benchmark
│   ├── test_signature_schemes.py  Scheme registry
│   ├── test_b1_transaction.py Wallet, payload, stateless checks, ECDSA tx
│   ├── test_b2_block.py       Header serialization, block, Merkle, genesis, links
│   ├── test_b3_pow.py         Difficulty, PoW, cumulative work, fork choice
│   ├── test_b4.py             Error codes, ordering, atomicity, nonces, mixed, chain, fork, benchmark smoke
│   ├── test_b5.py             State seeding, check/apply, funds, nonces, supply, replay demo
│   ├── test_integration.py    Transactions inside blocks
│   ├── test_merge_benchmarks.py   Merged summary, library comparison, cost model, charts
│   ├── test_ecdsa_small_nonce.py  Small-nonce scan and single-signature key recovery
│   ├── test_eddsa_attacks.py      EdDSA S + L malleability and small-order forgery
│   ├── test_cross_scheme_replay.py  Cross-chain and cross-scheme replay demo
│   └── test_double_spend.py       Same-nonce double spend, overspend, honest baseline
└── results/                   Committed raw results and generated summaries
    ├── m3_ecdlp_results.json
    ├── b3_mining_results.json
    ├── b4_validation_benchmark_results.json
    ├── b5_replay_results.json
    ├── m4_ecdsa_results.json
    ├── m4_ecdsa_attacks_results.json
    ├── ecdsa_small_nonce_results.json
    ├── eddsa_attacks_results.json
    ├── cross_scheme_replay_results.json
    ├── double_spend_results.json
    ├── m4_eddsa_results.json
    ├── benchmark_summary.json
    ├── benchmark_summary.md
    └── charts/
        ├── crypto_timings_own.svg
        ├── crypto_own_vs_library.svg
        ├── block_validation_time.svg
        └── block_throughput.svg
```

### 3.1 File-by-file description

**Layer M (mathematics)**

- **`crypto/math_basics.py`** — `mod_add`, `mod_sub`, `mod_mul`, iterative
  `extended_gcd`, `mod_inv`, `mod_pow`, `legendre`, `mod_sqrt` (three branches:
  `p = 3 mod 4`, `p = 5 mod 8`, Tonelli–Shanks otherwise), and
  `NotInvertibleError`.
- **`crypto/math_operations.py`** — Miller–Rabin `is_prime` and the `Field` class
  (`add`, `sub`, `mul`, `neg`, `inv`, `pow`, `sqrt`, `is_zero`, `legendre`,
  `is_square`) with prime-modulus checking.
- **`crypto/math_utils.py`** — `sha256`, `sha512`, `hmac_sha256`; Merkle tree functions
  `merkle_root`, `merkle_proof`, `verify_merkle_proof` (domain-separated leaves
  `0x00` and interior nodes `0x01`, unpaired node promoted unchanged, empty root
  = hash of empty bytes).
- **`crypto/m3_curves.py`** — `WeierstrassPoint`, `EdwardsPoint`, `WeierstrassCurve`,
  `EdwardsCurve`; secp256k1 and Ed25519 domain parameters; compressed 33-byte
  SEC1 encoding for secp256k1 and 32-byte little-endian encoding for Ed25519;
  strict decoding with typed errors (length, prefix, sign bit, coordinate range,
  not on curve, non-square, identity, small order); cofactor multiplication by 8.
- **`benchmarks/m3_ecdlp.py`** — BSGS and Pollard rho on a 40-bit toy curve; reports step
  counts compared with `sqrt(order)` and timings.
- **`crypto/m4_ecdsa.py`** — ECDSA over secp256k1: key generation (`secrets`), RFC 6979
  deterministic nonces with HMAC-SHA256, low-s normalization, `r || s` 64-byte
  signatures, verification rejecting high-s, bad lengths/prefixes, off-curve
  keys, out-of-range values and the point at infinity; helpers `split_signature`,
  `malleate_signature`, `sign_with_nonce`, `verify_without_low_s`, strict key
  decoding.
- **`crypto/eddsa.py`** — Ed25519 from scratch: seed → SHA-512 → clamped scalar
  and nonce prefix; `public_key`, `derive_nonce`, `challenge`, `sign`, `verify`;
  `S < L` enforced; strict public-key decoding; deterministic RFC 8032 signing.
- **`crypto/signature_schemes.py`** — `SignatureScheme` dataclass and registry
  `get_scheme(1)` = ECDSA (33-byte public key, 64-byte signature), `get_scheme(2)`
  = EdDSA (32-byte public key, 64-byte signature); `UnsupportedSchemeError`.
- **`crypto/ecdsa.py` / `crypto/secp256k1.py`** — thin compatibility shims kept for old imports.
- **Benchmarks:** `benchmarks/m4_ecdsa_benchmark.py` and `benchmarks/eddsa_benchmark.py` use the same
  methodology (fixed 26-byte message `6d342065636473612062656e63686d61726b206d657373616765`,
  10 warm-up runs, 100 timed repetitions, raw per-run samples, mean/median/stdev/min/max,
  sizes and determinism checks). `benchmarks/merge_benchmarks.py` merges them with the B4
  validation benchmark, measures the reference `cryptography 50.0.2` library
  under the same rules, computes own-vs-library ratios and linear cost-model
  fits, and writes `benchmark_summary.json`, `benchmark_summary.md` and four SVG
  charts.

**Layer B (blockchain)**

- **`blockchain/b1_transaction.py`** — `Transaction(chain_id, scheme, nonce, public_key,
  recipient, amount, signature)`. Address = first 20 bytes of
  `SHA256(public_key)`. Payload = 61 bytes:
  `chain_id(4) || scheme(1) || nonce(8) || sender(20) || recipient(20) || amount(8)`
  (all big-endian). `tx_id = SHA256(payload || public_key || signature)`.
  `Wallet` creates keys and signs transfers. `check_stateless_fields` handles the
  cheap rules (chain id, scheme, key/signature sizes, positive amount);
  `check_stateless` adds signature verification; `verify_transaction` is the
  signature step.
- **`blockchain/b2_block.py`** — 92-byte big-endian header:
  `index(8) || prev_hash(32) || merkle_root(32) || timestamp(8) || difficulty(4) || pow_nonce(8)`;
  `serialize_header`, `header_hash = SHA256(header)`, `header_from_bytes`,
  `compute_merkle_root` over transaction IDs, `Block`, `build_block`, protocol
  `GENESIS_BLOCK` (index 0, zero previous hash, fixed timestamp, empty Merkle
  root) and `GENESIS_ALLOCATION` (starting balances, total supply 4,000,000 in
  the demo allocation).
- **`blockchain/b3_pow.py`** — difficulty range 1..255, `expected_difficulty(height)`
  (constant in the reference version), target `2^(256 - difficulty)`,
  `verify_pow`, deterministic `mine` / `mine_block` (increments `pow_nonce`; on
  64-bit exhaustion advances timestamp), `block_work = 2^difficulty`,
  `cumulative_work`, `choose_best_chain` by most work.
- **`benchmarks/b3_mining_experiment.py`** — mines 1000 trials at each difficulty 1..8,
  compares empirical mean/std of hash attempts with the geometric distribution
  (`E[X] = 2^d`); writes `results/b3_mining_results.json`.
- **`blockchain/b4_validation.py`** — `validate_block(block, prev_block, state, ...)` runs
  nine ordered cheap-to-expensive checks on a working copy of the state:
  1. `HEIGHT`, 2. `LINK`, 3. `DIFFICULTY`, 4. `POW`, 5. `MERKLE`, 6. `TIME`
  (strictly after parent, not more than `MAX_FUTURE_DRIFT` seconds ahead of now),
  7. state rules per tx (`STATELESS` structural, then `FUNDS`, then `NONCE`)
  for all txs, 8. `SIGNATURE` verification last for all txs, 9. commit/return the
  working state. Typed `ValidationError` subclasses expose `.code` and
  `.error_code`; the nine protocol codes are `HEIGHT, LINK, DIFFICULTY, POW,
  MERKLE, TIME, FUNDS, NONCE, SIGNATURE`, plus auxiliary `STATELESS` and
  `GENESIS`. A failed validation never mutates the caller's state.
  `validate_chain` replays from `GENESIS_BLOCK` on a working copy;
  `validate_chain_result`, `is_valid_chain`, `select_best_chain`.
- **`benchmarks/b4_benchmark.py`** — validates valid blocks of N = 10, 100, 1000
  transactions in three mixes (all-ECDSA, all-EdDSA, 50/50), warm-up and
  repeated validations, records raw samples, mean/spread and throughput tx/s;
  writes `results/b4_validation_benchmark_results.json` (difficulty 8, 61-byte
  payload, signed once per mix, validation only is timed).
- **`blockchain/b5_state.py`** — `State` with `balances` and `account_nonce` as
  `defaultdict(int)` keyed by 20-byte addresses (missing keys read 0); next
  nonce = last accepted nonce + 1 (first nonce is 1); `check(tx)` tests funds
  first (`FUNDS`) then nonce (`NONCE`); `apply(tx)` calls `check`, debits,
  credits, stores the nonce, self-transfer safe; `copy()` independent rollback
  copy; `genesis_state()` / `State.from_genesis()` seeded from
  `GENESIS_ALLOCATION`; `total_supply()`.
- **`attacks/ecdsa_attacks.py`** — recovers private key from two signatures with
  reused nonce, from related nonces `k2 = a k1 + b`, and demonstrates that
  `(r, n - s)` verifies under plain ECDSA but is rejected by the low-s verifier.
- **`attacks/eddsa_nonce_reuse.py`** — shows normal signing derives unrelated
  nonces and deterministic signatures; then signs two messages with the same
  nonce and recovers scalar `a = (s1 - s2)/(k1 - k2) mod L`.
- **`attacks/replay_demo.py`** — three scenarios with one captured Alice→Bob
  transaction: toy ledger without nonces is drained by rebroadcasts; real
  `State` ledger accepts once and rejects the replay with `NONCE` (balances
  unchanged, total supply constant); attacker editing the nonce breaks the
  signature.
- **`attacks/ecdsa_small_nonce.py`** — recovers the private key from a single
  ECDSA signature when the nonce is drawn from a small range (demo: 12-bit
  nonce 3011). Walks `R = kG` incrementally with one point addition per
  candidate, matches `x(R) mod n == r`, handles low-s normalization by trying
  both scalar signs `k` and `n - k`, and checks the recovered key against the
  real public key.
- **`attacks/eddsa_attacks.py`** — two Ed25519 pitfalls: (a) `(R, S + L)`
  malleability, accepted by a naive verifier that omits `S < L` but rejected
  by strict Ed25519 verification; (b) small-order public-key forgery (order-8
  key, `R = B`, `S = 1`), accepted for any message by a naive cofactored
  verifier without subgroup checks but rejected by strict decoding
  (`SmallOrderPointError`).
- **`attacks/cross_scheme_replay.py`** — a chain-1 ECDSA or EdDSA transaction
  is rejected on chain 2 by `check_stateless_fields` (`chain_id 1, expected 2`),
  while a naive verifier ignoring `chain_id` accepts it; relabelling `chain_id`
  breaks the signature; relabelling the scheme fails on key size and signature
  verification in both directions; raw ECDSA and EdDSA signatures never
  cross-verify.
- **`attacks/double_spend.py`** — two same-nonce payments in one block are
  rejected with `NONCE` (nonce expected 2, got 1); sequential nonces 1 and 2
  with two 600,000 payments are rejected with `FUNDS` (shortfall 200,000) even
  though both pass stateless checks; an honest single-payment block validates
  and conserves total supply; rejected blocks leave the input state untouched.

---

## 4. What we did — requirement → implementation → evidence

| Requirement | Implementation | Tests / results to cite |
|---|---|---|
| Modular arithmetic, field, hashes, Merkle | `crypto/math_basics.py`, `crypto/math_operations.py`, `crypto/math_utils.py` | `tests/test_math_layer.py`; Merkle tests in `tests/test_b2_block.py`, `tests/test_m3.py` |
| Curve groups secp256k1 & Ed25519, complete Edwards addition, strict decoding, cofactor | `crypto/m3_curves.py` | `tests/test_m3.py` (parameters, group law, encodings, small order, cofactor) |
| ECDLP experiment | `benchmarks/m3_ecdlp.py` | `results/m3_ecdlp_results.json`; `tests/test_m3.py::TestECDLP` |
| ECDSA secp256k1 with RFC 6979 + low-s + cross-check | `crypto/m4_ecdsa.py` | `tests/test_m4_ecdsa.py` (RFC 6979 vectors, `cryptography` cross-check both directions, high-s rejected); `results/m4_ecdsa_results.json` |
| EdDSA Ed25519 with RFC 8032 + cross-check | `crypto/eddsa.py` | `tests/test_eddsa.py` (5 RFC 8032 vectors, `cryptography` cross-check both directions, byte-identical signatures, `S+ell` rejected); `results/m4_eddsa_results.json` |
| ECDSA nonce attacks + malleability demo | `attacks/ecdsa_attacks.py` | `tests/test_m4_ecdsa.py::TestAttacks`; `results/m4_ecdsa_attacks_results.json` |
| ECDSA small/biased nonce key recovery from one signature | `attacks/ecdsa_small_nonce.py` | `tests/test_ecdsa_small_nonce.py`; `results/ecdsa_small_nonce_results.json` |
| EdDSA nonce reuse demo | `attacks/eddsa_nonce_reuse.py` | `tests/test_eddsa.py`; output printed by script |
| EdDSA `S + L` malleability and small-order key forgery | `attacks/eddsa_attacks.py` | `tests/test_eddsa_attacks.py`; `results/eddsa_attacks_results.json` |
| Cross-chain replay and cross-scheme relabelling | `attacks/cross_scheme_replay.py` | `tests/test_cross_scheme_replay.py`; `results/cross_scheme_replay_results.json` |
| Double spend (same nonce) and block overspend | `attacks/double_spend.py` | `tests/test_double_spend.py`; `results/double_spend_results.json` |
| Transactions with scheme tag, wallet, stateless rules | `blockchain/b1_transaction.py`, `crypto/signature_schemes.py` | `tests/test_b1_transaction.py`, `tests/test_signature_schemes.py`, `tests/test_integration.py` |
| Blocks, 92-byte header, Merkle root, genesis, allocation | `blockchain/b2_block.py` | `tests/test_b2_block.py` |
| PoW, difficulty rule, cumulative work, fork choice, mining experiment | `blockchain/b3_pow.py`, `benchmarks/b3_mining_experiment.py` | `tests/test_b3_pow.py`; `results/b3_mining_results.json` |
| Account state, nonce convention, replay protection | `blockchain/b5_state.py` | `tests/test_b5.py`; `results/b5_replay_results.json` |
| 9-check ordered validation, typed error per check, atomic state, chain replay, mixed schemes | `blockchain/b4_validation.py` | `tests/test_b4.py` (each error code has its own bad block, ordering, atomicity, nonce sequences, mixed network, fork choice); `tests/test_b5.py` replay |
| Replay demo | `attacks/replay_demo.py` | `results/b5_replay_results.json`; `tests/test_b5.py::TestReplay` |
| Validation throughput benchmark | `benchmarks/b4_benchmark.py` | `results/b4_validation_benchmark_results.json`; `tests/test_b4.py::TestValidationBenchmarkSmoke` |
| Merged own-vs-library tables, cost model, charts | `benchmarks/merge_benchmarks.py` | `results/benchmark_summary.json`, `.md`, `results/charts/*.svg`; `tests/test_merge_benchmarks.py` |
| Full test suite | `python -m unittest discover` | **209 tests OK** (last run: ~103 s; includes the 19 new attack tests from PR #9) |

**External dependency:** only `cryptography 50.0.2`, used for cross-checks and
library comparison; own implementations use the Python standard library and our
own modules. Recorded environment: Python 3.13.0, Windows 10, AMD64.

---

## 5. Results that must appear in the report

All raw samples are committed; the merged tables are in
`results/benchmark_summary.md` (and `.json`). The four charts in
`results/charts/` are ready to embed as figures:

- `charts/crypto_timings_own.svg` — own ECDSA vs EdDSA timings.
- `charts/crypto_own_vs_library.svg` — own code vs `cryptography` (log scale).
- `charts/block_validation_time.svg` — validation time vs block size and mix.
- `charts/block_throughput.svg` — validation throughput in tx/s.

### 5.1 Key and signature sizes

| Scheme | Private key | Public key | Signature | Library public key | Library signature |
|---|---:|---:|---:|---:|---:|
| ECDSA | 32 B | 33 B (compressed SEC1) | 64 B (`r \|\| s`) | 33 B | 64 B |
| EdDSA | 32 B (seed) | 32 B | 64 B (`R \|\| S`) | 32 B | 64 B |

Discussion point: identical signature size (64 B) and private key size;
EdDSA's public key is one byte shorter because Ed25519 encodes a compressed
point in 32 bytes while secp256k1 needs a parity prefix on top of 32 bytes.

### 5.2 Cryptography timings (ms, mean ± stdev, own vs `cryptography 50.0.2`)

Same fixed 26-byte message, 10 warm-up runs, 100 repetitions.

| Scheme | Implementation | Keygen | Sign | Verify |
|---|---|---:|---:|---:|
| ECDSA | own | 46.0310 ± 5.1458 | 45.8013 ± 5.2149 | 93.2448 ± 6.9675 |
| ECDSA | library | 1.2353 ± 3.5851 | 2.2263 ± 3.1098 | 0.8398 ± 0.5734 |
| EdDSA | own | 98.4852 ± 29.3227 | 230.9787 ± 109.9662 | 189.6379 ± 52.0069 |
| EdDSA | library | 0.0620 ± 0.0048 | 0.0588 ± 0.0036 | 0.1684 ± 0.0217 |

Own ÷ library mean ratios: ECDSA 37.3× keygen, 20.6× sign, 111.0× verify;
EdDSA 1589.6× keygen, 3930.8× sign, 1126.0× verify.

Discussion points to write:
- The library is heavily optimized C/assembly and constant-time; our pure-Python
  arithmetic is 20×–4000× slower. This measures the implementation, not the
  mathematical scheme.
- In *our* code ECDSA is faster than EdDSA (Edwards scalar multiplication and
  SHA-512 in Python cost more here); in the reference library the ranking is
  reversed for keygen/sign/verify. Explain why extrapolating language-level
  benchmarks to protocol choice is dangerous.
- High standard deviations for own EdDSA (and library ECDSA keygen) come from
  OS/GC/CPU noise and outliers — cite min/median/max and raw samples; consider
  discussing that mean alone is fragile.

### 5.3 Block validation benchmark (B4)

Protocol: valid blocks of N transactions, three mixes, difficulty 8, 61-byte
payload, signed once per mix; warm-up 1; repetitions 3 for N=10/100 and 2 for
N=1000; validation repeated from the same genesis state.

| N | Mix | ECDSA txs | EdDSA txs | Reps | Mean ms | Stdev ms | Min ms | Max ms | Throughput tx/s |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 10 | ecdsa | 10 | 0 | 3 | 928.405 | 118.928 | 856.842 | 1065.690 | 10.88 |
| 10 | eddsa | 0 | 10 | 3 | 2326.566 | 176.284 | 2223.006 | 2530.110 | 4.31 |
| 10 | mixed | 5 | 5 | 3 | 1869.955 | 447.399 | 1420.807 | 2315.584 | 5.57 |
| 100 | ecdsa | 100 | 0 | 3 | 10042.598 | 271.333 | 9870.032 | 10355.348 | 9.96 |
| 100 | eddsa | 0 | 100 | 3 | 16617.351 | 58.011 | 16566.116 | 16680.338 | 6.02 |
| 100 | mixed | 50 | 50 | 3 | 12552.245 | 230.917 | 12402.210 | 12818.154 | 7.97 |
| 1000 | ecdsa | 1000 | 0 | 2 | 99396.156 | 1225.024 | 98529.934 | 100262.379 | 10.06 |
| 1000 | eddsa | 0 | 1000 | 2 | 206479.296 | 17614.947 | 194023.647 | 218934.945 | 4.86 |
| 1000 | mixed | 500 | 500 | 2 | 135969.775 | 2672.814 | 134079.811 | 137859.740 | 7.36 |

**Validation cost model** `time(n) = intercept + slope·n`:

| Mix | Intercept ms | Slope ms/tx | R² | Predicted slope from own verify ms | Hashing overhead ms/tx |
|---|---:|---:|---:|---:|---:|
| ecdsa | 15.071 | 99.3891 | 1.00000 | 93.2448 | 6.1443 |
| eddsa | -1869.860 | 208.1377 | 0.99962 | 189.6379 | 18.4997 |
| mixed | -238.890 | 136.1339 | 0.99989 | 141.4414 | -5.3075 |

Discussion points to write:
- Validation is essentially linear in N (R² ≥ 0.9996); the slope is close to
  the measured per-transaction signature verification time. Signature
  verification dominates validation cost; hashing/Merkle/state overhead is
  small (and estimates for mixed are within noise, hence the negative value —
  say so honestly rather than hiding it).
- In our code all-ECDSA validates ~2× faster than all-EdDSA; mixed lies between
  the two, consistent with a weighted average of verification costs. Check:
  `(93.24 + 189.64)/2 = 141.44` ms/tx predicted vs 136.13 ms/tx fitted.
- Intercepts and negative EdDSA intercept are not physically meaningful — they
  are fit artifacts from a small number of block sizes; mention as a limitation.
- Limitations: single machine, pure-Python crypto, only one run for many cells
  at N=1000 (2 reps), pool signing excluded from validation timing, fixed
  difficulty 8; raw samples are in the JSON for transparency.

### 5.4 ECDSA nonce and malleability attack results

`results/m4_ecdsa_attacks_results.json` (and script output):

- **Reused nonce:** two signatures share `r`; recovered `d` equals the real
  private key (`match: true`), both signatures verify.
- **Related nonces** `k2 = 3*k1 + 5`: recovered `d` equals the real key
  (`match: true`), relation check true.
- **Malleability:** `(r, n - s)` verifies under plain ECDSA
  (`alternate_verifies_plain_ecdsa: true`) but the low-s verifier rejects it
  (`alternate_rejected_by_low_s_verifier: true`), while the canonical signature
  verifies. Give the formulas `k = (e1-e2)/(s1-s2)`, `d = (s1 k - e1)/r`, and
  `d = (s1 e2 - a s2 e1 - b s1 s2)/(a s2 r1 - s1 r2)` in the report with a
  short proof.

### 5.5 Replay attack results (`results/b5_replay_results.json`)

- Scenario 1 (toy ledger without nonces): same captured tx (Alice→Bob, 250,000,
  nonce 1) is accepted 4 times; Alice's balance goes 1,000,000 → 750,000 →
  500,000 → 250,000 → 0 (drained).
- Scenario 2 (real `State`): first submission accepted (Alice 750,000, Bob
  1,250,000, nonce 1); rebroadcast rejected with code `NONCE` (“last nonce 1,
  expected 2, got 1”); balances unchanged; total supply constant at 4,000,000.
- Scenario 3 (attacker edits nonce 1→2): rejected because the nonce is inside
  the signed 61-byte payload; signature no longer valid.
- `all_expectations_met: true`.

### 5.6 Mining and ECDLP experiment results

**Mining (`results/b3_mining_results.json`, 1000 trials per difficulty):**

| Difficulty d | Empirical mean hashes | Theoretical `2^d` | Ratio |
|---:|---:|---:|---:|
| 1 | 1.993 | 2 | 0.9965 |
| 2 | 3.997 | 4 | 0.9992 |
| 3 | 7.608 | 8 | 0.9510 |
| 4 | 16.693 | 16 | 1.0433 |
| 5 | 29.861 | 32 | 0.9332 |
| 6 | 63.125 | 64 | 0.9863 |
| 7 | 130.628 | 128 | 1.0205 |
| 8 | 256.076 | 256 | 1.0003 |

Discussion: empirical means and spreads match the geometric distribution
(including variance ≈ `2^(2d) - 2^d`), confirming expected work `2^d` per block.

**ECDLP on 40-bit toy curve (`results/m3_ecdlp_results.json`):**
order ≈ `2^40`, `sqrt(order) ≈ 1,048,575`; BSGS recovered the secret in
1,380,840 steps (1.317 × sqrt) and 24.1 s; Pollard rho in 2,676,636 steps
(2.553 × sqrt, 1 restart) and 76.7 s. Discussion: both are `O(sqrt(N))`, Pollard
rho uses `O(1)` memory but has higher constant; extrapolating to 256-bit curves
gives about `2^128` operations, i.e. ~128-bit security.

### 5.7 Additional attack results (PR #9)

**Small/biased ECDSA nonce (`results/ecdsa_small_nonce_results.json`):** with a
12-bit nonce `k = 3011` (search space 4096), the scan finds the matching point
after 3010 point additions (`x_matches: 1`), recovers the exact private key
(`match: true`), and both the original and recovered signatures verify
(`signature_verifies: true`, `recovered_signature_verifies: true`). Because
the signature is low-s normalized, the effective nonce is `n - k`
(`low_s_flipped: true`), so the scan must try both scalar signs. At the
measured pure-Python cost of about 135 µs per point addition, a 32-bit nonce
would take roughly 6.7 days of direct scanning; 64 bits is infeasible, which
is why full-size unpredictable nonces (RFC 6979) are required.

**EdDSA pitfalls (`results/eddsa_attacks_results.json`):**

- `S + L` malleability: the original signature is strict-valid
  (`strict_verify_original: true`); the malleated signature with `S' = S + L`
  has `malleated_s_at_least_L: true`, is accepted by a naive verifier without
  the `S < L` check (`naive_verify_without_s_range_malleated: true`) but
  rejected by strict `verify` (`strict_verify_malleated: false`).
- Small-order public-key forgery: an order-8 public key, `R = B`, `S = 1`
  (`point_order: 8`) is rejected by strict decoding with
  `SmallOrderPointError` (`strict_verify_forged_signature: false`); a naive
  cofactored verifier without subgroup checks accepts it for the demo message
  and for any other message (`naive_cofactored_verify_other_message: true`).
- `all_expectations_met: true`.

**Cross-chain and cross-scheme replay
(`results/cross_scheme_replay_results.json`):**

- Both a chain-1 ECDSA transaction and a chain-1 EdDSA transaction are valid
  on chain 1 (`valid_on_signed_chain: true`), rejected on chain 2 with
  `chain_id 1, expected 2`, yet accepted by a naive verifier ignoring
  `chain_id` (`naive_verifier_ignoring_chain_id_accepts: true`). Relabelling
  `chain_id` to 2 changes the signed payload and `tx_id`
  (`relabelling_changes_tx_id: true`) and fails with `invalid signature`.
- Relabelling the scheme in either direction fails the stateless size check
  (`wrong public key size`) and the signature is invalid under the new scheme
  (`signature_valid_under_new_scheme: false`); `payload_changed` and
  `tx_id_changed` are true.
- Raw signatures cross-verify in neither direction: ECDSA verifies as ECDSA and
  EdDSA as EdDSA, but `ecdsa_signature_verifies_as_eddsa: false` and
  `eddsa_signature_verifies_as_ecdsa: false`.
- `all_expectations_met: true`.

**Double spend / overspend (`results/double_spend_results.json`):**

- Same-nonce pair: two signed 400,000 payments (nonces `[1, 1]`) in one mined
  block are each stateless-valid and individually valid from the start state,
  but the block is rejected with `NONCE` at transaction position 1 (“last nonce
  1, expected 2, got 1”) because the second payment is still affordable; state
  and total supply (4,000,000) are unchanged.
- Sequential overspend: two 600,000 payments with correct nonces `[1, 2]` both
  pass stateless checks, but the block is rejected with `FUNDS` (“balance
  400000, cannot spend 600000”, shortfall 200,000); state and supply are
  unchanged.
- Honest baseline: a single 600,000 payment with nonce 1 is accepted (Alice
  1,000,000 → 400,000, Bob 1,000,000 → 1,600,000, Alice nonce 1, supply
  constant at 4,000,000); input state is not mutated by validation
  (`input_state_unchanged: true`). `all_expectations_met: true`.

---

## 6. Suggested report structure (20–30 pages)

The professor asks for theory, design, results and critical analysis; the task
split asks each member for about five pages (including their two mathematical
demonstrations) and Member 4 to coordinate the introduction/conclusion. Aim
for **25–28 pages** of body text (references and appendices included in the
20–30 limit if the instructor counts them; confirm locally).

| Section | Target pages | What to include | Source material |
|---|---:|---|---|
| Cover page, abstract, table of contents | 1–2 | Title, module, supervisor, members, GitHub URL, short abstract of goals/results | — |
| **1. Introduction** | 1.5–2 | Context (blockchain = hashes + signatures), ECDSA vs EdDSA motivation, project objectives, contributions, repository and team organisation | PDF §1–2; `README.md` |
| **2. Mathematical foundations** | 5–6 | Finite fields, modular inverse, sqrt; SHA-256/512, HMAC, Merkle trees; curves secp256k1 & Ed25519, group law, complete Edwards formulas, cofactor/small-order; ECDLP (BSGS, Pollard rho, 128-bit security); ECDSA (RFC 6979, low-s, correctness); EdDSA (clamping, deterministic nonce, verification, `S < L`) | PDF §3; `crypto/math_basics.py`, `crypto/math_operations.py`, `crypto/math_utils.py`, `crypto/m3_curves.py`, `benchmarks/m3_ecdlp.py`, `crypto/m4_ecdsa.py`, `crypto/eddsa.py` |
| **3. Mathematical demonstrations** | 7–9 | The eight required demonstrations (see §2 table), each with claim, assumptions, proof, and numerical check. Label each with its author. If space is tight, integrate them into §2/§4 at the relevant place instead of a separate chapter. | `tasksplitver2didit.docx` §5; tests/scripts for numerical checks |
| **4. Design and implementation** | 4–5 | Two-layer architecture and interfaces (Layer B only uses `keygen`, `sign`, `verify`, `sha256`, Merkle functions; no curve arithmetic above signatures); file map; transaction payload layout and `tx_id`; address derivation; wallet; 92-byte header; genesis/allocation; PoW target, mining, cumulative work, fork choice; state `balances`/`account_nonce` convention; validation pipeline order 1–9, error code table, atomic copy/rollback; mixed ECDSA/EdDSA network; compatibility shims | PDF §4c; `b1`–`b5`, `crypto/signature_schemes.py`, `README.md` API section |
| **5. Security analysis** | 4–5 | ECDSA reused nonce and related nonce key recovery (derive formulas, show results table); ECDSA small/biased nonce recovery from one signature; `(r, s)` malleability and low-s countermeasure; replay attack and account nonce protection (three scenarios, supply constancy); cross-chain replay and cross-scheme relabelling; same-nonce double spend and sequential overspend in one block (atomic rejection, supply conservation); EdDSA reused-nonce scalar recovery and why RFC 8032 derived nonces normally prevent it; EdDSA `S + L` malleability and small-order public-key forgery; EdDSA nonce-fault resistance; side-channel discussion (complete formulas avoid special cases; real libraries use constant-time ladders; **our Python code is variable-time and not side-channel safe**); limitations (no network, no persistent storage, constant difficulty) | PDF §4d; `attacks/ecdsa_attacks.py`, `attacks/ecdsa_small_nonce.py`, `attacks/eddsa_nonce_reuse.py`, `attacks/eddsa_attacks.py`, `attacks/replay_demo.py`, `attacks/cross_scheme_replay.py`, `attacks/double_spend.py`; `tests/test_b4.py`, `tests/test_b5.py`, `tests/test_ecdsa_small_nonce.py`, `tests/test_eddsa_attacks.py`, `tests/test_cross_scheme_replay.py`, `tests/test_double_spend.py`; `results/m4_ecdsa_attacks_results.json`, `results/ecdsa_small_nonce_results.json`, `results/eddsa_attacks_results.json`, `results/b5_replay_results.json`, `results/cross_scheme_replay_results.json`, `results/double_spend_results.json` |
| **6. Experimental evaluation** | 4–5 | Methodology (one machine, fixed message, warm-up, repetitions, raw data); sizes table; crypto timings own vs library + ratios; charts; validation benchmark table + charts; cost model fit; attack demo summary; mining/ECDLP experiments; critical discussion of what the numbers do and do not prove | PDF §4e; `results/benchmark_summary.md`, raw JSONs, SVG charts |
| **7. Tests and correctness evidence** | 1–2 | Test strategy, 209 tests, RFC 6979 and RFC 8032 vectors, library cross-checks both directions, one deliberately bad block per validation error code, ordering and atomicity tests, replay/nonce sequence tests, dedicated tests for small-nonce recovery, EdDSA pitfalls, cross-scheme replay and double spend, benchmark smoke tests; how to reproduce (`python -m unittest discover`) | `tests/` |
| **8. Conclusion and future work** | 1 | What was achieved, answers to objectives, main lessons (implementation vs maths, verification bottleneck, nonce handling), limitations, future work (networking/mempool, dynamic difficulty, constant-time crypto, lattice attack option) | — |
| **References** | 1 | RFC 6979, RFC 8032, secp256k1 standard, Ed25519 paper, `cryptography` docs, course project PDF, Python docs | — |
| **Appendix (optional)** | 1–2 | Exact reproduction commands, environment, link to raw result files / GitHub, team contribution statement | `README.md`, `docs/REPORT_GUIDE.md` |

### Formatting and content rules

- Write in one language consistently (French or English as your instructor
  requires); keep the professor's terminology (Layer M / Layer B, M1–M5, B1–B5).
- Every figure/table needs a number, caption and a sentence in the text
  commenting on it — do not paste tables without analysis.
- The required "critical analysis" (`analyse critique`) means: explain *why*
  the numbers look the way they do, compare implementation vs mathematics, and
  state limitations honestly (pure Python, single machine, fit intercepts,
  variable-time code, no network layer).
- Keep code excerpts short; put full code in the GitHub repository and reference
  file names. The PDF asks for commented source code in the repository, so the
  report should point to it rather than print whole files.
- Mathematical demonstrations must be in each member's own words and carry the
  author's name, with a numerical check produced by the code.

---

## 7. Checklist against the professor's deliverables

- [x] Source code from scratch for modular arithmetic, fields, curves, ECDSA,
      EdDSA, transactions, blocks, PoW, state, validation, attacks.
- [x] GitHub repository with commits and PRs.
- [x] Unit tests including RFC 6979 vectors (ECDSA) and RFC 8032 section 7.1
      vectors (EdDSA): 209 tests pass (with PR #9).
- [x] Library comparison (`cryptography 50.0.2`) both directions for ECDSA and
      EdDSA.
- [x] Security demos: ECDSA reused/related nonce, small-nonce single-signature
      recovery, malleability/low-s, EdDSA nonce reuse, EdDSA `S + L`
      malleability and small-order key forgery, transaction replay / account
      nonce, cross-chain and cross-scheme replay, same-nonce double spend and
      block overspend.
- [x] Experimental results: keygen/sign/verify timings, key/signature sizes,
      block validation time and throughput for N = 10/100/1000 × three mixes,
      raw data committed, merged tables and charts.
- [x] **Merge PR #7 (and PR #6)** into `main`.
- [ ] **Merge PR #8 (this guide update) and PR #9 (four additional attack
      demos, tests and results)** into `main` after review.
- [ ] **Write and proofread the report** using this guide (20–30 pages,
      including the eight mathematical demonstrations with author names).
- [ ] Write the short prose discussion of EdDSA side channels and limitations
      (code/demo exists; text still to be written).

---

## 8. How to reproduce results

Run from the repository root (`projet-mini-blockchain-`). Full tests take about
103 s; benchmarks are slow because all crypto is pure Python.

```powershell
# Full test suite (209 tests)
python -m unittest discover

# Quick targeted tests
python -m unittest tests.test_m4_ecdsa -v
python -m unittest tests.test_eddsa -v
python -m unittest tests.test_b4 -v
python -m unittest tests.test_b5 -v
python -m unittest tests.test_merge_benchmarks -v

# Experiments and benchmarks (write into results/)
python -m benchmarks.m3_ecdlp --small          # quick ECDLP check; full run ~1.5 min
python -m benchmarks.m3_ecdlp                  # full 40-bit toy curve -> results/m3_ecdlp_results.json
python -m benchmarks.b3_mining_experiment      # -> results/b3_mining_results.json
python -m benchmarks.m4_ecdsa_benchmark        # -> results/m4_ecdsa_results.json
python -m benchmarks.eddsa_benchmark           # -> results/m4_eddsa_results.json
python -m benchmarks.b4_benchmark              # slow (~25+ min full) -> results/b4_validation_benchmark_results.json
python -m benchmarks.merge_benchmarks          # -> results/benchmark_summary.* and results/charts/*.svg

# Attack / replay demos
python -m attacks.ecdsa_attacks --no-save     # nonce/malleability demo
python -m attacks.ecdsa_small_nonce           # small-nonce recovery -> results/ecdsa_small_nonce_results.json
python -m attacks.eddsa_nonce_reuse           # prints EdDSA nonce reuse demo
python -m attacks.eddsa_attacks               # EdDSA S + L and small-order key -> results/eddsa_attacks_results.json
python -m attacks.replay_demo --no-save       # three replay scenarios
python -m attacks.cross_scheme_replay         # chain/scheme replay -> results/cross_scheme_replay_results.json
python -m attacks.double_spend                # double spend/overspend -> results/double_spend_results.json
# Direct execution also works, e.g. python attacks/replay_demo.py --no-save
```

Existing committed results under `results/` do not need to be regenerated for
the report; cite them and keep raw samples as evidence. Record machine and
Python version from the `environment` fields in the JSON files.
