"""Attack demonstrations for the Mini Blockchain project.

Modules:
    ecdsa_attacks.py       ECDSA reused/related-nonce key recovery and malleability.
    ecdsa_small_nonce.py   ECDSA small/biased nonce brute force (single signature).
    eddsa_nonce_reuse.py   EdDSA reused-nonce scalar recovery.
    eddsa_attacks.py       EdDSA S + L malleability and small-order public key forgery.
    replay_demo.py         Replay attack: toy ledger vs real nonce-protected ledger.
    cross_scheme_replay.py Cross-chain replay and cross-scheme relabelling.
    double_spend.py        Same-nonce double spend and sequential overspend in a block.
"""
