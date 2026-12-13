# CapChain Toy-Scale Reproduction

A Tier B, toy-scale reproduction of CapChain's cryptographic access control
and verifiable provenance mechanisms for shared state used by multiple agents.
It includes an unprotected baseline, HMAC-signed capability tokens, and an
append-only Merkle-style access log.

This project is for educational and team-development use only. Its demo data
and shared secret are not suitable for production use.

## Setup

Use Python 3.11 or newer, then install the test dependency:

```shell
pip install -r requirements.txt
```

## Run tests

```shell
python -m pytest
```

## Tokens, Merkle log and root checker (Person 2)

Teammates and coding agents: start with the one-page handover in
[`docs/HANDOVER-person2.md`](docs/HANDOVER-person2.md) (call signatures, demo snippet, what's safe to change).

| File | What it does |
| --- | --- |
| `src/tokens.py` | HMAC-SHA256 capability tokens. Every field is signed (holder, fields, ops, expiry, parent). `verify()` keeps the reducer's call shape; `check()` also says which check failed; `narrow()` makes a smaller child token. |
| `src/merkle_log.py` | Append-only access log on an RFC 6962 Merkle tree (`0x00` leaf / `0x01` node prefixes, no odd-node duplication). Standalone `verify_proof(leaf, index, proof, root, size)` and `verify_consistency(...)`. |
| `src/auditor.py` | `RootAuditor`: keeps signed `(size, root)` checkpoints outside the log, refuses to sign a rewritten history, and `audit(log)` rebuilds roots from the records. Its main job: catch a log cut short or rolled back to an old copy, which per-entry signatures can't see. |
| `src/keyring.py` | Per-agent keys that sign each log entry (stdlib HMAC stand-in for the paper's Ed25519), used with `MerkleLog(keyring=...)`. |
| `src/naive.py` | The weak versions kept on purpose (unsigned tokens, the first Merkle log) so attacks can be shown working before the fix. |
| `src/attacks.py` | Fourteen scripted attacks, each run before and after the fix. |

Print the before-vs-fixed attack table:

```shell
python -m src.attacks
```

The full write-up (threat model, every change, attack results, architecture slide
notes, limits) is in [`docs/person2-crypto-merkle.md`](docs/person2-crypto-merkle.md).
