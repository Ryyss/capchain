# CapChain Toy-Scale Reproduction

A Tier B, toy-scale reproduction of CapChain's cryptographic access control
and verifiable provenance mechanisms for shared state used by multiple agents.
It includes an unprotected baseline, HMAC-signed capability tokens, and an
append-only Merkle-style access log.

This project is for educational and team-development use only. Its demo data
and shared secret are not suitable for production use.

## Setup

Use Python 3.11 or newer. Open a terminal in this folder (the one with this README),
then install the dependencies (pytest for the tests,
matplotlib for the proof-size plot; the core code uses only the standard library):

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
| `src/attacks.py` | Fifteen scripted attacks, each run before and after the fix. |

Print the before-vs-fixed attack table:

```shell
python -m src.attacks
```

The full write-up (threat model, every change, attack results, architecture slide
notes, limits) is in [`docs/person2-crypto-merkle.md`](docs/person2-crypto-merkle.md).

## Prompt injection and demo (Person 1)

| File | What it does |
| --- | --- |
| `demo.py` | Story demo: Intake + Travel + a Malicious Scraper that reads a hotel page with a hidden prompt injection. Runs once on `BaselineStore`, once through CapChain (keyring log, auditor checkpoint after every step, refusal reasons). |
| `src/injection.py` | Ten prompt-injection payloads (P0 control + P1-P9) run against baseline and CapChain. `fake_llm` simulates a model that obeys injected text, so results are repeatable. |
| `src/reducer.py` | Now passes `op="read"/"write"` to `verify` (read-only tokens can't write) and keeps `last_reason` / `refusals` from `tm.check()`. `verify` and `append` calls and log records are unchanged. |
| `tests/test_prompt_injection.py` | Every attack works on baseline and is blocked + recorded on CapChain; two known limits are tested explicitly. |

```shell
python demo.py
python -m src.injection   # before/after table for the slides
```

Known limits shown on purpose: P6 (an agent that is allowed to write can still store a
poisoned note; CapChain checks *who* writes, not *what*) and P7 (a holder can replay its
own valid request until the token expires; no replay counter).

## Benchmark (Person 3)

Compares the system with and without CapChain:

```shell
python -m bench.run_bench    # both attack suites -> attacks.csv
python -m bench.proof_size   # Merkle proof size -> proof_size.csv, proof_size.png (about 40 s)
python -m bench.overhead     # time per read, write, checkpoint and integrity check -> overhead.csv (about 3 min)
```

Run these from the repo root. Results go to `bench/results/`.

| Benchmark | Result |
| --- | --- |
| Attacks | All 24 succeed on the baseline; CapChain blocks 23. The exception is P7 (known limit). The harmless control P0 is not counted. |
| Proof size | The longest proof is ceil(log2 N) hashes at all 52 log sizes tested: 10 hashes (320 bytes) for 1,024 records. |
| Overhead | A CapChain read adds about 20-40 us with an empty log and 1-2 ms with 1,000 records. A write or a checkpoint takes about 25-50 us with an empty log, 7-12 ms with 100 records and 0.7-1.3 s with 1,000, almost all of it the log integrity check. |

Notes:

- "Baseline" is the naive version for T1-L6, the paper's own checks without the root
  checker for L7-L8, signed entries + the root checker without its integrity check
  for L9, and unprotected shared state for P0-P9.
- The `known_limit` column in `attacks.csv` explains P6 and P7.
- Times are medians from one laptop and vary by up to about 2x between runs. They grow with
  the log because this toy version rehashes it on every append and checkpoint; a Merkle
  log can avoid that by saving subtree hashes.
- The integrity check that runs before every write and checkpoint is O(N^2) in this toy
  version (about 4x slower each time the log doubles); a real log would verify only new
  entries incrementally.
