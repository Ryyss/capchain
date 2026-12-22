# Handover: Person 2 code (tokens, Merkle log, root checker)

For 盧永耀 (reducer, demo), 林聖傑 (tests, benchmark, slides) and your coding agents.
Written by Harris's side after PR #1. Long version with the threat model and slide
notes: [`docs/person2-crypto-merkle.md`](person2-crypto-merkle.md).

## What's on main

| File | Owner | One line |
| --- | --- | --- |
| `src/tokens.py` | Person 2 | HMAC-SHA256 capability tokens; every field signed |
| `src/merkle_log.py` | Person 2 | Append-only log on an RFC 6962 Merkle tree, proofs |
| `src/auditor.py` | Person 2 | `RootAuditor`: signed `(size, root)` checkpoints outside the log |
| `src/keyring.py` | Person 2 | Per-agent keys that sign log entries (HMAC stand-in for Ed25519) |
| `src/naive.py` | Person 2 | Weak "before" versions, for demos only |
| `src/attacks.py` | Person 2 | 15 scripted attacks, before vs fixed |
| `tests/test_tokens.py`, `test_merkle.py`, `test_auditor.py`, `test_attacks.py` | Person 2 | |
| `src/reducer.py`, `src/state.py`, `tests/test_scenarios.py` | not touched | |

## The two calls the reducer depends on (do not change these)

```python
TokenManager(secret_key: bytes, clock=time.time)
tm.verify(token, agent_id: str, requested_field: str, op: str | None = None) -> bool
tm.check(token, agent_id, requested_field, op=None) -> VerifyResult(ok: bool, reason: str)
#   reason: "ok" | "malformed" | "bad_signature" | "expired" | "wrong_agent"
#           | "field_not_allowed" | "op_not_allowed"

MerkleLog(clock=time.time, keyring=None)
log.append(actor: str, action: str, field_name: str, allowed: bool) -> int   # index
log.records   # list of dicts: seq, actor, action, field_name, allowed,
              # timestamp, prev_root (+ sig when a keyring is given)
```

Other public calls: `tm.issue(agent_id, allowed_fields, ttl_sec=300, ops=("read","write"))`,
`tm.narrow(parent, allowed_fields, ttl_sec=None, ops=None, agent_id=None)`,
`log.root_hash()`, `log.root_at(size)`, `log.get_proof(index, size=None)`,
`log.get_consistency_proof(old_size, new_size=None)`, `log.verify_integrity()`,
`log.verify_signatures()`, and standalone
`verify_proof(leaf, index, proof, root, size)` and
`verify_consistency(old_size, new_size, old_root, new_root, proof)` in `src/merkle_log.py`.
Auditor: `RootAuditor(signing_key)`, `.publish(log) -> Checkpoint`,
`.audit(log) -> AuditReport(ok, problems)`, `.check_inclusion(record, index, proof, checkpoint)`.

## Using it in demo.py (copy-paste)

```python
from src.auditor import RootAuditor
from src.keyring import AgentKeyring
from src.merkle_log import MerkleLog
from src.reducer import CapabilityReducer
from src.state import SharedState
from src.tokens import TokenManager

tm = TokenManager(b"demo-issuer-secret-key")
log = MerkleLog(keyring=AgentKeyring(b"demo-agent-master-key"))
auditor = RootAuditor(b"demo-auditor-secret-key")
reducer = CapabilityReducer(tm, log)
state = SharedState()

token = tm.issue("planner", ["public_task"])
reducer.read_field(state, "planner", "public_task", token)   # allowed
auditor.publish(log)                                          # checkpoint after each step
reducer.read_field(state, "planner", "user_pii", token)      # "[REDACTED: UNAUTHORIZED]"
auditor.publish(log)

del log.records[-1]; del log._leaf_hashes[-1]   # attacker cuts the refusal off
print(log.verify_integrity(), log.verify_signatures())   # True True  (paper checks pass)
print(auditor.audit(log))                                # ok=False, "truncated"
```

For a "before" demo: `CapabilityReducer(NaiveTokenManager(), NaiveMerkleLog())` from `src/naive.py`.

## Run

```shell
python -m pytest          # 190 tests
python -m src.attacks     # before-vs-fixed table; L7 = truncation, L8 = rollback
```

## Safe to change, and not

- **Safe:** add calls to `tm.check()` in the reducer to log *which* gate failed; pass
  `op="read"` / `op="write"` to `verify`; build the log with a keyring; call
  `auditor.publish` / `audit` in the demo; read `src.attacks.run_all()` for the benchmark CSV.
- **Ask Harris first:** any change to `verify` / `append` signatures, the record fields,
  the hashing in `src/merkle_log.py`, or `src/naive.py` (attack tests depend on it).
- **Don't:** use `src/naive.py` outside demos, or reuse the demo keys anywhere real.

## Known limits (good Q&A answers)

- The checker only catches changes made after a checkpoint, and it trusts its own store
  and key (an attacker there could delete checkpoints).
- Entry and checkpoint signatures are HMAC, so only the key holder can check them
  (the paper uses Ed25519).
- The reducer is told `agent_id` by the runtime; caller identity isn't proven.
- A token can be reused by its own holder until it expires (no replay counter).
- `verify_proof` needs `size` and `root` from the same signed checkpoint.
