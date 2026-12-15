# Person 2 report: capability tokens, Merkle log and root checker

Branch `feat/crypto-merkle` · owner: Harris (Person 2) · paper: Choong, Hsieh, Leu,
"CapChain: A Capability-Token Access Control Architecture with Verifiable Provenance
for Multi-Agent LLM Systems", *Applied Sciences* 16(15):7776, 2026.

## 1. Result in one paragraph

Fourteen scripted attacks (six on tokens, eight on the log) all **succeed before the
fix and are blocked after it**. The fixed version adds: tokens where every field is
under the HMAC tag (holder, fields, ops, expiry, parent), an RFC 6962 Merkle tree
(leaf/node prefixes, no odd-node duplication), standalone `verify_proof` and
`verify_consistency`, per-agent signatures on log entries like the paper, and an
external root checker (`RootAuditor`) that keeps signed `(size, root)` checkpoints
outside the log.

The headline result is **L7 and L8: a log cut short, or rolled back to an old copy
and then written to again, passes every check the paper describes** (each entry
signed by its agent, each entry bound to the previous root) **and is caught by the
root checker.** The paper says "CapChain provides detection of the resulting gap"
for a truncated log (Section 3.1) but gives no mechanism for it; we provide one and
test it.

157 tests pass (`python -m pytest`). The reducer and the scenario tests were not
changed and still pass.

Run the table yourself:

```shell
python -m src.attacks
```

## 2. Threat model (teacher's Q2)

**Who the attacker is.** Two scripted attackers, matching the paper's "single
compromised agent" level and its "audit evasion" goal:

| Attacker | What it can see | What it can do | What it can't do |
| --- | --- | --- | --- |
| **Compromised agent** (e.g. `planner`) | Its own tokens, and tokens of other agents if it steals them | Edit any token it holds, make up new ones, replay old ones, present another agent's token | Know the issuer's HMAC key; change the `agent_id` the reducer passes in (the runtime says who is calling) |
| **Log editor** (someone with write access to the log's storage) | Every record and every hash stored in the log | Edit, delete, reorder or duplicate records and redo every hash stored in the log | Know the auditor's key; write to the auditor's checkpoint store |

**Trusted:** the reducer, the issuer key, the auditor key and the auditor's
checkpoint store. **Untrusted:** every token an agent presents, and the log's
storage. **Out of scope** (same as the paper): model jailbreaks, side channels,
denial of service, majority collusion, confidentiality at rest. Tampering is
*detected*, not prevented.

**Why this is new evidence.** The paper's own limits say only the
attribute–purpose gate was measured; the token-validity and provenance gates were
"shown at the design level, not measured". The attack table below measures exactly
those two gates.

**The gap we fill.** In the paper each ProvChain entry is signed with the writing
agent's Ed25519 key over (op, h(data), token id, prev_root), so "an attacker who
tampers with stored state cannot produce a ProvChain entry that verifies" (Section
3.1). That handles *edits*. But Section 3.1 also says an attacker "can ... truncate
the provenance log" and that "CapChain provides detection of the resulting gap".
No signature covers how many entries there should be, or what the latest root is,
and the paper doesn't say where the latest root is kept. A log with its last
entries removed is still a chain of validly signed entries. Our root checker is a
concrete mechanism for that claim, and L7/L8 test it.

## 3. Attack results (naive vs fixed)

"Before" means: for T1–L6, the naive version in `src/naive.py` (unsigned token
claims; the project's first Merkle log with its own `verify_integrity`). For L7–L8,
the **paper-style checks alone**: a log whose entries are signed by each agent and
bound to `prev_root`, checked with `verify_signatures()` and `verify_integrity()`,
no root checker. "Fixed" = `src/tokens.py` + `src/merkle_log.py` + `src/auditor.py`.
Output of `python -m src.attacks`:

| ID | Attack | Before | Fixed | Caught by |
| --- | --- | --- | --- | --- |
| T1 | Edit `allowed_fields` to add `user_pii` | succeeded | blocked | bad signature |
| T2 | Make up a token with a guessed key | succeeded | blocked | bad signature |
| T3 | Replay a token after it expired | succeeded | blocked | expired |
| T4 | Use another agent's token as is | succeeded | blocked | wrong agent |
| T5 | Push `exp` forward on an expired token | succeeded | blocked | bad signature |
| T6 | Steal a token and rename its holder | succeeded | blocked | bad signature |
| L1 | Edit a past entry and redo every hash | succeeded | blocked | auditor: root mismatch |
| L2 | Delete the refused entry | succeeded | blocked | auditor: root mismatch |
| L3 | Swap the order of two entries | succeeded | blocked | auditor: root mismatch |
| L4 | Add a duplicate entry without changing the root | succeeded | blocked | root changes (no duplication) |
| L5 | Fake inclusion proof built from inner nodes | succeeded | blocked | 0x00 / 0x01 prefixes |
| L6 | Rewrite the log and swap the stored roots | succeeded | blocked | auditor: bad signature |
| **L7** | **Cut the last 2 entries off a signed log** | **succeeded** (paper checks pass) | **blocked** | **auditor: truncated** |
| **L8** | **Roll back a signed log to an old copy, then keep writing** | **succeeded** (paper checks pass) | **blocked** | **auditor: root mismatch** |
| L9 | Replay an old signed entry at the end of the log | succeeded (signatures + root checker without integrity check) | blocked | auditor: publish refused (integrity) |

**L7 and L8 (the headline).** The demo log is: planner reads `public_task`, planner
writes `public_task`, planner is **refused** `user_pii`, planner is **refused**
`internal_api_key`. Every entry is signed with the planner's key. In L7 the attacker
deletes the last two entries, so the refusals vanish; every remaining entry still has
a valid signature and a correct `prev_root`, so the paper-style checks pass. The
checker sees that its checkpoint for size 3 points past the end of the log. In L8 the
attacker kept a copy of the log from when it had two entries, puts it back after the
refusals were written, and then normal work appends two new, honestly signed entries,
so the log is even back to four entries. The paper-style checks pass again; the
checker's size-3 and size-4 roots don't match the rebuilt ones, and `publish()`
refuses to sign the new state.

**L1–L3 are baselines for the toy, not gaps in the paper.** They run on the toy's
first log, which has no entry signatures. In the paper, per-entry signatures already
catch these edits, and so does our signed log (`test_signatures_catch_an_edited_entry_without_the_checker`).
They are in the table to show the naive → fixed step for this project's code: in L1
the attacker redoes `seq`, every `prev_root` and every cached hash, so
`verify_integrity()` passes, because a self-check can't catch someone who can rewrite
everything it compares against.

## 4. What changed, file by file

### `src/tokens.py` (rewritten, same call shape)

- **Every field is signed.** The tag covers `v, tid, agent_id, allowed_fields, ops,
  iat, exp, parent`. Before, only `agent_id, allowed_fields, exp` were signed and
  extra keys were ignored; now a token must have exactly these keys.
- **Domain-separated HMAC:** the MAC input starts with `capchain-token-v1\0`, so a
  token tag can never be reused as any other HMAC made with the same key.
- **`check()` says which gate failed** (`malformed`, `bad_signature`, `expired`,
  `wrong_agent`, `field_not_allowed`, `op_not_allowed`). `verify()` still returns
  a bool with the same arguments the reducer uses.
- **`narrow()`** (the paper's Narrow): a child token can only drop fields and ops,
  can never outlive its parent, records `parent`, and may be delegated to another
  agent. Asking for more raises `PermissionError`.
- **`ops`** (`read`/`write`) from the paper's 7-tuple; checked only when `verify`
  is given `op=...`, so the current reducer is unaffected.
- **Edge cases fixed:** `issue()` used to keep the caller's list (changing the list
  later changed the token); now it copies. `True` used to pass as a number;
  NaN/infinite expiry (a token that never expires) is refused; empty key refused.
- **Injectable clock** so expiry is tested by moving time, not sleeping.

Mapping to the paper's token `(rid, attrs, ttl, ops, h_holder, τ_parent, μ)`:
`allowed_fields`≈rid, `exp`=ttl, `ops`=ops, `agent_id`≈h_holder, `parent`=τ_parent,
`sig`=μ. Not done: `attrs`/purposes (that gate is Person 1's reducer) and the
issuer's monotonic replay counter.

### `src/merkle_log.py` (rewritten, same call shape)

- **RFC 6962 hashing:** leaf = SHA-256(`0x00` ‖ record bytes), node =
  SHA-256(`0x01` ‖ left ‖ right). Checked against Certificate Transparency's
  reference roots for 1–8 leaves.
- **No odd-node duplication:** the tree splits at the largest power of two below n.
- **`verify_proof(leaf, index, proof, root, size)`** is a standalone function: it
  uses only its arguments, costs `len(proof)` = O(log n) hashes, and rejects bad
  index/size types or bad hex instead of crashing. `get_proof()` now returns a list
  of hex hashes (sides come from index and size), which no other file used.
- **Consistency proofs** (`get_consistency_proof`, `verify_consistency`): prove a
  newer root only *appended* to an older one.
- **Each record has `seq` and `prev_root`** (the paper's ProvChain entry binds
  `prev_root`). `root_hash()` always rehashes the stored records, never the cache.
- **Optional per-entry signatures:** `MerkleLog(keyring=AgentKeyring(...))` signs
  every entry with the acting agent's key; `verify_signatures()` checks them.
  Without a keyring the log works as before, so `MerkleLog()` in the reducer is fine.
- `verify_integrity()` now also checks `seq` and every `prev_root`, and its
  docstring says plainly that it is only a self-check.

### `src/keyring.py` (new): per-agent entry keys

The paper signs entries with Ed25519. To stay standard-library only, each agent's
key here is an HMAC key derived from a master secret held by the trusted runtime.
For our threat model (the log editor holds no agent keys) it gives the same result;
the difference is that HMAC can only be checked by the key holder, while Ed25519
lets anyone check with a public key.

### `src/auditor.py` (new): the root checker

See section 5.

### `src/naive.py` (new): baselines for the demo

`NaiveTokenManager` (unsigned claims), `NaiveMerkleLog` (the first `merkle_log.py`
verbatim) and `naive_verify_proof`. Same call shape, so
`CapabilityReducer(NaiveTokenManager(), NaiveMerkleLog())` runs for a live
"before" demo.

### `src/attacks.py` (new)

The fifteen scripted attacks and the table printer. No AI model; every run gives the
same result.

### Tests (new files only)

`tests/test_tokens.py` (expiry boundary, wrong agent, every signed field tampered,
16 malformed shapes, ops, narrowing, reducer with fixed and naive parts),
`tests/test_merkle.py` (RFC vectors, every proof for sizes 1–33, every consistency
proof for sizes up to 24, tampered proofs), `tests/test_auditor.py` (checkpoints, rewrites, truncation, rollback, signed
entries), `tests/test_attacks.py` (each attack: succeeds before, blocked after,
right reason).

## 5. How the root checker works, concretely

**Two separate stores.** The log and the checker are different objects and, in a
real deployment, different files on different machines owned by different people:

| | Log (`MerkleLog`) | Checker (`RootAuditor`) |
| --- | --- | --- |
| Holds | Every full record, plus a cache of leaf hashes | Only checkpoints: `(size, root, issued_at, tag)` |
| Size | Grows with every record | 32-byte root + a few numbers per checkpoint |
| Who can write | The reducer, and (in our threat model) the log editor | Only the checker |
| Holds a key? | No | Yes, the checkpoint key |

The checker never stores the log, only a **fingerprint** of it: the Merkle root,
plus how many records that root covers. The log never stores the checker's copy.

**What it is for.** Signed entries prove each entry is genuine. They can't prove
the log is *complete* or *current*: nothing signed says "there were 4 entries" or
"the latest root is R4". The checker's job is to remember exactly that, somewhere
the log editor can't reach.

**Saving a copy.** In the demo the checker runs `publish(log)` after every append:

1. It hashes the log's records itself (it doesn't trust the log's own `root_hash()`).
2. If it already has a checkpoint, it asks the log for a consistency proof from the
   old size to the new size and checks it: the new root must be the old tree plus
   appended records only. If not, it refuses to sign (`LogRewriteError`).
3. It signs `(size, root, time)` with HMAC and appends the checkpoint to its own list.

**Rebuilding the root and comparing.** `audit(log)` does this for every checkpoint
`(size=3, root=R3)`:

```
record 0 ──► h0 = SHA256(0x00 ‖ json(record 0))
record 1 ──► h1 = SHA256(0x00 ‖ json(record 1))
record 2 ──► h2 = SHA256(0x00 ‖ json(record 2))

n = 3 → split at 2:   left  = SHA256(0x01 ‖ h0 ‖ h1)
                      right = h2
                      root  = SHA256(0x01 ‖ left ‖ right)   → compare with R3
```

Three ways the audit fails:

- **Truncation (L7):** the checkpoint says 4 entries, the log has 2 →
  `checkpoint size=3: log has only 2 records (truncated)`.
- **Rollback and regrow (L8):** the log has 4 entries again, but entry 2 is a
  different (honest, signed) entry, so `h2` differs, the rebuilt root isn't `R3`
  → `root mismatch`.
- **Swapped stored roots (L6):** the tag on the checkpoint doesn't match.

Records appended after the last checkpoint are fine.

**Reading one record without the whole log.** `check_inclusion(record, index, proof,
checkpoint)` verifies one record against a signed checkpoint with an O(log n) path.

## 6. Architecture slide: text for the speaker

**Diagram (left to right):**

```
 Agent ──token──► Reducer ──► Gate 1: token valid?  (HMAC tag, expiry, holder, field, op)
                     │          Gate 2: attribute–purpose  (Person 1)
                     │
                     └─ every decision ─► ProvChain log (RFC 6962 Merkle tree,
                                               │  each entry signed by its agent)
                                               │  root after each append
                                               ▼
                                         Root checker (separate store)
                                         signs (size, root) checkpoints
                                         → catches truncation and rollback
```

**Speaker notes (about 1 minute):**
"A capability token is a small permission slip: which agent, which fields, which
operations, until when. The issuer signs all of it with HMAC-SHA256, so an agent
that edits one character, or copies another agent's token, is rejected, and the
reducer logs which check failed. Every decision, allowed or refused, becomes a signed leaf
in a Merkle tree built the way Certificate Transparency does it, with different
prefixes for leaves and inner nodes so a fake leaf can't be built from inner
hashes. Signatures stop anyone editing an entry. But the paper also says it detects
a truncated log, and nothing signed says how long the log should be. Cut off the
last entries, or put back an old copy, and every entry left still verifies. So we
keep signed size-and-root checkpoints in a separate checker. It rebuilds the root
from the records and compares, which catches a log cut short or rolled back, and
any reader can check one record with a log-n proof."

## 7. Limits (say these in the Q&A)

- **Only changes after a checkpoint are caught.** An edit made before the first
  checkpoint covers that record is invisible (`test_known_limit_...`).
- **The checker's store and key are trusted.** If the attacker can write there, it
  can't forge tags, but it could delete checkpoints (roll back). A real system signs
  with Ed25519 so anyone can verify, and posts roots to several independent places.
- **HMAC tags on checkpoints can only be checked by the key holder.** Fine for a toy;
  public verification needs a signature scheme.
- **Caller identity is assumed.** The reducer is told `agent_id` by the runtime. If an
  attacker can make the runtime call it as another agent, tokens don't help. The paper
  anchors the holder with an Ed25519 key; we don't.
- **Same-agent replay inside the TTL is allowed** (a capability is reusable until it
  expires). The paper adds an issuer counter; not implemented.
- **Entry signatures are HMAC, not Ed25519**, so only the key holder can check them,
  and they are optional (`keyring=`) so the reducer's `MerkleLog()` keeps working.
- **Size and root must come together** from one signed checkpoint: a correct path can
  verify against the right root with a wrong size claim when the shape matches. That is
  normal for RFC 6962 and why checkpoints sign both.
- Demo keys are constants in the code. Not for real use.

## 8. Notes for teammates (no changes made to your files)

**盧永耀 (reducer, demo):** nothing breaks; `verify(token, agent_id, field)` and
`append(actor, action, field_name, allowed)` are unchanged and `records` is still a
list of dicts (now with `seq` and `prev_root` too, and `sig` if you pass a keyring). Optional ideas for your branch:
call `token_manager.check(...)` and log `result.reason` so a refusal says which gate
failed (the paper logs the failed gate); pass `op="read"` / `op="write"`; in
`demo.py` build the log as `MerkleLog(keyring=AgentKeyring(...))`, call
`auditor.publish(log)` after each step and `auditor.audit(log)` at the end; use `CapabilityReducer(NaiveTokenManager(), NaiveMerkleLog())` for the "before".

**林聖傑 (tests, benchmark, slides):** `tests/test_scenarios.py` is untouched and
passes; your `harness_structure` benchmark runs unchanged on these files.
`python -m src.attacks` prints the before-vs-fixed table, and `src.attacks.run_all()`
returns it as data if you want it in `benchmark_results.csv`.

**Repo hygiene (suggestion only):** `src/__pycache__` and `tests/__pycache__` are
committed and there is no `.gitignore`, so running tests leaves changed `.pyc`
files. Whoever owns repo setup may want to remove them and add a `.gitignore`.
