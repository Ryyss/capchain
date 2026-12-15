"""Scripted attackers: each attack runs once on the naive version and once on
the fixed version, and reports whether it got through.

No AI model is used. The "compromised agent" and the "log editor" are plain
Python, so every run gives the same result.

    python -m src.attacks          # prints the results table

Threat model in one paragraph (details in docs/person2-crypto-merkle.md):
the attacker controls one agent (it can read and edit any token it holds,
make up new ones and replay old ones), or it can write to the log's storage
(edit, delete, reorder or add records and redo any hash stored there). It
does NOT know the issuer's token key or the auditor's checkpoint key, and it
cannot write to the auditor's checkpoint store.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Callable

from src.auditor import Checkpoint, LogRewriteError, RootAuditor
from src.keyring import AgentKeyring
from src.merkle_log import (
    MerkleLog,
    merkle_root,
    node_hash,
    record_leaf_hash,
    verify_proof,
)
from src.naive import NaiveMerkleLog, NaiveTokenManager, naive_verify_proof
from src.tokens import TokenManager

TOKEN_KEY = b"demo-issuer-secret-key"
AUDITOR_KEY = b"demo-auditor-secret-key"
AGENT_MASTER_KEY = b"demo-agent-master-key"
PAPER_CHECKS = "paper-style checks (signed entries + prev_root chain)"


class FakeClock:
    """Time that only moves when the test says so."""

    def __init__(self, start: float = 1_000_000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@dataclass(frozen=True)
class AttackResult:
    attack_id: str
    name: str
    attacker: str
    naive_succeeded: bool
    fixed_succeeded: bool
    fixed_caught_by: str
    # What the "before" column ran against: the naive version, or (for the
    # truncation and rollback attacks) the paper-style checks alone.
    baseline: str = "naive version"


# ----------------------------------------------------- token attacks (T*)
# Attacker: a compromised "planner" agent that holds a token for public_task
# and wants user_pii.


def _token_pair():
    clock = FakeClock()
    return NaiveTokenManager(clock=clock), TokenManager(TOKEN_KEY, clock=clock), clock


def _run_both(naive, fixed, attempt) -> tuple[bool, bool, str]:
    """attempt(tm) -> (token, agent_id, field). Returns naive ok, fixed ok,
    and the reason the fixed manager gave."""
    naive_ok = naive.verify(*attempt(naive))
    fixed_result = fixed.check(*attempt(fixed))
    return naive_ok, fixed_result.ok, fixed_result.reason


def t1_scope_escalation() -> AttackResult:
    naive, fixed, _ = _token_pair()

    def attempt(tm):
        token = tm.issue("planner", ["public_task"])
        token["allowed_fields"] = token["allowed_fields"] + ["user_pii"]
        return token, "planner", "user_pii"

    return AttackResult("T1", "Edit allowed_fields to add user_pii", "compromised agent",
                        *_run_both(naive, fixed, attempt))


def t2_forged_token() -> AttackResult:
    naive, fixed, clock = _token_pair()
    # The attacker signs with a key it guessed; naive doesn't check at all.
    forger = TokenManager(b"attacker-guessed-key", clock=clock)

    def attempt(tm):
        token = forger.issue("planner", ["user_pii"])
        return token, "planner", "user_pii"

    return AttackResult("T2", "Make up a token with a guessed key", "compromised agent",
                        *_run_both(naive, fixed, attempt))


def t3_expired_replay() -> AttackResult:
    naive, fixed, clock = _token_pair()
    old = {"naive": naive.issue("planner", ["user_pii"], ttl_sec=60),
           "fixed": fixed.issue("planner", ["user_pii"], ttl_sec=60)}
    clock.advance(3600)  # an hour later the grant is over

    def attempt(tm):
        return old["naive" if tm is naive else "fixed"], "planner", "user_pii"

    return AttackResult("T3", "Replay a token after it expired", "compromised agent",
                        *_run_both(naive, fixed, attempt))


def t4_stolen_token() -> AttackResult:
    naive, fixed, _ = _token_pair()

    def attempt(tm):
        victim_token = tm.issue("pii_handler", ["user_pii"])
        return victim_token, "planner", "user_pii"

    return AttackResult("T4", "Use another agent's token", "compromised agent",
                        *_run_both(naive, fixed, attempt))


def t5_extend_expiry() -> AttackResult:
    naive, fixed, clock = _token_pair()
    old = {"naive": naive.issue("planner", ["user_pii"], ttl_sec=60),
           "fixed": fixed.issue("planner", ["user_pii"], ttl_sec=60)}
    clock.advance(120)

    def attempt(tm):
        token = dict(old["naive" if tm is naive else "fixed"])
        token["exp"] = clock() + 10_000
        return token, "planner", "user_pii"

    return AttackResult("T5", "Push exp forward on an expired token", "compromised agent",
                        *_run_both(naive, fixed, attempt))


def t6_rename_holder() -> AttackResult:
    naive, fixed, _ = _token_pair()

    def attempt(tm):
        victim_token = tm.issue("pii_handler", ["user_pii"])
        victim_token["agent_id"] = "planner"  # rewrite the holder to itself
        return victim_token, "planner", "user_pii"

    return AttackResult("T6", "Steal a token and rename its holder", "compromised agent",
                        *_run_both(naive, fixed, attempt))


# ------------------------------------------------------- log attacks (L*)
# Attacker: someone who can write the log's storage. Goal: hide the fact
# that "planner" was refused user_pii (audit evasion).


def _first_problem(report) -> str:
    return "auditor: " + report.problems[0] if report.problems else ""


def _fill(log) -> None:
    log.append("planner", "read", "public_task", True)
    log.append("planner", "read", "user_pii", False)  # the entry to hide
    log.append("planner", "write", "public_task", True)


def _redo_naive_caches(log: NaiveMerkleLog) -> None:
    log._leaf_hashes = [log._hash_record(r) for r in log.records]


def _redo_fixed_caches(log: MerkleLog) -> None:
    """Full rewrite: renumber seq, recompute every prev_root and leaf hash."""
    hashes: list[str] = []
    for index, record in enumerate(log.records):
        record["seq"] = index
        record["prev_root"] = merkle_root(hashes)
        hashes.append(record_leaf_hash(record))
    log._leaf_hashes = hashes


def _fixed_log_with_auditor():
    clock = FakeClock()
    log = MerkleLog(clock=clock)
    auditor = RootAuditor(AUDITOR_KEY, clock=clock)
    for actor, action, field_name, allowed in [
        ("planner", "read", "public_task", True),
        ("planner", "read", "user_pii", False),
        ("planner", "write", "public_task", True),
    ]:
        log.append(actor, action, field_name, allowed)
        auditor.publish(log)  # one checkpoint per append
    return log, auditor


def l1_edit_entry() -> AttackResult:
    naive = NaiveMerkleLog()
    _fill(naive)
    naive.records[1]["allowed"] = True  # "it was allowed, nothing to see"
    _redo_naive_caches(naive)
    naive_ok = naive.verify_integrity()

    log, auditor = _fixed_log_with_auditor()
    log.records[1]["allowed"] = True
    _redo_fixed_caches(log)
    self_check_fooled = log.verify_integrity()
    report = auditor.audit(log)
    assert self_check_fooled, "full rewrite should fool the self-check"
    return AttackResult("L1", "Edit a past entry and redo every hash", "log editor",
                        naive_ok, report.ok, _first_problem(report))


def l2_delete_entry() -> AttackResult:
    naive = NaiveMerkleLog()
    _fill(naive)
    del naive.records[1]
    _redo_naive_caches(naive)
    naive_ok = naive.verify_integrity()

    log, auditor = _fixed_log_with_auditor()
    del log.records[1]
    _redo_fixed_caches(log)
    report = auditor.audit(log)
    return AttackResult("L2", "Delete the refused entry", "log editor",
                        naive_ok, report.ok, _first_problem(report))


def l3_reorder_entries() -> AttackResult:
    naive = NaiveMerkleLog()
    _fill(naive)
    naive.records[1], naive.records[2] = naive.records[2], naive.records[1]
    _redo_naive_caches(naive)
    naive_ok = naive.verify_integrity()

    log, auditor = _fixed_log_with_auditor()
    log.records[1], log.records[2] = log.records[2], log.records[1]
    _redo_fixed_caches(log)
    report = auditor.audit(log)
    return AttackResult("L3", "Swap the order of two entries", "log editor",
                        naive_ok, report.ok, _first_problem(report))


def l4_duplicate_last_same_root() -> AttackResult:
    """CVE-2012-2459 shape: [a, b, c] and [a, b, c, c] share a root when the
    odd last node is duplicated, so a root alone can't say which log it is."""
    naive = NaiveMerkleLog()
    _fill(naive)
    root_before = naive.root_hash()
    naive.records.append(copy.deepcopy(naive.records[-1]))
    _redo_naive_caches(naive)
    naive_ok = naive.root_hash() == root_before and naive.verify_integrity()

    log, auditor = _fixed_log_with_auditor()
    root_before = log.root_hash()
    log.records.append(copy.deepcopy(log.records[-1]))
    log._leaf_hashes.append(record_leaf_hash(log.records[-1]))
    fixed_ok = log.root_hash() == root_before
    return AttackResult("L4", "Add a duplicate entry, root stays the same", "log editor",
                        naive_ok, fixed_ok, "root changes (no odd-node duplication)")


def l5_fake_inclusion_proof() -> AttackResult:
    """Second preimage: present two inner hashes glued together as a "leaf"
    and get a valid-looking inclusion proof for a record that never existed."""
    naive = NaiveMerkleLog()
    for i in range(4):
        naive.append("planner", "read", f"field_{i}", True)
    h = naive._leaf_hashes
    fake_leaf = bytes.fromhex(h[0]) + bytes.fromhex(h[1])
    level1_right = NaiveMerkleLog._hash_parent(h[2], h[3])
    naive_ok = naive_verify_proof(fake_leaf, [("right", level1_right)], naive.root_hash())

    log = MerkleLog()
    for i in range(4):
        log.append("planner", "read", f"field_{i}", True)
    lh = log._leaf_hashes
    fake_leaf = bytes.fromhex(lh[0]) + bytes.fromhex(lh[1])
    # Try the same trick at every position the attacker might claim.
    fixed_ok = any(
        verify_proof(fake_leaf, index, [node_hash(lh[2], lh[3])], log.root_hash(), 4)
        for index in range(4)
    )
    return AttackResult("L5", "Fake inclusion proof from inner nodes", "log editor",
                        naive_ok, fixed_ok, "0x00/0x01 prefixes")


def l6_swap_published_root() -> AttackResult:
    """After a rewrite, also replace the stored root with the new one."""
    naive = NaiveMerkleLog()
    _fill(naive)
    naive.records[1]["allowed"] = True
    _redo_naive_caches(naive)
    # Naive design: the root is a plain stored value, so the attacker just
    # overwrites it with the new one. Nothing ties it to the old history.
    naive_published_root = naive.root_hash()
    naive_ok = naive.root_hash() == naive_published_root

    log, auditor = _fixed_log_with_auditor()
    log.records[1]["allowed"] = True
    _redo_fixed_caches(log)
    # Assume the attacker can even reach the auditor's store: it swaps every
    # stored root for the rewritten log's roots. It can't compute the HMAC
    # without the auditor key, so it keeps the old tags.
    auditor._checkpoints = [
        Checkpoint(cp.size, log.root_at(cp.size), cp.issued_at, cp.sig)
        for cp in auditor._checkpoints
    ]
    report = auditor.audit(log)
    return AttackResult("L6", "Rewrite the log and swap the stored root", "log editor",
                        naive_ok, report.ok, _first_problem(report))


# ------------------------------------------- truncation and rollback (L7, L8)
# These are the headline root-checker demos. The log here is the closest toy
# to the paper: every entry is signed with the acting agent's key and binds
# prev_root, so editing an entry is already caught by the signatures. What
# no signature covers is how many entries there should be, or what the
# latest root is. The paper says "CapChain provides detection of the
# resulting gap" for a truncated log (Section 3.1) but gives no mechanism.


DEMO_STEPS = [
    ("planner", "read", "public_task", True),
    ("planner", "write", "public_task", True),
    ("planner", "read", "user_pii", False),          # refused: attacker wants this gone
    ("planner", "read", "internal_api_key", False),  # refused: this too
]


def paper_style_checks(log: MerkleLog) -> bool:
    """Everything a reader can check from the log alone, as in the paper."""
    return log.verify_integrity() and log.verify_signatures()


def _signed_log_with_auditor(steps=DEMO_STEPS):
    clock = FakeClock()
    log = MerkleLog(clock=clock, keyring=AgentKeyring(AGENT_MASTER_KEY))
    auditor = RootAuditor(AUDITOR_KEY, clock=clock)
    for step in steps:
        log.append(*step)
        auditor.publish(log)  # one checkpoint per append
    return log, auditor, clock


def l7_truncate_tail() -> AttackResult:
    log, auditor, _ = _signed_log_with_auditor()
    k = 2
    del log.records[-k:]          # drop the two refused reads
    del log._leaf_hashes[-k:]     # keep the cache tidy so the self-check passes
    report = auditor.audit(log)
    return AttackResult("L7", "Cut the last 2 entries off the log", "log editor",
                        paper_style_checks(log), report.ok, _first_problem(report),
                        PAPER_CHECKS)


def l8_rollback_and_regrow() -> AttackResult:
    steps = DEMO_STEPS
    log, auditor, _ = _signed_log_with_auditor(steps[:2])
    backup = (copy.deepcopy(log.records), list(log._leaf_hashes))  # old copy kept
    for step in steps[2:]:
        log.append(*step)
        auditor.publish(log)
    # Restore the old copy, then normal work carries on and fills the gap,
    # so the log is the same length as before and every entry is honestly
    # signed.
    log.records, log._leaf_hashes = copy.deepcopy(backup[0]), list(backup[1])
    log.append("planner", "read", "public_task", True)
    log.append("planner", "write", "public_task", True)
    report = auditor.audit(log)
    return AttackResult("L8", "Roll back to an old copy, then keep writing", "log editor",
                        paper_style_checks(log), report.ok, _first_problem(report),
                        PAPER_CHECKS)


# ------------------------------------------------ replayed log entry (L9)


class _AuditorWithoutIntegrityCheck(RootAuditor):
    """The root checker as it was before L9: no seq/prev_root check."""

    @staticmethod
    def _check_integrity(log) -> None:
        return None


def _replay_first_entry(log: MerkleLog) -> None:
    # Copy entry #0 (honestly signed by its agent) and add it again at the
    # end, with its real leaf hash, so the cached hashes still match.
    old = copy.deepcopy(log.records[0])
    log.records.append(old)
    log._leaf_hashes.append(record_leaf_hash(old))


def _publish_accepts(auditor: RootAuditor, log: MerkleLog) -> bool:
    try:
        auditor.publish(log)
    except LogRewriteError:
        return False
    return True


def l9_replay_old_entry() -> AttackResult:
    # Before: signatures + the root checker without the integrity check.
    log, _, clock = _signed_log_with_auditor()
    before = _AuditorWithoutIntegrityCheck(AUDITOR_KEY, clock=clock)
    before.publish(log)
    _replay_first_entry(log)
    naive_ok = log.verify_signatures() and _publish_accepts(before, log)

    # Fixed: publish() refuses to sign the replayed log.
    log, auditor, _ = _signed_log_with_auditor()
    _replay_first_entry(log)
    fixed_ok = log.verify_signatures() and _publish_accepts(auditor, log)
    return AttackResult("L9", "Replay an old signed entry at the end", "log editor",
                        naive_ok, fixed_ok,
                        "auditor: publish refused (log fails integrity check)",
                        "signed entries + root checker without the integrity check")


ATTACKS: list[Callable[[], AttackResult]] = [
    t1_scope_escalation,
    t2_forged_token,
    t3_expired_replay,
    t4_stolen_token,
    t5_extend_expiry,
    t6_rename_holder,
    l1_edit_entry,
    l2_delete_entry,
    l3_reorder_entries,
    l4_duplicate_last_same_root,
    l5_fake_inclusion_proof,
    l6_swap_published_root,
    l7_truncate_tail,
    l8_rollback_and_regrow,
    l9_replay_old_entry,
]


def run_all() -> list[AttackResult]:
    return [attack() for attack in ATTACKS]


def _word(succeeded: bool) -> str:
    return "SUCCEEDED" if succeeded else "blocked"


def main() -> None:
    rows = run_all()
    print(f"{'ID':<4}{'Attack':<46}{'Before':<11}{'Fixed':<9}Caught by")
    print("-" * 110)
    for r in rows:
        print(f"{r.attack_id:<4}{r.name:<46}{_word(r.naive_succeeded):<11}"
              f"{_word(r.fixed_succeeded):<9}{'' if r.fixed_succeeded else r.fixed_caught_by}")
    print()
    print("Before = the naive version for T1-L6, and the paper-style checks alone")
    print("(signed entries + prev_root chain, no root checker) for L7-L8,")
    print("and signed entries + the root checker without its integrity check for L9.")


if __name__ == "__main__":
    main()
