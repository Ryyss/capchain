"""External root checker tests (Person 2)."""

import pytest

from src.attacks import FakeClock
from src.auditor import Checkpoint, LogRewriteError, RootAuditor
from src.merkle_log import MerkleLog

KEY = b"toy-auditor-key"


@pytest.fixture
def setup():
    clock = FakeClock()
    log = MerkleLog(clock=clock)
    auditor = RootAuditor(KEY, clock=clock)
    return log, auditor


def grow(log, auditor, n):
    for i in range(n):
        log.append("planner", "read", f"field_{i}", i % 2 == 0)
        auditor.publish(log)


def test_checkpoint_holds_only_size_root_time_and_tag(setup):
    log, auditor = setup
    grow(log, auditor, 3)
    cp = auditor.latest
    assert cp.size == 3 and cp.root == log.root_hash()
    assert set(vars(cp)) == {"size", "root", "issued_at", "sig"}
    assert len(auditor.checkpoints) == 3


def test_clean_log_passes_audit(setup):
    log, auditor = setup
    grow(log, auditor, 6)
    log.append("planner", "read", "late", True)  # appended after last checkpoint
    assert auditor.audit(log).ok


def test_full_rewrite_fools_self_check_but_not_auditor(setup):
    log, auditor = setup
    grow(log, auditor, 4)
    log.records[1]["allowed"] = True
    from src.attacks import _redo_fixed_caches

    _redo_fixed_caches(log)
    assert log.verify_integrity()
    report = auditor.audit(log)
    assert not report.ok
    assert any("root mismatch" in p for p in report.problems)


def test_truncation_is_caught(setup):
    log, auditor = setup
    grow(log, auditor, 4)
    log.records.pop()
    report = auditor.audit(log)
    assert not report.ok and "truncated" in report.problems[-1]


def test_publish_refuses_rewritten_history(setup):
    log, auditor = setup
    grow(log, auditor, 4)
    log.records[0]["field_name"] = "something_else"
    log.append("planner", "read", "next", True)
    with pytest.raises(LogRewriteError):
        auditor.publish(log)


def test_publish_refuses_shrunk_log(setup):
    log, auditor = setup
    grow(log, auditor, 3)
    log.records.pop()
    with pytest.raises(LogRewriteError):
        auditor.publish(log)


def test_forged_checkpoint_fails_signature(setup):
    log, auditor = setup
    grow(log, auditor, 2)
    cp = auditor.latest
    fake = Checkpoint(cp.size, "00" * 32, cp.issued_at, cp.sig)
    assert auditor.verify_checkpoint(cp)
    assert not auditor.verify_checkpoint(fake)
    other = RootAuditor(b"someone-else", clock=lambda: cp.issued_at)
    assert not auditor.verify_checkpoint(Checkpoint(cp.size, cp.root, cp.issued_at,
                                                    other._mac(cp.size, cp.root, cp.issued_at)))


def test_reader_checks_one_record_against_checkpoint(setup):
    log, auditor = setup
    grow(log, auditor, 7)
    cp = auditor.latest
    for i, record in enumerate(log.records):
        assert auditor.check_inclusion(record, i, log.get_proof(i), cp)
    edited = dict(log.records[3], allowed=not log.records[3]["allowed"])
    assert not auditor.check_inclusion(edited, 3, log.get_proof(3), cp)


def test_auditor_ignores_log_lying_about_its_root(setup):
    log, auditor = setup
    grow(log, auditor, 3)
    good_root = auditor.latest.root
    log.records[0]["allowed"] = False
    log.root_hash = lambda: good_root  # the log claims nothing changed
    assert not auditor.audit(log).ok


def test_known_limit_edit_before_first_checkpoint_is_not_seen():
    # Documented limit: the checker can only vouch for what it has signed.
    log, auditor = MerkleLog(), RootAuditor(KEY)
    log.append("planner", "read", "user_pii", False)
    log.records[0]["allowed"] = True  # edited before anyone checkpointed
    from src.attacks import _redo_fixed_caches

    _redo_fixed_caches(log)
    auditor.publish(log)
    assert auditor.audit(log).ok


def test_empty_key_refused():
    with pytest.raises(ValueError):
        RootAuditor(b"")
