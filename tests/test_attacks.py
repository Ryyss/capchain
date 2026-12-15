"""Every scripted attack must succeed on its "before" baseline (the naive
version, the paper-style checks alone for L7/L8, or the root checker
without its integrity check for L9) and fail on the fixed
version. This is the table in docs/person2-crypto-merkle.md."""

import pytest

from src.attacks import ATTACKS

EXPECTED_REASON = {
    "T1": "bad_signature",
    "T2": "bad_signature",
    "T3": "expired",
    "T4": "wrong_agent",
    "T5": "bad_signature",
    "T6": "bad_signature",
    "L1": "root mismatch",
    "L2": "root mismatch",
    "L3": "root mismatch",
    "L6": "bad signature",
    "L7": "truncated",
    "L8": "root mismatch",
    "L9": "publish refused",
}


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda a: a.__name__)
def test_attack_succeeds_on_naive_and_fails_on_fixed(attack):
    result = attack()
    assert result.naive_succeeded, f"{result.attack_id} should work on the naive version"
    assert not result.fixed_succeeded, f"{result.attack_id} should be blocked when fixed"
    if result.attack_id in EXPECTED_REASON:
        assert EXPECTED_REASON[result.attack_id] in result.fixed_caught_by


def test_attack_ids_are_unique():
    ids = [attack().attack_id for attack in ATTACKS]
    assert len(ids) == len(set(ids)) == 15
