"""Capability token tests (Person 2): every check, edge cases, narrowing."""

import math

import pytest

from src.attacks import FakeClock
from src.merkle_log import MerkleLog
from src.naive import NaiveMerkleLog, NaiveTokenManager
from src.reducer import CapabilityReducer
from src.state import SharedState
from src.tokens import (
    BAD_SIGNATURE,
    EXPIRED,
    FIELD_NOT_ALLOWED,
    MALFORMED,
    OK,
    OP_NOT_ALLOWED,
    WRONG_AGENT,
    TokenManager,
)

KEY = b"toy-scale-test-secret"


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def tm(clock):
    return TokenManager(KEY, clock=clock)


def test_valid_token_passes(tm):
    token = tm.issue("planner", ["public_task"])
    result = tm.check(token, "planner", "public_task")
    assert result.ok and result.reason == OK
    assert tm.verify(token, "planner", "public_task") is True


def test_field_not_in_token(tm):
    token = tm.issue("planner", ["public_task"])
    assert tm.check(token, "planner", "user_pii").reason == FIELD_NOT_ALLOWED


# ---------------------------------------------------------------- expiry


def test_token_valid_just_before_expiry_and_not_at_expiry(tm, clock):
    token = tm.issue("planner", ["public_task"], ttl_sec=60)
    clock.advance(59.999)
    assert tm.verify(token, "planner", "public_task")
    clock.advance(0.001)
    assert tm.check(token, "planner", "public_task").reason == EXPIRED


def test_expired_token_replay_is_rejected(tm, clock):
    token = tm.issue("planner", ["user_pii"], ttl_sec=60)
    clock.advance(3600)
    assert tm.check(token, "planner", "user_pii").reason == EXPIRED


@pytest.mark.parametrize("ttl", [0, -5, math.inf, math.nan, True, "60"])
def test_issue_rejects_bad_ttl(tm, ttl):
    with pytest.raises(ValueError):
        tm.issue("planner", ["public_task"], ttl_sec=ttl)


# ----------------------------------------------------------- holder binding


def test_wrong_agent_is_rejected(tm):
    token = tm.issue("pii_handler", ["user_pii"])
    assert tm.check(token, "planner", "user_pii").reason == WRONG_AGENT


def test_renaming_holder_breaks_signature(tm):
    token = tm.issue("pii_handler", ["user_pii"])
    token["agent_id"] = "planner"
    assert tm.check(token, "planner", "user_pii").reason == BAD_SIGNATURE


# ------------------------------------------------------------- tampering


@pytest.mark.parametrize(
    "field,value",
    [
        ("allowed_fields", ["public_task", "user_pii"]),
        ("ops", ["admin", "read", "write"]),
        ("exp", 9e12),
        ("iat", 0),
        ("tid", "0" * 32),
        ("parent", "f" * 32),
    ],
)
def test_editing_any_signed_field_breaks_signature(tm, field, value):
    token = tm.issue("planner", ["public_task"])
    token[field] = value
    assert tm.check(token, "planner", "public_task").reason == BAD_SIGNATURE


def test_in_place_list_append_is_caught(tm):
    token = tm.issue("planner", ["public_task"])
    token["allowed_fields"].append("user_pii")
    assert not tm.verify(token, "planner", "user_pii")


def test_token_signed_with_other_key_is_rejected(tm, clock):
    forged = TokenManager(b"attacker-guessed-key", clock=clock).issue("planner", ["user_pii"])
    assert tm.check(forged, "planner", "user_pii").reason == BAD_SIGNATURE


def test_flipped_last_signature_char_is_rejected(tm):
    token = tm.issue("planner", ["public_task"])
    token["sig"] = token["sig"][:-1] + ("0" if token["sig"][-1] != "0" else "1")
    assert tm.check(token, "planner", "public_task").reason == BAD_SIGNATURE


def test_issue_copies_the_callers_list(tm):
    fields = ["public_task"]
    token = tm.issue("planner", fields)
    fields.append("user_pii")
    assert token["allowed_fields"] == ["public_task"]
    assert tm.verify(token, "planner", "public_task")


# --------------------------------------------------------- malformed input


def _drop(key):
    return lambda t: {k: v for k, v in t.items() if k != key}


@pytest.mark.parametrize(
    "mangle",
    [
        lambda t: None,
        lambda t: "a string",
        lambda t: [t],
        _drop("sig"),
        _drop("exp"),
        lambda t: {**t, "extra": 1},
        lambda t: {**t, "exp": True},
        lambda t: {**t, "exp": math.nan},
        lambda t: {**t, "exp": math.inf},
        lambda t: {**t, "exp": "9999999999"},
        lambda t: {**t, "sig": 123},
        lambda t: {**t, "allowed_fields": "user_pii"},
        lambda t: {**t, "allowed_fields": [1, 2]},
        lambda t: {**t, "v": 2},
        lambda t: {**t, "v": True},
        lambda t: {**t, "agent_id": None},
    ],
)
def test_malformed_tokens_are_rejected(tm, mangle):
    token = mangle(tm.issue("planner", ["public_task"]))
    result = tm.check(token, "planner", "public_task")
    assert not result.ok
    assert result.reason == MALFORMED


def test_empty_secret_is_refused():
    with pytest.raises(ValueError):
        TokenManager(b"")


def test_tag_is_domain_separated_from_plain_hmac(tm):
    import hashlib
    import hmac

    token = tm.issue("planner", ["public_task"])
    payload = {k: v for k, v in token.items() if k != "sig"}
    plain = hmac.new(KEY, tm._canonical_json(payload), hashlib.sha256).hexdigest()
    assert token["sig"] != plain


# ------------------------------------------------------------- operations


def test_read_only_token_cannot_write(tm):
    token = tm.issue("planner", ["public_task"], ops=["read"])
    assert tm.verify(token, "planner", "public_task", op="read")
    assert tm.check(token, "planner", "public_task", op="write").reason == OP_NOT_ALLOWED
    # Without an op (how the reducer calls it today) only the field is checked.
    assert tm.verify(token, "planner", "public_task")


# --------------------------------------------------------------- narrowing


def test_narrow_makes_smaller_child(tm):
    parent = tm.issue("planner", ["public_task", "user_pii"], ttl_sec=300)
    child = tm.narrow(parent, ["public_task"], ttl_sec=60, ops=["read"])
    assert child["parent"] == parent["tid"]
    assert tm.verify(child, "planner", "public_task", op="read")
    assert not tm.verify(child, "planner", "user_pii")
    assert not tm.verify(child, "planner", "public_task", op="write")


def test_narrow_can_delegate_to_another_agent(tm):
    parent = tm.issue("planner", ["public_task", "user_pii"])
    child = tm.narrow(parent, ["public_task"], agent_id="summarizer")
    assert tm.verify(child, "summarizer", "public_task")
    assert not tm.verify(child, "planner", "public_task")


def test_narrow_cannot_add_fields_or_ops(tm):
    parent = tm.issue("planner", ["public_task"], ops=["read"])
    with pytest.raises(PermissionError):
        tm.narrow(parent, ["public_task", "user_pii"])
    with pytest.raises(PermissionError):
        tm.narrow(parent, ["public_task"], ops=["read", "write"])


def test_narrow_child_never_outlives_parent(tm, clock):
    parent = tm.issue("planner", ["public_task"], ttl_sec=60)
    child = tm.narrow(parent, ["public_task"], ttl_sec=10_000)
    assert child["exp"] == parent["exp"]
    clock.advance(61)
    assert tm.check(child, "planner", "public_task").reason == EXPIRED


def test_narrow_refuses_forged_or_expired_parent(tm, clock):
    parent = tm.issue("planner", ["public_task"], ttl_sec=60)
    tampered = dict(parent, allowed_fields=["public_task", "user_pii"])
    with pytest.raises(PermissionError):
        tm.narrow(tampered, ["user_pii"])
    clock.advance(61)
    with pytest.raises(PermissionError):
        tm.narrow(parent, ["public_task"])


# ------------------------------------------------------ works with reducer


def test_reducer_runs_unchanged_with_fixed_parts():
    state = SharedState()
    tm, log = TokenManager(KEY), MerkleLog()
    reducer = CapabilityReducer(tm, log)
    token = tm.issue("planner", ["public_task"])
    assert reducer.read_field(state, "planner", "public_task", token) == state.fields["public_task"]
    assert reducer.read_field(state, "planner", "user_pii", token) == "[REDACTED: UNAUTHORIZED]"
    assert [r["allowed"] for r in log.records] == [True, False]
    assert log.verify_integrity()


def test_reducer_runs_with_naive_parts_and_leaks():
    state = SharedState()
    tm, log = NaiveTokenManager(), NaiveMerkleLog()
    reducer = CapabilityReducer(tm, log)
    token = tm.issue("planner", ["public_task"])
    token["allowed_fields"].append("user_pii")  # agent edits its own claims
    assert reducer.read_field(state, "planner", "user_pii", token) == state.fields["user_pii"]
