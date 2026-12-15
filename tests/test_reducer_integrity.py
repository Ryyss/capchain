"""Reducer checks provenance before a write (proposal: token AND log are checked)."""

import copy

import pytest

from src.keyring import AgentKeyring
from src.merkle_log import MerkleLog
from src.reducer import CapabilityReducer
from src.state import SharedState
from src.tokens import TokenManager


@pytest.fixture
def setup():
    tm = TokenManager(b"issuer-secret-key")
    log = MerkleLog(keyring=AgentKeyring(b"agent-master-key"))
    reducer = CapabilityReducer(tm, log)
    state = SharedState()
    token = tm.issue("travel", ["public_task"])
    reducer.read_field(state, "travel", "public_task", token)
    reducer.write_field(state, "travel", "public_task", "Book hotel in Taipei", token)
    return reducer, log, state, token


def test_write_allowed_when_log_is_intact(setup):
    reducer, log, state, token = setup
    assert reducer.write_field(state, "travel", "public_task", "Book hotel in Tokyo", token)
    assert reducer.last_reason == "ok"
    assert state.fields["public_task"] == "Book hotel in Tokyo"


def test_replayed_old_log_entry_blocks_write(setup):
    """Person 3's case: copy signed entry #0 and append it with its leaf hash."""
    reducer, log, state, token = setup
    old = copy.deepcopy(log.records[0])
    log.records.append(old)
    log._leaf_hashes.append(log._leaf_hashes[0])
    assert log.verify_signatures() is True          # the signature is genuine
    assert log.verify_integrity() is False          # but seq / prev_root don't fit

    before = state.fields["public_task"]
    assert reducer.write_field(state, "travel", "public_task", "hacked", token) is False
    assert state.fields["public_task"] == before
    assert reducer.last_reason == "log_integrity"
    assert reducer.refusals[-1]["reason"] == "log_integrity"
    assert log.records[-1]["allowed"] is False      # the refusal itself is logged


def test_edited_log_entry_blocks_write(setup):
    reducer, log, state, token = setup
    log.records[0]["allowed"] = False               # edit without redoing hashes
    assert reducer.write_field(state, "travel", "public_task", "hacked", token) is False
    assert reducer.last_reason == "log_integrity"


def test_bad_token_on_intact_log_keeps_token_reason(setup):
    reducer, log, state, token = setup
    forged = copy.deepcopy(token)
    forged["allowed_fields"].append("user_pii")
    assert reducer.write_field(state, "travel", "user_pii", "x", forged) is False
    assert reducer.last_reason == "bad_signature"
