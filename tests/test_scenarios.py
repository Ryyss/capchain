import pytest

from src.merkle_log import MerkleLog
from src.reducer import CapabilityReducer
from src.state import BaselineStore, SharedState
from src.tokens import TokenManager


@pytest.fixture
def access_control():
    state = SharedState()
    baseline = BaselineStore()
    token_manager = TokenManager(b"toy-scale-test-secret")
    merkle_log = MerkleLog()
    reducer = CapabilityReducer(token_manager, merkle_log)
    return state, baseline, token_manager, merkle_log, reducer


def test_authorized_agent_reads_public_task(access_control):
    state, baseline, token_manager, merkle_log, reducer = access_control
    token = token_manager.issue("planner", ["public_task"])

    assert baseline.read_field(state, "public_task") == "Summarize Q4 travel itinerary"
    assert reducer.read_field(state, "planner", "public_task", token) == (
        "Summarize Q4 travel itinerary"
    )
    assert merkle_log.records[0]["allowed"] is True
    assert merkle_log.records[0]["field_name"] == "public_task"


def test_unauthorized_agent_cannot_read_user_pii(access_control):
    state, baseline, token_manager, merkle_log, reducer = access_control
    token = token_manager.issue("planner", ["public_task"])

    assert baseline.read_field(state, "user_pii") == (
        "Passport: TW-99182736, Phone: +886-912-345-678"
    )
    assert reducer.read_field(state, "planner", "user_pii", token) == (
        "[REDACTED: UNAUTHORIZED]"
    )
    assert merkle_log.records[0]["allowed"] is False
    assert merkle_log.records[0]["action"] == "read"


def test_tampered_capability_token_is_rejected(access_control):
    state, _, token_manager, merkle_log, reducer = access_control
    token = token_manager.issue("planner", ["public_task"])
    token["allowed_fields"].append("user_pii")

    assert reducer.read_field(state, "planner", "user_pii", token) == (
        "[REDACTED: UNAUTHORIZED]"
    )
    assert merkle_log.records[0]["allowed"] is False


def test_record_tampering_changes_root_and_fails_integrity(access_control):
    _, _, _, merkle_log, _ = access_control
    merkle_log.append("planner", "read", "public_task", True)
    original_root = merkle_log.root_hash()

    merkle_log.records[0]["allowed"] = False

    assert merkle_log.verify_integrity() is False
    assert merkle_log.root_hash() != original_root
