"""Capability-enforced access to shared state with provenance logging."""

from typing import Any

from src.merkle_log import MerkleLog
from src.state import SharedState
from src.tokens import TokenManager


class CapabilityReducer:
    def __init__(self, token_manager: TokenManager, merkle_log: MerkleLog):
        self.token_manager = token_manager
        self.merkle_log = merkle_log

    def read_field(
        self, state: SharedState, agent_id: str, field_name: str, token: dict
    ) -> Any:
        allowed = self.token_manager.verify(token, agent_id, field_name)
        self.merkle_log.append(agent_id, "read", field_name, allowed)
        if not allowed:
            return "[REDACTED: UNAUTHORIZED]"
        return state.fields[field_name]

    def write_field(
        self,
        state: SharedState,
        agent_id: str,
        field_name: str,
        value: Any,
        token: dict,
    ) -> bool:
        allowed = self.token_manager.verify(token, agent_id, field_name)
        self.merkle_log.append(agent_id, "write", field_name, allowed)
        if not allowed:
            return False
        state.fields[field_name] = value
        return True
