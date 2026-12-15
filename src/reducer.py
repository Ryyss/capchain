"""Capability-enforced access to shared state with provenance logging."""

from typing import Any

from src.merkle_log import MerkleLog
from src.state import SharedState
from src.tokens import TokenManager

REDACTED = "[REDACTED: UNAUTHORIZED]"


class CapabilityReducer:
    def __init__(self, token_manager: TokenManager, merkle_log: MerkleLog):
        self.token_manager = token_manager
        self.merkle_log = merkle_log
        # Why the last request was refused, and every refusal so far.
        # Kept here (not in the Merkle record) so the log's record format
        # stays exactly as Person 2 defined it.
        self.last_reason = "ok"
        self.refusals: list[dict] = []

    def _reason(self, token: Any, agent_id: str, field_name: str, op: str) -> str:
        check = getattr(self.token_manager, "check", None)  # naive manager has none
        if check is None:
            return "refused"
        return check(token, agent_id, field_name, op).reason

    def _note(self, allowed, token, agent_id, field_name, op, reason=None) -> None:
        if allowed:
            self.last_reason = "ok"
        else:
            self.last_reason = reason or self._reason(token, agent_id, field_name, op)
        if not allowed:
            self.refusals.append({
                "seq": len(self.merkle_log.records) - 1,
                "agent": agent_id,
                "action": op,
                "field": field_name,
                "reason": self.last_reason,
            })

    def read_field(
        self, state: SharedState, agent_id: str, field_name: str, token: dict
    ) -> Any:
        allowed = self.token_manager.verify(token, agent_id, field_name, op="read")
        self.merkle_log.append(agent_id, "read", field_name, allowed)
        self._note(allowed, token, agent_id, field_name, "read")
        if not allowed:
            return REDACTED
        return state.fields[field_name]

    def write_field(
        self,
        state: SharedState,
        agent_id: str,
        field_name: str,
        value: Any,
        token: dict,
    ) -> bool:
        # Check provenance before the write: if the log was edited, reordered
        # or had an old entry replayed onto it, refuse to build on top of it.
        log_ok = self.merkle_log.verify_integrity()
        allowed = self.token_manager.verify(token, agent_id, field_name, op="write")
        allowed = allowed and log_ok
        self.merkle_log.append(agent_id, "write", field_name, allowed)
        self._note(allowed, token, agent_id, field_name, "write",
                   reason=None if log_ok else "log_integrity")
        if not allowed:
            return False
        state.fields[field_name] = value
        return True
