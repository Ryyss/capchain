"""Naive baselines kept on purpose, so attacks can be shown succeeding here
and failing on the fixed versions (Tier C: attack the unprotected design).

Do not use these for anything except demos and tests.

- ``NaiveTokenManager``: tokens are plain claims with no signature, no
  expiry check and no holder binding. Whatever the agent says it may read,
  it may read.
- ``NaiveMerkleLog``: the project's first Merkle log, unchanged: no leaf or
  node prefixes, the odd last node is duplicated, and ``verify_integrity``
  only compares the log against its own cached hashes.
- ``naive_verify_proof``: the proof check that matches that first log.

Both classes have the same ``verify`` / ``append`` call shape as the real
ones, so ``CapabilityReducer(NaiveTokenManager(), NaiveMerkleLog())`` runs.
"""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any


class NaiveTokenManager:
    """Unsigned capability claims: the reducer trusts what the token says."""

    def __init__(self, secret_key: bytes = b"unused", clock=time.time):
        self._clock = clock

    def issue(self, agent_id: str, allowed_fields: list[str], ttl_sec: float = 300) -> dict:
        return {
            "agent_id": agent_id,
            "allowed_fields": list(allowed_fields),
            "exp": self._clock() + ttl_sec,
        }

    def verify(self, token: Any, agent_id: str, requested_field: str, op: str | None = None) -> bool:
        # No signature, no expiry, no holder check: only "does it claim the field?"
        if not isinstance(token, dict):
            return False
        fields = token.get("allowed_fields")
        return isinstance(fields, list) and requested_field in fields


class NaiveMerkleLog:
    """The original src/merkle_log.py, kept verbatim as a baseline."""

    def __init__(self):
        self.records: list[dict] = []
        self._leaf_hashes: list[str] = []

    @staticmethod
    def _hash_record(record: dict) -> str:
        canonical_record = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(canonical_record).hexdigest()

    @staticmethod
    def _hash_parent(left: str, right: str) -> str:
        return hashlib.sha256(bytes.fromhex(left) + bytes.fromhex(right)).hexdigest()

    @classmethod
    def _root_from_hashes(cls, hashes: list[str]) -> str:
        if not hashes:
            return hashlib.sha256(b"").hexdigest()
        level = hashes
        while len(level) > 1:
            next_level = []
            for index in range(0, len(level), 2):
                left = level[index]
                right = level[index + 1] if index + 1 < len(level) else left
                next_level.append(cls._hash_parent(left, right))
            level = next_level
        return level[0]

    def append(self, actor: str, action: str, field_name: str, allowed: bool) -> int:
        record = {
            "actor": actor,
            "action": action,
            "field_name": field_name,
            "allowed": allowed,
            "timestamp": time.time(),
        }
        self.records.append(record)
        self._leaf_hashes.append(self._hash_record(record))
        return len(self.records) - 1

    def root_hash(self) -> str:
        current_hashes = [self._hash_record(record) for record in self.records]
        return self._root_from_hashes(current_hashes)

    def get_proof(self, index: int) -> list[tuple[str, str]]:
        if index < 0 or index >= len(self.records):
            raise IndexError("record index out of range")
        proof = []
        position = index
        level = self._leaf_hashes
        while len(level) > 1:
            sibling_index = position - 1 if position % 2 else position + 1
            if sibling_index >= len(level):
                sibling_index = position
            side = "left" if sibling_index < position else "right"
            proof.append((side, level[sibling_index]))
            next_level = []
            for offset in range(0, len(level), 2):
                left = level[offset]
                right = level[offset + 1] if offset + 1 < len(level) else left
                next_level.append(self._hash_parent(left, right))
            level = next_level
            position //= 2
        return proof

    def verify_integrity(self) -> bool:
        if len(self.records) != len(self._leaf_hashes):
            return False
        current_hashes = [self._hash_record(record) for record in self.records]
        return current_hashes == self._leaf_hashes and self._root_from_hashes(
            current_hashes
        ) == self._root_from_hashes(self._leaf_hashes)


def naive_verify_proof(leaf_data: bytes, proof: list[tuple[str, str]], root: str) -> bool:
    """Proof check for NaiveMerkleLog: hash the leaf bytes, climb the path.

    It takes no tree size and the hashes carry no leaf/node prefix, so it
    cannot tell a real leaf from two inner hashes glued together.
    """
    current = hashlib.sha256(leaf_data).hexdigest()
    for side, sibling in proof:
        if side == "left":
            current = NaiveMerkleLog._hash_parent(sibling, current)
        else:
            current = NaiveMerkleLog._hash_parent(current, sibling)
    return current == root
