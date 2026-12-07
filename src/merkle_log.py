"""Append-only provenance records with Merkle-style SHA-256 commitments."""

import hashlib
import json
import time


class MerkleLog:
    def __init__(self):
        self.records: list[dict] = []
        self._leaf_hashes: list[str] = []

    @staticmethod
    def _hash_record(record: dict) -> str:
        canonical_record = json.dumps(
            record, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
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

    def append(
        self, actor: str, action: str, field_name: str, allowed: bool
    ) -> int:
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
        return (
            current_hashes == self._leaf_hashes
            and self._root_from_hashes(current_hashes)
            == self._root_from_hashes(self._leaf_hashes)
        )
