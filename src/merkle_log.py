"""Append-only provenance log with an RFC 6962 Merkle tree (CapChain ProvChain, toy scale).

What changed from the first version (kept as ``src/naive.py:NaiveMerkleLog``):

1. Domain-separated hashing, as in Certificate Transparency (RFC 6962):
       leaf hash  = SHA-256(0x00 || leaf bytes)
       node hash  = SHA-256(0x01 || left || right)
   Without the prefixes a 64-byte "leaf" can be the two children of an inner
   node, so a proof for a record that was never logged can verify
   (second-preimage attack).

2. No duplication of an odd last node. The tree splits at the largest power
   of two below n, like RFC 6962. Duplicating the last node made a log of
   [a, b, c] and a log of [a, b, c, c] have the same root.

3. ``verify_proof`` and ``verify_consistency`` are standalone functions. A
   reader who only holds a published root checks a record with O(log n)
   hashes and never has to trust the log object.

4. Each record carries ``seq`` and ``prev_root`` (the root of every earlier
   record), like the paper's ProvChain entry (op, h(data), tau_id,
   prev_root, sigma). With an ``AgentKeyring`` each record is also signed
   by the acting agent's key (the paper's sigma; HMAC stand-in for Ed25519).

``verify_integrity()`` is still here, but it is only a self-check: anyone
who can edit the records can also redo the cached hashes. Signed entries
(``verify_signatures``) catch edits, but not entries cut off the end or a
rollback to an old copy. Those are caught by ``src/auditor.py:RootAuditor``,
which keeps signed (size, root) checkpoints outside this object.

``append(actor, action, field_name, allowed)`` and the ``records`` list keep
the shape that ``src/reducer.py`` and the benchmark use.
"""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any, Callable, Sequence

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
EMPTY_ROOT = hashlib.sha256(b"").hexdigest()


# --------------------------------------------------------------- hashing


def canonical_record_bytes(record: dict[str, Any]) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")


def leaf_hash(data: bytes) -> str:
    """RFC 6962 leaf hash of raw bytes, as hex."""
    return hashlib.sha256(LEAF_PREFIX + data).hexdigest()


def record_leaf_hash(record: dict[str, Any]) -> str:
    return leaf_hash(canonical_record_bytes(record))


def node_hash(left: str, right: str) -> str:
    """RFC 6962 inner-node hash of two hex child hashes, as hex."""
    return hashlib.sha256(
        NODE_PREFIX + bytes.fromhex(left) + bytes.fromhex(right)
    ).hexdigest()


def _split(n: int) -> int:
    """Largest power of two strictly smaller than n (n >= 2)."""
    k = 1
    while k << 1 < n:
        k <<= 1
    return k


def merkle_root(leaf_hashes: Sequence[str]) -> str:
    """Merkle Tree Hash (RFC 6962 section 2.1) of a list of leaf hashes."""
    n = len(leaf_hashes)
    if n == 0:
        return EMPTY_ROOT
    if n == 1:
        return leaf_hashes[0]
    k = _split(n)
    return node_hash(merkle_root(leaf_hashes[:k]), merkle_root(leaf_hashes[k:]))


def inclusion_proof(leaf_hashes: Sequence[str], index: int) -> list[str]:
    """Audit path for leaf ``index`` (RFC 6962 section 2.1.1), leaf to root."""
    n = len(leaf_hashes)
    if not 0 <= index < n:
        raise IndexError("leaf index out of range")
    if n == 1:
        return []
    k = _split(n)
    if index < k:
        return inclusion_proof(leaf_hashes[:k], index) + [merkle_root(leaf_hashes[k:])]
    return inclusion_proof(leaf_hashes[k:], index - k) + [merkle_root(leaf_hashes[:k])]


def consistency_proof(leaf_hashes: Sequence[str], old_size: int) -> list[str]:
    """Proof that the first ``old_size`` leaves are a prefix of all leaves
    (RFC 6962 section 2.1.2)."""
    n = len(leaf_hashes)
    if not 0 <= old_size <= n:
        raise ValueError("old_size out of range")
    if old_size in (0, n):
        return []
    return _subproof(old_size, list(leaf_hashes), True)


def _subproof(m: int, leaves: list[str], complete: bool) -> list[str]:
    n = len(leaves)
    if m == n:
        return [] if complete else [merkle_root(leaves)]
    k = _split(n)
    if m <= k:
        return _subproof(m, leaves[:k], complete) + [merkle_root(leaves[k:])]
    return _subproof(m - k, leaves[k:], False) + [merkle_root(leaves[:k])]


# ---------------------------------------------------------- verification


def _is_index(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _to_leaf_hash(leaf: dict | bytes | bytearray) -> str:
    if isinstance(leaf, dict):
        return record_leaf_hash(leaf)
    if isinstance(leaf, (bytes, bytearray)):
        return leaf_hash(bytes(leaf))
    raise TypeError("leaf must be a record dict or raw leaf bytes")


def verify_proof(
    leaf: dict | bytes,
    index: int,
    proof: Sequence[str],
    root: str,
    size: int,
) -> bool:
    """Check that ``leaf`` sits at ``index`` in the tree of ``size`` leaves
    whose root is ``root``. Uses only the arguments, never the log object.

    ``leaf`` is the record dict (or the raw leaf bytes). Algorithm from
    RFC 9162 section 2.1.3.2. Costs len(proof) = O(log size) hashes.
    """
    try:
        if not (_is_index(index) and _is_index(size) and 0 <= index < size):
            return False
        fn, sn = index, size - 1
        r = _to_leaf_hash(leaf)
        for p in proof:
            if sn == 0:
                return False
            if fn & 1 or fn == sn:
                r = node_hash(p, r)
                if not fn & 1:
                    while not fn & 1 and fn != 0:
                        fn >>= 1
                        sn >>= 1
            else:
                r = node_hash(r, p)
            fn >>= 1
            sn >>= 1
        return sn == 0 and r == root
    except (ValueError, TypeError):  # bad hex or wrong types: not a valid proof
        return False


def verify_consistency(
    old_size: int,
    new_size: int,
    old_root: str,
    new_root: str,
    proof: Sequence[str],
) -> bool:
    """Check that the tree with ``old_root`` is a prefix of the tree with
    ``new_root``: nothing earlier was edited, removed or reordered, only
    appended (RFC 9162 section 2.1.4.2)."""
    try:
        if not (_is_index(old_size) and _is_index(new_size)):
            return False
        if not 0 <= old_size <= new_size:
            return False
        if old_size == new_size:
            return len(proof) == 0 and old_root == new_root
        if old_size == 0:
            return len(proof) == 0 and old_root == EMPTY_ROOT
        path = list(proof)
        if old_size & (old_size - 1) == 0:  # exact power of two
            path = [old_root] + path
        if not path:
            return False
        fn, sn = old_size - 1, new_size - 1
        while fn & 1:
            fn >>= 1
            sn >>= 1
        fr = sr = path[0]
        for c in path[1:]:
            if sn == 0:
                return False
            if fn & 1 or fn == sn:
                fr = node_hash(c, fr)
                sr = node_hash(c, sr)
                if not fn & 1:
                    while not fn & 1 and fn != 0:
                        fn >>= 1
                        sn >>= 1
            else:
                sr = node_hash(sr, c)
            fn >>= 1
            sn >>= 1
        return fr == old_root and sr == new_root and sn == 0
    except (ValueError, TypeError):
        return False


# -------------------------------------------------------------------- log


class MerkleLog:
    """Append-only access log. Same call shape as before for the reducer."""

    def __init__(self, clock: Callable[[], float] = time.time, keyring=None):
        """``keyring`` (optional, an ``AgentKeyring``) signs every entry with
        the acting agent's key, like the paper's per-entry signature. Without
        it the log works as before, so ``MerkleLog()`` in the reducer and
        tests is unchanged."""
        self.records: list[dict] = []
        self._leaf_hashes: list[str] = []  # cache; not a security boundary
        self._clock = clock
        self._keyring = keyring

    def __len__(self) -> int:
        return len(self.records)

    @property
    def size(self) -> int:
        return len(self.records)

    def append(self, actor: str, action: str, field_name: str, allowed: bool) -> int:
        record = {
            "seq": len(self.records),
            "actor": actor,
            "action": action,
            "field_name": field_name,
            "allowed": allowed,
            "timestamp": self._clock(),
            "prev_root": merkle_root(self._leaf_hashes),
        }
        if self._keyring is not None:
            record["sig"] = self._keyring.sign(actor, _signed_bytes(record))
        self.records.append(record)
        self._leaf_hashes.append(record_leaf_hash(record))
        return record["seq"]

    def _current_leaf_hashes(self) -> list[str]:
        # Always rehash what is actually stored, never trust the cache.
        return [record_leaf_hash(record) for record in self.records]

    def root_hash(self) -> str:
        return merkle_root(self._current_leaf_hashes())

    def root_at(self, size: int) -> str:
        """Root of the first ``size`` records (what the log looked like then)."""
        if not 0 <= size <= len(self.records):
            raise ValueError("size out of range")
        return merkle_root(self._current_leaf_hashes()[:size])

    def get_proof(self, index: int, size: int | None = None) -> list[str]:
        """Inclusion proof for record ``index`` in the tree of ``size``
        records (default: all). Check it with ``verify_proof``."""
        size = len(self.records) if size is None else size
        if not 0 <= size <= len(self.records):
            raise ValueError("size out of range")
        if not 0 <= index < size:
            raise IndexError("record index out of range")
        return inclusion_proof(self._current_leaf_hashes()[:size], index)

    def get_consistency_proof(self, old_size: int, new_size: int | None = None) -> list[str]:
        new_size = len(self.records) if new_size is None else new_size
        if not 0 <= new_size <= len(self.records):
            raise ValueError("new_size out of range")
        return consistency_proof(self._current_leaf_hashes()[:new_size], old_size)

    def verify_integrity(self) -> bool:
        """Self-check: records match the cached hashes, ``seq`` runs 0..n-1
        and every ``prev_root`` matches the records before it.

        This catches accidental or lazy edits. It does NOT catch an attacker
        who rewrites the records and then redoes every hash, because every
        value it compares against lives in the same object. Use RootAuditor.
        """
        current = self._current_leaf_hashes()
        if current != self._leaf_hashes:
            return False
        for index, record in enumerate(self.records):
            if record.get("seq") != index:
                return False
            if record.get("prev_root") != merkle_root(current[:index]):
                return False
        return True

    def verify_signatures(self) -> bool:
        """Paper-style check: every entry carries a valid signature from the
        agent named in it. Needs the keyring the log was created with.

        This catches an edited entry (the editor has no agent keys). It does
        NOT catch entries cut off the end, or a rollback to an earlier copy:
        every entry that is left is still validly signed. RootAuditor's
        signed (size, root) checkpoints catch those.
        """
        if self._keyring is None:
            raise ValueError("this log was created without a keyring")
        return all(
            self._keyring.verify(record.get("actor"), _signed_bytes(record), record.get("sig"))
            for record in self.records
        )


def _signed_bytes(record: dict[str, Any]) -> bytes:
    """What an entry's signature covers: every field except the signature."""
    return canonical_record_bytes({k: v for k, v in record.items() if k != "sig"})
