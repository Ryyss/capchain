"""External root auditor: keeps signed roots outside the log.

In the paper every ProvChain entry is signed by its writer and binds the
previous root, so a storage attacker can't edit an entry. But no signature
covers how many entries there should be or what the latest root is: cut the
last k entries off, or put back an older copy of the log, and every entry
that is left still verifies. The paper says "CapChain provides detection of
the resulting gap" (Section 3.1) but gives no mechanism. This is one.

``RootAuditor`` is that missing piece, in the style of a Certificate
Transparency monitor:

- ``publish(log)`` signs a checkpoint (size, root, time) with a key the log
  never sees, and stores it in the auditor's own list. Before signing it
  checks the log's own seq/prev_root chain (``verify_integrity``), then asks
  the log for a consistency proof from the last checkpoint and checks it, so
  it never signs a log that rewrote its history or had an old entry
  replayed onto it.
- ``audit(log)`` replays the log's records and checks every checkpoint:
  the signature is valid, the log is at least that long, and the first
  ``size`` records still give the signed root.
- ``check_inclusion(...)`` lets any reader check one record against a
  signed checkpoint with an O(log n) proof.

Toy-scale choice: checkpoints are signed with HMAC-SHA256, so only holders
of the auditor key can check them. A real system would sign with Ed25519
(public verification) and post the roots somewhere the log operator can't
edit (a transparency log, a second organization, or a blockchain anchor).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass, field
from typing import Callable

from src.merkle_log import (
    merkle_root,
    record_leaf_hash,
    verify_consistency,
    verify_proof,
)

_CHECKPOINT_DOMAIN = b"capchain-checkpoint-v1\x00"


@dataclass(frozen=True)
class Checkpoint:
    size: int
    root: str
    issued_at: float
    sig: str


@dataclass
class AuditReport:
    ok: bool
    problems: list[str] = field(default_factory=list)


class LogRewriteError(Exception):
    """The log is not an append-only extension of the last checkpoint."""


class RootAuditor:
    def __init__(self, signing_key: bytes, clock: Callable[[], float] = time.time):
        if not isinstance(signing_key, (bytes, bytearray)) or not signing_key:
            raise ValueError("signing_key must be non-empty bytes")
        self._key = bytes(signing_key)
        self._clock = clock
        self._checkpoints: list[Checkpoint] = []

    # ------------------------------------------------------------ signing

    def _mac(self, size: int, root: str, issued_at: float) -> str:
        body = json.dumps(
            {"size": size, "root": root, "issued_at": issued_at},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(self._key, _CHECKPOINT_DOMAIN + body, hashlib.sha256).hexdigest()

    def verify_checkpoint(self, checkpoint: Checkpoint) -> bool:
        try:
            expected = self._mac(checkpoint.size, checkpoint.root, checkpoint.issued_at)
        except (TypeError, ValueError):
            return False
        return isinstance(checkpoint.sig, str) and hmac.compare_digest(
            checkpoint.sig.encode("utf-8"), expected.encode("utf-8")
        )

    @property
    def checkpoints(self) -> tuple[Checkpoint, ...]:
        return tuple(self._checkpoints)

    @property
    def latest(self) -> Checkpoint | None:
        return self._checkpoints[-1] if self._checkpoints else None

    # ------------------------------------------------------------ publish

    @staticmethod
    def _replayed_root(log, size: int | None = None) -> str:
        # The auditor hashes the records itself; it never trusts the log's
        # own root_hash() or cached hashes.
        records = log.records if size is None else log.records[:size]
        return merkle_root([record_leaf_hash(r) for r in records])

    @staticmethod
    def _check_integrity(log) -> None:
        # Refuse to sign a log whose own chain is broken: an old signed entry
        # replayed onto the end keeps a valid signature and only grows the
        # log, so the size and consistency checks below pass, but its seq and
        # prev_root no longer fit where it sits.
        if not log.verify_integrity():
            raise LogRewriteError("log fails its integrity check (seq/prev_root chain)")

    def publish(self, log) -> Checkpoint:
        """Sign the log's current state, after checking it only grew."""
        self._check_integrity(log)
        size = len(log.records)
        root = self._replayed_root(log)
        previous = self.latest
        if previous is not None:
            if not self.verify_checkpoint(previous):
                raise LogRewriteError("stored checkpoint signature is invalid")
            if size < previous.size:
                raise LogRewriteError(
                    f"log shrank from {previous.size} to {size} records"
                )
            proof = log.get_consistency_proof(previous.size, size)
            if not verify_consistency(previous.size, size, previous.root, root, proof):
                raise LogRewriteError(
                    f"log is not an append-only extension of checkpoint size={previous.size}"
                )
        issued_at = self._clock()
        checkpoint = Checkpoint(size, root, issued_at, self._mac(size, root, issued_at))
        self._checkpoints.append(checkpoint)
        return checkpoint

    # -------------------------------------------------------------- audit

    def audit(self, log) -> AuditReport:
        """Check the log against every checkpoint ever published."""
        problems: list[str] = []
        for checkpoint in self._checkpoints:
            if not self.verify_checkpoint(checkpoint):
                problems.append(f"checkpoint size={checkpoint.size}: bad signature")
                continue
            if len(log.records) < checkpoint.size:
                problems.append(
                    f"checkpoint size={checkpoint.size}: log has only "
                    f"{len(log.records)} records (truncated)"
                )
                continue
            if self._replayed_root(log, checkpoint.size) != checkpoint.root:
                problems.append(
                    f"checkpoint size={checkpoint.size}: root mismatch "
                    "(a record at or before this point was changed)"
                )
        return AuditReport(ok=not problems, problems=problems)

    def check_inclusion(
        self, record: dict, index: int, proof: list[str], checkpoint: Checkpoint
    ) -> bool:
        """Is ``record`` at ``index`` in the log as signed in ``checkpoint``?"""
        return self.verify_checkpoint(checkpoint) and verify_proof(
            record, index, proof, checkpoint.root, checkpoint.size
        )
