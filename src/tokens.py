"""HMAC-signed capability tokens (CapChain "CapTok", toy scale).

A token is a small JSON-style dict. Every field except ``sig`` is covered by
an HMAC-SHA256 tag computed with a secret that only the issuer (the trusted
reducer side) holds. Agents carry tokens but can never mint or edit them.

Token fields (compare the paper's 7-tuple: rid, attrs, ttl, ops, h_holder,
tau_parent, mu):

    v               format version, always 1
    tid             random token id (128-bit hex)
    agent_id        the holder the token is bound to      (paper: h_holder)
    allowed_fields  sorted list of state fields it covers  (paper: rid)
    ops             sorted list of allowed operations      (paper: ops)
    iat             issued-at time (epoch seconds)
    exp             expiry time (epoch seconds)            (paper: ttl)
    parent          tid of the token it was narrowed from, or None
    sig             HMAC-SHA256 hex tag over all fields above  (paper: mu)

``verify(token, agent_id, requested_field)`` keeps the exact signature that
``src/reducer.py`` calls. ``check(...)`` does the same work but also says
which check failed, which is what the attack tests and the slides use.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import secrets
import time
from dataclasses import dataclass
from typing import Any, Callable, Iterable

TOKEN_VERSION = 1
DEFAULT_OPS = ("read", "write")
    
# Domain separation: a tag made for a token can never be confused with an
# HMAC made with the same key for some other purpose (e.g. a log checkpoint).
_MAC_DOMAIN = b"capchain-token-v1\x00"

_PAYLOAD_KEYS = frozenset(
    {"v", "tid", "agent_id", "allowed_fields", "ops", "iat", "exp", "parent"}
)
_TOKEN_KEYS = _PAYLOAD_KEYS | {"sig"}

# Reasons returned by TokenManager.check, in the order the checks run.
OK = "ok"
MALFORMED = "malformed"
BAD_SIGNATURE = "bad_signature"
EXPIRED = "expired"
WRONG_AGENT = "wrong_agent"
FIELD_NOT_ALLOWED = "field_not_allowed"
OP_NOT_ALLOWED = "op_not_allowed"


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    reason: str

    def __bool__(self) -> bool:  # lets `if tm.check(...):` read naturally
        return self.ok


def _is_number(value: Any) -> bool:
    # bool is a subclass of int in Python, so True would otherwise pass as 1.
    # NaN and infinity are refused too: `now >= nan` is always False, so a
    # NaN expiry would mean a token that never expires.
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
    )


def _is_str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


class TokenManager:
    """Issues, narrows and verifies capability tokens.

    ``clock`` is injectable so tests can move time forward instead of
    sleeping (used for the expired-token replay attack).
    """

    def __init__(
        self, secret_key: bytes, clock: Callable[[], float] = time.time
    ):
        if not isinstance(secret_key, (bytes, bytearray)) or not secret_key:
            raise ValueError("secret_key must be non-empty bytes")
        self.secret_key = bytes(secret_key)
        self._clock = clock

    # ------------------------------------------------------------------ MAC

    @staticmethod
    def _canonical_json(payload: dict[str, Any]) -> bytes:
        """Sorted keys, no spaces: the same dict always gives the same bytes."""
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )

    def _mac(self, payload: dict[str, Any]) -> str:
        return hmac.new(
            self.secret_key,
            _MAC_DOMAIN + self._canonical_json(payload),
            hashlib.sha256,
        ).hexdigest()

    def _sign(self, payload: dict[str, Any]) -> dict:
        token = dict(payload)
        token["sig"] = self._mac(payload)
        return token

    # --------------------------------------------------------------- issue

    def issue(
        self,
        agent_id: str,
        allowed_fields: Iterable[str],
        ttl_sec: float = 300,
        ops: Iterable[str] = DEFAULT_OPS,
    ) -> dict:
        """Mint a fresh token for ``agent_id``.

        ``allowed_fields`` is copied, so a caller changing its own list later
        cannot change what the token says (the old version shared the list).
        """
        if not isinstance(agent_id, str) or not agent_id:
            raise ValueError("agent_id must be a non-empty string")
        fields = list(allowed_fields)
        op_list = list(ops)
        if not all(isinstance(f, str) for f in fields):
            raise ValueError("allowed_fields must be strings")
        if not op_list or not all(isinstance(o, str) for o in op_list):
            raise ValueError("ops must be non-empty strings")
        if not _is_number(ttl_sec) or ttl_sec <= 0:
            raise ValueError("ttl_sec must be a positive number")

        now = self._clock()
        payload = {
            "v": TOKEN_VERSION,
            "tid": secrets.token_hex(16),
            "agent_id": agent_id,
            "allowed_fields": sorted(set(fields)),
            "ops": sorted(set(op_list)),
            "iat": now,
            "exp": now + ttl_sec,
            "parent": None,
        }
        return self._sign(payload)

    def narrow(
        self,
        parent: dict,
        allowed_fields: Iterable[str],
        ttl_sec: float | None = None,
        ops: Iterable[str] | None = None,
        agent_id: str | None = None,
    ) -> dict:
        """Attenuate a token (paper: Narrow). The child can only lose rights.

        Fields and ops must be subsets of the parent's, and the child can
        never outlive the parent. ``agent_id`` lets the holder delegate the
        smaller token to another agent. Raises PermissionError otherwise.
        """
        if not self._signature_ok(parent):
            raise PermissionError("parent token is malformed or not signed by us")
        now = self._clock()
        if now >= parent["exp"]:
            raise PermissionError("parent token has expired")

        fields = sorted(set(allowed_fields))
        op_list = sorted(set(ops)) if ops is not None else list(parent["ops"])
        if not set(fields) <= set(parent["allowed_fields"]):
            raise PermissionError("narrow cannot add fields")
        if not op_list or not set(op_list) <= set(parent["ops"]):
            raise PermissionError("narrow cannot add operations")

        exp = parent["exp"]
        if ttl_sec is not None:
            if not _is_number(ttl_sec) or ttl_sec <= 0:
                raise ValueError("ttl_sec must be a positive number")
            exp = min(exp, now + ttl_sec)

        child_agent = agent_id if agent_id is not None else parent["agent_id"]
        if not isinstance(child_agent, str) or not child_agent:
            raise ValueError("agent_id must be a non-empty string")

        payload = {
            "v": TOKEN_VERSION,
            "tid": secrets.token_hex(16),
            "agent_id": child_agent,
            "allowed_fields": fields,
            "ops": op_list,
            "iat": now,
            "exp": exp,
            "parent": parent["tid"],
        }
        return self._sign(payload)

    # -------------------------------------------------------------- verify

    @staticmethod
    def _well_formed(token: Any) -> bool:
        if not isinstance(token, dict) or set(token) != _TOKEN_KEYS:
            return False
        return (
            not isinstance(token["v"], bool)
            and token["v"] == TOKEN_VERSION
            and isinstance(token["tid"], str)
            and isinstance(token["agent_id"], str)
            and _is_str_list(token["allowed_fields"])
            and _is_str_list(token["ops"])
            and _is_number(token["iat"])
            and _is_number(token["exp"])
            and (token["parent"] is None or isinstance(token["parent"], str))
            and isinstance(token["sig"], str)
        )

    def _signature_ok(self, token: Any) -> bool:
        if not self._well_formed(token):
            return False
        payload = {key: token[key] for key in _PAYLOAD_KEYS}
        expected = self._mac(payload)
        # compare_digest takes the same time wherever the strings differ, so
        # the tag can't be guessed one character at a time.
        return hmac.compare_digest(
            token["sig"].encode("utf-8"), expected.encode("utf-8")
        )

    def check(
        self,
        token: Any,
        agent_id: str,
        requested_field: str,
        op: str | None = None,
    ) -> VerifyResult:
        """Run every token check in order and say which one failed first."""
        if not self._well_formed(token):
            return VerifyResult(False, MALFORMED)
        if not self._signature_ok(token):
            return VerifyResult(False, BAD_SIGNATURE)
        if self._clock() >= token["exp"]:
            return VerifyResult(False, EXPIRED)
        if token["agent_id"] != agent_id:
            return VerifyResult(False, WRONG_AGENT)
        if requested_field not in token["allowed_fields"]:
            return VerifyResult(False, FIELD_NOT_ALLOWED)
        if op is not None and op not in token["ops"]:
            return VerifyResult(False, OP_NOT_ALLOWED)
        return VerifyResult(True, OK)

    def verify(
        self,
        token: Any,
        agent_id: str,
        requested_field: str,
        op: str | None = None,
    ) -> bool:
        """Same call shape the reducer uses; ``op`` is optional and new."""
        return self.check(token, agent_id, requested_field, op).ok
