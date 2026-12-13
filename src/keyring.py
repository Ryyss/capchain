"""Per-agent signing keys for log entries (stand-in for the paper's Ed25519).

In the paper every ProvChain entry is signed by the writing agent's Ed25519
key over (op, h(data), token id, prev_root), and a storage attacker doesn't
hold those keys, so it can't edit an entry and keep a valid signature.

This toy uses only the standard library, so each agent's key is an HMAC key
derived from a master secret held by the trusted runtime. The security idea
is the same for our threat model (the log editor has no agent keys); the
difference is that HMAC can only be checked by whoever holds the keys,
while Ed25519 lets anyone check with the public key.
"""

from __future__ import annotations

import hashlib
import hmac

_KEY_DOMAIN = b"capchain-agent-key-v1\x00"
_SIG_DOMAIN = b"capchain-entry-v1\x00"


class AgentKeyring:
    def __init__(self, master_key: bytes):
        if not isinstance(master_key, (bytes, bytearray)) or not master_key:
            raise ValueError("master_key must be non-empty bytes")
        self._master = bytes(master_key)

    def _key_for(self, agent_id: str) -> bytes:
        return hmac.new(
            self._master, _KEY_DOMAIN + agent_id.encode("utf-8"), hashlib.sha256
        ).digest()

    def sign(self, agent_id: str, message: bytes) -> str:
        return hmac.new(self._key_for(agent_id), _SIG_DOMAIN + message, hashlib.sha256).hexdigest()

    def verify(self, agent_id: str, message: bytes, sig: object) -> bool:
        if not isinstance(agent_id, str) or not isinstance(sig, str):
            return False
        return hmac.compare_digest(
            sig.encode("utf-8"), self.sign(agent_id, message).encode("utf-8")
        )
