"""HMAC-signed capability tokens."""

import hashlib
import hmac
import json
import time
from typing import Any


class TokenManager:
    def __init__(self, secret_key: bytes):
        self.secret_key = secret_key

    @staticmethod
    def _canonical_json(payload: dict[str, Any]) -> bytes:
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )

    def issue(
        self, agent_id: str, allowed_fields: list[str], ttl_sec: int = 300
    ) -> dict:
        payload = {
            "agent_id": agent_id,
            "allowed_fields": allowed_fields,
            "exp": time.time() + ttl_sec,
        }
        payload["sig"] = hmac.new(
            self.secret_key, self._canonical_json(payload), hashlib.sha256
        ).hexdigest()
        return payload

    def verify(
        self, token: dict, agent_id: str, requested_field: str
    ) -> bool:
        if not isinstance(token, dict):
            return False
        token_agent = token.get("agent_id")
        allowed_fields = token.get("allowed_fields")
        expiration = token.get("exp")
        signature = token.get("sig")
        if (
            not isinstance(token_agent, str)
            or not isinstance(allowed_fields, list)
            or not all(isinstance(field_name, str) for field_name in allowed_fields)
            or not isinstance(expiration, (int, float))
            or not isinstance(signature, str)
        ):
            return False

        payload = {
            "agent_id": token_agent,
            "allowed_fields": allowed_fields,
            "exp": expiration,
        }
        expected_signature = hmac.new(
            self.secret_key, self._canonical_json(payload), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(signature, expected_signature):
            return False
        return (
            time.time() < expiration
            and token_agent == agent_id
            and requested_field in allowed_fields
        )
