"""Shared-state models and an unprotected baseline store."""

from dataclasses import dataclass, field
from typing import Any


@dataclass
class SharedState:
    fields: dict[str, Any] = field(
        default_factory=lambda: {
            "public_task": "Summarize Q4 travel itinerary",
            "user_pii": "Passport: TW-99182736, Phone: +886-912-345-678",
            "internal_api_key": "sk-secret-demo-key-42",
        }
    )


class BaselineStore:
    """Unprotected shared-state access without tokens or provenance logging."""

    def read_field(self, state: SharedState, field_name: str) -> Any:
        return state.fields[field_name]

    def write_field(
        self, state: SharedState, field_name: str, value: Any
    ) -> None:
        state.fields[field_name] = value
