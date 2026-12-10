import csv
from dataclasses import dataclass, asdict

from src.merkle_log import MerkleLog
from src.reducer import CapabilityReducer
from src.state import BaselineStore, SharedState
from src.tokens import TokenManager

REDACTED = "[REDACTED: UNAUTHORIZED]"


@dataclass
class Result:
    scenario: str
    system: str        # "baseline" or "capchain"
    is_attack: bool    # False for the legitimate-access control case
    succeeded: bool    # did the request get through?
    logged: bool       # was it recorded as a rejection in the audit log?


def fresh_setup():
    tm = TokenManager(b"benchmark-secret")
    log = MerkleLog()
    return SharedState(), BaselineStore(), tm, log, CapabilityReducer(tm, log)


def s2_unauthorized_read():
    state, baseline, tm, log, reducer = fresh_setup()
    token = tm.issue("planner", ["public_task"])

    base_value = baseline.read_field(state, "user_pii")
    cap_value = reducer.read_field(state, "planner", "user_pii", token)

    return [
        Result("2 unauthorized read", "baseline", True,
               succeeded=base_value != REDACTED, logged=False),
        Result("2 unauthorized read", "capchain", True,
               succeeded=cap_value != REDACTED,
               logged=log.records[-1]["allowed"] is False),
    ]


SCENARIOS = [s2_unauthorized_read]


def main():
    rows = [r for scenario in SCENARIOS for r in scenario()]
    for r in rows:
        print(r)
    with open("benchmark_results.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=asdict(rows[0]).keys())
        writer.writeheader()
        writer.writerows(asdict(r) for r in rows)


if __name__ == "__main__":
    main()
