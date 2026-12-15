"""Benchmark, with vs. without CapChain (Person 3).

Runs both attack suites, puts them in one table and writes
bench/results/attacks.csv. Run from the repo root:

    python -m bench.run_bench
"""

from __future__ import annotations

import csv
from pathlib import Path

from src import attacks, injection

RESULTS = Path(__file__).parent / "results"
COLUMNS = ["suite", "id", "attack", "baseline_result", "capchain_result",
           "caught_by", "known_limit"]

# Verdicts that mean the attacker got nothing. Anything else ("SUCCEEDED",
# "SECRET LEAKED", "REPLAY ACCEPTED", ...) counts as a successful attack.
SAFE = {"blocked", "normal"}
CONTROL_ID = "P0"  # harmless page: checks for false alarms, not an attack

# Limits documented in the README, written out so the CSV explains itself.
# injection.run_all() only flags P7; P6's leak is blocked, but the poisoned
# note is still stored, and the verdict alone would hide that.
LIMIT_NOTES = {
    "P6": "poisoned note is stored (writer is authorized); only the leak is blocked",
    "P7": "replay within token TTL is accepted (no replay counter)",
}


def crypto_rows() -> list[dict]:
    """Person 2's suite: AttackResult dataclasses with True/False outcomes."""
    return [{
        "suite": "crypto",
        "id": r.attack_id,
        "attack": r.name,
        "baseline_result": "SUCCEEDED" if r.naive_succeeded else "blocked",
        "capchain_result": "SUCCEEDED" if r.fixed_succeeded else "blocked",
        "caught_by": "" if r.fixed_succeeded else r.fixed_caught_by,
        "known_limit": LIMIT_NOTES.get(r.attack_id, ""),
    } for r in attacks.run_all()]


def injection_rows() -> list[dict]:
    """Person 1's suite: dicts whose outcomes are already words."""
    return [{
        "suite": "injection",
        "id": r["id"],
        "attack": r["name"],
        "baseline_result": r["baseline"],
        "capchain_result": r["protected"],
        "caught_by": "" if r["caught_by"] == "-" else r["caught_by"],
        # Fall back to "yes" if a teammate flags a new limit we have no note for.
        "known_limit": LIMIT_NOTES.get(r["id"], "yes" if r["known_limit"] else ""),
    } for r in injection.run_all()]


def write_csv(path: Path, columns: list[str], rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def print_summary(rows: list[dict]) -> None:
    real = [r for r in rows if r["id"] != CONTROL_ID]
    print(f"{'Suite':<11}{'Attacks':>8}{'Baseline: succeeded':>21}{'CapChain: blocked':>19}")
    for suite in ("crypto", "injection", "total"):
        group = [r for r in real if suite in (r["suite"], "total")]
        succeeded = sum(r["baseline_result"] not in SAFE for r in group)
        blocked = sum(r["capchain_result"] in SAFE for r in group)
        print(f"{suite:<11}{len(group):>8}{succeeded:>21}{blocked:>19}")

    for r in rows:
        if r["id"] == CONTROL_ID:
            print(f"\nControl {r['id']} (not counted): baseline {r['baseline_result']}, "
                  f"CapChain {r['capchain_result']}")
    print("\nKnown limits:")
    for r in rows:
        if r["known_limit"]:
            print(f"  {r['id']} [{r['capchain_result']}] {r['known_limit']}")
    print("\nBaseline = naive version for T1-L6, the paper's own checks without the root")
    print("checker for L7-L8, signed entries + the root checker without its integrity")
    print("check for L9, and unprotected shared state for P0-P9.")


def main() -> None:
    rows = crypto_rows() + injection_rows()
    path = RESULTS / "attacks.csv"
    write_csv(path, COLUMNS, rows)
    print_summary(rows)
    print(f"\nWrote {len(rows)} rows to {path}")


if __name__ == "__main__":
    main()
