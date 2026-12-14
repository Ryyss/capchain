"""Time cost of CapChain per read, and of one auditor checkpoint (Person 3).

Writes bench/results/overhead.csv. Run from the repo root:

    python -m bench.overhead
"""

from __future__ import annotations

import gc
from statistics import median
from time import perf_counter

from bench.run_bench import RESULTS, write_csv
from src.auditor import RootAuditor
from src.keyring import AgentKeyring
from src.merkle_log import MerkleLog
from src.reducer import CapabilityReducer
from src.state import BaselineStore, SharedState
from src.tokens import TokenManager

LOG_SIZES = [0, 100, 1000]  # records already in the log before the timed call
REPEATS = 1000
COLUMNS = ["operation", "log_size", "median_us", "repeats", "calls_per_repeat"]
AGENT, FIELD = "planner", "public_task"


def time_us(call, undo=None, batch: int = 1) -> float:
    """Median time of one call() in microseconds.

    ``undo`` runs after each repeat, outside the timed part, so every repeat
    starts from the same state. ``batch`` times several calls together, for
    calls that are too short for the clock to measure one by one.
    """
    samples = []
    gc.disable()  # no garbage-collection pauses inside a measurement
    try:
        for _ in range(REPEATS):
            start = perf_counter()
            for _ in range(batch):
                call()
            samples.append((perf_counter() - start) / batch * 1e6)
            if undo is not None:
                undo()
    finally:
        gc.enable()
    return median(samples)


def row(operation: str, log_size, us: float, batch: int = 1) -> dict:
    return {"operation": operation, "log_size": log_size, "median_us": round(us, 3),
            "repeats": REPEATS, "calls_per_repeat": batch}


def measure() -> list[dict]:
    state, store = SharedState(), BaselineStore()
    tm = TokenManager(b"bench-issuer-key")
    token = tm.issue(AGENT, [FIELD], ttl_sec=3600)  # must not expire mid-run

    # These two never touch the log, so log_size stays empty.
    rows = [
        row("baseline_read", "", time_us(lambda: store.read_field(state, FIELD), batch=1000), 1000),
        row("token_check_only", "", time_us(lambda: tm.verify(token, AGENT, FIELD, op="read"))),
    ]

    for size in LOG_SIZES:
        log = MerkleLog(keyring=AgentKeyring(b"bench-agent-key"))
        for _ in range(size):
            log.append(AGENT, "read", FIELD, True)
        auditor = RootAuditor(b"bench-auditor-key")
        auditor.publish(log)  # previous checkpoint, taken before the read
        reducer = CapabilityReducer(tm, log)

        def read():
            return reducer.read_field(state, AGENT, FIELD, token)

        def undo_read():
            log.records.pop()
            log._leaf_hashes.pop()

        rows.append(row("capchain_read", size, time_us(read, undo_read)))

        # Publish as the demo does: one new record since the last checkpoint.
        if read() != state.fields[FIELD]:
            raise RuntimeError("read was refused, so the timings are not valid")
        rows.append(row("auditor_publish", size,
                        time_us(lambda: auditor.publish(log), auditor._checkpoints.pop)))
        assert len(log) == size + 1 and len(auditor.checkpoints) == 1  # undo worked
    return rows


def main() -> None:
    rows = measure()
    write_csv(RESULTS / "overhead.csv", COLUMNS, rows)
    print(f"{'Operation':<20}{'Log size':>9}{'Median (us)':>14}")
    for r in rows:
        print(f"{r['operation']:<20}{r['log_size'] if r['log_size'] != '' else '-':>9}"
              f"{r['median_us']:>14,.3f}")
    print(f"\nWrote overhead.csv to {RESULTS}")


if __name__ == "__main__":
    main()
