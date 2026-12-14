"""Merkle inclusion-proof size vs. log size (Person 3).

Writes bench/results/proof_size.csv and proof_size.png. Run from the repo root:

    python -m bench.proof_size
"""

from __future__ import annotations

import matplotlib

matplotlib.use("Agg")  # draw straight to a file, no window needed
import matplotlib.pyplot as plt

from bench.run_bench import RESULTS, write_csv
from src.merkle_log import MerkleLog

MAX_N = 1024
HASH_BYTES = 32  # raw SHA-256 digest (the code stores it as 64 hex characters)
COLUMNS = ["n", "max_hashes", "ceil_log2_n", "max_bytes"]


def ceil_log2(n: int) -> int:
    """Exact integer version of ceil(log2(n)), with no float rounding."""
    return (n - 1).bit_length()


def sample_sizes() -> list[int]:
    """Every N up to 32, then 2^k - 1, 2^k, 2^k + 1 (where the proof length
    should jump) and one size halfway to the next power of two."""
    sizes = set(range(1, 33))
    k = 32
    while k <= MAX_N:
        sizes |= {k - 1, k, k + 1, k + k // 2}
        k *= 2
    return sorted(n for n in sizes if n <= MAX_N)


def measure() -> list[dict]:
    # The log is append-only, so one log that grows passes through every N.
    log = MerkleLog()
    rows = []
    for n in sample_sizes():
        while len(log) < n:
            log.append("planner", "read", "public_task", True)
        longest = max(len(log.get_proof(i)) for i in range(n))
        rows.append({"n": n, "max_hashes": longest, "ceil_log2_n": ceil_log2(n),
                     "max_bytes": longest * HASH_BYTES})
    return rows


def plot(rows: list[dict], path) -> None:
    ink, muted, grid, blue = "#191919", "#666666", "#e5e5e5", "#257de0"
    fig, ax = plt.subplots(figsize=(8, 4.5), dpi=200)

    ns = range(1, MAX_N + 1)
    ax.plot(ns, [ceil_log2(n) for n in ns], drawstyle="steps-pre", color=muted,
            linewidth=1.5, label="Theory: ceil(log2 N)", zorder=2)
    ax.plot([r["n"] for r in rows], [r["max_hashes"] for r in rows], "o", color=blue,
            markersize=6, markeredgecolor="white", markeredgewidth=0.8,
            label="Measured: longest proof over all records", zorder=3)

    last = rows[-1]
    ax.annotate(f"N = {last['n']}: {last['max_hashes']} hashes, {last['max_bytes']} bytes",
                (last["n"], last["max_hashes"]), xytext=(-10, 8),
                textcoords="offset points", ha="right", color=ink)

    ax.set_xscale("log", base=2)
    ax.set_xticks([2**k for k in range(11)], [str(2**k) for k in range(11)])
    ax.set_yticks(range(0, 11, 2))
    ax.set_ylim(-0.4, 12.5)
    ax.set_xlabel("Records in the log, N (log scale)", color=muted)
    ax.set_ylabel("Proof size (hashes)", color=muted)
    ax.set_title("Inclusion proofs grow with log2 N, not N", loc="left", color=ink)

    # Same data in another unit (x 32), so the two axes always line up.
    right = ax.secondary_yaxis(
        "right", functions=(lambda h: h * HASH_BYTES, lambda b: b / HASH_BYTES))
    right.set_yticks([h * HASH_BYTES for h in range(0, 11, 2)])
    right.set_ylabel("Proof size (bytes = hashes × 32)", color=muted)

    for axis in (ax, right):
        axis.tick_params(colors=muted, length=0)
        for spine in axis.spines.values():
            spine.set_visible(False)
    ax.grid(axis="y", color=grid, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.legend(loc="upper left", frameon=False, labelcolor=ink)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def main() -> None:
    rows = measure()
    write_csv(RESULTS / "proof_size.csv", COLUMNS, rows)
    plot(rows, RESULTS / "proof_size.png")

    wrong = [r["n"] for r in rows if r["max_hashes"] != r["ceil_log2_n"]]
    print(f"Checked {len(rows)} log sizes from 1 to {MAX_N}, every index in each.")
    print("Max proof length = ceil(log2 N) for all of them." if not wrong
          else f"MISMATCH with ceil(log2 N) at N = {wrong}")
    print(f"Wrote proof_size.csv and proof_size.png to {RESULTS}")


if __name__ == "__main__":
    main()
