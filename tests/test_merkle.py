"""Merkle tree tests (Person 2): RFC 6962 hashing, inclusion and consistency
proofs, and the log's self-check."""

import itertools

import pytest

from src.merkle_log import (
    EMPTY_ROOT,
    MerkleLog,
    consistency_proof,
    inclusion_proof,
    leaf_hash,
    merkle_root,
    node_hash,
    verify_consistency,
    verify_proof,
)
from src.naive import NaiveMerkleLog

# Reference vectors from Certificate Transparency's RFC 6962 test data.
RFC_LEAVES = [
    b"",
    b"\x00",
    b"\x10",
    b"\x20\x21",
    b"\x30\x31",
    b"\x40\x41\x42\x43",
    bytes(range(0x50, 0x58)),
    bytes(range(0x60, 0x70)),
]
RFC_ROOTS = [
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
]


def leaves(n):
    return [leaf_hash(bytes([i]) * 3) for i in range(n)]


def make_log(n):
    log = MerkleLog(clock=lambda: 1000.0)
    for i in range(n):
        log.append(f"agent_{i % 3}", "read", f"field_{i}", i % 2 == 0)
    return log


# ------------------------------------------------------------ tree hashing


@pytest.mark.parametrize("n", range(1, 9))
def test_roots_match_rfc6962_reference_vectors(n):
    hashes = [leaf_hash(d) for d in RFC_LEAVES[:n]]
    assert merkle_root(hashes) == RFC_ROOTS[n - 1]


def test_empty_tree_root_is_hash_of_nothing():
    assert merkle_root([]) == EMPTY_ROOT == MerkleLog().root_hash()


def test_leaf_and_node_hashes_are_domain_separated():
    a, b = leaf_hash(b"a"), leaf_hash(b"b")
    glued = bytes.fromhex(a) + bytes.fromhex(b)
    assert leaf_hash(glued) != node_hash(a, b)


def test_odd_last_leaf_is_not_duplicated():
    h = leaves(3)
    assert merkle_root(h) != merkle_root(h + [h[-1]])


def test_naive_tree_duplicates_odd_last_leaf():
    # The weakness the fix removes (CVE-2012-2459 shape).
    h = leaves(3)
    assert NaiveMerkleLog._root_from_hashes(h) == NaiveMerkleLog._root_from_hashes(
        h + [h[-1]]
    )


# -------------------------------------------------------- inclusion proofs


@pytest.mark.parametrize("n", range(1, 34))
def test_every_inclusion_proof_verifies(n):
    h = leaves(n)
    root = merkle_root(h)
    for i in range(n):
        proof = inclusion_proof(h, i)
        assert len(proof) <= max(1, n - 1).bit_length()  # O(log n)
        # verify_proof takes raw leaf bytes or a record; use bytes here.
        assert verify_proof(bytes([i]) * 3, i, proof, root, n)


@pytest.mark.parametrize("n", [2, 3, 5, 8, 13])
def test_inclusion_proof_rejects_wrong_index_size_root_or_leaf(n):
    h = leaves(n)
    root = merkle_root(h)
    for i in range(n):
        proof = inclusion_proof(h, i)
        data = bytes([i]) * 3
        for j in range(n):
            if j != i:
                assert not verify_proof(data, j, proof, root, n)
        # Note: a wrong `size` with the right root can still pass when the
        # path has the same shape. That's expected in RFC 6962: size and root
        # must come together from one signed checkpoint, never separately.
        assert not verify_proof(data, i, proof, merkle_root(h[:-1] + [h[0]]), n)
        assert not verify_proof(b"forged", i, proof, root, n)
        if proof:
            bad = list(proof)
            bad[0] = leaf_hash(b"x")
            assert not verify_proof(data, i, bad, root, n)
            assert not verify_proof(data, i, proof[:-1], root, n)
            assert not verify_proof(data, i, proof + [proof[-1]], root, n)


@pytest.mark.parametrize(
    "index,size",
    [(-1, 4), (4, 4), (0, 0), (True, 4), (0, True), ("0", 4), (1.0, 4)],
)
def test_verify_proof_rejects_bad_index_or_size(index, size):
    h = leaves(4)
    assert not verify_proof(b"\x00\x00\x00", index, inclusion_proof(h, 0), merkle_root(h), size)


def test_verify_proof_rejects_garbage_hex():
    assert not verify_proof(b"a", 0, ["zz"], "00" * 32, 2)
    assert not verify_proof(b"a", 0, [None], "00" * 32, 2)


def test_log_proofs_verify_for_records_against_root():
    log = make_log(11)
    root, size = log.root_hash(), log.size
    for i, record in enumerate(log.records):
        assert verify_proof(record, i, log.get_proof(i), root, size)


def test_log_proof_for_older_tree_size():
    log = make_log(9)
    old_root = log.root_at(5)
    for i in range(5):
        assert verify_proof(log.records[i], i, log.get_proof(i, 5), old_root, 5)


def test_edited_record_no_longer_matches_old_proof():
    log = make_log(6)
    root, proof = log.root_hash(), log.get_proof(2)
    log.records[2]["allowed"] = not log.records[2]["allowed"]
    assert not verify_proof(log.records[2], 2, proof, root, 6)


def test_get_proof_bounds():
    log = make_log(3)
    with pytest.raises(IndexError):
        log.get_proof(3)
    with pytest.raises(IndexError):
        log.get_proof(-1)
    with pytest.raises(ValueError):
        log.get_proof(0, 4)


# ------------------------------------------------------ consistency proofs


def test_every_consistency_proof_verifies():
    for n in range(1, 25):
        h = leaves(n)
        for m in range(0, n + 1):
            proof = consistency_proof(h, m)
            assert verify_consistency(m, n, merkle_root(h[:m]), merkle_root(h), proof), (m, n)


def test_consistency_rejects_edited_history():
    for n, m in itertools.product(range(2, 18), range(1, 17)):
        if m >= n:
            continue
        h = leaves(n)
        old_root = merkle_root(h[:m])
        edited = list(h)
        edited[m - 1] = leaf_hash(b"edited")
        proof = consistency_proof(edited, m)
        assert not verify_consistency(m, n, old_root, merkle_root(edited), proof), (m, n)


def test_consistency_rejects_wrong_sizes_and_tampered_proof():
    h = leaves(10)
    proof = consistency_proof(h, 4)
    old, new = merkle_root(h[:4]), merkle_root(h)
    assert verify_consistency(4, 10, old, new, proof)
    assert not verify_consistency(5, 10, old, new, proof)
    assert not verify_consistency(10, 4, new, old, proof)
    assert not verify_consistency(4, 10, old, new, proof[:-1])
    assert not verify_consistency(4, 10, old, new, [leaf_hash(b"x")] + proof[1:])
    assert not verify_consistency(4, 4, old, old, proof)  # same size needs empty proof
    assert verify_consistency(4, 4, old, old, [])
    assert not verify_consistency(4, 4, old, new, [])


# ------------------------------------------------------------- log object


def test_append_keeps_reducer_shape_and_returns_index():
    log = MerkleLog()
    assert log.append("planner", "read", "public_task", True) == 0
    assert log.append("planner", "read", "user_pii", False) == 1
    assert log.records[1]["allowed"] is False
    assert log.records[1]["field_name"] == "user_pii"
    assert log.records[-1]["action"] == "read"
    assert len(log) == log.size == 2


def test_each_record_binds_previous_root():
    log = make_log(5)
    for i, record in enumerate(log.records):
        assert record["seq"] == i
        assert record["prev_root"] == log.root_at(i)


def test_verify_integrity_passes_on_clean_log():
    assert make_log(7).verify_integrity()


def test_verify_integrity_catches_lazy_edit():
    log = make_log(4)
    log.records[1]["allowed"] = True
    assert not log.verify_integrity()


def test_verify_integrity_catches_reorder_without_seq_fix():
    log = make_log(4)
    log.records[1], log.records[2] = log.records[2], log.records[1]
    log._leaf_hashes[1], log._leaf_hashes[2] = log._leaf_hashes[2], log._leaf_hashes[1]
    assert not log.verify_integrity()


def test_root_hash_ignores_stale_cache():
    log = make_log(4)
    root = log.root_hash()
    log._leaf_hashes[0] = leaf_hash(b"junk")
    assert log.root_hash() == root
