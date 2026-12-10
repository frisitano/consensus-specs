from eth_hash.auto import keccak

from eth_consensus_specs.test.context import spec_test, with_phases
from eth_consensus_specs.test.helpers.constants import EIP8479


def extended_blob(spec):
    return spec.ExtendedBlob(b"".join(bytes([i]) * 2048 for i in range(128)))


@with_phases([EIP8479])
@spec_test
def test_independent_tree_and_all_paths(spec, phases):
    data = extended_blob(spec)
    nodes = [keccak(bytes.fromhex("17000000") + bytes([i]) * 2048) for i in range(128)]
    while len(nodes) > 1:
        nodes = [
            keccak(bytes.fromhex("18000000") + nodes[i] + nodes[i + 1])
            for i in range(0, len(nodes), 2)
        ]
    assert spec.compute_blob_merkle_root(data) == nodes[0]
    for index in range(128):
        cell = spec.Cell(bytes([index]) * 2048)
        path = spec.compute_cell_path(data, spec.ColumnIndex(index))
        assert spec.compute_root_from_path(cell, spec.ColumnIndex(index), path) == nodes[0]
    assert (
        spec.blob_commitment_to_versioned_hash(spec.BlobCommitment(nodes[0]))
        == b"\x02" + nodes[0][1:]
    )


@with_phases([EIP8479])
@spec_test
def test_mutated_cell_path_and_index(spec, phases):
    data = extended_blob(spec)
    root = spec.compute_blob_merkle_root(data)
    path = spec.compute_cell_path(data, spec.ColumnIndex(7))
    cell = spec.Cell(bytes([7]) * 2048)
    assert spec.compute_root_from_path(spec.Cell(), spec.ColumnIndex(7), path) != root
    assert spec.compute_root_from_path(cell, spec.ColumnIndex(6), path) != root
    changed = path.copy()
    changed[0] = spec.Bytes32(b"\xff" * 32)
    assert spec.compute_root_from_path(cell, spec.ColumnIndex(7), changed) != root


@with_phases([EIP8479])
@spec_test
def test_independent_polynomial_extension_and_half_recovery(spec, phases):
    # Direct evaluation of X**4096 supplies an independent low-degree codeword.
    def multiply(a, b):
        result = 0
        for bit in range(64):
            if (b >> bit) & 1:
                result ^= a
            a <<= 1
            if a & (1 << 64):
                a ^= (1 << 64) | 0x1B
        return result

    values = []
    for point in range(16384):
        value = point
        for _ in range(12):
            value = multiply(value, value)
        values.append(value.to_bytes(16, "little"))
    expected = spec.ExtendedBlob(b"".join(values))
    blob = spec.Blob(bytes(expected[:131072]))
    assert spec.compute_extended_blob(blob) == expected
    indices = [spec.ColumnIndex(i) for i in range(1, 128, 2)]
    cells = [spec.Cell(expected[i * 2048 : (i + 1) * 2048]) for i in indices]
    root = spec.compute_blob_merkle_root(expected)
    assert spec.recover_extended_blob(cells, indices, root) == expected
