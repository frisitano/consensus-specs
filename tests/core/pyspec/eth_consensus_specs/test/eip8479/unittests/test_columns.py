from io import BytesIO

import pytest
from ssz.exceptions import SSZValueError

from eth_consensus_specs.test.context import spec_test, with_phases
from eth_consensus_specs.test.helpers.constants import EIP8479


def column(spec, index=3):
    data = spec.ExtendedBlob(b"".join(bytes([i]) * 2048 for i in range(128)))
    roots = spec.BlobCommitments(data=[spec.compute_blob_merkle_root(data)])
    sidecar = spec.DataColumnSidecar(
        index=index,
        column=spec.DataColumn(data=[spec.Cell(bytes([index]) * 2048)]),
        authentication_paths=spec.CellProofs(
            data=[spec.compute_cell_path(data, spec.ColumnIndex(index))]
        ),
    )
    return sidecar, roots


@with_phases([EIP8479])
@spec_test
def test_full_and_partial_column_authentication(spec, phases):
    sidecar, roots = column(spec)
    assert spec.verify_data_column_sidecar(sidecar, roots)
    partial = spec.PartialDataColumnSidecar(
        cells_present_bitmap=spec.CellsBitList(data=[True]),
        partial_column=sidecar.column,
        authentication_paths=sidecar.authentication_paths,
    )
    assert spec.verify_partial_data_column_sidecar(partial, sidecar.index, roots)
    assert not spec.verify_partial_data_column_sidecar(partial, spec.ColumnIndex(4), roots)
    partial.cells_present_bitmap = spec.CellsBitList(data=[False])
    assert not spec.verify_partial_data_column_sidecar(partial, sidecar.index, roots)
    assert not spec.verify_data_column_sidecar(spec.DataColumnSidecar(), spec.BlobCommitments())
    assert not spec.verify_data_column_sidecar(
        sidecar, spec.BlobCommitments(data=[spec.BlobCommitment()])
    )


@with_phases([EIP8479])
@spec_test
def test_availability_rejects_missing_duplicate_and_wrong_root(spec, phases):
    node_id = spec.NodeID(123)
    count = spec.config.CUSTODY_REQUIREMENT
    selected = [
        index
        for group in spec.get_custody_groups(node_id, max(count, spec.config.SAMPLES_PER_SLOT))
        for index in spec.compute_columns_for_custody_group(group)
    ]
    sidecars = [column(spec, index)[0] for index in selected]
    roots = column(spec)[1]
    root = sidecars[0].beacon_block_root
    original = spec.retrieve_column_sidecars_and_blob_commitments
    supplied = sidecars
    try:
        spec.retrieve_column_sidecars_and_blob_commitments = lambda _: (
            node_id,
            count,
            supplied,
            roots,
        )
        assert spec.is_data_available(root)
        supplied = sidecars[:1]
        assert not spec.is_data_available(root)
        supplied = sidecars[:-1]
        assert not spec.is_data_available(root)
        supplied = sidecars[:-1] + [sidecars[0]]
        assert not spec.is_data_available(root)
        supplied = list(reversed(sidecars))
        assert spec.is_data_available(root)
        sidecars[0].beacon_block_root = spec.Root(b"\x01" * 32)
        supplied = sidecars
        assert not spec.is_data_available(root)
        supplied = []
        roots = spec.BlobCommitments()
        assert spec.is_data_available(root)
    finally:
        spec.retrieve_column_sidecars_and_blob_commitments = original


@with_phases([EIP8479])
@spec_test
def test_engine_protocol_uses_full_roots(spec, phases):
    assert hasattr(spec.ExecutionEngine, "is_valid_blob_commitments")
    assert not hasattr(spec.ExecutionEngine, "is_valid_versioned_hashes")
    assert hasattr(spec.pq.ExecutionEngine, "is_valid_versioned_hashes")


@with_phases([EIP8479])
@spec_test
def test_payload_proof_ssz_roundtrip_and_bound(spec, phases):
    proof = spec.DependencyProof(data=list(b"test-only aggregate bytes"))
    payload = spec.ExecutionPayload(
        dependency_proof=proof,
        dependency_proof_hash=spec.Hash32(b"\x11" * 32),
        block_deps_hash=spec.Hash32(b"\x22" * 32),
    )
    encoded = BytesIO()
    payload.serialize(encoded)
    raw = encoded.getvalue()
    assert spec.ExecutionPayload.deserialize(BytesIO(raw), len(raw)) == payload
    with pytest.raises(SSZValueError):
        spec.DependencyProof.deserialize(BytesIO(), spec.MAX_DEPENDENCY_PROOF_BYTES + 1)


@with_phases([EIP8479])
@spec_test
def test_native_matrix_recovery_binds_each_blob(spec, phases):
    blobs = [spec.Blob(), spec.Blob(bytes([1]) * 131072)]
    matrix = spec.compute_matrix(blobs)
    roots = spec.BlobCommitments(
        data=[
            spec.compute_blob_merkle_root(
                spec.ExtendedBlob(
                    b"".join(bytes(entry.cell) for entry in matrix if entry.row_index == row)
                )
            )
            for row in range(2)
        ]
    )
    partial = [entry for entry in matrix if entry.column_index < 64]
    assert spec.recover_matrix(partial, roots) == matrix
    with pytest.raises(AssertionError):
        spec.recover_matrix(partial + [partial[0]], roots)
    partial[0].authentication_path = matrix[128].authentication_path
    with pytest.raises(AssertionError):
        spec.recover_matrix(partial, roots)
