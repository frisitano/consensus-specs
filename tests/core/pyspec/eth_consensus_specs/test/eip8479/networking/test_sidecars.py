import pytest

from eth_consensus_specs.test.context import spec_state_test, with_phases
from eth_consensus_specs.test.helpers.block import build_empty_block_for_next_slot
from eth_consensus_specs.test.helpers.constants import EIP8479
from eth_consensus_specs.test.helpers.fork_choice import get_genesis_forkchoice_store_and_block
from eth_consensus_specs.test.helpers.gossip import get_seen
from eth_consensus_specs.test.helpers.state import state_transition_and_sign_block


@with_phases([EIP8479])
@spec_state_test
def test_native_full_and_partial_gossip(spec, state):
    store, _ = get_genesis_forkchoice_store_and_block(spec, state.copy())
    data = spec.ExtendedBlob()
    commitment = spec.compute_blob_merkle_root(data)
    block = build_empty_block_for_next_slot(spec, state)
    block.body.signed_execution_payload_bid.message.blob_commitments = spec.BlobCommitments(
        data=[commitment]
    )
    signed_block = state_transition_and_sign_block(spec, state, block)
    assert spec.verify_block_signature(state, signed_block)
    root = spec.hash_tree_root(signed_block.message)
    # Gossip consumes a context whose beacon block has already passed native processing.
    store.blocks[root] = signed_block.message
    store.block_states[root] = state.copy()
    sidecar = spec.DataColumnSidecar(
        index=3,
        column=spec.DataColumn(data=[spec.Cell()]),
        authentication_paths=spec.CellProofs(
            data=[spec.compute_cell_path(data, spec.ColumnIndex(3))]
        ),
        slot=block.slot,
        beacon_block_root=root,
    )
    seen = get_seen(spec)
    now = spec.Uint64((spec.compute_time_at_slot(state.genesis_time, block.slot) + 1) * 1000)
    subnet = spec.compute_subnet_for_data_column_sidecar(sidecar.index)
    spec.validate_data_column_sidecar_gossip(seen, store, sidecar, now, subnet)
    with pytest.raises(spec.GossipIgnore):
        spec.validate_data_column_sidecar_gossip(seen, store, sidecar, now, subnet)
    with pytest.raises(spec.GossipReject):
        spec.validate_data_column_sidecar_gossip(
            get_seen(spec),
            store,
            sidecar,
            now,
            spec.SubnetID((int(subnet) + 1) % spec.config.DATA_COLUMN_SIDECAR_SUBNET_COUNT),
        )
    partial = spec.PartialDataColumnSidecar(
        cells_present_bitmap=spec.CellsBitList(data=[True]),
        partial_column=sidecar.column,
        authentication_paths=sidecar.authentication_paths,
    )
    group = spec.PartialDataColumnGroupID(beacon_block_root=root, slot=block.slot)
    spec.validate_partial_data_column_sidecar_gossip(store, partial, group, sidecar.index)
    partial.authentication_paths[0][0] = spec.Bytes32(b"\xff" * 32)
    with pytest.raises(spec.GossipReject):
        spec.validate_partial_data_column_sidecar_gossip(store, partial, group, sidecar.index)


@with_phases([EIP8479])
@spec_state_test
def test_duplicate_bid_roots_rejected_before_gossip_caches(spec, state):
    seen = get_seen(spec)
    store, _ = get_genesis_forkchoice_store_and_block(spec, state.copy())
    block = build_empty_block_for_next_slot(spec, state)
    signed_bid = block.body.signed_execution_payload_bid
    root = spec.BlobCommitment(b"\x11" * 32)
    signed_bid.message.blob_commitments = spec.BlobCommitments(data=[root, root])
    before = repr(seen)
    with pytest.raises(spec.GossipReject, match="duplicate blob commitments"):
        spec.validate_execution_payload_bid_gossip(seen, store, signed_bid, spec.Uint64(0))
    with pytest.raises(spec.GossipReject, match="duplicate blob commitments"):
        spec.validate_beacon_block_gossip(
            seen, store, spec.SignedBeaconBlock(message=block), spec.Uint64(0)
        )
    assert repr(seen) == before
