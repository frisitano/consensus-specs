from eth_consensus_specs.test.context import expect_assertion_error, spec_state_test, with_phases
from eth_consensus_specs.test.helpers.block import build_empty_block_for_next_slot
from eth_consensus_specs.test.helpers.constants import EIP8479
from eth_consensus_specs.test.helpers.execution_payload import (
    build_signed_execution_payload_envelope,
)
from eth_consensus_specs.test.helpers.fork_choice import (
    get_genesis_forkchoice_store_and_block,
    tick_store_to_slot,
)
from eth_consensus_specs.test.helpers.state import state_transition_and_sign_block


@with_phases([EIP8479])
@spec_state_test
def test_payload_handler_requires_selected_data_and_engine_validity(spec, state):
    store, _ = get_genesis_forkchoice_store_and_block(spec, state.copy())
    data = spec.ExtendedBlob()
    roots = spec.BlobCommitments(data=[spec.compute_blob_merkle_root(data)])
    block = build_empty_block_for_next_slot(spec, state)
    block.body.signed_execution_payload_bid.message.blob_commitments = roots
    signed = state_transition_and_sign_block(spec, state, block)
    root = spec.hash_tree_root(signed.message)
    tick_store_to_slot(spec, store, block.slot, [])
    spec.on_block(store, signed)
    assert root in store.block_states
    envelope = build_signed_execution_payload_envelope(spec, state, root, signed)
    node_id = spec.NodeID(123)
    count = spec.config.CUSTODY_REQUIREMENT
    indices = [
        index
        for group in spec.get_custody_groups(node_id, max(count, spec.config.SAMPLES_PER_SLOT))
        for index in spec.compute_columns_for_custody_group(group)
    ]
    sidecars = [
        spec.DataColumnSidecar(
            index=index,
            column=spec.DataColumn(data=[spec.Cell()]),
            authentication_paths=spec.CellProofs(data=[spec.compute_cell_path(data, index)]),
            slot=block.slot,
            beacon_block_root=root,
        )
        for index in indices
    ]
    supplied = []
    original_retrieve = spec.retrieve_column_sidecars_and_blob_commitments
    original_engine = spec.EXECUTION_ENGINE

    class Engine:
        valid = False
        request = None

        def verify_and_notify_new_payload(self, request):
            self.request = request
            return self.valid

    engine = Engine()
    try:
        spec.EXECUTION_ENGINE = engine
        spec.retrieve_column_sidecars_and_blob_commitments = lambda block_root: (
            node_id,
            count,
            supplied,
            store.blocks[block_root].body.signed_execution_payload_bid.message.blob_commitments,
        )
        expect_assertion_error(lambda: spec.on_execution_payload_envelope(store, envelope))
        assert root not in store.payloads
        assert engine.request is None
        supplied = sidecars
        expect_assertion_error(lambda: spec.on_execution_payload_envelope(store, envelope))
        assert root not in store.payloads
        assert engine.request.blob_commitments == roots
        engine.valid = True
        spec.on_execution_payload_envelope(store, envelope)
        assert store.payloads[root] == envelope.message
    finally:
        spec.EXECUTION_ENGINE = original_engine
        spec.retrieve_column_sidecars_and_blob_commitments = original_retrieve


@with_phases([EIP8479])
@spec_state_test
def test_empty_bid_handler_skips_retrieval_but_requires_engine(spec, state):
    store, _ = get_genesis_forkchoice_store_and_block(spec, state.copy())
    block = build_empty_block_for_next_slot(spec, state)
    signed = state_transition_and_sign_block(spec, state, block)
    root = spec.hash_tree_root(signed.message)
    tick_store_to_slot(spec, store, block.slot, [])
    spec.on_block(store, signed)
    envelope = build_signed_execution_payload_envelope(spec, state, root, signed)
    original_retrieve = spec.retrieve_column_sidecars_and_blob_commitments
    original_engine = spec.EXECUTION_ENGINE

    def unexpected_retrieval(_):
        raise AssertionError("empty authenticated bid must not retrieve cells")

    class Engine:
        valid = False

        def verify_and_notify_new_payload(self, request):
            assert not request.blob_commitments
            return self.valid

    engine = Engine()
    try:
        spec.retrieve_column_sidecars_and_blob_commitments = unexpected_retrieval
        spec.EXECUTION_ENGINE = engine
        expect_assertion_error(lambda: spec.on_execution_payload_envelope(store, envelope))
        assert root not in store.payloads
        engine.valid = True
        spec.on_execution_payload_envelope(store, envelope)
        assert root in store.payloads
    finally:
        spec.retrieve_column_sidecars_and_blob_commitments = original_retrieve
        spec.EXECUTION_ENGINE = original_engine
