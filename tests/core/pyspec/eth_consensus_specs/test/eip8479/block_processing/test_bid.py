from eth_consensus_specs.test.context import expect_assertion_error, spec_state_test, with_phases
from eth_consensus_specs.test.helpers.block import build_empty_block_for_next_slot, sign_block
from eth_consensus_specs.test.helpers.constants import EIP8479
from eth_consensus_specs.test.helpers.execution_payload import (
    build_signed_execution_payload_envelope,
    sign_execution_payload_envelope,
)
from eth_consensus_specs.test.helpers.state import state_transition_and_sign_block


@with_phases([EIP8479])
@spec_state_test
def test_native_empty_block(spec, state):
    yield "pre", state
    block = build_empty_block_for_next_slot(spec, state)
    signed = state_transition_and_sign_block(spec, state, block)
    yield "blocks", [signed]
    yield "post", state


@with_phases([EIP8479])
@spec_state_test
def test_native_bid_duplicate_roots(spec, state):
    block = build_empty_block_for_next_slot(spec, state)
    spec.process_slots(state, block.slot)
    root = spec.BlobCommitment(b"\x42" * 32)
    block.body.signed_execution_payload_bid.message.blob_commitments = spec.BlobCommitments(
        data=[root, root]
    )
    expect_assertion_error(
        lambda: spec.process_execution_payload_bid(state, block.body.signed_execution_payload_bid)
    )


@with_phases([EIP8479])
@spec_state_test
def test_native_xmss_signature_binds_bid_roots(spec, state):
    block = build_empty_block_for_next_slot(spec, state)
    spec.process_slots(state, block.slot)
    block.body.signed_execution_payload_bid.message.blob_commitments = spec.BlobCommitments(
        data=[spec.BlobCommitment(b"\x42" * 32)]
    )
    signed = sign_block(spec, state, block)
    assert spec.verify_block_signature(state, signed)
    signed.message.body.signed_execution_payload_bid.message.blob_commitments[0] = (
        spec.BlobCommitment(b"\x43" * 32)
    )
    assert not spec.verify_block_signature(state, signed)


@with_phases([EIP8479])
@spec_state_test
def test_native_engine_receives_full_roots_and_rejection(spec, state):
    block = build_empty_block_for_next_slot(spec, state)
    roots = spec.BlobCommitments(data=[spec.BlobCommitment(b"\x42" * 32)])
    block.body.signed_execution_payload_bid.message.blob_commitments = roots
    signed = state_transition_and_sign_block(spec, state, block)
    root = spec.hash_tree_root(signed.message)
    envelope = build_signed_execution_payload_envelope(spec, state, root, signed)

    class RejectingEngine:
        request = None

        def verify_and_notify_new_payload(self, request):
            self.request = request
            return False

    proof = spec.DependencyProof(data=list(b"test-only aggregate bytes"))
    envelope.message.payload.dependency_proof = proof
    envelope.message.payload.dependency_proof_hash = spec.Hash32(b"\x99" * 32)
    envelope.message.payload.block_deps_hash = spec.Hash32(b"\x98" * 32)
    envelope = sign_execution_payload_envelope(spec, state, signed, envelope.message)
    engine = RejectingEngine()
    expect_assertion_error(lambda: spec.verify_execution_payload_envelope(state, envelope, engine))
    assert engine.request is not None
    assert engine.request.blob_commitments == roots

    assert engine.request.execution_payload.dependency_proof == proof
    assert engine.request.execution_payload.dependency_proof_hash == spec.Hash32(b"\x99" * 32)
    assert engine.request.execution_payload.block_deps_hash == spec.Hash32(b"\x98" * 32)


@with_phases([EIP8479])
@spec_state_test
def test_native_block_with_roots(spec, state):
    yield "pre", state
    block = build_empty_block_for_next_slot(spec, state)
    block.body.signed_execution_payload_bid.message.blob_commitments = spec.BlobCommitments(
        data=[spec.compute_blob_merkle_root(spec.ExtendedBlob())]
    )
    signed = state_transition_and_sign_block(spec, state, block)
    yield "blocks", [signed]
    yield "post", state
