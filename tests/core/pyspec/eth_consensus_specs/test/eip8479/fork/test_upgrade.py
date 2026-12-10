from eth_consensus_specs.test.context import expect_assertion_error, spec_test, with_phases
from eth_consensus_specs.test.helpers.constants import EIP8479, PQ
from eth_consensus_specs.test.helpers.genesis import create_genesis_state


@with_phases([EIP8479], other_phases=[PQ])
@spec_test
def test_upgrade_preserves_pq_keys_and_refuses_kzg_reinterpretation(spec, phases):
    previous = phases[PQ]
    pre = create_genesis_state(
        previous, [previous.MIN_ACTIVATION_BALANCE] * 64, previous.MIN_ACTIVATION_BALANCE
    )
    post = spec.upgrade_to_eip8479(pre)
    assert post.fork.previous_version == pre.fork.current_version
    assert post.fork.current_version == spec.config.EIP8479_FORK_VERSION
    assert post.validators[0].pubkey == pre.validators[0].pubkey
    assert post.latest_execution_payload_bid.blob_commitments == spec.BlobCommitments()
    pre.latest_execution_payload_bid.blob_kzg_commitments = previous.BlobKZGCommitments(
        data=[previous.KZGCommitment(b"\x42" * 48)]
    )
    expect_assertion_error(lambda: spec.upgrade_to_eip8479(pre))
