# EIP-8479 -- Fork Logic

*Note*: This document is a work-in-progress for researchers and implementers.

The DA upgrade follows PQ and does not redo its XMSS registration transition.
This isolated activation profile requires an empty latest KZG bid; it refuses a
non-empty pending bid rather than reinterpret a commitment. A live activation
with an outstanding parent payload requires a separately agreed transition.

## Configs

| Name                   | Value                                 |
| ---------------------- | ------------------------------------- |
| `EIP8479_FORK_VERSION` | `Version("0xe8479000")`               |
| `EIP8479_FORK_EPOCH`   | `Epoch(18446744073709551615)` **TBD** |

### New `upgrade_to_eip8479`

```python
def upgrade_to_eip8479(pre: pq.BeaconState) -> BeaconState:
    # Activation requires an empty latest bid; non-empty KZG roots cannot be converted.
    assert len(pre.latest_execution_payload_bid.blob_kzg_commitments) == 0
    epoch = pq.get_current_epoch(pre)
    return BeaconState(
        genesis_time=pre.genesis_time,
        genesis_validators_root=pre.genesis_validators_root,
        slot=pre.slot,
        fork=Fork(
            previous_version=pre.fork.current_version,
            current_version=EIP8479_FORK_VERSION,
            epoch=epoch,
        ),
        latest_block_header=pre.latest_block_header,
        block_roots=pre.block_roots,
        state_roots=pre.state_roots,
        historical_roots=pre.historical_roots,
        validators=pre.validators,
        balances=pre.balances,
        randao_mixes=pre.randao_mixes,
        slashings=pre.slashings,
        previous_epoch_participation=pre.previous_epoch_participation,
        current_epoch_participation=pre.current_epoch_participation,
        justification_bits=pre.justification_bits,
        previous_justified_checkpoint=pre.previous_justified_checkpoint,
        current_justified_checkpoint=pre.current_justified_checkpoint,
        finalized_checkpoint=pre.finalized_checkpoint,
        inactivity_scores=pre.inactivity_scores,
        latest_block_hash=pre.latest_block_hash,
        next_withdrawal_index=pre.next_withdrawal_index,
        next_withdrawal_validator_index=pre.next_withdrawal_validator_index,
        historical_summaries=pre.historical_summaries,
        deposit_balance_to_consume=pre.deposit_balance_to_consume,
        exit_balance_to_consume=pre.exit_balance_to_consume,
        earliest_exit_epoch=pre.earliest_exit_epoch,
        consolidation_balance_to_consume=pre.consolidation_balance_to_consume,
        earliest_consolidation_epoch=pre.earliest_consolidation_epoch,
        pending_deposits=pre.pending_deposits,
        pending_partial_withdrawals=pre.pending_partial_withdrawals,
        pending_consolidations=pre.pending_consolidations,
        proposer_lookahead=pre.proposer_lookahead,
        builders=pre.builders,
        next_withdrawal_builder_index=pre.next_withdrawal_builder_index,
        execution_payload_availability=pre.execution_payload_availability,
        builder_pending_payments=pre.builder_pending_payments,
        builder_pending_withdrawals=pre.builder_pending_withdrawals,
        latest_execution_payload_bid=ExecutionPayloadBid(
            parent_block_hash=pre.latest_execution_payload_bid.parent_block_hash,
            parent_block_root=pre.latest_execution_payload_bid.parent_block_root,
            block_hash=pre.latest_execution_payload_bid.block_hash,
            prev_randao=pre.latest_execution_payload_bid.prev_randao,
            fee_recipient=pre.latest_execution_payload_bid.fee_recipient,
            gas_limit=pre.latest_execution_payload_bid.gas_limit,
            builder_index=pre.latest_execution_payload_bid.builder_index,
            slot=pre.latest_execution_payload_bid.slot,
            value=pre.latest_execution_payload_bid.value,
            execution_payment=pre.latest_execution_payload_bid.execution_payment,
            blob_commitments=BlobCommitments(),
            execution_requests_root=pre.latest_execution_payload_bid.execution_requests_root,
        ),
        payload_expected_withdrawals=pre.payload_expected_withdrawals,
        ptc_window=pre.ptc_window,
        validator_preregistrations=pre.validator_preregistrations,
        builder_preregistrations=pre.builder_preregistrations,
        aggregation_committee_window=pre.aggregation_committee_window,
    )
```
