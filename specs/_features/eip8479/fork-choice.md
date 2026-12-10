# EIP-8479 -- Fork Choice

*Note*: This document is a work-in-progress for researchers and implementers.

Availability uses the inherited custody procedure and the new sidecar checks.
The Engine request carries the full roots from the authenticated bid; neither
implies dependency-proof validity.

## Fork-choice helpers

### Modified `is_data_available`

```python
def is_data_available(beacon_block_root: Root) -> bool:
    # Node identity and custody count are local configuration; roots come from the
    # authenticated bid. Compute the inherited sampling selection here.
    node_id, custody_group_count, sidecars, commitments = (
        retrieve_column_sidecars_and_blob_commitments(beacon_block_root)
    )
    if not commitments:
        return len(sidecars) == 0
    groups = get_custody_groups(node_id, max(SAMPLES_PER_SLOT, custody_group_count))
    selected = {column for group in groups for column in compute_columns_for_custody_group(group)}
    if len(sidecars) != len(selected) or {sidecar.index for sidecar in sidecars} != selected:
        return False
    return all(
        sidecar.beacon_block_root == beacon_block_root
        and verify_data_column_sidecar(sidecar, commitments)
        for sidecar in sidecars
    )
```

### Modified `verify_execution_payload_envelope`

```python
def verify_execution_payload_envelope(
    state: BeaconState,
    signed_envelope: SignedExecutionPayloadEnvelope,
    execution_engine: ExecutionEngine,
) -> None:
    envelope = signed_envelope.message
    payload = envelope.payload

    # Verify signature
    assert verify_execution_payload_envelope_signature(state, signed_envelope)

    # Verify consistency with the beacon block
    header = state.latest_block_header.copy()
    header.state_root = hash_tree_root(state)
    assert envelope.beacon_block_root == hash_tree_root(header)
    assert envelope.parent_beacon_block_root == state.latest_block_header.parent_root

    # Verify consistency with the committed bid
    bid = state.latest_execution_payload_bid
    assert envelope.builder_index == bid.builder_index
    assert payload.prev_randao == bid.prev_randao
    assert payload.gas_limit == bid.gas_limit
    assert payload.block_hash == bid.block_hash
    assert hash_tree_root(envelope.execution_requests) == bid.execution_requests_root

    # Verify the execution payload is valid
    assert payload.slot_number == state.slot
    assert payload.parent_hash == state.latest_block_hash
    assert payload.timestamp == compute_time_at_slot(state.genesis_time, state.slot)
    assert hash_tree_root(payload.withdrawals) == hash_tree_root(state.payload_expected_withdrawals)

    assert execution_engine.verify_and_notify_new_payload(
        NewPayloadRequest(
            execution_payload=payload,
            blob_commitments=bid.blob_commitments,
            parent_beacon_block_root=envelope.parent_beacon_block_root,
            execution_requests=envelope.execution_requests,
        )
    )
```

### Modified `ExecutionEngine`

Remove `is_valid_versioned_hashes`. Its replacement checks full-root membership
against the authenticated bid without requiring transaction/bid ordering to
match. A successful membership check does not replace execution or dependency
proof validation.

```python
def is_valid_blob_commitments(
    self: ExecutionEngine, new_payload_request: NewPayloadRequest
) -> bool:
    raise NotImplementedError
```

### Modified `on_execution_payload_envelope`

```python
def on_execution_payload_envelope(
    store: Store, signed_envelope: SignedExecutionPayloadEnvelope
) -> None:
    envelope = signed_envelope.message
    assert envelope.beacon_block_root in store.block_states
    state = store.block_states[envelope.beacon_block_root]

    # An authenticated empty bid requires no column retrieval. Nonempty bids
    # retain the inherited sampling gate before any Engine validity verdict.
    if state.latest_execution_payload_bid.blob_commitments:
        assert is_data_available(envelope.beacon_block_root)

    verify_execution_payload_envelope(state, signed_envelope, EXECUTION_ENGINE)
    store.payloads[envelope.beacon_block_root] = envelope
```
