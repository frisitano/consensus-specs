# EIP-8479 -- Beacon Chain

*Note*: This document is a work-in-progress for researchers and implementers.

This is a child of PQ, not EIP-7805. The bid keeps its twelve-field progressive
layout, replacing the KZG field with full Merkle roots. XMSS signing, builder
eligibility, parent linkage and payment checks remain native PQ rules. The
additional Engine request field is an experimental full-root seam; a public RPC
method version is not assigned here.

## Containers and processing

### Modified `ExecutionPayloadBid`

```python
class ExecutionPayloadBid(ProgressiveContainer):
    ACTIVE_FIELDS = active_fields(width=12)

    parent_block_hash: Hash32
    parent_block_root: Root
    block_hash: Hash32
    prev_randao: Bytes32
    fee_recipient: ExecutionAddress
    gas_limit: Uint64
    builder_index: BuilderIndex
    slot: Slot
    value: Gwei
    execution_payment: Gwei
    blob_commitments: BlobCommitments
    execution_requests_root: Root
```

### Modified `NewPayloadRequest`

```python
class NewPayloadRequest(ProgressiveContainer):
    ACTIVE_FIELDS = active_fields(width=4)

    execution_payload: ExecutionPayload
    blob_commitments: BlobCommitments
    parent_beacon_block_root: Root
    execution_requests: ExecutionRequests
```

### Modified `process_execution_payload_bid`

```python
def process_execution_payload_bid(
    state: BeaconState,
    signed_bid: SignedExecutionPayloadBid,
) -> None:
    bid = signed_bid.message
    builder_index = bid.builder_index
    amount = bid.value
    assert len(set(bid.blob_commitments)) == len(bid.blob_commitments)

    if builder_index == BUILDER_INDEX_SELF_BUILD:
        assert amount == 0
        # [Modified in PQ:EIP8530]
        assert signed_bid.signature == XMSSSignature()
    else:
        assert is_active_builder(state, builder_index)
        assert state.builders[builder_index].version == PAYLOAD_BUILDER_VERSION
        assert can_builder_cover_bid(state, builder_index, amount)
        assert verify_execution_payload_bid_signature(state, signed_bid)

    assert (
        len(bid.blob_commitments)
        <= get_blob_parameters(get_current_epoch(state)).max_blobs_per_block
    )

    assert bid.slot == state.slot
    assert state.slot > GENESIS_SLOT
    assert bid.parent_block_hash == state.latest_block_hash
    assert bid.block_hash != bid.parent_block_hash
    assert bid.parent_block_root == get_block_root_at_slot(state, state.slot - 1)
    assert bid.prev_randao == get_randao_mix(state, get_current_epoch(state))

    if amount > 0:
        pending_payment = BuilderPendingPayment(
            weight=Gwei(0),
            withdrawal=BuilderPendingWithdrawal(
                fee_recipient=bid.fee_recipient,
                amount=amount,
                builder_index=builder_index,
            ),
            proposer_index=get_beacon_proposer_index(state),
        )
        state.builder_pending_payments[SLOTS_PER_EPOCH + bid.slot % SLOTS_PER_EPOCH] = (
            pending_payment
        )

    state.latest_execution_payload_bid = bid
```

### Constants

| Name                         | Value   |
| ---------------------------- | ------- |
| `MAX_DEPENDENCY_PROOF_BYTES` | `2**20` |

### New `DependencyProof`

```python
class DependencyProof(ByteList):
    LIMIT = MAX_DEPENDENCY_PROOF_BYTES
```

### Modified `ExecutionPayload`

Carry the EIP-8288 header commitments and the received aggregate in the
execution payload. The EL checks both header hashes against the transaction
claims and proof bytes. The CL forwards the complete payload and relies on that
EL verdict; it does not substitute Merkle availability for proof validity. These
are experimental composed-fork fields, not a change to existing public Engine
versions.

```python
class ExecutionPayload(ProgressiveContainer):
    ACTIVE_FIELDS = active_fields(width=22)

    parent_hash: Hash32
    fee_recipient: ExecutionAddress
    state_root: Bytes32
    receipts_root: Bytes32
    logs_bloom: LogsBloom
    prev_randao: Bytes32
    block_number: Uint64
    gas_limit: Uint64
    gas_used: Uint64
    timestamp: Uint64
    extra_data: ExtraData
    base_fee_per_gas: Uint256
    block_hash: Hash32
    # [Modified in Gloas:EIP7688]
    transactions: Transactions
    # [Modified in Gloas:EIP7688]
    withdrawals: Withdrawals
    blob_gas_used: Uint64
    excess_blob_gas: Uint64
    # [New in Gloas:EIP7928]
    block_access_list: BlockAccessList
    # [New in Gloas:EIP7843]
    slot_number: Uint64
    dependency_proof_hash: Hash32
    block_deps_hash: Hash32
    dependency_proof: DependencyProof
```
