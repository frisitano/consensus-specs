# PQ PeerDAS experimental availability overlay

*Note*: This document is a work-in-progress for researchers and implementers.

This executable overlay pins EIP-8479 at
`3df20cb6045184b5f318669485b306d32a95f289` and Heze at
`bfc0d92d6f4e025a8c0e46269cee16bdf3ddd977`. It runs in the generated Heze +
EIP-7805 namespace; it is deliberately not registered as a scheduled fork. Its
entry point is `verify_pq_samples`, rather than inherited KZG gossip handlers.
The isolated harness executes these maintained code blocks and the upstream
custody helpers. Existing block validation, signature, fork-choice and network
admission must run before this availability check in a real client.

## Types

`BlobCommitments` and `CellProofs` retain progressive SSZ representation. The
fixed-size `Cell` is inherited. These overlay container names prevent accidental
decoding through a historical KZG schema.

```python
class BlobCommitments(ProgressiveList[Bytes32]):
    pass


class MerklePath(Vector[Bytes32]):
    LENGTH = 7


class CellProofs(ProgressiveList[MerklePath]):
    pass


class PQExecutionPayloadBid(ProgressiveContainer):
    ACTIVE_FIELDS = active_fields(width=13)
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
    inclusion_list_bits: InclusionListBits


class PQDataColumnSidecar(Container):
    index: ColumnIndex
    column: DataColumn
    authentication_paths: CellProofs
    slot: Slot
    beacon_block_root: Root


class PQCellsBitList(BitList):
    LIMIT = MAX_BLOB_COMMITMENTS_PER_BLOCK


class PQPartialDataColumnSidecar(Container):
    cells_present_bitmap: PQCellsBitList
    partial_column: DataColumn
    authentication_paths: CellProofs
```

## Signed-block membership adapter

These experimental containers retain the inherited block/body fields, replacing
only the signed bid type. They are used by the isolated transport harness; this
does not replace the full state transition. Trusted state supplies the expected
slot/parent, proposer/builder indices, public keys and signing domains. The
adapter verifies actual inherited BLS signatures over the complete SSZ objects
and traverses the signed body to obtain the bid. These signatures authenticate
PoC provenance; they are not a new post-quantum signature scheme.

```python
class PQSignedExecutionPayloadBid(Container):
    message: PQExecutionPayloadBid
    signature: BLSSignature


class PQBeaconBlockBody(BeaconBlockBody):
    signed_execution_payload_bid: PQSignedExecutionPayloadBid


class PQBeaconBlock(BeaconBlock):
    body: PQBeaconBlockBody


class PQSignedBeaconBlock(Container):
    message: PQBeaconBlock
    signature: BLSSignature


def authenticate_pq_bid(
    signed_block: PQSignedBeaconBlock,
    proposer_pubkey: BLSPubkey,
    builder_pubkey: BLSPubkey,
    proposer_domain: Domain,
    builder_domain: Domain,
    expected_slot: Slot,
    expected_parent_root: Root,
    proposer_index: ValidatorIndex,
    builder_index: BuilderIndex,
) -> tuple[PQExecutionPayloadBid, Root, Root]:
    block = signed_block.message
    signed_bid = block.body.signed_execution_payload_bid
    bid = signed_bid.message
    if (
        block.slot != expected_slot
        or bid.slot != block.slot
        or block.parent_root != expected_parent_root
        or bid.parent_block_root != block.parent_root
        or block.proposer_index != proposer_index
        or bid.builder_index != builder_index
    ):
        raise ValueError("block or bid provenance")
    if not bls.Verify(
        proposer_pubkey, compute_signing_root(block, proposer_domain), signed_block.signature
    ):
        raise ValueError("block signature")
    if not bls.Verify(
        builder_pubkey, compute_signing_root(bid, builder_domain), signed_bid.signature
    ):
        raise ValueError("bid signature")
    return bid, hash_tree_root(bid), hash_tree_root(block)
```

## Authentication

The caller obtains `bid` from a block whose header, proposer/builder signatures,
parent linkage and payload-bid checks passed. `authenticated_bid_root` must be
the SSZ root from that accepted block; it must never come from a cell provider.
This check binds the entire bid, its blob ordering, slot and block hash. Merkle
cell authentication uses Keccak, while SSZ bid authentication uses SHA-256. The
signed-block adapter above supplies direct membership and signature checks for
the PoC. Full inherited state-transition validity is still an upstream
prerequisite and is not replaced by a cell root match.

```python
def pq_path_root(cell: Cell, index: ColumnIndex, path: MerklePath) -> Bytes32:
    if len(cell) != 2048 or not 0 <= index < 128 or len(path) != 7:
        raise ValueError("invalid cell or path")
    if any(len(sibling) != 32 for sibling in path):
        raise ValueError("invalid sibling")
    value = pq_keccak(b"\x17\x00\x00\x00" + bytes(cell))
    for level, sibling in enumerate(path):
        pair = bytes(sibling) + value if index >> level & 1 else value + bytes(sibling)
        value = pq_keccak(b"\x18\x00\x00\x00" + pair)
    return Bytes32(value)


def verify_pq_bid(
    bid: PQExecutionPayloadBid,
    authenticated_bid_root: Root,
    max_blobs: int,
    max_blob_gas: int,
) -> bool:
    roots = bid.blob_commitments
    return (
        hash_tree_root(bid) == authenticated_bid_root
        and len(roots) == len({bytes(root) for root in roots})
        and len(roots) <= max_blobs
        and len(roots) * 131072 <= max_blob_gas
    )


def verify_pq_column(
    sidecar: PQDataColumnSidecar, bid: PQExecutionPayloadBid, beacon_block_root: Root
) -> bool:
    if not isinstance(sidecar, PQDataColumnSidecar):
        return False
    if sidecar.slot != bid.slot or sidecar.beacon_block_root != beacon_block_root:
        return False
    roots = bid.blob_commitments
    if not 0 <= sidecar.index < 128 or len(roots) == 0:
        return False
    if len(sidecar.column) != len(roots) or len(sidecar.authentication_paths) != len(roots):
        return False
    return all(
        pq_path_root(cell, sidecar.index, path) == bytes(root)
        for cell, path, root in zip(
            sidecar.column, sidecar.authentication_paths, roots, strict=True
        )
    )


def verify_pq_partial(
    sidecar: PQPartialDataColumnSidecar, column_index: ColumnIndex, roots: BlobCommitments
) -> bool:
    if not 0 <= column_index < 128 or len(sidecar.cells_present_bitmap) != len(roots):
        return False
    indices = [i for i, present in enumerate(sidecar.cells_present_bitmap) if present]
    if not indices or len(sidecar.partial_column) != len(indices):
        return False
    if len(sidecar.authentication_paths) != len(indices):
        return False
    return all(
        pq_path_root(cell, column_index, path) == bytes(roots[i])
        for i, cell, path in zip(
            indices, sidecar.partial_column, sidecar.authentication_paths, strict=True
        )
    )
```

## Custody sampling

Use Fulu's inherited `get_custody_groups` and
`compute_columns_for_custody_group`, including
`max(SAMPLES_PER_SLOT, custody_group_count)`. The mainnet profile has 128 groups
and at least eight samples. The minimal profile is a separate test
configuration. This overlay changes authentication, not selection probability,
subnet mapping, recovery threshold or the inherited request-retention schedule.
The transport model supplies only sidecars received before its local deadline.
Missing or delayed selected columns fail the check. Repeated network delivery is
locally deduplicated before this entry point; duplicates in this batch are
rejected.

```python
def verify_pq_samples(
    node_id: NodeID,
    custody_group_count: Uint64,
    sidecars: Sequence[PQDataColumnSidecar],
    bid: PQExecutionPayloadBid,
    authenticated_bid_root: Root,
    beacon_block_root: Root,
    max_blobs: int,
    max_blob_gas: int,
) -> bool:
    if not verify_pq_bid(bid, authenticated_bid_root, max_blobs, max_blob_gas):
        return False
    if not 0 <= custody_group_count <= config.NUMBER_OF_CUSTODY_GROUPS:
        return False
    if len(bid.blob_commitments) == 0:
        return len(sidecars) == 0
    groups = get_custody_groups(node_id, max(config.SAMPLES_PER_SLOT, custody_group_count))
    selected = {
        int(column) for group in groups for column in compute_columns_for_custody_group(group)
    }
    received = {}
    for sidecar in sidecars:
        if not verify_pq_column(sidecar, bid, beacon_block_root):
            return False
        index = int(sidecar.index)
        if index in received:
            return False
        received[index] = sidecar
    return selected <= received.keys()
```

## Unimplemented activation surface

A production fork must replace KZG fields in the complete inherited beacon
state, Engine calls, fork-choice handlers, payload processing, partial-message
grouping and gossip handlers and assign its fork digest. This overlay supplies
executable container/authentication/sampling slices; it does not assert those
activation changes are complete. No Beacon REST delta is needed by the isolated
harness.
