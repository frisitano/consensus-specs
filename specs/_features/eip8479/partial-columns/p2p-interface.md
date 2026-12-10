# EIP-8479 -- Partial Column Networking

*Note*: This document is a work-in-progress for researchers and implementers.

This builds on the header-free Gloas partial-column extension inherited by PQ.
The group ID retains its slot. Set bits select roots in ascending blob order;
every selected cell carries its Merkle path, even for a full bitmap.

## Partial-column validation

### Modified `PartialDataColumnSidecar`

```python
class PartialDataColumnSidecar(Container):
    cells_present_bitmap: CellsBitList
    partial_column: DataColumn
    authentication_paths: CellProofs
```

### Modified `validate_partial_data_column_sidecar_gossip`

```python
def validate_partial_data_column_sidecar_gossip(
    store: Store,
    sidecar: PartialDataColumnSidecar,
    group_id: PartialDataColumnGroupID,
    column_index: ColumnIndex,
) -> None:
    """
    Validate a PartialDataColumnSidecar for gossip propagation on a subnet.
    Raises GossipIgnore or GossipReject on validation failure.
    """
    num_cells_present = get_set_bit_count(sidecar.cells_present_bitmap)

    # [REJECT] The message contains at least one cell
    if num_cells_present == 0:
        raise GossipReject("partial message is semantically empty")

    # [REJECT] The cell count equals the number of set bits in the bitmap
    if len(sidecar.partial_column) != num_cells_present:
        raise GossipReject("number of cells does not match number of set bits")

    # [REJECT] The proof count equals the number of set bits in the bitmap
    if len(sidecar.authentication_paths) != num_cells_present:
        raise GossipReject("number of proofs does not match number of set bits")

    # [IGNORE] The group ID's block has been seen (via gossip or non-gossip sources)
    # (MAY be queued until block is retrieved)
    # (SHOULD queue at least one sidecar per peer per subnet)
    if group_id.beacon_block_root not in store.blocks:
        raise GossipIgnore("group id's block has not been seen")

    # [REJECT] The group ID's block passes validation
    if group_id.beacon_block_root not in store.block_states:
        raise GossipReject("group id's block failed validation")

    block = store.blocks[group_id.beacon_block_root]

    # [REJECT] The group ID's slot matches the slot of the block
    if group_id.slot != block.slot:
        raise GossipReject("group id's slot does not match the block's slot")

    bid = block.body.signed_execution_payload_bid.message

    # [REJECT] The cells present bitmap length equals the number of bid commitments
    if len(sidecar.cells_present_bitmap) != len(bid.blob_commitments):
        raise GossipReject("bitmap length does not match commitments length")

    # [REJECT] The sidecar's cell and proof data passes Merkle verification
    if not verify_partial_data_column_sidecar(sidecar, column_index, bid.blob_commitments):
        raise GossipReject("invalid sidecar authentication paths")
```

### Modified `compute_max_partial_data_column_sidecar_size`

```python
def compute_max_partial_data_column_sidecar_size() -> Uint64:
    """
    Return the maximum size of a serialized ``PartialDataColumnSidecar``
    computed using the largest ``max_blobs_per_block`` value from the blob
    schedule, regardless of whether or not that is the current
    ``max_blobs_per_block``.
    """
    max_blobs = config.MAX_BLOBS_PER_BLOCK_ELECTRA
    for entry in config.BLOB_SCHEDULE:
        max_blobs = max(max_blobs, entry["MAX_BLOBS_PER_BLOCK"])

    sidecar = PartialDataColumnSidecar(
        cells_present_bitmap=CellsBitList(data=[Boolean()] * max_blobs),
        partial_column=DataColumn(data=[Cell()] * max_blobs),
        authentication_paths=CellProofs(data=[MerklePath()] * max_blobs),
    )
    return Uint64(len(ssz_serialize(sidecar)))
```

### New `verify_partial_data_column_sidecar`

```python
def verify_partial_data_column_sidecar(
    sidecar: PartialDataColumnSidecar, column_index: ColumnIndex, blob_commitments: BlobCommitments
) -> bool:
    if not 0 <= column_index < NUMBER_OF_COLUMNS:
        return False
    if len(sidecar.cells_present_bitmap) != len(blob_commitments):
        return False
    indices = [i for i, present in enumerate(sidecar.cells_present_bitmap) if present]
    if (
        not indices
        or len(sidecar.partial_column) != len(indices)
        or len(sidecar.authentication_paths) != len(indices)
    ):
        return False
    return all(
        compute_root_from_path(cell, column_index, path) == blob_commitments[i]
        for i, cell, path in zip(
            indices, sidecar.partial_column, sidecar.authentication_paths, strict=True
        )
    )
```
