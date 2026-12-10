# EIP-8479 -- Honest Validator

*Note*: This document is a work-in-progress for researchers and implementers.

Inherit PQ duties and signing. Construct the native bid's `blob_commitments`
from the full root collection returned by the post-quantum blob service, in the
same order used to build all column sidecars. Builders produce exactly one full
sidecar per column and retain a path for every cell. Do not use a legacy KZG
bundle or infer LeanDA validity from the root. Missing proof data prevents an
execution-valid result. The concrete `engine_getBlobsV5` transport remains a
separately versioned Engine dependency.

## Validator duties

### New `get_data_column_sidecars`

```python
def get_data_column_sidecars(
    beacon_block_root: Root,
    slot: Slot,
    cells_and_paths: Sequence[tuple[Cells, Sequence[MerklePath]]],
) -> Sequence[DataColumnSidecar]:
    """
    Given a beacon block root and the cells/proofs associated with each blob
    in the corresponding payload, assemble the sidecars which can be
    distributed to peers.
    """
    if len(cells_and_paths) == 0:
        return []

    sidecars = []
    for column_index in range(NUMBER_OF_COLUMNS):
        column_cells = DataColumn()
        column_proofs = CellProofs()
        for cells, proofs in cells_and_paths:
            column_cells.append(cells[column_index])
            column_proofs.append(proofs[column_index])
        sidecars.append(
            # [Modified in Gloas:EIP7732]
            DataColumnSidecar(
                index=ColumnIndex(column_index),
                column=column_cells,
                authentication_paths=column_proofs,
                slot=slot,
                beacon_block_root=beacon_block_root,
            )
        )
    return sidecars
```

### New `get_data_column_sidecars_from_block`

```python
def get_data_column_sidecars_from_block(
    signed_block: SignedBeaconBlock,
    cells_and_paths: Sequence[tuple[Cells, Sequence[MerklePath]]],
) -> Sequence[DataColumnSidecar]:
    """
    Given a signed block and the cells/proofs associated with each blob in the
    block, assemble the sidecars which can be distributed to peers.
    """
    beacon_block_root = hash_tree_root(signed_block.message)
    return get_data_column_sidecars(
        beacon_block_root,
        signed_block.message.slot,
        cells_and_paths,
    )
```

### New `get_data_column_sidecars_from_column_sidecar`

```python
def get_data_column_sidecars_from_column_sidecar(
    sidecar: DataColumnSidecar,
    cells_and_paths: Sequence[tuple[Cells, Sequence[MerklePath]]],
) -> Sequence[DataColumnSidecar]:
    """
    Given a data column sidecar and the cells/proofs associated with each blob
    in the corresponding payload, assemble the sidecars which can be
    distributed to peers.
    """
    return get_data_column_sidecars(
        sidecar.beacon_block_root,
        sidecar.slot,
        cells_and_paths,
    )
```

### Modified `BlobsBundle`

```python
@dataclass
class BlobsBundle:
    commitments: BlobCommitments
    cells_and_paths: Sequence[tuple[Cells, Sequence[MerklePath]]]
```

### New `build_blob_sidecars`

```python
def build_blob_sidecars(
    block: SignedBeaconBlock, bundle: BlobsBundle
) -> Sequence[DataColumnSidecar]:
    bid = block.message.body.signed_execution_payload_bid.message
    assert bundle.commitments == bid.blob_commitments
    sidecars = get_data_column_sidecars_from_block(block, bundle.cells_and_paths)
    assert all(verify_data_column_sidecar(sidecar, bid.blob_commitments) for sidecar in sidecars)
    assert len(sidecars) == (NUMBER_OF_COLUMNS if bid.blob_commitments else 0)
    return sidecars
```

### Modified bid selection and bundle handling

Replace the inherited bid-selection check on `bid.blob_kzg_commitments` with a
check that `bid.blob_commitments` contains distinct roots and has length at most
the inherited current-epoch blob limit. Preserve all inherited signature,
parent, slot, preferences and execution checks.

When handling a selected builder's blob bundle, use this fork's `BlobsBundle`
and `build_blob_sidecars`; do not call the inherited KZG proof construction or
verification procedure. A missing bundle or failed root/path check prevents
sidecar publication. Cell order follows the authenticated bid's commitment
order.
