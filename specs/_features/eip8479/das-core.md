# EIP-8479 -- Data Availability Sampling Core

*Note*: This document is a work-in-progress for researchers and implementers.

This replaces cell authentication while inheriting custody groups, column
selection and the recovery threshold from PQ's composed PeerDAS specification. A
full sidecar never omits its authentication paths.

## Types and containers

### New `BlobCommitments`

```python
class BlobCommitments(ProgressiveList[BlobCommitment]):
    LIMIT = MAX_BLOB_COMMITMENTS_PER_BLOCK
```

### New `CellProofs`

```python
class CellProofs(ProgressiveList[MerklePath]):
    LIMIT = MAX_BLOB_COMMITMENTS_PER_BLOCK
```

### Modified `DataColumnSidecar`

```python
class DataColumnSidecar(Container):
    index: ColumnIndex
    column: DataColumn
    authentication_paths: CellProofs
    slot: Slot
    beacon_block_root: Root
```

### Modified `MatrixEntry`

```python
class MatrixEntry(Container):
    cell: Cell
    authentication_path: MerklePath
    column_index: ColumnIndex
    row_index: RowIndex
```

## Matrix operations

### New `compute_matrix`

```python
def compute_matrix(blobs: Sequence[Blob]) -> Sequence[MatrixEntry]:
    matrix = []
    for row, blob in enumerate(blobs):
        extended = compute_extended_blob(blob)
        for column in range(NUMBER_OF_COLUMNS):
            matrix.append(
                MatrixEntry(
                    cell=Cell(extended[column * CELL_BYTES : (column + 1) * CELL_BYTES]),
                    authentication_path=compute_cell_path(extended, ColumnIndex(column)),
                    column_index=ColumnIndex(column),
                    row_index=RowIndex(row),
                )
            )
    return matrix
```

### New `recover_matrix`

```python
def recover_matrix(
    partial_matrix: Sequence[MatrixEntry], blob_commitments: BlobCommitments
) -> Sequence[MatrixEntry]:
    assert all(entry.row_index < len(blob_commitments) for entry in partial_matrix)
    matrix = []
    for row, commitment in enumerate(blob_commitments):
        entries = [entry for entry in partial_matrix if entry.row_index == row]
        for entry in entries:
            assert (
                compute_root_from_path(entry.cell, entry.column_index, entry.authentication_path)
                == commitment
            )
        extended = recover_extended_blob(
            [entry.cell for entry in entries], [entry.column_index for entry in entries], commitment
        )
        for column in range(NUMBER_OF_COLUMNS):
            matrix.append(
                MatrixEntry(
                    cell=Cell(extended[column * CELL_BYTES : (column + 1) * CELL_BYTES]),
                    authentication_path=compute_cell_path(extended, ColumnIndex(column)),
                    column_index=ColumnIndex(column),
                    row_index=RowIndex(row),
                )
            )
    return matrix
```
