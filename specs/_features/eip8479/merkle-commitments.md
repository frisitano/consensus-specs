# EIP-8479 -- Merkle Commitments

*Note*: This document is a work-in-progress for researchers and implementers.

This specifies EIP-8479's fixed 128-cell commitment tree. The root authenticates
bytes; it does not establish the Reed–Solomon relation or replace a LeanDA
proof. The leaf and inner-node prefixes are distinct, and paths are
leaf-to-root.

## Constants

| Name                      | Value        |
| ------------------------- | ------------ |
| `CELL_BYTES`              | `2048`       |
| `BYTES_PER_EXTENDED_BLOB` | `2**18`      |
| `MERKLE_DEPTH`            | `7`          |
| `PQ_VERSION`              | `0x02`       |
| `MERKLE_LEAF_DOMAIN_V1`   | `0x17000000` |
| `MERKLE_NODE_DOMAIN_V1`   | `0x18000000` |

## Custom types

### New `BlobCommitment`

```python
class BlobCommitment(Bytes32):
    pass
```

### New `MerklePath`

```python
class MerklePath(Vector[Bytes32]):
    LENGTH = MERKLE_DEPTH
```

### New `ExtendedBlob`

```python
class ExtendedBlob(ByteVector):
    LENGTH = BYTES_PER_EXTENDED_BLOB
```

## Merkle authentication

### New `compute_blob_merkle_tree`

```python
def compute_blob_merkle_tree(data: ExtendedBlob) -> Sequence[Sequence[Bytes32]]:
    assert len(data) == BYTES_PER_EXTENDED_BLOB
    nodes = [
        Bytes32(keccak(MERKLE_LEAF_DOMAIN_V1.to_bytes(4, "big") + bytes(data[i : i + CELL_BYTES])))
        for i in range(0, len(data), CELL_BYTES)
    ]
    tree = [nodes]
    while len(nodes) > 1:
        nodes = [
            Bytes32(keccak(MERKLE_NODE_DOMAIN_V1.to_bytes(4, "big") + nodes[i] + nodes[i + 1]))
            for i in range(0, len(nodes), 2)
        ]
        tree.append(nodes)
    return tree
```

### New `compute_blob_merkle_root`

```python
def compute_blob_merkle_root(data: ExtendedBlob) -> BlobCommitment:
    return BlobCommitment(compute_blob_merkle_tree(data)[-1][0])
```

### New `compute_cell_path`

```python
def compute_cell_path(data: ExtendedBlob, column_index: ColumnIndex) -> MerklePath:
    assert 0 <= column_index < NUMBER_OF_COLUMNS
    tree = compute_blob_merkle_tree(data)
    return MerklePath(data=[tree[level][(int(column_index) >> level) ^ 1] for level in range(7)])
```

### New `compute_root_from_path`

```python
def compute_root_from_path(
    cell: Cell, column_index: ColumnIndex, path: MerklePath
) -> BlobCommitment:
    assert len(cell) == CELL_BYTES
    assert 0 <= column_index < NUMBER_OF_COLUMNS
    assert len(path) == 7
    node = Bytes32(keccak(MERKLE_LEAF_DOMAIN_V1.to_bytes(4, "big") + bytes(cell)))
    for level, sibling in enumerate(path):
        left, right = (sibling, node) if (int(column_index) >> level) & 1 else (node, sibling)
        node = Bytes32(keccak(MERKLE_NODE_DOMAIN_V1.to_bytes(4, "big") + left + right))
    return BlobCommitment(node)
```

### New `blob_commitment_to_versioned_hash`

```python
def blob_commitment_to_versioned_hash(commitment: BlobCommitment) -> VersionedHash:
    return VersionedHash(PQ_VERSION.to_bytes(1, "big") + bytes(commitment)[1:])
```

## Reed–Solomon encoding and recovery

### New `field_multiply`

```python
def field_multiply(left: int, right: int) -> int:
    assert 0 <= left < 2**64
    assert 0 <= right < 2**64
    result = 0
    while right:
        if right & 1:
            result ^= left
        right >>= 1
        left <<= 1
        if left >> 64:
            left ^= (1 << 64) | 0x1B
    return result
```

### New `field_inverse`

```python
def field_inverse(value: int) -> int:
    assert value != 0
    result = 1
    exponent = 2**64 - 2
    while exponent:
        if exponent & 1:
            result = field_multiply(result, value)
        value = field_multiply(value, value)
        exponent >>= 1
    return result
```

### New `symbol_scalar`

```python
def symbol_scalar(scalar: int, symbol: int) -> int:
    return field_multiply(scalar, symbol & (2**64 - 1)) | (
        field_multiply(scalar, symbol >> 64) << 64
    )
```

### New `subspace_normalizers`

```python
def subspace_normalizers(levels: int) -> Sequence[int]:
    normalizers = []
    for level in range(levels):
        value = 1 << level
        for constant in normalizers:
            value = field_multiply(value, value ^ constant)
        normalizers.append(value)
    return normalizers
```

### New `subspace_value`

```python
def subspace_value(value: int, normalizers: Sequence[int]) -> int:
    for constant in normalizers:
        value = field_multiply(value, value ^ constant)
    return value
```

### New `additive_interpolate`

```python
def additive_interpolate(
    values: Sequence[int], offset: int, normalizers: Sequence[int], inverses: Sequence[int]
) -> Sequence[int]:
    if len(values) == 1:
        return list(values)
    half = len(values) // 2
    level = half.bit_length() - 1
    left = additive_interpolate(values[:half], offset, normalizers, inverses)
    right = additive_interpolate(values[half:], offset ^ half, normalizers, inverses)
    high = [a ^ b for a, b in zip(left, right, strict=True)]
    scalar = field_multiply(subspace_value(offset, normalizers[:level]), inverses[level])
    return [a ^ symbol_scalar(scalar, b) for a, b in zip(left, high, strict=True)] + high
```

### New `additive_evaluate`

```python
def additive_evaluate(
    coefficients: Sequence[int], offset: int, normalizers: Sequence[int], inverses: Sequence[int]
) -> Sequence[int]:
    if len(coefficients) == 1:
        return list(coefficients)
    half = len(coefficients) // 2
    level = half.bit_length() - 1
    scalar = field_multiply(subspace_value(offset, normalizers[:level]), inverses[level])
    low, high = coefficients[:half], coefficients[half:]
    left = [a ^ symbol_scalar(scalar, b) for a, b in zip(low, high, strict=True)]
    right = [a ^ b for a, b in zip(left, high, strict=True)]
    return additive_evaluate(left, offset, normalizers, inverses) + additive_evaluate(
        right, offset ^ half, normalizers, inverses
    )
```

### New `compute_extended_blob`

```python
def compute_extended_blob(blob: Blob) -> ExtendedBlob:
    assert len(blob) == 131072
    normalizers = subspace_normalizers(13)
    inverses = [field_inverse(value) for value in normalizers]
    values = [int.from_bytes(blob[i : i + 16], "little") for i in range(0, len(blob), 16)]
    coefficients = additive_interpolate(values, 0, normalizers, inverses)
    extension = additive_evaluate(coefficients, 8192, normalizers, inverses)
    return ExtendedBlob(bytes(blob) + b"".join(value.to_bytes(16, "little") for value in extension))
```

### New `recover_extended_blob`

```python
def recover_extended_blob(
    cells: Sequence[Cell], indices: Sequence[ColumnIndex], commitment: BlobCommitment
) -> ExtendedBlob:
    assert 64 <= len(cells) == len(indices) <= NUMBER_OF_COLUMNS
    assert len(set(indices)) == len(indices)
    assert all(0 <= index < NUMBER_OF_COLUMNS for index in indices)
    selected = sorted(zip(indices, cells, strict=True))[:64]
    normalizers = subspace_normalizers(7)
    inverses = [field_inverse(value) for value in normalizers]
    points = [subspace_value(int(index) * 128, normalizers) for index, cell in selected]
    coefficients = [
        additive_interpolate(
            [int.from_bytes(cell[i : i + 16], "little") for i in range(0, CELL_BYTES, 16)],
            int(index) * 128,
            normalizers,
            inverses,
        )
        for index, cell in selected
    ]
    weights = []
    for i, point in enumerate(points):
        denominator = 1
        for j, other in enumerate(points):
            if i != j:
                denominator = field_multiply(denominator, point ^ other)
        weights.append(denominator)
    weights = field_inverse_batch(weights)
    recovered = []
    for column in range(NUMBER_OF_COLUMNS):
        index = next((i for i, (known, cell) in enumerate(selected) if known == column), None)
        if index is not None:
            recovered.append(bytes(selected[index][1]))
            continue
        point = subspace_value(column * 128, normalizers)
        differences = [point ^ known for known in points]
        product = 1
        for difference in differences:
            product = field_multiply(product, difference)
        reciprocals = field_inverse_batch(differences)
        row = [0] * 128
        for weight, reciprocal, values in zip(weights, reciprocals, coefficients, strict=True):
            scalar = field_multiply(product, field_multiply(weight, reciprocal))
            for i, value in enumerate(values):
                row[i] ^= symbol_scalar(scalar, value)
        values = additive_evaluate(row, column * 128, normalizers, inverses)
        recovered.append(b"".join(value.to_bytes(16, "little") for value in values))
    extended = ExtendedBlob(b"".join(recovered))
    assert compute_blob_merkle_root(extended) == commitment
    for index, cell in zip(indices, cells, strict=True):
        assert recovered[index] == bytes(cell)
    return extended
```

### New `field_inverse_batch`

```python
def field_inverse_batch(values: Sequence[int]) -> Sequence[int]:
    prefixes = [1]
    for value in values:
        assert value != 0
        prefixes.append(field_multiply(prefixes[-1], value))
    inverse = field_inverse(prefixes[-1])
    result = [0] * len(values)
    for index in reversed(range(len(values))):
        result[index] = field_multiply(inverse, prefixes[index])
        inverse = field_multiply(inverse, values[index])
    return result
```
