# EIP-8479 — Post-Quantum PeerDAS

*Note*: This document is a work-in-progress for researchers and implementers.

This generated feature inherits PQ. EIP-7805 is not a dependency. It preserves
custody selection and sampling parameters while replacing KZG authentication
with fixed-size binary-field encoding and Merkle paths.

## Modules

- [Merkle commitments](merkle-commitments.md): encoding, recovery and
  primitives.
- [DAS core](das-core.md): sidecars, proof lists and matrix helpers.
- [Beacon chain](beacon-chain.md): native bid, processing and payload seam.
- [Networking](p2p-interface.md) and
  [partial columns](partial-columns/p2p-interface.md).
- [Fork choice](fork-choice.md): availability and Engine validity gates.
- [Builder](builder.md) and [validator](validator.md): root/bundle duties.
- [Fork logic](fork.md): unscheduled config and empty-bid upgrade boundary.

## Dependency boundary

The experimental composed execution payload carries the EIP-8288 aggregate and
header commitments. Native EL verification is required in addition to CL
availability. The updated LeanDA guest/API is an external assumption; neither
Merkle authentication nor test-only Engine fixtures establish proof validity.
The transport version and cross-client composition remain experimental.

## Tests

Use the repository's supported environment and test runner:

```sh
make test fork=eip8479 preset=minimal debug=true k=eip8479
make test fork=eip8479 preset=mainnet debug=true k=eip8479
```

The feature-specific tests exercise native block/signing, gossip, availability,
Engine rejection, SSZ proof transport and independent crypto checks. The fork
refuses a nonempty outstanding pre-fork KZG bid at upgrade; use an empty
activation checkpoint for this proof of concept.
