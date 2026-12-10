# EIP-8479 -- Honest Builder

*Note*: This document is a work-in-progress for researchers and implementers.

Inherit PQ duties and signing. Construct the native bid's `blob_commitments`
from the full root collection returned by the post-quantum blob service, in the
same order used to build all column sidecars. Builders produce exactly one full
sidecar per column and retain a path for every cell. Do not use a legacy KZG
bundle or infer LeanDA validity from the root. Missing proof data prevents an
execution-valid result. The concrete `engine_getBlobsV5` transport remains a
separately versioned Engine dependency.

## Builder duties

### Modified bid construction

Replace Gloas builder bid-construction step 12: set `bid.blob_commitments` to
`blobsbundle.commitments`, preserving the full 32-byte roots and their order.
Require distinct roots and a count within the inherited current-epoch blob
limit. The bundle uses the `BlobsBundle` defined in this fork's validator guide.
All other inherited construction and PQ signing steps remain applicable; the
signed bid authenticates this root collection.
