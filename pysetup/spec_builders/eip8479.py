from pysetup.constants import EIP8479

from .base import BaseSpecBuilder
from .gloas import GloasSpecBuilder


class EIP8479SpecBuilder(BaseSpecBuilder):
    fork: str = EIP8479

    @classmethod
    def imports(cls, preset_name: str):
        return f"""
from eth_hash.auto import keccak
from eth_consensus_specs.pq import {preset_name} as pq
"""

    @classmethod
    def deprecate_functions(cls) -> set[str]:
        return {
            "ExecutionEngine.is_valid_versioned_hashes",
            "verify_data_column_sidecar_kzg_proofs",
            "verify_partial_data_column_sidecar_kzg_proofs",
        }

    @classmethod
    def sundry_functions(cls) -> str:
        return """
def retrieve_column_sidecars_and_blob_commitments(
    beacon_block_root: Root,
) -> tuple[NodeID, Uint64, Sequence[DataColumnSidecar], BlobCommitments]:
    raise NotImplementedError("requires the node's custody selection and authenticated bid")
"""

    @classmethod
    def execution_engine_cls(cls) -> str:
        # Keep the inherited test-only no-op engine aligned with the new protocol.
        return GloasSpecBuilder.execution_engine_cls().replace(
            "is_valid_versioned_hashes", "is_valid_blob_commitments"
        )
