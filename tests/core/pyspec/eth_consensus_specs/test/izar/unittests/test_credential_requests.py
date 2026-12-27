import pytest
from ssz.exceptions import SSZValueError

from eth_consensus_specs.test.context import (
    expect_assertion_error,
    single_phase,
    spec_test,
    with_izar_and_later,
)

# Runtime revision 08b6bd57e179, credential_deposit_vectors.json, vector with leaf 2781052441.
# The tagged receipt becomes a batch by replacing the log tag with the request type.
DEPOSIT_RECORD = bytes.fromhex(
    "9fbc127cb79f8f0aa6dace40dc28ddb8b157e0a78a755be31ad04c9923a0cbee65cd851d527930960"
    "00102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f2021222324252627"
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    "15cd5b07000000000403020100000000"
)
TOP_UP_RECORD = b"\x42" * 40 + b"\x01" + bytes(7)


@with_izar_and_later
@spec_test
@single_phase
def test_credential_wire_round_trip(spec):
    batches = [b"\x09" + DEPOSIT_RECORD, b"\x0a" + TOP_UP_RECORD]
    requests = spec.get_execution_requests(batches)
    deposit = requests.deposits[0]
    assert deposit.pubkey == DEPOSIT_RECORD[:40]
    assert deposit.vrf_material == bytes(range(40))
    assert deposit.withdrawal_credentials == bytes(range(32))
    assert deposit.sweep_threshold == 123_456_789
    assert deposit.amount == 0x01020304
    assert requests.top_ups[0].pubkey == b"\x42" * 40
    assert requests.top_ups[0].amount == 1
    assert spec.get_execution_requests_list(requests) == batches

    carried = spec.get_parent_execution_requests(requests)
    assert spec.get_payload_execution_requests(carried) == requests
    assert spec.hash_tree_root(carried) != spec.hash_tree_root(requests)
    assert spec.ExecutionRequests.ACTIVE_FIELDS == (0, 1, 1, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 1, 1)


@with_izar_and_later
@spec_test
@single_phase
def test_credential_wire_limits_and_order(spec):
    deposit = b"\x09" + DEPOSIT_RECORD
    top_up = b"\x0a" + TOP_UP_RECORD
    maximum = [b"\x09" + DEPOSIT_RECORD * 32, b"\x0a" + TOP_UP_RECORD * 32]
    assert spec.get_execution_requests_list(spec.get_execution_requests(maximum)) == maximum

    for batch in ([top_up, deposit], [deposit, deposit], [b"\x0a"], [b""]):
        expect_assertion_error(lambda batch=batch: spec.get_execution_requests(batch))

    for prefix, record in ((b"\x09", DEPOSIT_RECORD), (b"\x0a", TOP_UP_RECORD)):
        for data in (record[:-1], record * 33):
            with pytest.raises(SSZValueError):
                spec.get_execution_requests([prefix + data])


@with_izar_and_later
@spec_test
@single_phase
def test_retired_request_types_rejected(spec):
    for prefix, record in ((b"\x00", bytes(192)), (b"\x05", bytes(150)), (b"\x06", bytes(108))):
        expect_assertion_error(lambda batch=prefix + record: spec.get_execution_requests([batch]))

    # The retained types adjacent to the new ones still decode under their Izar meanings.
    retained = [b"\x07" + bytes(40), b"\x08" + bytes(68)]
    requests = spec.get_execution_requests(retained)
    assert len(requests.voluntary_exits) == len(requests.sweep_thresholds) == 1
