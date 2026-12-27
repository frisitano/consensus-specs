from eth_consensus_specs.test.context import (
    expect_assertion_error,
    spec_configured_state_test,
    spec_state_test,
    with_izar_and_later,
)
from eth_consensus_specs.test.helpers.block import build_empty_block_for_next_slot
from eth_consensus_specs.test.helpers.deposits import prepare_deposit_request
from eth_consensus_specs.test.helpers.izar.attesting_set import (
    advance_past_shard_committee_period,
)
from eth_consensus_specs.test.helpers.keys import (
    get_vrf_root,
    pubkeys,
    xmss_pubkeys,
)
from eth_consensus_specs.test.helpers.withdrawals import (
    set_parent_block_empty,
    set_parent_block_full,
)

ADDRESS = b"\x22" * 20


def run_parent_execution_payload_processing(spec, state, requests, requests_root=None, valid=True):
    """
    Commit ``requests``, or ``requests_root`` if given, to a full parent and
    process ``requests`` through the next block.
    """
    set_parent_block_full(spec, state)
    if requests_root is None:
        requests_root = spec.hash_tree_root(spec.get_payload_execution_requests(requests))
    state.latest_execution_payload_bid.execution_requests_root = requests_root

    block = build_empty_block_for_next_slot(spec, state)
    block.body.parent_execution_requests = requests
    spec.process_slots(state, block.slot)

    yield "pre", state
    yield "block", block

    if not valid:
        expect_assertion_error(lambda: spec.process_parent_execution_payload(state, block))
        yield "post", None
        return

    spec.process_parent_execution_payload(state, block)
    yield "post", state


def advance_to_last_pre_fork_slot(spec, state):
    """
    Advance to the last slot before the fork, so that the next block is the
    first of the fork and its parent is from before it. The test yields no
    state from before the fork, so each state it yields is of the fork that the
    config schedules at its slot.
    """
    fork_epoch = spec.config.IZAR_FORK_EPOCH
    state.fork = spec.Fork(
        previous_version=spec.config.HEZE_FORK_VERSION,
        current_version=spec.config.IZAR_FORK_VERSION,
        epoch=fork_epoch,
    )
    spec.process_slots(state, spec.compute_start_slot_at_epoch(fork_epoch) - 1)
    assert spec.compute_epoch_at_slot(state.latest_execution_payload_bid.slot) < fork_epoch


def get_heze_requests_root(spec, requests):
    """
    The root of ``requests`` as the Heze ``ExecutionRequests`` that the bid of a
    parent from before the fork commits to.
    """
    return spec.compute_pre_fork_execution_requests_root(requests)


def prepare_new_validator_deposit_requests(spec, state):
    return spec.heze.DepositRequests(
        data=[
            prepare_deposit_request(
                spec, len(state.validators), spec.MIN_ACTIVATION_BALANCE, signed=True
            )
        ]
    )


def prepare_validator_pq_registration_requests(spec, state, validator_index):
    state.validators[validator_index].execution_address = ADDRESS
    return spec.ValidatorPQRegistrationRequests(
        data=[
            spec.ValidatorPQRegistrationRequest(
                source_address=ADDRESS,
                validator_pubkey=pubkeys[validator_index],
                pq_data=b"\x33" * 80,
            )
        ]
    )


@with_izar_and_later
@spec_state_test
def test_parent_payload_credential_funding(spec, state):
    new_key = xmss_pubkeys[len(state.validators)]
    known_key = state.validators[0].pubkey
    initial = spec.DepositRequest(
        pubkey=new_key,
        vrf_material=get_vrf_root(len(state.validators)),
        withdrawal_credentials=spec.ETH1_ADDRESS_WITHDRAWAL_PREFIX + bytes(11) + ADDRESS,
        sweep_threshold=spec.MIN_ACTIVATION_BALANCE,
        amount=2 * spec.MIN_ACTIVATION_BALANCE,
    )
    requests = spec.ParentExecutionRequests(
        credential_deposits=spec.DepositRequests.of(initial),
        credential_top_ups=spec.TopUpRequests.of(
            spec.TopUpRequest(pubkey=b"\x42" * 40, amount=1),
            spec.TopUpRequest(pubkey=new_key, amount=123),
            spec.TopUpRequest(pubkey=known_key, amount=456),
        ),
    )
    pre_count = len(state.pending_deposits)
    pre_balance = state.balances[0]
    yield from run_parent_execution_payload_processing(spec, state, requests)

    deposit, top_up = list(state.pending_deposits)[pre_count:]
    assert deposit.is_credential_deposit
    assert deposit.slot == top_up.slot == state.slot
    assert top_up.is_credential_top_up
    assert top_up.pubkey == spec.XMSS_DEPOSIT_PREFIX + known_key
    assert top_up.amount == 456

    # Applying funding leaves an existing validator's settings alone.
    known_validator = state.validators[0].copy()
    applied = state.copy()
    spec.apply_pending_deposit(applied, deposit)
    spec.apply_pending_deposit(applied, top_up)
    assert applied.validators[-1].pubkey == new_key
    assert applied.validators[-1].vrf_root == initial.vrf_material
    assert applied.validators[-1].max_effective_balance == initial.sweep_threshold
    assert applied.validators[-1].effective_balance == initial.sweep_threshold
    assert applied.balances[-1] == initial.amount
    assert applied.validators[-1].execution_address == ADDRESS
    assert applied.validators[0] == known_validator
    assert applied.balances[0] == pre_balance + 456


@with_izar_and_later
@spec_state_test
def test_post_fork_parent_rejects_retired_requests(spec, state):
    requests = spec.ParentExecutionRequests(
        deposits=spec.heze.DepositRequests.of(spec.heze.DepositRequest()),
        validator_pq_registrations=spec.ValidatorPQRegistrationRequests.of(
            spec.ValidatorPQRegistrationRequest()
        ),
        builder_pq_registrations=spec.BuilderPQRegistrationRequests.of(
            spec.BuilderPQRegistrationRequest()
        ),
    )
    yield from run_parent_execution_payload_processing(
        spec,
        state,
        requests,
        requests_root=spec.hash_tree_root(spec.ExecutionRequests()),
        valid=False,
    )


@with_izar_and_later
@spec_state_test
def test_parent_payload_voluntary_exit_request(spec, state):
    advance_past_shard_committee_period(spec, state)
    validator_index = 0
    requests = spec.ParentExecutionRequests(
        voluntary_exits=spec.VoluntaryExitRequests(
            data=[spec.VoluntaryExitRequest(pubkey=xmss_pubkeys[validator_index])]
        ),
    )

    yield from run_parent_execution_payload_processing(spec, state, requests)

    assert state.validators[validator_index].exit_epoch < spec.FAR_FUTURE_EPOCH


@with_izar_and_later
@spec_state_test
def test_max_voluntary_exit_requests(spec, state):
    requests = spec.ParentExecutionRequests(
        voluntary_exits=spec.VoluntaryExitRequests(
            data=[spec.VoluntaryExitRequest()] * spec.MAX_VOLUNTARY_EXIT_REQUESTS_PER_PAYLOAD
        ),
    )

    yield from run_parent_execution_payload_processing(spec, state, requests)


@with_izar_and_later
@spec_state_test
def test_invalid_post_fork_parent_committed_as_heze_type(spec, state):
    """
    The bid of a parent from after the fork commits to the Izar
    ``ExecutionRequests``, so the root of the Heze type does not match.
    """
    requests = spec.ParentExecutionRequests(
        withdrawals=spec.WithdrawalRequests(
            data=[
                spec.WithdrawalRequest(
                    source_address=ADDRESS,
                    validator_pubkey=spec.XMSS_DEPOSIT_PREFIX + state.validators[0].pubkey,
                    amount=spec.FULL_EXIT_REQUEST_AMOUNT,
                )
            ]
        )
    )
    heze_root = get_heze_requests_root(spec, requests)
    assert heze_root != spec.hash_tree_root(requests)

    yield from run_parent_execution_payload_processing(
        spec, state, requests, requests_root=heze_root, valid=False
    )


@with_izar_and_later
@spec_configured_state_test({"IZAR_FORK_EPOCH": 1}, activate_at_genesis=True)
def test_pre_fork_parent_committed_as_heze_type(spec, state):
    """
    The bid of a full parent from before the fork commits to the Heze
    ``ExecutionRequests``. Retired deposits and registrations have no
    effect. The existing pending deposit and retained builder funding remain.
    """
    advance_to_last_pre_fork_slot(spec, state)
    validator_index = 0
    builder = state.builders[0]
    balance = builder.balance
    state.pending_deposits.append(
        spec.PendingDeposit(
            pubkey=spec.XMSS_DEPOSIT_PREFIX + state.validators[0].pubkey,
            amount=spec.MIN_ACTIVATION_BALANCE,
            slot=state.slot,
        )
    )
    pre_pending_deposits = state.pending_deposits.copy()
    deposits = prepare_new_validator_deposit_requests(spec, state)
    assert not spec.is_legacy_pubkey(deposits[0].pubkey)
    requests = spec.ParentExecutionRequests(
        deposits=deposits,
        validator_pq_registrations=prepare_validator_pq_registration_requests(
            spec, state, validator_index
        ),
        builder_deposits=spec.BuilderDepositRequests.of(
            spec.BuilderDepositRequest(
                pubkey=spec.XMSS_DEPOSIT_PREFIX + builder.pubkey,
                withdrawal_credentials=spec.BUILDER_WITHDRAWAL_PREFIX + bytes(11) + ADDRESS,
                amount=1,
            )
        ),
    )
    heze_root = get_heze_requests_root(spec, requests)
    assert heze_root != spec.hash_tree_root(requests)

    yield from run_parent_execution_payload_processing(
        spec, state, requests, requests_root=heze_root
    )

    assert state.pending_deposits == pre_pending_deposits
    assert state.builders[0].balance == balance + 1
    assert state.validators[validator_index].pubkey != b"\x33" * 40


@with_izar_and_later
@spec_configured_state_test({"IZAR_FORK_EPOCH": 1}, activate_at_genesis=True)
def test_invalid_pre_fork_parent_committed_as_izar_type(spec, state):
    """
    The Izar root of a pre-fork parent's requests does not match its bid.
    """
    advance_to_last_pre_fork_slot(spec, state)
    requests = spec.ParentExecutionRequests(
        deposits=prepare_new_validator_deposit_requests(spec, state)
    )

    yield from run_parent_execution_payload_processing(
        spec, state, requests, requests_root=spec.hash_tree_root(requests), valid=False
    )


@with_izar_and_later
@spec_configured_state_test({"IZAR_FORK_EPOCH": 1}, activate_at_genesis=True)
def test_invalid_pre_fork_parent_voluntary_exit_request(spec, state):
    """
    A parent from before the fork cannot have voluntary exit requests, which
    the Heze type its bid commits to does not hold.
    """
    advance_to_last_pre_fork_slot(spec, state)
    requests = spec.ParentExecutionRequests(
        voluntary_exits=spec.VoluntaryExitRequests(
            data=[spec.VoluntaryExitRequest(pubkey=xmss_pubkeys[0])]
        ),
    )

    yield from run_parent_execution_payload_processing(
        spec, state, requests, requests_root=get_heze_requests_root(spec, requests), valid=False
    )


@with_izar_and_later
@spec_configured_state_test({"IZAR_FORK_EPOCH": 1}, activate_at_genesis=True)
def test_invalid_pre_fork_parent_sweep_threshold_request(spec, state):
    """
    A parent from before the fork cannot have sweep threshold requests, which
    the Heze type its bid commits to does not hold.
    """
    advance_to_last_pre_fork_slot(spec, state)
    requests = spec.ParentExecutionRequests(
        sweep_thresholds=spec.SweepThresholdRequests(
            data=[spec.SetSweepThresholdRequest(validator_pubkey=xmss_pubkeys[0])]
        ),
    )

    yield from run_parent_execution_payload_processing(
        spec, state, requests, requests_root=get_heze_requests_root(spec, requests), valid=False
    )


@with_izar_and_later
@spec_state_test
def test_empty_parent_rejects_credential_funding(spec, state):
    set_parent_block_empty(spec, state)
    block = build_empty_block_for_next_slot(spec, state)
    block.body.parent_execution_requests = spec.ParentExecutionRequests(
        credential_deposits=spec.DepositRequests.of(spec.DepositRequest())
    )
    spec.process_slots(state, block.slot)
    yield "pre", state
    yield "block", block
    expect_assertion_error(lambda: spec.process_parent_execution_payload(state, block))
    yield "post", None


@with_izar_and_later
@spec_configured_state_test({"IZAR_FORK_EPOCH": 1}, activate_at_genesis=True)
def test_full_heze_parent_rejects_credential_funding(spec, state):
    advance_to_last_pre_fork_slot(spec, state)
    requests = spec.ParentExecutionRequests(
        credential_top_ups=spec.TopUpRequests.of(spec.TopUpRequest())
    )
    yield from run_parent_execution_payload_processing(
        spec, state, requests, requests_root=get_heze_requests_root(spec, requests), valid=False
    )


@with_izar_and_later
@spec_state_test
def test_pq_builder_onboarding_from_full_parent(spec, state):
    # Runtime revision 2911559a builder vector 0, with its LOG0 tag replaced by the wire type.
    batch = bytes.fromhex(
        "0bdb567970af0296fbad20a480c429807b5d766d7ad02f32b44e99afb04b3e6c6a3ac42ad2f7569ebd"
        "0102030405060708090a0b0c0d0e0f10111213140100000000000000"
    )
    payload = spec.get_execution_requests([batch])
    request = payload.pq_builder_deposits[0]
    assert spec.get_execution_requests_list(payload) == [batch]

    # Same key with different controller/amount must not add credit or replace control.
    duplicate = request.copy()
    duplicate.controller = spec.ExecutionAddress(b"\xff" * 20)
    duplicate.amount = spec.Gwei(99)
    payload.pq_builder_deposits.append(duplicate)
    requests = spec.get_parent_execution_requests(payload)
    assert spec.get_payload_execution_requests(requests) == payload
    pre_pending = state.pending_deposits.copy()
    pre_balances = state.balances.copy()

    yield from run_parent_execution_payload_processing(spec, state, requests)

    keys = [builder.pubkey for builder in state.builders]
    assert keys.count(request.pubkey) == 1
    index = spec.BuilderIndex(keys.index(request.pubkey))
    builder = state.builders[index]
    assert builder.execution_address == request.controller
    assert builder.balance == request.amount
    assert builder.deposit_epoch == spec.get_current_epoch(state)
    assert builder.withdrawable_epoch == spec.FAR_FUTURE_EPOCH
    assert not spec.is_active_builder(state, index)
    assert state.pending_deposits == pre_pending
    assert state.balances == pre_balances


@with_izar_and_later
@spec_configured_state_test({"IZAR_FORK_EPOCH": 1}, activate_at_genesis=True)
def test_full_heze_parent_rejects_pq_builder_funding(spec, state):
    advance_to_last_pre_fork_slot(spec, state)
    requests = spec.ParentExecutionRequests(
        pq_builder_deposits=spec.PQBuilderDepositRequests.of(spec.PQBuilderDepositRequest())
    )
    yield from run_parent_execution_payload_processing(
        spec, state, requests, requests_root=get_heze_requests_root(spec, requests), valid=False
    )


@with_izar_and_later
@spec_state_test
def test_pq_builder_top_up_only_credits_preexisting_eligible_builder(spec, state):
    spec.process_slots(state, 2 * spec.SLOTS_PER_EPOCH)
    state.finalized_checkpoint.epoch = spec.Epoch(1)
    existing_key = spec.XMSSPubkey(b"\x81" * 40)
    new_key = spec.XMSSPubkey(b"\x82" * 40)
    unknown_key = spec.XMSSPubkey(b"\x83" * 40)
    controller = spec.ExecutionAddress(b"\x84" * 20)
    spec.add_builder_to_registry(
        state, existing_key, spec.PAYLOAD_BUILDER_VERSION, controller, spec.Gwei(10), spec.Slot(0)
    )
    payload = spec.ExecutionRequests(
        pq_builder_deposits=spec.PQBuilderDepositRequests.of(
            spec.PQBuilderDepositRequest(pubkey=new_key, controller=controller, amount=20)
        ),
        pq_builder_top_ups=spec.PQBuilderTopUpRequests.of(
            spec.PQBuilderTopUpRequest(pubkey=existing_key, controller=controller, amount=1),
            spec.PQBuilderTopUpRequest(pubkey=unknown_key, controller=controller, amount=2),
            spec.PQBuilderTopUpRequest(pubkey=new_key, controller=controller, amount=3),
        ),
    )
    batches = spec.get_execution_requests_list(payload)
    assert [batch[0] for batch in batches] == [0x0B, 0x0C]
    assert spec.get_execution_requests(batches) == payload
    requests = spec.get_parent_execution_requests(payload)
    yield from run_parent_execution_payload_processing(spec, state, requests)

    builders = {builder.pubkey: builder for builder in state.builders}
    assert builders[existing_key].balance == 11
    assert builders[new_key].balance == 20
    assert unknown_key not in builders
    assert builders[existing_key].execution_address == controller


@with_izar_and_later
@spec_state_test
def test_pq_builder_funding_aggregate_cap(spec, state):
    requests = spec.ParentExecutionRequests(
        pq_builder_deposits=spec.PQBuilderDepositRequests.of(*[spec.PQBuilderDepositRequest()] * 3),
        pq_builder_top_ups=spec.PQBuilderTopUpRequests.of(*[spec.PQBuilderTopUpRequest()] * 2),
    )
    expect_assertion_error(
        lambda: spec.get_execution_requests(
            [
                spec.PQ_BUILDER_DEPOSIT_REQUEST_TYPE
                + spec.ssz_serialize(requests.pq_builder_deposits),
                spec.PQ_BUILDER_TOP_UP_REQUEST_TYPE
                + spec.ssz_serialize(requests.pq_builder_top_ups),
            ]
        )
    )
    yield from run_parent_execution_payload_processing(
        spec, state, requests, requests_root=spec.Root(), valid=False
    )


@with_izar_and_later
@spec_state_test
def test_pq_builder_top_up_rechecks_controller_and_same_parent_exit(spec, state):
    spec.process_slots(state, 2 * spec.SLOTS_PER_EPOCH)
    state.finalized_checkpoint.epoch = spec.Epoch(1)
    controller = spec.ExecutionAddress(b"\x86" * 20)
    exiting_key = spec.XMSSPubkey(b"\x87" * 40)
    other_key = spec.XMSSPubkey(b"\x88" * 40)
    for key in (exiting_key, other_key):
        spec.add_builder_to_registry(
            state, key, spec.PAYLOAD_BUILDER_VERSION, controller, spec.Gwei(10), spec.Slot(0)
        )

    requests = spec.ParentExecutionRequests(
        builder_exits=spec.BuilderExitRequests.of(
            spec.BuilderExitRequest(
                pubkey=spec.XMSS_DEPOSIT_PREFIX + exiting_key,
                source_address=controller,
            )
        ),
        pq_builder_top_ups=spec.PQBuilderTopUpRequests.of(
            spec.PQBuilderTopUpRequest(pubkey=exiting_key, controller=controller, amount=1),
            spec.PQBuilderTopUpRequest(pubkey=other_key, controller=b"\x89" * 20, amount=2),
        ),
    )
    yield from run_parent_execution_payload_processing(spec, state, requests)

    builders = {builder.pubkey: builder for builder in state.builders}
    assert builders[exiting_key].withdrawable_epoch != spec.FAR_FUTURE_EPOCH
    assert builders[exiting_key].balance == 10
    assert builders[other_key].withdrawable_epoch == spec.FAR_FUTURE_EPOCH
    assert builders[other_key].balance == 10
