from eth_consensus_specs.test.helpers.deposits import prepare_deposit_request
from eth_consensus_specs.test.helpers.forks import is_post_izar


def carry_parent_execution_requests(spec, requests):
    return spec.get_parent_execution_requests(requests) if is_post_izar(spec) else requests


def get_non_empty_execution_requests(spec):
    if is_post_izar(spec):
        return spec.ExecutionRequests(deposits=spec.DepositRequests.of(spec.DepositRequest()))
    deposit_request = prepare_deposit_request(
        spec,
        validator_index=0,
        amount=spec.Gwei(32000000000),
        index=spec.Uint64(0),
        signed=False,
    )

    return spec.ExecutionRequests(
        deposits=spec.DepositRequests.of(deposit_request),
        withdrawals=spec.WithdrawalRequests(),
    )
