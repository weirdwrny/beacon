// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {ISponsor, ISponsorRegistry} from "./ISponsor.sol";

/**
 * @title QuotaGuardSponsorTemplate (Track 1 Starter)
 * @notice Minimal stateful sponsor policy template addressing 3 real Pharos 0x53 failure modes:
 *   1. Upfront gasLimit griefing: caps `ctx.gasLimit` so a tiny call cannot lock/burn 10x quota.
 *   2. Call tampering: restricts `to`, `value == 0`, and 4-byte function selector.
 *   3. Quota draining: enforces a per-sender budget that a retried grant cannot restore.
 *
 * Rules every `willPay` should follow on Atlantic:
 *   - Decline by returning `false`. A revert also declines but hides the reason from `eth_call` previews.
 *   - Write only per-sender slots (e.g. `mapping(address => ...)`). A slot shared by every sender,
 *     such as a global counter or "last sponsored" value, serialises every transaction this payer sponsors.
 *   - Stay deterministic: no `block.timestamp`, `block.number`, `blockhash`, or external calls.
 *   - Approved writes persist even when the target call reverts.
 *
 * Builder Extension Ideas (do NOT submit unmodified!):
 *   - Verify an off-chain EIP-712 signed voucher or Merkle proof inside `ctx.payerData`.
 *   - Emit events for metering and aggregate them off-chain instead of writing global totals.
 *   - If a global limit is unavoidable, spread it across buckets keyed by sender.
 */
contract QuotaGuardSponsorTemplate is ISponsor {
    ISponsorRegistry public immutable registry;
    address public owner;
    bool public paused;

    address public allowedTarget;
    bytes4 public allowedSelector;
    uint256 public maxGasLimitPerTx;

    mapping(address => uint256) public remainingBudgetWei;
    mapping(address => bool) public granted;

    event PolicySponsored(
        address indexed sender,
        address indexed target,
        uint256 upfrontReservedWei,
        uint256 remainingWei
    );
    event BudgetGranted(address indexed user, uint256 budgetWei);

    error OnlyOwner();

    modifier onlyOwner() {
        if (msg.sender != owner) revert OnlyOwner();
        _;
    }

    constructor(
        address _registry,
        address _allowedTarget,
        bytes4 _allowedSelector,
        uint256 _maxGasLimitPerTx
    ) {
        registry = ISponsorRegistry(_registry);
        owner = msg.sender;
        allowedTarget = _allowedTarget;
        allowedSelector = _allowedSelector;
        maxGasLimitPerTx = _maxGasLimitPerTx;
    }

    /// @notice Grants a budget once per account. Re-running a grant batch does not restore spent quota.
    function grantBudget(address user, uint256 budgetWei) external onlyOwner {
        if (granted[user]) return;
        granted[user] = true;
        remainingBudgetWei[user] = budgetWei;
        emit BudgetGranted(user, budgetWei);
    }

    function setPaused(bool _paused) external onlyOwner {
        paused = _paused;
    }

    /// @notice Set the cap before locking funds. Raising it also raises the registry water level.
    function setVaultMaxGasPrice(uint256 priceWei) external onlyOwner {
        registry.setMaxGasPrice(priceWei);
    }

    function fundAndLock() external payable onlyOwner {
        registry.lockFor{value: msg.value}(address(this));
    }

    function lockedBalance() external view returns (uint256) {
        return registry.lockedBalanceOf(address(this));
    }

    /// @inheritdoc ISponsor
    function willPay(PaymentContext calldata ctx) external override returns (bool) {
        if (paused) return false;

        // The native frame calls as the recovered sender. Direct callers can only debit themselves.
        if (ctx.sender != msg.sender) return false;

        // 1. Enforce single-call, zero-value, target + selector allowlist
        if (ctx.calls.length != 1) return false;
        Call calldata c = ctx.calls[0];
        if (c.to != allowedTarget || c.value != 0 || c.data.length < 4) return false;
        bytes4 sel = bytes4(c.data[:4]);
        if (allowedSelector != bytes4(0) && sel != allowedSelector) return false;

        // 2. Prevent gasLimit over-allocation from burning excessive upfront budget
        if (ctx.gasLimit > maxGasLimitPerTx) return false;

        // 3. Enforce the upfront worst-case fee budget (`gasLimit * maxFeePerGas`)
        uint256 upfrontCost = uint256(ctx.gasLimit) * ctx.maxFeePerGas;
        uint256 avail = remainingBudgetWei[msg.sender];
        if (avail == 0 || avail < upfrontCost) return false;

        unchecked {
            remainingBudgetWei[msg.sender] = avail - upfrontCost;
        }

        emit PolicySponsored(msg.sender, c.to, upfrontCost, remainingBudgetWei[msg.sender]);
        return true;
    }
}
