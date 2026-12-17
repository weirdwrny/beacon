// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {ISponsor, ISponsorRegistry} from "../tracks/01-policy-contract/contracts/ISponsor.sol";

/**
 * @title ChallengeSponsor
 * @notice Event sponsor for the Pharos Atlantic quota exercises.
 *
 * Rules are fixed at deployment so every participant tests the same policy:
 *   - exactly one call, to `allowedTarget`, with selector `allowedSelector` and zero value;
 *   - `ctx.gasLimit` at most `maxGasLimitPerTx`;
 *   - each sender spends its own budget. Approval reserves `gasLimit * maxFeePerGas`.
 *
 * Operators can grant, top up, or revoke budgets and pause sponsorship. They cannot change the
 * rules above. Accounts that were never granted (Account C) have zero budget and are declined.
 *
 * Parallel execution: `willPay` writes only the sender's own `remainingBudgetWei` slot. It reads
 * configuration but never writes a shared slot, and it does not read block time or make
 * external calls, so every node reaches the same decision.
 */
contract ChallengeSponsor is ISponsor {
    /// @notice Outcome of the policy check. Index 0 is the only approval.
    enum Decision {
        Approved,
        Paused,
        WrongChain,
        SenderMismatch,
        NotSingleCall,
        WrongTarget,
        NonZeroValue,
        WrongSelector,
        GasLimitTooHigh,
        InsufficientBudget
    }

    ISponsorRegistry public immutable registry;
    address public immutable allowedTarget;
    bytes4 public immutable allowedSelector;
    uint64 public immutable maxGasLimitPerTx;

    address public owner;
    address public operator;
    bool public paused;

    /// @notice Budget left for each sender, in wei of upfront reservation.
    mapping(address => uint256) public remainingBudgetWei;
    /// @notice True once an account has received its initial grant. A grant is never repeated.
    mapping(address => bool) public granted;
    /// @notice Top-up batches already applied. Replaying a batch ID changes nothing.
    mapping(bytes32 => bool) public topUpApplied;

    event QuotaReserved(address indexed sender, uint64 indexed nonce, uint256 reservedWei, uint256 remainingWei);
    event BudgetGranted(address indexed account, uint256 amountWei);
    event GrantSkipped(address indexed account, uint256 remainingWei);
    event BudgetToppedUp(bytes32 indexed batchId, address indexed account, uint256 addedWei, uint256 remainingWei);
    event TopUpBatchSkipped(bytes32 indexed batchId);
    event BudgetRevoked(address indexed account, uint256 forfeitedWei);
    event PausedSet(bool paused);
    event OperatorSet(address indexed operator);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    error NotOwner();
    error NotOperator();
    error ZeroAddress();
    error InvalidConfig();
    error TransferFailed();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier onlyOperator() {
        if (msg.sender != operator && msg.sender != owner) revert NotOperator();
        _;
    }

    /// @dev Deploys paused. Set the vault gas-price cap and lock funds before unpausing.
    constructor(
        address registry_,
        address allowedTarget_,
        bytes4 allowedSelector_,
        uint64 maxGasLimitPerTx_,
        address operator_
    ) {
        if (registry_ == address(0) || allowedTarget_ == address(0) || operator_ == address(0)) {
            revert ZeroAddress();
        }
        if (allowedSelector_ == bytes4(0) || maxGasLimitPerTx_ == 0) revert InvalidConfig();
        registry = ISponsorRegistry(registry_);
        allowedTarget = allowedTarget_;
        allowedSelector = allowedSelector_;
        maxGasLimitPerTx = maxGasLimitPerTx_;
        owner = msg.sender;
        operator = operator_;
        paused = true;
        emit OwnershipTransferred(address(0), msg.sender);
        emit OperatorSet(operator_);
        emit PausedSet(true);
    }

    // ---------------------------------------------------------------------
    // Sponsorship
    // ---------------------------------------------------------------------

    /// @inheritdoc ISponsor
    function willPay(PaymentContext calldata ctx) external override returns (bool) {
        // The native frame calls as the recovered sender. Direct callers can only describe themselves.
        if (ctx.sender != msg.sender) return false;
        (Decision decision, uint256 reserveWei, uint256 availableWei) = _evaluate(ctx);
        if (decision != Decision.Approved) return false;

        uint256 remaining = availableWei - reserveWei;
        remainingBudgetWei[msg.sender] = remaining;
        emit QuotaReserved(msg.sender, ctx.nonce, reserveWei, remaining);
        return true;
    }

    /**
     * @notice Read-only preview of the decision `willPay` would make if `ctx.sender` sent `ctx`.
     * @dev Preflight tools and the starter kit use this to explain a decline. It evaluates the
     *      latest state, so a transaction in the same block can still change the outcome.
     */
    function checkPayment(PaymentContext calldata ctx)
        external
        view
        returns (Decision decision, uint256 reserveWei, uint256 remainingWei)
    {
        return _evaluate(ctx);
    }

    function _evaluate(PaymentContext calldata ctx)
        internal
        view
        returns (Decision, uint256 reserveWei, uint256 availableWei)
    {
        availableWei = remainingBudgetWei[ctx.sender];
        if (paused) return (Decision.Paused, 0, availableWei);
        if (ctx.chainId != block.chainid) return (Decision.WrongChain, 0, availableWei);
        if (ctx.calls.length != 1) return (Decision.NotSingleCall, 0, availableWei);

        Call calldata c = ctx.calls[0];
        if (c.to != allowedTarget) return (Decision.WrongTarget, 0, availableWei);
        if (c.value != 0) return (Decision.NonZeroValue, 0, availableWei);
        if (c.data.length < 4 || bytes4(c.data[:4]) != allowedSelector) {
            return (Decision.WrongSelector, 0, availableWei);
        }
        if (ctx.gasLimit > maxGasLimitPerTx) return (Decision.GasLimitTooHigh, 0, availableWei);

        reserveWei = uint256(ctx.gasLimit) * ctx.maxFeePerGas;
        if (availableWei == 0 || availableWei < reserveWei) {
            return (Decision.InsufficientBudget, reserveWei, availableWei);
        }
        return (Decision.Approved, reserveWei, availableWei);
    }

    // ---------------------------------------------------------------------
    // Budgets (operator)
    // ---------------------------------------------------------------------

    /// @notice Sets the initial budget for accounts that have never been granted. Safe to retry:
    ///         accounts already granted keep their current (possibly spent) budget.
    function grantInitialBudget(address[] calldata accounts, uint256 amountWei) external onlyOperator {
        for (uint256 i = 0; i < accounts.length; ++i) {
            address account = accounts[i];
            if (account == address(0)) revert ZeroAddress();
            if (granted[account]) {
                emit GrantSkipped(account, remainingBudgetWei[account]);
                continue;
            }
            granted[account] = true;
            remainingBudgetWei[account] = amountWei;
            emit BudgetGranted(account, amountWei);
        }
    }

    /// @notice Adds budget once per `batchId`. Replaying the same batch is a no-op.
    function topUp(bytes32 batchId, address[] calldata accounts, uint256 addWei) external onlyOperator {
        if (topUpApplied[batchId]) {
            emit TopUpBatchSkipped(batchId);
            return;
        }
        topUpApplied[batchId] = true;
        for (uint256 i = 0; i < accounts.length; ++i) {
            address account = accounts[i];
            if (account == address(0)) revert ZeroAddress();
            granted[account] = true;
            uint256 remaining = remainingBudgetWei[account] + addWei;
            remainingBudgetWei[account] = remaining;
            emit BudgetToppedUp(batchId, account, addWei, remaining);
        }
    }

    /// @notice Sets budgets to zero, for abuse handling. Revoked accounts cannot be re-granted;
    ///         only an explicit top-up restores them.
    function revokeBudget(address[] calldata accounts) external onlyOperator {
        for (uint256 i = 0; i < accounts.length; ++i) {
            address account = accounts[i];
            uint256 forfeited = remainingBudgetWei[account];
            granted[account] = true;
            remainingBudgetWei[account] = 0;
            emit BudgetRevoked(account, forfeited);
        }
    }

    /// @notice The operator can pause in an emergency. Only the owner can resume.
    function setPaused(bool paused_) external {
        if (paused_) {
            if (msg.sender != operator && msg.sender != owner) revert NotOperator();
        } else if (msg.sender != owner) {
            revert NotOwner();
        }
        paused = paused_;
        emit PausedSet(paused_);
    }

    // ---------------------------------------------------------------------
    // Administration and vault (owner)
    // ---------------------------------------------------------------------

    function setOperator(address operator_) external onlyOwner {
        if (operator_ == address(0)) revert ZeroAddress();
        operator = operator_;
        emit OperatorSet(operator_);
    }

    function transferOwnership(address newOwner) external onlyOwner {
        if (newOwner == address(0)) revert ZeroAddress();
        emit OwnershipTransferred(owner, newOwner);
        owner = newOwner;
    }

    /// @notice Raising the cap also raises the registry water level this sponsor must stay above.
    function setVaultMaxGasPrice(uint256 priceWei) external onlyOwner {
        registry.setMaxGasPrice(priceWei);
    }

    /// @notice Locks `msg.value` in the registry for this sponsor. Set the gas-price cap first.
    function fundAndLock() external payable onlyOwner {
        registry.lockFor{value: msg.value}(address(this));
    }

    /// @notice Starts a full exit. Sponsorship stops immediately while the exit is pending.
    function requestVaultExit() external onlyOwner {
        registry.withdraw(registry.lockedBalanceOf(address(this)));
    }

    /// @notice Claims an exit after the registry delay and sends the proceeds to the owner.
    function claimVaultExit() external onlyOwner {
        registry.claim();
        _sweep(payable(owner));
    }

    /// @notice Sends any native balance held by this contract to `to`.
    function sweep(address payable to) external onlyOwner {
        if (to == address(0)) revert ZeroAddress();
        _sweep(to);
    }

    function lockedBalance() external view returns (uint256) {
        return registry.lockedBalanceOf(address(this));
    }

    function vaultStatus()
        external
        view
        returns (uint256 lockedWei, uint256 maxGasPriceWei, uint256 pendingExitWei, uint256 exitReadyBlock)
    {
        lockedWei = registry.lockedBalanceOf(address(this));
        maxGasPriceWei = registry.maxGasPriceOf(address(this));
        (pendingExitWei, exitReadyBlock) = registry.withdrawalOf(address(this));
    }

    function _sweep(address payable to) internal {
        uint256 amount = address(this).balance;
        if (amount == 0) return;
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    /// @dev Receives registry claims.
    receive() external payable {}
}
