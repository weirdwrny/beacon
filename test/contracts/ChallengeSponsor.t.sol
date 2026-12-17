// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {ISponsor} from "../../tracks/01-policy-contract/contracts/ISponsor.sol";
import {ChallengeSponsor} from "../../contracts/ChallengeSponsor.sol";
import {QuotaGuardSponsorTemplate} from "../../tracks/01-policy-contract/contracts/QuotaGuardSponsorTemplate.sol";
import {ReferenceApp} from "../../contracts/ReferenceApp.sol";

/// @dev Minimal Foundry cheatcode surface so the tests need no external libraries.
interface Vm {
    function prank(address sender) external;
    function startPrank(address sender) external;
    function stopPrank() external;
    function chainId(uint256 newChainId) external;
    function deal(address account, uint256 newBalance) external;
    function roll(uint256 newHeight) external;
    function record() external;
    function accesses(address target) external returns (bytes32[] memory reads, bytes32[] memory writes);
    function expectRevert(bytes4 revertData) external;
    function load(address target, bytes32 slot) external view returns (bytes32);
}

contract MockRegistry {
    mapping(address => uint256) public lockedBalanceOf;
    mapping(address => uint256) public maxGasPriceOf;
    mapping(address => uint256) internal pendingAmount;
    mapping(address => uint256) internal pendingReady;
    uint256 public constant DELAY = 256;

    function lock() external payable {
        lockedBalanceOf[msg.sender] += msg.value;
    }

    function lockFor(address sponsor) external payable {
        lockedBalanceOf[sponsor] += msg.value;
    }

    function setMaxGasPrice(uint256 price) external {
        maxGasPriceOf[msg.sender] = price;
    }

    function withdraw(uint256 amount) external {
        require(amount == lockedBalanceOf[msg.sender] && amount != 0, "full exit only");
        pendingAmount[msg.sender] = amount;
        pendingReady[msg.sender] = block.number + DELAY;
    }

    function claim() external {
        uint256 amount = pendingAmount[msg.sender];
        require(amount != 0 && block.number >= pendingReady[msg.sender], "not ready");
        pendingAmount[msg.sender] = 0;
        lockedBalanceOf[msg.sender] -= amount;
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
    }

    function withdrawalOf(address sponsor) external view returns (uint256, uint256) {
        return (pendingAmount[sponsor], pendingReady[sponsor]);
    }

    function getWithdrawDelayBlocks() external pure returns (uint256) {
        return DELAY;
    }
}

contract ChallengeSponsorTest {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 internal constant CHAIN_ID = 688689;
    uint64 internal constant GAS_CAP = 300_000;
    uint256 internal constant FEE = 10 gwei;
    uint256 internal constant BUDGET = 0.01 ether;

    address internal constant OPERATOR = address(0x0FE1);
    address internal constant A = address(0xA11CE);
    address internal constant B = address(0xB0B);
    address internal constant C = address(0xC0FFEE);
    address internal constant STRANGER = address(0xBAD);

    MockRegistry internal registry;
    ReferenceApp internal app;
    ChallengeSponsor internal sponsor;

    receive() external payable {}

    function setUp() public {
        vm.chainId(CHAIN_ID);
        registry = new MockRegistry();
        app = new ReferenceApp();
        sponsor = new ChallengeSponsor(address(registry), address(app), ReferenceApp.run.selector, GAS_CAP, OPERATOR);

        address[] memory ab = new address[](2);
        ab[0] = A;
        ab[1] = B;
        vm.prank(OPERATOR);
        sponsor.grantInitialBudget(ab, BUDGET);
        sponsor.setPaused(false);
    }

    // ------------------------------------------------------------------ helpers

    function _ctx(address sender, uint256 input, uint64 gasLimit) internal view returns (ISponsor.PaymentContext memory ctx) {
        ISponsor.Call[] memory calls = new ISponsor.Call[](1);
        calls[0] = ISponsor.Call({to: address(app), value: 0, data: abi.encodeCall(ReferenceApp.run, (input))});
        ctx = ISponsor.PaymentContext({
            chainId: CHAIN_ID,
            sender: sender,
            nonce: 1,
            gasLimit: gasLimit,
            maxFeePerGas: FEE,
            effectivePriorityFeePerGas: 0,
            calls: calls,
            payerData: ""
        });
    }

    function _willPayAs(address caller, ISponsor.PaymentContext memory ctx) internal returns (bool ok) {
        vm.prank(caller);
        ok = sponsor.willPay(ctx);
    }

    function _decision(ISponsor.PaymentContext memory ctx) internal view returns (ChallengeSponsor.Decision d) {
        (d,,) = sponsor.checkPayment(ctx);
    }

    function _eq(uint256 a, uint256 b, string memory what) internal pure {
        require(a == b, what);
    }

    // ------------------------------------------------------------------ role behaviour

    function test_B_control_is_approved_and_reserves_upfront_budget() public {
        uint64 gasLimit = 60_000;
        require(_willPayAs(B, _ctx(B, 1, gasLimit)), "B should be approved");
        _eq(sponsor.remainingBudgetWei(B), BUDGET - uint256(gasLimit) * FEE, "B budget");
    }

    function test_C_with_zero_quota_is_declined_for_the_same_call() public {
        ISponsor.PaymentContext memory ctx = _ctx(C, 1, 60_000);
        require(_decision(ctx) == ChallengeSponsor.Decision.InsufficientBudget, "reason");
        require(!_willPayAs(C, ctx), "C must be declined");
        _eq(sponsor.remainingBudgetWei(C), 0, "C budget stays zero");
    }

    function test_C_is_declined_even_with_zero_fee() public {
        ISponsor.PaymentContext memory ctx = _ctx(C, 1, 60_000);
        ctx.maxFeePerGas = 0;
        require(!_willPayAs(C, ctx), "zero reservation must not bypass a zero budget");
    }

    function test_A_revert_call_is_approved_and_quota_is_spent() public {
        // Policy approves run(0); the target reverts later, but this reservation is already committed.
        uint64 gasLimit = 150_000;
        require(_willPayAs(A, _ctx(A, 0, gasLimit)), "A run(0) passes policy");
        _eq(sponsor.remainingBudgetWei(A), BUDGET - uint256(gasLimit) * FEE, "A budget spent");
        _eq(sponsor.remainingBudgetWei(B), BUDGET, "B unaffected by A");
    }

    function test_kit_fallback_gas_limit_fits_under_the_cap() public view {
        require(_decision(_ctx(A, 0, 150_000)) == ChallengeSponsor.Decision.Approved, "150k fallback approved");
    }

    function test_budget_exhaustion_declines() public {
        uint64 gasLimit = 250_000; // 0.0025 PROS per call at 10 gwei -> 4 calls fit in 0.01
        for (uint256 i = 0; i < 4; ++i) {
            require(_willPayAs(A, _ctx(A, 1, gasLimit)), "within budget");
        }
        ISponsor.PaymentContext memory ctx = _ctx(A, 1, gasLimit);
        require(_decision(ctx) == ChallengeSponsor.Decision.InsufficientBudget, "reason");
        require(!_willPayAs(A, ctx), "fifth call exceeds budget");
        _eq(sponsor.remainingBudgetWei(A), 0, "fully spent");
    }

    // ------------------------------------------------------------------ call restrictions

    function test_wrong_target_value_selector_gas_and_chain_are_declined() public {
        ISponsor.PaymentContext memory ctx;

        ctx = _ctx(A, 1, 60_000);
        ctx.calls[0].to = address(sponsor);
        require(_decision(ctx) == ChallengeSponsor.Decision.WrongTarget, "target");

        ctx = _ctx(A, 1, 60_000);
        ctx.calls[0].value = 1;
        require(_decision(ctx) == ChallengeSponsor.Decision.NonZeroValue, "value");

        ctx = _ctx(A, 1, 60_000);
        ctx.calls[0].data = abi.encodeCall(ReferenceApp.ping, ());
        require(_decision(ctx) == ChallengeSponsor.Decision.WrongSelector, "selector");

        ctx = _ctx(A, 1, 60_000);
        ctx.calls[0].data = hex"0102";
        require(_decision(ctx) == ChallengeSponsor.Decision.WrongSelector, "short data");

        ctx = _ctx(A, 1, GAS_CAP + 1);
        require(_decision(ctx) == ChallengeSponsor.Decision.GasLimitTooHigh, "gas cap");

        ctx = _ctx(A, 1, 60_000);
        ctx.chainId = 1;
        require(_decision(ctx) == ChallengeSponsor.Decision.WrongChain, "chain");

        ctx = _ctx(A, 1, 60_000);
        ctx.calls = new ISponsor.Call[](2);
        require(_decision(ctx) == ChallengeSponsor.Decision.NotSingleCall, "batch");

        ctx = _ctx(A, 1, 60_000);
        ctx.calls[0].value = 1;
        require(!_willPayAs(A, ctx), "willPay declines tampering");
        _eq(sponsor.remainingBudgetWei(A), BUDGET, "declined call spends nothing");
    }

    function test_payerData_cannot_redirect_the_budget() public {
        ISponsor.PaymentContext memory ctx = _ctx(C, 1, 60_000);
        ctx.payerData = abi.encode(A);
        require(!_willPayAs(C, ctx), "C cannot spend A's budget");
        _eq(sponsor.remainingBudgetWei(A), BUDGET, "A unchanged");
    }

    function test_direct_caller_cannot_debit_another_sender() public {
        require(!_willPayAs(STRANGER, _ctx(A, 1, 60_000)), "sender mismatch declined");
        _eq(sponsor.remainingBudgetWei(A), BUDGET, "A unchanged");
    }

    function test_kata_direct_willpay_shape_is_declined_without_debit() public {
        // Kata 02 calls willPay directly with calls[0].to == payer.
        ISponsor.PaymentContext memory ctx = _ctx(A, 1, 100_000);
        ctx.calls[0] = ISponsor.Call({to: address(sponsor), value: 0, data: ""});
        require(!_willPayAs(A, ctx), "direct call shape declined");
        _eq(sponsor.remainingBudgetWei(A), BUDGET, "A unchanged");
    }

    // ------------------------------------------------------------------ parallel-safety

    function test_willPay_writes_only_the_senders_slot() public {
        vm.record();
        require(_willPayAs(A, _ctx(A, 1, 60_000)), "approved");
        (, bytes32[] memory writes) = vm.accesses(address(sponsor));
        bytes32 aSlot = keccak256(abi.encode(A, uint256(2))); // remainingBudgetWei is storage slot 2
        for (uint256 i = 0; i < writes.length; ++i) {
            require(writes[i] == aSlot, "willPay wrote a slot other than the sender's budget");
        }
        require(writes.length > 0, "expected a budget write");
        _eq(uint256(vm.load(address(sponsor), aSlot)), sponsor.remainingBudgetWei(A), "slot layout");
    }

    // ------------------------------------------------------------------ grants

    function test_regrant_does_not_restore_spent_quota() public {
        require(_willPayAs(A, _ctx(A, 1, 100_000)), "spend");
        uint256 afterSpend = sponsor.remainingBudgetWei(A);

        address[] memory accounts = new address[](1);
        accounts[0] = A;
        vm.prank(OPERATOR);
        sponsor.grantInitialBudget(accounts, BUDGET);
        _eq(sponsor.remainingBudgetWei(A), afterSpend, "retry must not restore");
    }

    function test_topup_batch_applies_once() public {
        address[] memory accounts = new address[](1);
        accounts[0] = A;
        vm.startPrank(OPERATOR);
        sponsor.topUp(keccak256("batch-1"), accounts, 1 ether);
        sponsor.topUp(keccak256("batch-1"), accounts, 1 ether);
        vm.stopPrank();
        _eq(sponsor.remainingBudgetWei(A), BUDGET + 1 ether, "single application");
    }

    function test_revoked_account_cannot_be_regranted() public {
        address[] memory accounts = new address[](1);
        accounts[0] = A;
        vm.startPrank(OPERATOR);
        sponsor.revokeBudget(accounts);
        sponsor.grantInitialBudget(accounts, BUDGET);
        vm.stopPrank();
        _eq(sponsor.remainingBudgetWei(A), 0, "revoked stays zero");
    }

    function test_only_operator_or_owner_can_grant() public {
        address[] memory accounts = new address[](1);
        accounts[0] = C;
        vm.prank(C);
        vm.expectRevert(ChallengeSponsor.NotOperator.selector);
        sponsor.grantInitialBudget(accounts, BUDGET);
    }

    // ------------------------------------------------------------------ pause and vault

    function test_deploys_paused_and_pause_declines() public {
        ChallengeSponsor fresh =
            new ChallengeSponsor(address(registry), address(app), ReferenceApp.run.selector, GAS_CAP, OPERATOR);
        require(fresh.paused(), "deploys paused");

        vm.prank(OPERATOR);
        sponsor.setPaused(true);
        require(_decision(_ctx(B, 1, 60_000)) == ChallengeSponsor.Decision.Paused, "paused reason");
        require(!_willPayAs(B, _ctx(B, 1, 60_000)), "paused declines");

        vm.prank(OPERATOR);
        vm.expectRevert(ChallengeSponsor.NotOwner.selector);
        sponsor.setPaused(false);
    }

    function test_vault_fund_cap_exit_and_claim() public {
        vm.deal(address(this), 500 ether);
        sponsor.setVaultMaxGasPrice(20 gwei);
        sponsor.fundAndLock{value: 400 ether}();
        (uint256 locked, uint256 cap, uint256 pending,) = sponsor.vaultStatus();
        _eq(locked, 400 ether, "locked");
        _eq(cap, 20 gwei, "cap");
        _eq(pending, 0, "no exit");

        sponsor.requestVaultExit();
        (,, pending,) = sponsor.vaultStatus();
        _eq(pending, 400 ether, "exit pending");

        uint256 before = address(this).balance;
        vm.roll(block.number + 256);
        sponsor.claimVaultExit();
        _eq(address(this).balance - before, 400 ether, "claimed to owner");
    }

    function test_only_owner_manages_vault() public {
        vm.prank(OPERATOR);
        vm.expectRevert(ChallengeSponsor.NotOwner.selector);
        sponsor.requestVaultExit();
    }

    // ------------------------------------------------------------------ track 1 template

    function test_template_grant_is_retry_safe_and_has_no_cooldown() public {
        QuotaGuardSponsorTemplate t =
            new QuotaGuardSponsorTemplate(address(registry), address(app), ReferenceApp.run.selector, GAS_CAP);
        t.grantBudget(A, BUDGET);

        vm.prank(A);
        require(t.willPay(_ctx(A, 1, 60_000)), "first call");
        vm.prank(A);
        require(t.willPay(_ctx(A, 1, 60_000)), "back-to-back call needs no cooldown");

        uint256 spent = t.remainingBudgetWei(A);
        t.grantBudget(A, BUDGET);
        _eq(t.remainingBudgetWei(A), spent, "template regrant must not restore");

        vm.prank(C);
        require(!t.willPay(_ctx(C, 1, 60_000)), "template declines zero budget");
    }
}
