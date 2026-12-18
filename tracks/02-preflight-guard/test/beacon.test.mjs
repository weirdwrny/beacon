import test from 'node:test';
import assert from 'node:assert/strict';
import { ethers } from 'ethers';
import {
  TOPIC_CHALLENGE_QUOTA_RESERVED,
  challengeIface,
} from '../../../lib/forensics.mjs';
import { decodeSponsoredTransaction } from '../../../lib/sponsored_tx.js';
import {
  BeaconPreflightGuard,
  CANONICAL_FALSE_HEX,
  CANONICAL_TRUE_HEX,
  DEFAULT_PUBLIC_ACCOUNTS,
  DiagnosticReceiptParser,
  PREFLIGHT_REASON,
  PREFLIGHT_STAGE,
  READ_ONLY_RPC_METHODS,
  SponsorPoolMonitor,
  SponsoredPreflightGuard,
  WILLPAY_SELECTOR,
  createBeacon,
  decodeRevertData,
  formatPros,
  isTransientRpcError,
  referenceAppIface,
  registryIface,
  sponsorIface,
  toJsonSafe,
  wrapRpcWithRetry,
} from '../preflight_guard.mjs';
import {
  parseBooleanFlag,
  parseCliArgs,
  resolveAccountsList,
  resolveSenderAddress,
} from '../beacon/cli.mjs';
import { runGaslessAgentAction } from '../../03-gasless-agent/gasless_agent_loop.mjs';

const TEST_CONFIG = {
  network: {
    name: 'Pharos Atlantic Testnet',
    chainId: 688689,
    nativeSymbol: 'PROS',
    explorerUrl: 'https://atlantic.pharosscan.xyz',
  },
  contracts: {
    faucetSponsor: '0x0873E89858D3B08da1B7Bd63a8846a12FfdB1356',
    targetedSponsor: '0x78e4F60a08118F57b63f063bAC296cC38a4adA66',
    challengeSponsor: '0xfa219F1493D5ee63cEbC266327E40F0A299D431B',
    sponsorRegistry: '0x6971878d08a820dcd2ac83a879752788ade4f6c5',
    referenceApp: '0x8C8bd92385A2945b1C9Dc3e6E33b4b24E09c0983',
  },
  gas: {
    estimateBufferBps: 12000,
    fallbackGasLimit: '150000',
    defaultMaxFeeGwei: '1',
    defaultTipGwei: '0',
  },
};

const ADDR_A = '0x1111111111111111111111111111111111111111';
const ADDR_B = '0x2222222222222222222222222222222222222222';
const ADDR_C = '0x3333333333333333333333333333333333333333';

const RUN_1_DATA = referenceAppIface.encodeFunctionData('run', [1n]);
const RUN_0_DATA = referenceAppIface.encodeFunctionData('run', [0n]);
const PING_DATA = referenceAppIface.encodeFunctionData('ping', []);
const ZERO_INPUT_HEX = referenceAppIface.encodeErrorResult('ZeroInput', []);
const abiCoder = ethers.AbiCoder.defaultAbiCoder();

function createMockRpc(overrides = {}) {
  const state = {
    blockNumber: 1000n,
    gasPriceWei: ethers.parseUnits('10', 'gwei'),
    baseFeeWei: ethers.parseUnits('10', 'gwei'),
    senderNonce: 1n,
    senderBalanceWei: ethers.parseEther('5'),
    payerCode: '0x60016000',
    lockedWei: ethers.parseEther('450'),
    maxGasPriceWei: ethers.parseUnits('20', 'gwei'),
    pendingExitWei: 0n,
    exitReadyBlock: 0n,
    paused: false,
    maxGasLimitPerTx: 300_000n,
    estimateGasResult: 60_000n,
    estimateGasError: null,
    willPayReturn: CANONICAL_TRUE_HEX,
    willPayError: null,
    rejectStateOverride: false,
    checkPaymentDecision: 0, // Approved
    checkPaymentReserveWei: ethers.parseEther('0.00072'),
    checkPaymentRemainingWei: ethers.parseEther('0.05'),
    sponsoredSimReturn: abiCoder.encode(['uint256'], [1n]),
    sponsoredSimError: null,
    directTargetSimError: null,
    ...overrides,
  };

  const calls = [];
  const call = async (method, params = []) => {
    calls.push({ method, params });

    if (overrides.customHandler) {
      const handled = await overrides.customHandler(method, params, state);
      if (handled !== undefined) return handled;
    }

    switch (method) {
      case 'eth_blockNumber':
        return ethers.toQuantity(state.blockNumber);
      case 'eth_gasPrice':
        return ethers.toQuantity(state.gasPriceWei);
      case 'eth_getBlockByNumber':
        return {
          number: ethers.toQuantity(state.blockNumber),
          baseFeePerGas: ethers.toQuantity(state.baseFeeWei),
        };
      case 'eth_getTransactionCount':
        return ethers.toQuantity(state.senderNonce);
      case 'eth_getBalance':
        return ethers.toQuantity(state.senderBalanceWei);
      case 'eth_getCode':
        return state.payerCode;
      case 'eth_estimateGas':
        if (state.estimateGasError) throw state.estimateGasError;
        return ethers.toQuantity(state.estimateGasResult);
      case 'eth_call': {
        const [callObj, _blockTag, stateOverride] = params;
        const to = (callObj.to || '').toLowerCase();
        const data = (callObj.data || '0x').toLowerCase();
        const selector = data.slice(0, 10);

        if (stateOverride && state.rejectStateOverride) {
          throw new Error('invalid params: state override not supported');
        }

        // SponsorRegistry calls
        if (to === TEST_CONFIG.contracts.sponsorRegistry.toLowerCase()) {
          if (selector === registryIface.getFunction('lockedBalanceOf').selector) {
            return registryIface.encodeFunctionResult('lockedBalanceOf', [state.lockedWei]);
          }
          if (selector === registryIface.getFunction('maxGasPriceOf').selector) {
            return registryIface.encodeFunctionResult('maxGasPriceOf', [state.maxGasPriceWei]);
          }
          if (selector === registryIface.getFunction('withdrawalOf').selector) {
            return registryIface.encodeFunctionResult('withdrawalOf', [
              state.pendingExitWei,
              state.exitReadyBlock,
            ]);
          }
        }

        // ChallengeSponsor calls
        if (to === TEST_CONFIG.contracts.challengeSponsor.toLowerCase()) {
          if (selector === WILLPAY_SELECTOR) {
            if (state.willPayError) throw state.willPayError;
            return state.willPayReturn;
          }
          if (selector === challengeIface.getFunction('maxGasLimitPerTx').selector) {
            return challengeIface.encodeFunctionResult('maxGasLimitPerTx', [state.maxGasLimitPerTx]);
          }
          if (selector === challengeIface.getFunction('checkPayment').selector) {
            return challengeIface.encodeFunctionResult('checkPayment', [
              state.checkPaymentDecision,
              state.checkPaymentReserveWei,
              state.checkPaymentRemainingWei,
            ]);
          }
        }

        // Sponsored target simulation
        if (callObj.payer) {
          if (state.sponsoredSimError) throw state.sponsoredSimError;
          return state.sponsoredSimReturn;
        }

        // Direct target fallback replay
        if (to === TEST_CONFIG.contracts.referenceApp.toLowerCase()) {
          if (state.directTargetSimError) throw state.directTargetSimError;
          return state.sponsoredSimReturn;
        }

        throw new Error(`Unhandled mock eth_call to ${to} selector ${selector}`);
      }
      default:
        throw new Error(`Unhandled mock RPC method: ${method}`);
    }
  };

  return { call, calls, state };
}

// ============================================================================
// Constants & Revert Decoder Tests
// ============================================================================

test('constants: verifies ISponsor.willPay selector 0x1e0cf379 and revert decoders', () => {
  assert.equal(sponsorIface.getFunction('willPay').selector, WILLPAY_SELECTOR);
  assert.equal(WILLPAY_SELECTOR, '0x1e0cf379');

  // Error(string)
  const errStrData = new ethers.Interface(['error Error(string)']).encodeErrorResult('Error', [
    'Insufficient quota',
  ]);
  const decodedStr = decodeRevertData({ data: errStrData });
  assert.equal(decodedStr.kind, 'ERROR_STRING');
  assert.equal(decodedStr.message, 'Insufficient quota');

  // Panic(0x11)
  const panicData = new ethers.Interface(['error Panic(uint256)']).encodeErrorResult('Panic', [0x11n]);
  const decodedPanic = decodeRevertData(panicData);
  assert.equal(decodedPanic.kind, 'PANIC');
  assert.match(decodedPanic.message, /0x11/);

  // ReferenceApp ZeroInput()
  const decodedCustom = decodeRevertData({ error: { data: ZERO_INPUT_HEX } });
  assert.equal(decodedCustom.kind, 'CUSTOM_ERROR');
  assert.equal(decodedCustom.name, 'ZeroInput');
  assert.equal(decodedCustom.message, 'ZeroInput()');

  // Extra custom error ABI
  const customIface = new ethers.Interface(['error RateLimited(uint256 retryAfter)']);
  const customHex = customIface.encodeErrorResult('RateLimited', [42n]);
  const decodedExtra = decodeRevertData(customHex, [customIface]);
  assert.equal(decodedExtra.kind, 'CUSTOM_ERROR');
  assert.equal(decodedExtra.message, 'RateLimited(42)');

  // Protocol error
  const decodedProto = decodeRevertData(new Error('TX_SPONSOR_BELOW_WATER_LEVEL (159)'));
  assert.equal(decodedProto.kind, 'PROTOCOL_ERROR');
  assert.equal(decodedProto.name, 'TX_SPONSOR_BELOW_WATER_LEVEL');

  // Safe BigInt JSON serialization
  assert.equal(JSON.parse(toJsonSafe({ amount: 123n })).amount, '123');
});

// ============================================================================
// Module 1 — Preflight Guard Tests
// ============================================================================

test('PreflightGuard: allows valid 0x53 tx and signs canonical envelope via validateAndSign', async () => {
  const wallet = ethers.Wallet.createRandom();
  const rpc = createMockRpc();
  const guard = new SponsoredPreflightGuard(rpc, TEST_CONFIG);

  const res = await guard.validateAndSign(wallet, {
    payer: TEST_CONFIG.contracts.challengeSponsor,
    to: TEST_CONFIG.contracts.referenceApp,
    data: RUN_1_DATA,
  });

  assert.equal(res.allowed, true);
  assert.equal(res.approved, true);
  assert.equal(res.stage, PREFLIGHT_STAGE.COMPLETE);
  assert.equal(res.reasonCode, PREFLIGHT_REASON.ALLOWED);
  assert.equal(res.savedQuotaBurn, false);
  assert.equal(res.willPay.selector, WILLPAY_SELECTOR);
  assert.equal(res.willPay.approved, true);
  assert.equal(res.gasPlan.gasLimit, 72_000n); // 60_000 * 1.20
  assert.ok(res.signed?.raw?.startsWith('0x53'));

  const decoded = decodeSponsoredTransaction(res.signed.raw);
  assert.equal(decoded.sender, wallet.address);
  assert.equal(decoded.payer, ethers.getAddress(TEST_CONFIG.contracts.challengeSponsor));
  assert.equal(decoded.gasLimit, 72_000n);
});

test('PreflightGuard: rejects unactivated sender, pending exit, gas price cap, and low watermark', async () => {
  // Unactivated sender
  const r1 = await new BeaconPreflightGuard(
    createMockRpc({ senderNonce: 0n, senderBalanceWei: 0n }),
    TEST_CONFIG
  ).evaluate({
    sender: ADDR_A,
    payer: TEST_CONFIG.contracts.challengeSponsor,
    to: TEST_CONFIG.contracts.referenceApp,
    data: RUN_1_DATA,
  });
  assert.equal(r1.allowed, false);
  assert.equal(r1.reasonCode, PREFLIGHT_REASON.SENDER_NOT_ACTIVATED);

  // Pending vault exit
  const r2 = await new BeaconPreflightGuard(
    createMockRpc({ pendingExitWei: ethers.parseEther('400'), exitReadyBlock: 1256n }),
    TEST_CONFIG
  ).evaluate({
    sender: ADDR_A,
    payer: TEST_CONFIG.contracts.challengeSponsor,
    to: TEST_CONFIG.contracts.referenceApp,
    data: RUN_1_DATA,
  });
  assert.equal(r2.allowed, false);
  assert.equal(r2.reasonCode, PREFLIGHT_REASON.SPONSOR_WITHDRAW_PENDING);

  // maxFeePerGas > maxGasPriceOf(payer)
  const r3 = await new BeaconPreflightGuard(
    createMockRpc({ maxGasPriceWei: ethers.parseUnits('5', 'gwei') }),
    TEST_CONFIG
  ).evaluate({
    sender: ADDR_A,
    payer: TEST_CONFIG.contracts.challengeSponsor,
    to: TEST_CONFIG.contracts.referenceApp,
    data: RUN_1_DATA,
    maxFeePerGas: ethers.parseUnits('10', 'gwei'),
  });
  assert.equal(r3.allowed, false);
  assert.equal(r3.reasonCode, PREFLIGHT_REASON.SPONSOR_GAS_PRICE_TOO_HIGH);

  // Pool below watermark
  const r4 = await new BeaconPreflightGuard(
    createMockRpc({ lockedWei: ethers.parseEther('0.1') }),
    TEST_CONFIG,
    { minPoolWatermarkWei: ethers.parseEther('1') }
  ).evaluate({
    sender: ADDR_A,
    payer: TEST_CONFIG.contracts.challengeSponsor,
    to: TEST_CONFIG.contracts.referenceApp,
    data: RUN_1_DATA,
  });
  assert.equal(r4.allowed, false);
  assert.equal(r4.reasonCode, PREFLIGHT_REASON.SPONSOR_POOL_BELOW_WATERMARK);
});

test('PreflightGuard: surfaces ChallengeSponsor.InsufficientBudget even when eth_estimateGas fails', async () => {
  const rpc = createMockRpc({
    estimateGasError: new Error('execution reverted'),
    willPayReturn: CANONICAL_FALSE_HEX,
    checkPaymentDecision: 9, // InsufficientBudget
    checkPaymentReserveWei: ethers.parseEther('0.0015'),
    checkPaymentRemainingWei: 0n,
  });
  const guard = new BeaconPreflightGuard(rpc, TEST_CONFIG);

  const res = await guard.evaluate({
    sender: ADDR_C,
    payer: TEST_CONFIG.contracts.challengeSponsor,
    to: TEST_CONFIG.contracts.referenceApp,
    data: RUN_1_DATA,
  });

  assert.equal(res.allowed, false);
  assert.equal(res.stage, PREFLIGHT_STAGE.WILLPAY_POLICY);
  assert.equal(res.reasonCode, PREFLIGHT_REASON.WILLPAY_DECLINED);
  assert.equal(res.willPay.challengeCheck.decision, 'InsufficientBudget');
  assert.match(res.reason, /InsufficientBudget/);
});

test('PreflightGuard: blocks target revert after willPay approval and decodes ZeroInput() via fallback', async () => {
  const wallet = ethers.Wallet.createRandom();
  const rpc = createMockRpc({
    estimateGasError: new Error('execution reverted'),
    willPayReturn: CANONICAL_TRUE_HEX,
    checkPaymentDecision: 0, // Approved
    sponsoredSimError: new Error('execution reverted'), // stripped data
    directTargetSimError: { message: 'execution reverted', data: ZERO_INPUT_HEX },
  });
  const guard = new BeaconPreflightGuard(rpc, TEST_CONFIG);

  const res = await guard.validateAndSign(wallet, {
    payer: TEST_CONFIG.contracts.challengeSponsor,
    to: TEST_CONFIG.contracts.referenceApp,
    data: RUN_0_DATA,
  });

  assert.equal(res.allowed, false);
  assert.equal(res.stage, PREFLIGHT_STAGE.TARGET_SIMULATION);
  assert.equal(res.reasonCode, PREFLIGHT_REASON.TARGET_EXECUTION_REVERTED);
  assert.equal(res.savedQuotaBurn, true);
  assert.equal(res.revert.name, 'ZeroInput');
  assert.equal(res.signed, undefined);
});

test('PreflightGuard: rejects malformed willPay return and handles state-override fallback cleanly', async () => {
  // Malformed return (0x00..02 instead of canonical 0x00..01)
  const rMalformed = await new BeaconPreflightGuard(
    createMockRpc({ willPayReturn: `0x${'0'.repeat(63)}2` }),
    TEST_CONFIG
  ).evaluate({
    sender: ADDR_A,
    payer: TEST_CONFIG.contracts.challengeSponsor,
    to: TEST_CONFIG.contracts.referenceApp,
    data: RUN_1_DATA,
  });
  assert.equal(rMalformed.allowed, false);
  assert.equal(rMalformed.reasonCode, PREFLIGHT_REASON.WILLPAY_MALFORMED_RETURN);

  // Near-zero sender balance triggers override attempt; RPC rejects override -> falls back cleanly
  const rFallback = await new BeaconPreflightGuard(
    createMockRpc({
      senderBalanceWei: ethers.parseEther('0.01'),
      rejectStateOverride: true,
    }),
    TEST_CONFIG
  ).evaluate({
    sender: ADDR_A,
    payer: TEST_CONFIG.contracts.challengeSponsor,
    to: TEST_CONFIG.contracts.referenceApp,
    data: RUN_1_DATA,
  });
  assert.equal(rFallback.allowed, true);
  assert.equal(rFallback.willPay.callMode, 'priced');
});

// ============================================================================
// Module 2 — Diagnostic Receipt Parser Tests
// ============================================================================

function buildQuotaReservedLog({ payer, sender, nonce, reservedWei, remainingWei }) {
  return {
    address: payer,
    topics: [
      TOPIC_CHALLENGE_QUOTA_RESERVED,
      ethers.zeroPadValue(sender, 32),
      ethers.zeroPadValue(ethers.toBeHex(nonce), 32),
    ],
    data: abiCoder.encode(['uint256', 'uint256'], [reservedWei, remainingWei]),
  };
}

test('ReceiptParser: decodes successful 0x53 tx with QuotaReserved and fee efficiency', () => {
  const parser = new DiagnosticReceiptParser(null, TEST_CONFIG);
  const reservedWei = ethers.parseEther('0.0015'); // 150k * 10 gwei
  const remainingWei = ethers.parseEther('0.0985');
  const gasUsed = 55_000n;
  const gasPrice = ethers.parseUnits('10', 'gwei');
  const settled = gasUsed * gasPrice;

  const report = parser.parseReceipt({
    tx: {
      hash: `0x${'ab'.repeat(32)}`,
      type: '0x53',
      from: ADDR_B,
      to: TEST_CONFIG.contracts.referenceApp,
      payer: TEST_CONFIG.contracts.challengeSponsor,
      gas: ethers.toQuantity(150_000n),
      maxFeePerGas: ethers.toQuantity(gasPrice),
      value: '0x0',
    },
    receipt: {
      transactionHash: `0x${'ab'.repeat(32)}`,
      blockNumber: ethers.toQuantity(2000n),
      transactionIndex: '0x0',
      type: '0x53',
      status: '0x1',
      from: ADDR_B,
      to: TEST_CONFIG.contracts.referenceApp,
      payer: TEST_CONFIG.contracts.challengeSponsor,
      gasUsed: ethers.toQuantity(gasUsed),
      effectiveGasPrice: ethers.toQuantity(gasPrice),
      logs: [
        buildQuotaReservedLog({
          payer: TEST_CONFIG.contracts.challengeSponsor,
          sender: ADDR_B,
          nonce: 0n,
          reservedWei,
          remainingWei,
        }),
      ],
    },
    adjacentSenderBalances: {
      beforeWei: ethers.parseEther('10'),
      afterWei: ethers.parseEther('10'),
    },
  });

  assert.equal(report.found, true);
  assert.equal(report.summary.status, 'SUCCESS');
  assert.equal(report.whoPaid.party, 'PAYER');
  assert.equal(report.whoPaid.senderBalanceDeltaWei, 0n);
  assert.equal(report.gasAndFees.actualGasFeeWei, settled);
  assert.equal(report.quota.reservedWei, reservedWei);
  assert.equal(report.quota.remainingWei, remainingWei);
  assert.equal(report.quota.quotaOverheadWei, reservedWei - settled);
  assert.equal(report.quota.quotaBurnedOnRevert, false);
  assert.equal(report.failure, null);
});

test('ReceiptParser: handles non-zero tx value on successful 0x53 tx without misattributing gas', () => {
  const parser = new DiagnosticReceiptParser(null, TEST_CONFIG);
  const valueWei = ethers.parseEther('1');
  const gasPrice = ethers.parseUnits('10', 'gwei');

  const report = parser.parseReceipt({
    tx: {
      hash: `0x${'cc'.repeat(32)}`,
      type: '0x53',
      from: ADDR_B,
      to: ADDR_A,
      payer: TEST_CONFIG.contracts.faucetSponsor,
      gas: ethers.toQuantity(50_000n),
      maxFeePerGas: ethers.toQuantity(gasPrice),
      value: ethers.toQuantity(valueWei),
    },
    receipt: {
      transactionHash: `0x${'cc'.repeat(32)}`,
      blockNumber: ethers.toQuantity(2001n),
      transactionIndex: '0x1',
      type: '0x53',
      status: '0x1',
      from: ADDR_B,
      to: ADDR_A,
      payer: TEST_CONFIG.contracts.faucetSponsor,
      gasUsed: ethers.toQuantity(35_000n),
      effectiveGasPrice: ethers.toQuantity(gasPrice),
      logs: [],
    },
    adjacentSenderBalances: {
      beforeWei: ethers.parseEther('10'),
      afterWei: ethers.parseEther('9'), // dropped by value only; gas paid by payer
    },
  });

  assert.equal(report.whoPaid.party, 'PAYER');
  assert.equal(report.whoPaid.senderBalanceDeltaWei, -valueWei);
});

test('ReceiptParser: distinguishes APPROVED_TARGET_REVERTED (quota burn) vs SPONSOR_DECLINED_POLICY vs WILLPAY_OUT_OF_GAS', async () => {
  const gasPrice = ethers.parseUnits('10', 'gwei');
  const reservedWei = ethers.parseEther('0.0015');

  // Case A: Approved in willPay, target reverted ZeroInput() -> Payer pays + quota burned
  const approvedRevertRpc = createMockRpc({
    customHandler: async (method, params) => {
      if (method === 'eth_getTransactionByHash') {
        return {
          hash: `0x${'11'.repeat(32)}`,
          type: '0x53',
          from: ADDR_A,
          to: TEST_CONFIG.contracts.referenceApp,
          payer: TEST_CONFIG.contracts.challengeSponsor,
          gas: ethers.toQuantity(150_000n),
          maxFeePerGas: ethers.toQuantity(gasPrice),
          input: RUN_0_DATA,
          value: '0x0',
        };
      }
      if (method === 'eth_getTransactionReceipt') {
        return {
          transactionHash: `0x${'11'.repeat(32)}`,
          blockNumber: ethers.toQuantity(2010n),
          transactionIndex: '0x0',
          type: '0x53',
          status: '0x0',
          from: ADDR_A,
          to: TEST_CONFIG.contracts.referenceApp,
          payer: TEST_CONFIG.contracts.challengeSponsor,
          gasUsed: ethers.toQuantity(52_000n),
          effectiveGasPrice: ethers.toQuantity(gasPrice),
          logs: [
            buildQuotaReservedLog({
              payer: TEST_CONFIG.contracts.challengeSponsor,
              sender: ADDR_A,
              nonce: 1n,
              reservedWei,
              remainingWei: ethers.parseEther('0.0085'),
            }),
          ],
        };
      }
      if (method === 'eth_getBalance') return ethers.toQuantity(ethers.parseEther('10'));
      if (method === 'debug_traceTransaction') throw new Error('method not available');
      if (method === 'eth_call' && params[0].to?.toLowerCase() === TEST_CONFIG.contracts.referenceApp.toLowerCase()) {
        throw { message: 'execution reverted', data: ZERO_INPUT_HEX };
      }
      return undefined;
    },
  });

  const parserA = new DiagnosticReceiptParser(approvedRevertRpc, TEST_CONFIG);
  const reportA = await parserA.parseTxHash(`0x${'11'.repeat(32)}`);
  assert.equal(reportA.whoPaid.party, 'PAYER');
  assert.equal(reportA.quota.quotaBurnedOnRevert, true);
  assert.equal(reportA.quota.reservedWei, reservedWei);
  assert.equal(reportA.failure.category, 'APPROVED_TARGET_REVERTED');
  assert.equal(reportA.failure.revert.name, 'ZeroInput');

  // Case B: Sponsor declined in willPay -> Sender pays gas, no QuotaReserved log, checkPayment replay explains why
  const gasUsedDecline = 42_000n;
  const declineFee = gasUsedDecline * gasPrice;
  const declinedRpc = createMockRpc({
    checkPaymentDecision: 9, // InsufficientBudget
    checkPaymentReserveWei: reservedWei,
    checkPaymentRemainingWei: 0n,
    customHandler: async (method, params) => {
      if (method === 'eth_getTransactionByHash') {
        return {
          hash: `0x${'22'.repeat(32)}`,
          type: '0x53',
          chainId: ethers.toQuantity(688689n),
          nonce: '0x0',
          from: ADDR_C,
          to: TEST_CONFIG.contracts.referenceApp,
          payer: TEST_CONFIG.contracts.challengeSponsor,
          gas: ethers.toQuantity(150_000n),
          maxFeePerGas: ethers.toQuantity(gasPrice),
          maxPriorityFeePerGas: '0x0',
          input: RUN_1_DATA,
          value: '0x0',
          payerData: '0x',
        };
      }
      if (method === 'eth_getTransactionReceipt') {
        return {
          transactionHash: `0x${'22'.repeat(32)}`,
          blockNumber: ethers.toQuantity(2015n),
          transactionIndex: '0x2',
          type: '0x53',
          status: '0x0',
          from: ADDR_C,
          to: TEST_CONFIG.contracts.referenceApp,
          payer: TEST_CONFIG.contracts.challengeSponsor,
          gasUsed: ethers.toQuantity(gasUsedDecline),
          effectiveGasPrice: ethers.toQuantity(gasPrice),
          logs: [],
        };
      }
      if (method === 'eth_getBalance') {
        const blockTag = params[1];
        const beforeBal = ethers.parseEther('10');
        return ethers.toQuantity(blockTag === ethers.toQuantity(2014n) ? beforeBal : beforeBal - declineFee);
      }
      if (method === 'debug_traceTransaction') throw new Error('unsupported');
      return undefined;
    },
  });

  const parserB = new DiagnosticReceiptParser(declinedRpc, TEST_CONFIG);
  const reportB = await parserB.parseTxHash(`0x${'22'.repeat(32)}`);
  assert.equal(reportB.whoPaid.party, 'SENDER');
  assert.equal(reportB.quota.reservedWei, null);
  assert.equal(reportB.quota.quotaBurnedOnRevert, false);
  assert.equal(reportB.failure.category, 'SPONSOR_DECLINED_POLICY');
  assert.equal(reportB.failure.policyDeclineReason, 'InsufficientBudget');

  // Case C: willPay Out of Gas (gasUsed == gasLimit)
  const oogGas = 30_000n;
  const oogFee = oogGas * gasPrice;
  const reportC = new DiagnosticReceiptParser(null, TEST_CONFIG).parseReceipt({
    tx: {
      hash: `0x${'33'.repeat(32)}`,
      type: '0x53',
      from: ADDR_A,
      to: TEST_CONFIG.contracts.referenceApp,
      payer: TEST_CONFIG.contracts.challengeSponsor,
      gas: ethers.toQuantity(oogGas),
      maxFeePerGas: ethers.toQuantity(gasPrice),
      value: '0x0',
    },
    receipt: {
      transactionHash: `0x${'33'.repeat(32)}`,
      blockNumber: ethers.toQuantity(2020n),
      transactionIndex: '0x0',
      type: '0x53',
      status: '0x0',
      from: ADDR_A,
      to: TEST_CONFIG.contracts.referenceApp,
      payer: TEST_CONFIG.contracts.challengeSponsor,
      gasUsed: ethers.toQuantity(oogGas),
      effectiveGasPrice: ethers.toQuantity(gasPrice),
      logs: [],
    },
    adjacentSenderBalances: {
      beforeWei: ethers.parseEther('10'),
      afterWei: ethers.parseEther('10') - oogFee,
    },
  });
  assert.equal(reportC.whoPaid.party, 'SENDER');
  assert.equal(reportC.gasAndFees.outOfGasLikely, true);
  assert.equal(reportC.failure.category, 'WILLPAY_OUT_OF_GAS');
});

// ============================================================================
// Module 3 — Sponsor Pool Monitor Tests
// ============================================================================

test('PoolMonitor: pins reads to exact stated blocks, computes diffs, and emits low-budget warnings', async () => {
  const blockSnapshots = {
    [ethers.toQuantity(5000n)]: {
      paused: false,
      vault: [ethers.parseEther('410'), ethers.parseUnits('20', 'gwei'), 0n, 0n],
      budgets: {
        [ADDR_A.toLowerCase()]: { granted: true, remaining: ethers.parseEther('0.01') },
        [ADDR_B.toLowerCase()]: { granted: true, remaining: ethers.parseEther('0.004') }, // low
        [ADDR_C.toLowerCase()]: { granted: false, remaining: 0n },
      },
    },
    [ethers.toQuantity(5005n)]: {
      paused: false,
      vault: [ethers.parseEther('409.5'), ethers.parseUnits('20', 'gwei'), 0n, 0n],
      budgets: {
        [ADDR_A.toLowerCase()]: { granted: true, remaining: ethers.parseEther('0.0085') }, // spent 0.0015
        [ADDR_B.toLowerCase()]: { granted: true, remaining: ethers.parseEther('0.001') }, // critical
        [ADDR_C.toLowerCase()]: { granted: false, remaining: 0n },
      },
    },
  };

  const rpc = createMockRpc({
    blockNumber: 5005n,
    customHandler: async (method, params) => {
      if (method === 'eth_call') {
        const [callObj, blockTag] = params;
        const data = callObj.data.toLowerCase();
        const selector = data.slice(0, 10);
        const snap = blockSnapshots[blockTag];
        assert.ok(snap, `Expected pinned blockTag in ${Object.keys(blockSnapshots)}, got ${blockTag}`);

        if (selector === challengeIface.getFunction('paused').selector) {
          return challengeIface.encodeFunctionResult('paused', [snap.paused]);
        }
        if (selector === challengeIface.getFunction('allowedTarget').selector) {
          return challengeIface.encodeFunctionResult('allowedTarget', [TEST_CONFIG.contracts.referenceApp]);
        }
        if (selector === challengeIface.getFunction('allowedSelector').selector) {
          return challengeIface.encodeFunctionResult('allowedSelector', ['0xa444f5e9']);
        }
        if (selector === challengeIface.getFunction('maxGasLimitPerTx').selector) {
          return challengeIface.encodeFunctionResult('maxGasLimitPerTx', [300_000n]);
        }
        if (selector === challengeIface.getFunction('vaultStatus').selector) {
          return challengeIface.encodeFunctionResult('vaultStatus', snap.vault);
        }
        if (selector === challengeIface.getFunction('remainingBudgetWei').selector) {
          const [acct] = challengeIface.decodeFunctionData('remainingBudgetWei', data);
          return challengeIface.encodeFunctionResult('remainingBudgetWei', [
            snap.budgets[acct.toLowerCase()].remaining,
          ]);
        }
        if (selector === challengeIface.getFunction('granted').selector) {
          const [acct] = challengeIface.decodeFunctionData('granted', data);
          return challengeIface.encodeFunctionResult('granted', [snap.budgets[acct.toLowerCase()].granted]);
        }
      }
      return undefined;
    },
  });

  const { poolMonitor } = createBeacon(rpc, TEST_CONFIG, {
    monitor: {
      lowBudgetWei: ethers.parseEther('0.005'),
      criticalBudgetWei: ethers.parseEther('0.0015'),
      minCallsRemaining: 3,
    },
  });

  const accounts = [
    { slot: 'A', address: ADDR_A },
    { slot: 'B', address: ADDR_B },
    { slot: 'C', address: ADDR_C },
  ];

  const { before, after, diff } = await poolMonitor.compareBlocks({
    accounts,
    beforeBlock: 5000n,
    afterBlock: 'latest',
  });

  assert.equal(before.blockNumber, 5000n);
  assert.equal(after.blockNumber, 5005n);
  assert.equal(diff.blockSpan, 5n);

  const diffA = diff.accountDiffs.find((d) => d.slot === 'A');
  assert.equal(diffA.beforeWei, ethers.parseEther('0.01'));
  assert.equal(diffA.afterWei, ethers.parseEther('0.0085'));
  assert.equal(diffA.spentWei, ethers.parseEther('0.0015'));
  assert.equal(diffA.deltaWei, -ethers.parseEther('0.0015'));
  assert.equal(diffA.changed, true);

  const diffB = diff.accountDiffs.find((d) => d.slot === 'B');
  assert.equal(diffB.statusAfter, 'CRITICAL');

  const diffC = diff.accountDiffs.find((d) => d.slot === 'C');
  assert.equal(diffC.changed, false);
  assert.equal(diffC.statusAfter, 'UNGRANTED_CONTROL');

  // Verify warnings at afterBlock (#5005)
  const codes = after.warnings.map((w) => w.code);
  assert.ok(codes.includes('VAULT_NEAR_ESTIMATED_WATER_LEVEL')); // 409.5 vs ~400 PROS
  assert.ok(codes.includes('ACCOUNT_BUDGET_CRITICAL')); // Account B at 0.001 PROS
  assert.ok(codes.includes('ACCOUNT_NOT_GRANTED')); // Account C info note
  assert.match(diff.evidenceNote, /#5000.*#5005/);
});

// ============================================================================
// RPC Retry & Timeout Wrapper Tests (Read-Only Only)
// ============================================================================

test('RPC retry wrapper: retries transient timeouts on read-only calls, never retries reverts or broadcasts', async () => {
  // 1. Transient TIMEOUT on eth_call recovers on attempt 3
  let attempts = 0;
  const delays = [];
  const flakyRpc = wrapRpcWithRetry(
    {
      call: async () => {
        attempts += 1;
        if (attempts < 3) {
          const err = new Error('request timeout (code=TIMEOUT)');
          err.code = 'TIMEOUT';
          throw err;
        }
        return '0x1234';
      },
    },
    {
      maxRetries: 3,
      baseDelayMs: 100,
      maxDelayMs: 1000,
      jitter: false,
      sleep: async (ms) => {
        delays.push(ms);
      },
    }
  );

  const ok = await flakyRpc.call('eth_call', [{ to: ADDR_A, data: '0x' }, 'latest']);
  assert.equal(ok, '0x1234');
  assert.equal(attempts, 3);
  assert.equal(flakyRpc.getRetryCount(), 2);
  assert.deepEqual(delays, [100, 200]);

  // 2. EVM revert is non-transient -> fails immediately without retrying
  let revertAttempts = 0;
  const revertRpc = wrapRpcWithRetry(
    {
      call: async () => {
        revertAttempts += 1;
        const err = new Error('execution reverted');
        err.code = 'CALL_EXCEPTION';
        throw err;
      },
    },
    { maxRetries: 3, baseDelayMs: 10, jitter: false, sleep: async () => {} }
  );
  await assert.rejects(() => revertRpc.call('eth_call', [{ to: ADDR_A, data: '0x' }, 'latest']), /execution reverted/);
  assert.equal(revertAttempts, 1);

  // 3. eth_sendRawTransaction is NEVER in READ_ONLY_RPC_METHODS and NEVER retried even on TIMEOUT
  assert.equal(READ_ONLY_RPC_METHODS.has('eth_sendRawTransaction'), false);
  let broadcastAttempts = 0;
  const broadcastRpc = wrapRpcWithRetry(
    {
      call: async () => {
        broadcastAttempts += 1;
        const err = new Error('request timeout');
        err.code = 'TIMEOUT';
        throw err;
      },
    },
    { maxRetries: 3, baseDelayMs: 10, jitter: false, sleep: async () => {} }
  );
  await assert.rejects(() => broadcastRpc.call('eth_sendRawTransaction', ['0x53deadbeef']), /request timeout/);
  assert.equal(broadcastAttempts, 1);
  assert.equal(isTransientRpcError({ code: 'TIMEOUT', message: 'request timeout' }), true);
  assert.equal(isTransientRpcError({ code: 'CALL_EXCEPTION', message: 'execution reverted' }), false);
});

// ============================================================================
// Regression Unit Tests — Precision, Keyless CLI, Input Validation, Reproducibility & Forensics
// ============================================================================

test('formatPros: preserves precision for small settled fees and non-zero wei amounts', () => {
  assert.equal(formatPros(34_266_000_000_000n), '0.000034266 PROS');
  assert.equal(formatPros(-27_399_000_000_000n), '-0.000027399 PROS');
  assert.equal(formatPros(534_770_000_000_000n), '0.00053477 PROS');
  assert.equal(formatPros(409_988_421_987_000_000_000n), '409.988421987 PROS');
  assert.equal(formatPros(1n), '0.000000000000000001 PROS');
  assert.equal(formatPros(0n), '0 PROS');
  assert.equal(formatPros(10_000_000_000_000_000_000n), '10 PROS');
});

test('CLI: resolves keyless public A/B/C defaults and parses --strict=false cleanly', () => {
  // Keyless fallback when no .env wallets are configured
  const fallbackList = resolveAccountsList(undefined, TEST_CONFIG, []);
  assert.deepEqual(
    fallbackList.map((a) => [a.slot, a.address, a.source]),
    [
      ['A', DEFAULT_PUBLIC_ACCOUNTS.A, 'default_public'],
      ['B', DEFAULT_PUBLIC_ACCOUNTS.B, 'default_public'],
      ['C', DEFAULT_PUBLIC_ACCOUNTS.C, 'default_public'],
    ]
  );

  const fallbackA = resolveSenderAddress({ account: 'A' }, TEST_CONFIG, []);
  assert.equal(fallbackA.address, DEFAULT_PUBLIC_ACCOUNTS.A);
  assert.equal(fallbackA.source, 'default_public');

  const fallbackC = resolveSenderAddress({ account: 'C' }, TEST_CONFIG, []);
  assert.equal(fallbackC.address, DEFAULT_PUBLIC_ACCOUNTS.C);

  // Configured .env wallet still overrides public fallback
  const envOverrideA = resolveSenderAddress({ account: 'A' }, TEST_CONFIG, [{ slot: 'A', address: ADDR_A }]);
  assert.equal(envOverrideA.address, ADDR_A);
  assert.equal(envOverrideA.source, 'env_wallet');

  // Boolean parsing for --strict=false / --strict false / --no-strict / --strict / --strict=true
  assert.equal(parseCliArgs(['preflight', '--strict=false']).flags.strict, false);
  assert.equal(parseCliArgs(['preflight', '--strict', 'false']).flags.strict, false);
  assert.equal(parseCliArgs(['preflight', '--no-strict']).flags.strict, false);
  assert.equal(parseCliArgs(['preflight', '--strict']).flags.strict, true);
  assert.equal(parseCliArgs(['preflight', '--strict=true']).flags.strict, true);
  assert.equal(parseBooleanFlag('false', true, 'strict'), false);
  assert.equal(parseBooleanFlag('true', false, 'strict'), true);

  // Boolean flag before positional tx hash does not swallow the positional hash
  const hash = `0x${'ab'.repeat(32)}`;
  const parsedWithFlagFirst = parseCliArgs(['parse', '--json', hash]);
  assert.equal(parsedWithFlagFirst.flags.json, true);
  assert.equal(parsedWithFlagFirst.positionals[0], hash);
});

test('PreflightGuard: rejects malformed to, data, value, and payerData before making any RPC calls', async () => {
  const rpc = createMockRpc();
  const guard = new BeaconPreflightGuard(rpc, TEST_CONFIG);
  const baseReq = {
    sender: ADDR_A,
    payer: TEST_CONFIG.contracts.challengeSponsor,
    to: TEST_CONFIG.contracts.referenceApp,
    data: RUN_1_DATA,
    value: 0n,
  };

  // Invalid target address
  const badTo = await guard.evaluate({ ...baseReq, to: '0xnot-an-address' });
  assert.equal(badTo.allowed, false);
  assert.equal(badTo.stage, PREFLIGHT_STAGE.INPUT_AND_ACCOUNT);
  assert.equal(badTo.reasonCode, PREFLIGHT_REASON.INVALID_TARGET);

  // Invalid calldata (odd-length hex and non-hex)
  const badDataOdd = await guard.evaluate({ ...baseReq, data: '0x123' });
  assert.equal(badDataOdd.allowed, false);
  assert.equal(badDataOdd.reasonCode, PREFLIGHT_REASON.INVALID_DATA);

  const badDataNonHex = await guard.evaluate({ ...baseReq, data: 'hello' });
  assert.equal(badDataNonHex.allowed, false);
  assert.equal(badDataNonHex.reasonCode, PREFLIGHT_REASON.INVALID_DATA);

  // Invalid value (negative, non-numeric, float, boolean)
  for (const invalidVal of [-1n, '-5', 'abc', 1.5, true]) {
    const badVal = await guard.evaluate({ ...baseReq, value: invalidVal });
    assert.equal(badVal.allowed, false);
    assert.equal(badVal.reasonCode, PREFLIGHT_REASON.INVALID_VALUE);
  }

  // Invalid payerData
  const badPayerData = await guard.evaluate({ ...baseReq, payerData: '0xzz' });
  assert.equal(badPayerData.allowed, false);
  assert.equal(badPayerData.reasonCode, PREFLIGHT_REASON.INVALID_PAYER_DATA);

  // Confirm ZERO RPC calls were issued for any malformed request
  assert.equal(rpc.calls.length, 0);
});

test('PoolMonitor: uses pinned block baseFeePerGas for historical snapshots and records reserveBasis', async () => {
  const historicalBlock = 4000n;
  const historicalTag = ethers.toQuantity(historicalBlock);
  const historicalBaseFee = ethers.parseUnits('2', 'gwei');
  const liveGasPrice = ethers.parseUnits('50', 'gwei'); // Must NOT leak into historical snapshot

  const rpc = createMockRpc({
    blockNumber: 5000n,
    gasPriceWei: liveGasPrice,
    baseFeeWei: liveGasPrice,
    customHandler: async (method, params) => {
      if (method === 'eth_getBlockByNumber' && params[0] === historicalTag) {
        return {
          number: historicalTag,
          baseFeePerGas: ethers.toQuantity(historicalBaseFee),
        };
      }
      if (method === 'eth_call') {
        const [callObj, blockTag] = params;
        assert.equal(blockTag, historicalTag);
        const selector = callObj.data.slice(0, 10).toLowerCase();
        if (selector === challengeIface.getFunction('paused').selector) {
          return challengeIface.encodeFunctionResult('paused', [false]);
        }
        if (selector === challengeIface.getFunction('allowedTarget').selector) {
          return challengeIface.encodeFunctionResult('allowedTarget', [TEST_CONFIG.contracts.referenceApp]);
        }
        if (selector === challengeIface.getFunction('allowedSelector').selector) {
          return challengeIface.encodeFunctionResult('allowedSelector', ['0xa444f5e9']);
        }
        if (selector === challengeIface.getFunction('maxGasLimitPerTx').selector) {
          return challengeIface.encodeFunctionResult('maxGasLimitPerTx', [300_000n]);
        }
        if (selector === challengeIface.getFunction('vaultStatus').selector) {
          return challengeIface.encodeFunctionResult('vaultStatus', [
            ethers.parseEther('450'),
            ethers.parseUnits('20', 'gwei'),
            0n,
            0n,
          ]);
        }
        if (selector === challengeIface.getFunction('remainingBudgetWei').selector) {
          return challengeIface.encodeFunctionResult('remainingBudgetWei', [ethers.parseEther('0.003')]);
        }
        if (selector === challengeIface.getFunction('granted').selector) {
          return challengeIface.encodeFunctionResult('granted', [true]);
        }
      }
      return undefined;
    },
  });

  const monitor = new SponsorPoolMonitor(rpc, TEST_CONFIG);
  const snap = await monitor.snapshot({
    accounts: [{ slot: 'A', address: ADDR_A }],
    blockNumber: historicalBlock,
  });

  // Historical snapshot must NOT call live eth_gasPrice
  assert.equal(rpc.calls.filter((c) => c.method === 'eth_gasPrice').length, 0);
  assert.equal(snap.reserveBasis.source, 'pinned_block_base_fee');
  assert.equal(snap.reserveBasis.gasPriceWei, historicalBaseFee);
  assert.equal(snap.reserveBasis.blockBaseFeeWei, historicalBaseFee);
  assert.equal(snap.reservePerCallWei, 150_000n * historicalBaseFee); // 0.0003 PROS
  assert.equal(snap.accounts[0].callsAffordable, 10n); // 0.003 / 0.0003
});

test('ReceiptParser: guards malformed logs, gates custom sponsorWillPay trace, and labels same-block caveats', () => {
  const gasPrice = ethers.parseUnits('1', 'gwei');
  const reservedWei = ethers.parseEther('0.0015');
  const validLog = buildQuotaReservedLog({
    payer: TEST_CONFIG.contracts.challengeSponsor,
    sender: ADDR_A,
    nonce: 1n,
    reservedWei,
    remainingWei: ethers.parseEther('0.0185'),
  });

  // 1. Malformed payer logs mixed with a valid QuotaReserved log do not throw
  const parser = new DiagnosticReceiptParser(null, TEST_CONFIG);
  const reportMalformed = parser.parseReceipt({
    tx: {
      hash: `0x${'44'.repeat(32)}`,
      type: '0x53',
      from: ADDR_A,
      to: TEST_CONFIG.contracts.referenceApp,
      payer: TEST_CONFIG.contracts.challengeSponsor,
      gas: ethers.toQuantity(150_000n),
      maxFeePerGas: ethers.toQuantity(ethers.parseUnits('10', 'gwei')),
      value: '0x0',
    },
    receipt: {
      transactionHash: `0x${'44'.repeat(32)}`,
      blockNumber: ethers.toQuantity(3000n),
      transactionIndex: '0x0',
      type: '0x53',
      status: '0x0',
      from: ADDR_A,
      to: TEST_CONFIG.contracts.referenceApp,
      payer: TEST_CONFIG.contracts.challengeSponsor,
      gasUsed: ethers.toQuantity(34_233n),
      effectiveGasPrice: ethers.toQuantity(gasPrice),
      logs: [
        null,
        { address: TEST_CONFIG.contracts.challengeSponsor, topics: null, data: '0x' },
        {
          address: TEST_CONFIG.contracts.challengeSponsor,
          topics: [TOPIC_CHALLENGE_QUOTA_RESERVED, '0xdead'],
          data: '0x1234', // truncated ABI payload
        },
        validLog,
      ],
    },
    adjacentSenderBalances: {
      beforeWei: ethers.parseEther('10'),
      afterWei: ethers.parseEther('10'),
    },
    blockContext: {
      txCount: 4,
      otherTxCount: 3,
      otherSenderTxCount: 1,
      minerMatchesSender: false,
    },
  });

  assert.equal(reportMalformed.quota.reservedWei, reservedWei);
  assert.equal(reportMalformed.quota.malformedLogs.length, 2);
  assert.equal(reportMalformed.whoPaid.party, 'PAYER');
  assert.equal(reportMalformed.whoPaid.senderDeltaScope, 'shared_block_net_delta');
  assert.equal(reportMalformed.whoPaid.sameBlockOtherTxCount, 3);
  assert.match(reportMalformed.whoPaid.balanceDeltaCaveat, /3 other transaction\(s\)/);
  assert.match(reportMalformed.whoPaid.label, /3 other tx\(s\) in same block/);

  // Sole tx in block has no same-block caveat
  const reportSole = parser.parseReceipt({
    receipt: {
      transactionHash: `0x${'45'.repeat(32)}`,
      blockNumber: ethers.toQuantity(3001n),
      transactionIndex: '0x0',
      type: '0x53',
      status: '0x1',
      from: ADDR_B,
      to: TEST_CONFIG.contracts.referenceApp,
      payer: TEST_CONFIG.contracts.challengeSponsor,
      gasUsed: ethers.toQuantity(34_266n),
      effectiveGasPrice: ethers.toQuantity(gasPrice),
      logs: [],
    },
    adjacentSenderBalances: {
      beforeWei: ethers.parseEther('10'),
      afterWei: ethers.parseEther('10'),
    },
    blockContext: {
      txCount: 1,
      otherTxCount: 0,
      otherSenderTxCount: 0,
      minerMatchesSender: false,
    },
  });
  assert.equal(reportSole.whoPaid.senderDeltaScope, 'sole_tx_in_block');
  assert.equal(reportSole.whoPaid.sameBlockOtherTxCount, 0);
  assert.equal(reportSole.whoPaid.balanceDeltaCaveat, null);

  // 2. Non-standard trace.sponsorWillPay is ignored by default and honored only when explicitly opted in
  const baseTraceCase = {
    receipt: {
      transactionHash: `0x${'55'.repeat(32)}`,
      blockNumber: ethers.toQuantity(3002n),
      transactionIndex: '0x0',
      type: '0x53',
      status: '0x0',
      from: ADDR_A,
      to: TEST_CONFIG.contracts.referenceApp,
      payer: TEST_CONFIG.contracts.challengeSponsor,
      gasUsed: ethers.toQuantity(34_233n),
      effectiveGasPrice: ethers.toQuantity(gasPrice),
      logs: [],
    },
    trace: {
      sponsorWillPay: {
        to: TEST_CONFIG.contracts.challengeSponsor,
        input: `${WILLPAY_SELECTOR}0000`,
        output: CANONICAL_TRUE_HEX,
      },
    },
  };

  const defaultTraceReport = parser.parseReceipt(baseTraceCase);
  assert.equal(defaultTraceReport.quota.sponsorApproved, null);
  assert.equal(defaultTraceReport.failure.category, 'SPONSORED_FAILURE_UNRESOLVED');

  const optInParser = new DiagnosticReceiptParser(null, TEST_CONFIG, { allowCustomSponsorTrace: true });
  const optInTraceReport = optInParser.parseReceipt(baseTraceCase);
  assert.equal(optInTraceReport.quota.sponsorApproved, true);
  assert.equal(optInTraceReport.quota.sponsorDecisionSource, 'custom_sponsor_trace');
  assert.equal(optInTraceReport.failure.category, 'APPROVED_TARGET_REVERTED');
});

test('Track 3 GaslessAgentLoop: routes SENDER_NOT_ACTIVATED to NEEDS_ONE_TIME_ACTIVATION', async () => {
  const wallet = ethers.Wallet.createRandom();
  const rpc = createMockRpc({ senderNonce: 0n, senderBalanceWei: 0n });

  const res = await runGaslessAgentAction({
    rpc,
    config: TEST_CONFIG,
    agentWallet: wallet,
    payer: TEST_CONFIG.contracts.challengeSponsor,
    to: TEST_CONFIG.contracts.referenceApp,
    data: RUN_1_DATA,
    broadcast: false,
  });

  assert.equal(res.stage, 'NEEDS_ONE_TIME_ACTIVATION');
  assert.equal(res.agent, wallet.address);
});
