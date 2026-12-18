import { ethers } from 'ethers';
import {
  CHALLENGE_DECISIONS,
  PAYMENT_CONTEXT_TUPLE,
  challengeIface,
} from '../../../lib/forensics.mjs';
import {
  TX_TYPE,
  WILLPAY_SELECTOR,
  WILLPAY_SIGNATURE,
} from '../../../lib/sponsored_tx.js';
import { redactError } from '../../../lib/env_and_rpc.mjs';

export {
  TX_TYPE,
  WILLPAY_SELECTOR,
  WILLPAY_SIGNATURE,
  CHALLENGE_DECISIONS,
  PAYMENT_CONTEXT_TUPLE,
  challengeIface,
};

// Canonical 32-byte ABI boolean returns required by Pharos v0.19.0 willPay execution.
export const CANONICAL_TRUE_HEX = `0x${'0'.repeat(63)}1`;
export const CANONICAL_FALSE_HEX = `0x${'0'.repeat(64)}`;

// Heuristic block gas capacity implied by Atlantic v0.19.0 water-level guidance:
// water_level = max_txs_per_block * max_gas_limit_per_tx * payer.maxGasPrice
// (~200 PROS at 10 gwei cap, ~400 PROS at 20 gwei cap => ~20_000_000_000 gas units).
// This is an estimated Atlantic v0.19.0 parameter, NOT a universal constant across chains.
export const ATLANTIC_CHAIN_ID = 688689n;
export const ATLANTIC_ESTIMATED_WATER_LEVEL_GAS = 20_000_000_000n;
export const UINT64_MAX = (1n << 64n) - 1n;
export const UINT256_MAX = (1n << 256n) - 1n;

export const PREFLIGHT_VERDICT = Object.freeze({
  ALLOW: 'ALLOW',
  REJECT: 'REJECT',
  INCONCLUSIVE: 'INCONCLUSIVE',
});

export const ATTRIBUTION_CONFIDENCE = Object.freeze({
  CONFIRMED: 'CONFIRMED',
  INFERRED: 'INFERRED',
  UNRESOLVED: 'UNRESOLVED',
});

export const WATER_LEVEL_BASIS = Object.freeze({
  CONFIRMED_PROTOCOL: 'CONFIRMED_PROTOCOL',
  ESTIMATED_PROTOCOL: 'ESTIMATED_PROTOCOL',
  UNAVAILABLE: 'UNAVAILABLE',
});

// Temporary 1 PROS balance override used during priced eth_call willPay simulations
// so near-zero-balance senders are not rejected before willPay runs (per SKILL.md).
export const PRICED_ETH_CALL_BALANCE_OVERRIDE = '0xde0b6b3a7640000';

// Public Atlantic read-only fallback addresses (from SUBMISSION_PROOF.md) so read-only
// CLI commands (`beacon:monitor`, `beacon:diff`, `beacon:preflight`) work on a fresh clone
// without requiring private keys in `.env`.
export const DEFAULT_PUBLIC_ACCOUNTS = Object.freeze({
  A: '0xCb296e9093Ad6C925b3b2ca53b54f262B5C01e40',
  B: '0x53669548183cBbAec90c1359eCd57fB656EBc80B',
  C: '0x08C99d15FcfE8DE28837522CEa4f45e28748d2c1',
});

export const sponsorIface = new ethers.Interface([
  `function willPay(${PAYMENT_CONTEXT_TUPLE} ctx) returns (bool)`,
  'function registry() view returns (address)',
  'function lockedBalance() view returns (uint256)',
]);

export const registryIface = new ethers.Interface([
  'function lockedBalanceOf(address sponsor) view returns (uint256)',
  'function maxGasPriceOf(address sponsor) view returns (uint256)',
  'function withdrawalOf(address sponsor) view returns (uint256 amount, uint256 readyBlock)',
  'function getWithdrawDelayBlocks() view returns (uint256)',
]);

export const referenceAppIface = new ethers.Interface([
  'function run(uint256 input) returns (uint256)',
  'function ping() returns (bool)',
  'error ZeroInput()',
]);

export const challengeErrorIface = new ethers.Interface([
  'error InvalidConfig()',
  'error NotOperator()',
  'error NotOwner()',
  'error TransferFailed()',
  'error ZeroAddress()',
]);

export const standardErrorIface = new ethers.Interface([
  'error Error(string reason)',
  'error Panic(uint256 code)',
]);

const ACTUAL_WILLPAY_SELECTOR = sponsorIface.getFunction('willPay').selector.toLowerCase();
if (ACTUAL_WILLPAY_SELECTOR !== WILLPAY_SELECTOR.toLowerCase()) {
  throw new Error(
    `ISponsor.willPay selector mismatch: expected ${WILLPAY_SELECTOR}, got ${ACTUAL_WILLPAY_SELECTOR}`
  );
}

export const PREFLIGHT_STAGE = Object.freeze({
  INPUT_AND_ACCOUNT: 'INPUT_AND_ACCOUNT',
  REGISTRY_ADMISSION: 'REGISTRY_ADMISSION',
  GAS_SIZING: 'GAS_SIZING',
  WILLPAY_POLICY: 'WILLPAY_POLICY',
  TARGET_SIMULATION: 'TARGET_SIMULATION',
  COMPLETE: 'COMPLETE',
});

export const PREFLIGHT_REASON = Object.freeze({
  ALLOWED: 'ALLOWED',
  INVALID_NETWORK_CONFIG: 'INVALID_NETWORK_CONFIG',
  NETWORK_CHAIN_ID_MISMATCH: 'NETWORK_CHAIN_ID_MISMATCH',
  INVALID_SENDER: 'INVALID_SENDER',
  INVALID_PAYER: 'INVALID_PAYER',
  UNSUPPORTED_PAYER_KIND: 'UNSUPPORTED_PAYER_KIND',
  INVALID_TARGET: 'INVALID_TARGET',
  INVALID_VALUE: 'INVALID_VALUE',
  INVALID_DATA: 'INVALID_DATA',
  INVALID_PAYER_DATA: 'INVALID_PAYER_DATA',
  INVALID_ACCESS_LIST: 'INVALID_ACCESS_LIST',
  INVALID_TX_PARAM: 'INVALID_TX_PARAM',
  UNSAFE_INTEGER: 'UNSAFE_INTEGER',
  ABI_FIELD_OUT_OF_RANGE: 'ABI_FIELD_OUT_OF_RANGE',
  NONCE_TOO_LOW: 'NONCE_TOO_LOW',
  NONCE_PENDING_CONFLICT: 'NONCE_PENDING_CONFLICT',
  NONCE_TOO_HIGH: 'NONCE_TOO_HIGH',
  GAS_LIMIT_BELOW_INTRINSIC: 'GAS_LIMIT_BELOW_INTRINSIC',
  PRIORITY_FEE_EXCEEDS_MAX_FEE: 'PRIORITY_FEE_EXCEEDS_MAX_FEE',
  MAX_FEE_BELOW_BASE_FEE: 'MAX_FEE_BELOW_BASE_FEE',
  PAYER_HAS_NO_CODE: 'PAYER_HAS_NO_CODE',
  SENDER_NOT_ACTIVATED: 'SENDER_NOT_ACTIVATED',
  SPONSOR_WITHDRAW_PENDING: 'SPONSOR_WITHDRAW_PENDING',
  SPONSOR_GAS_PRICE_TOO_HIGH: 'SPONSOR_GAS_PRICE_TOO_HIGH',
  SPONSOR_BELOW_WATER_LEVEL: 'SPONSOR_BELOW_WATER_LEVEL',
  SPONSOR_POOL_BELOW_WATERMARK: 'SPONSOR_POOL_BELOW_WATERMARK',
  WATER_LEVEL_PARAMETERS_UNAVAILABLE: 'WATER_LEVEL_PARAMETERS_UNAVAILABLE',
  GAS_LIMIT_EXCEEDS_POLICY_CAP: 'GAS_LIMIT_EXCEEDS_POLICY_CAP',
  WILLPAY_DECLINED: 'WILLPAY_DECLINED',
  WILLPAY_REVERTED: 'WILLPAY_REVERTED',
  WILLPAY_MALFORMED_RETURN: 'WILLPAY_MALFORMED_RETURN',
  UNPRICED_WILLPAY_AMBIGUOUS: 'UNPRICED_WILLPAY_AMBIGUOUS',
  CONFLICTING_SIMULATION_RESULTS: 'CONFLICTING_SIMULATION_RESULTS',
  TARGET_EXECUTION_REVERTED: 'TARGET_EXECUTION_REVERTED',
  SPONSORED_ESTIMATE_FAILED: 'SPONSORED_ESTIMATE_FAILED',
  SPONSORED_SIMULATION_FAILED: 'SPONSORED_SIMULATION_FAILED',
  RPC_TIMEOUT: 'RPC_TIMEOUT',
  RPC_NETWORK_ERROR: 'RPC_NETWORK_ERROR',
  RPC_RATE_LIMITED: 'RPC_RATE_LIMITED',
  RPC_UNSUPPORTED_METHOD: 'RPC_UNSUPPORTED_METHOD',
  HISTORICAL_STATE_UNAVAILABLE: 'HISTORICAL_STATE_UNAVAILABLE',
  RPC_MALFORMED_RESPONSE: 'RPC_MALFORMED_RESPONSE',
  SIMULATION_STALE: 'SIMULATION_STALE',
});

export const PROTOCOL_ERROR_HINTS = Object.freeze({
  TX_TYPE_NOT_SUPPORT: 'Sponsored transaction type 0x53 is not enabled on this chain.',
  TX_GAS_PAYER_AUTH_NULL: 'Zero-address payer, or invalid EOA payer signature.',
  TX_SPONSOR_BELOW_WATER_LEVEL: 'Sponsor locked balance in SponsorRegistry is below the chain water level.',
  TX_SPONSOR_GASPRICE_TOO_HIGH: 'Transaction maxFeePerGas exceeds the sponsor maxGasPrice cap in SponsorRegistry.',
  TX_SPONSOR_WITHDRAW_PENDING: 'Sponsor has a pending vault withdrawal and cannot sponsor new transactions.',
  TX_DECODE_FAILED: 'Non-canonical 0x53 RLP encoding (check minimal r/s scalar stripping).',
});

const SOLIDITY_PANIC_CODES = Object.freeze({
  0x00: 'Generic compiler panic',
  0x01: 'Assert evaluated to false',
  0x11: 'Arithmetic underflow or overflow',
  0x12: 'Division or modulo by zero',
  0x21: 'Invalid enum value conversion',
  0x22: 'Corrupted storage byte array',
  0x31: 'Pop on an empty array',
  0x32: 'Array index out of bounds',
  0x41: 'Memory allocation overflow',
  0x51: 'Called zero-initialized function pointer',
});

export const CHALLENGE_DECISION_DETAILS = Object.freeze({
  Approved: 'ChallengeSponsor policy approved the upfront reservation.',
  Paused: 'ChallengeSponsor is currently paused by the operator/owner.',
  WrongChain: 'PaymentContext chainId does not match the chain running ChallengeSponsor.',
  SenderMismatch: 'PaymentContext ctx.sender does not match msg.sender.',
  NotSingleCall: 'ChallengeSponsor requires exactly one call in PaymentContext.calls.',
  WrongTarget: 'Call destination does not match ChallengeSponsor.allowedTarget.',
  NonZeroValue: 'ChallengeSponsor requires zero native value (msg.value == 0).',
  WrongSelector: 'Calldata 4-byte selector does not match ChallengeSponsor.allowedSelector.',
  GasLimitTooHigh: 'Transaction gasLimit exceeds ChallengeSponsor.maxGasLimitPerTx.',
  InsufficientBudget: 'Sender remainingBudgetWei is zero or less than gasLimit * maxFeePerGas.',
});

export function isCanonicalTrueReturn(hex) {
  return typeof hex === 'string' && /^0x0{63}1$/i.test(hex);
}

export function isCanonicalFalseReturn(hex) {
  return typeof hex === 'string' && /^0x0{64}$/i.test(hex);
}

/**
 * Builds the canonical 8-field PaymentContext in both tuple-array (for ethers ABI encoding)
 * and named-object (for diagnostics and serialization) shapes.
 */
export function buildPaymentContext({
  chainId,
  sender,
  nonce,
  gasLimit,
  maxFeePerGas,
  effectivePriorityFeePerGas = 0n,
  to,
  value = 0n,
  data = '0x',
  payerData = '0x',
}) {
  const normalizedSender = ethers.getAddress(sender);
  const normalizedTo = to ? ethers.getAddress(to) : ethers.ZeroAddress;
  const normalizedData = ethers.hexlify(data || '0x');
  const normalizedPayerData = ethers.hexlify(payerData || '0x');

  const object = {
    chainId: BigInt(chainId),
    sender: normalizedSender,
    nonce: BigInt(nonce),
    gasLimit: BigInt(gasLimit),
    maxFeePerGas: BigInt(maxFeePerGas),
    effectivePriorityFeePerGas: BigInt(effectivePriorityFeePerGas),
    calls: [
      {
        to: normalizedTo,
        value: BigInt(value),
        data: normalizedData,
      },
    ],
    payerData: normalizedPayerData,
  };

  const tuple = [
    object.chainId,
    object.sender,
    object.nonce,
    object.gasLimit,
    object.maxFeePerGas,
    object.effectivePriorityFeePerGas,
    [[normalizedTo, BigInt(value), normalizedData]],
    normalizedPayerData,
  ];

  return { object, tuple };
}

/**
 * Extracts raw hex revert data from an ethers error, JSON-RPC error, or raw hex string.
 */
export function extractRevertHex(input) {
  if (!input) return null;
  if (typeof input === 'string') {
    if (/^0x[0-9a-fA-F]{8,}$/.test(input.trim())) {
      return input.trim();
    }
    const match = input.match(/\b(0x[0-9a-fA-F]{8,})\b/);
    return match ? match[1] : null;
  }

  const candidates = [
    input.data,
    input.error?.data,
    input.info?.error?.data,
    input.info?.error?.data?.data,
    input.revert?.data,
    input.output,
  ];

  for (const candidate of candidates) {
    if (typeof candidate === 'string' && /^0x[0-9a-fA-F]{8,}$/.test(candidate)) {
      return candidate;
    }
  }

  const msg = String(input.error?.message || input.shortMessage || input.message || '');
  const embedded = msg.match(/data=?"?(0x[0-9a-fA-F]{8,})"?/i) || msg.match(/\b(0x[0-9a-fA-F]{8,})\b/);
  return embedded ? embedded[1] : null;
}

/**
 * Decodes EVM revert payloads (`Error(string)`, `Panic(uint256)`, known Pharos kit custom errors,
 * and caller-supplied interfaces) or Pharos protocol rejection codes into a structured summary.
 */
export function decodeRevertData(input, extraInterfaces = []) {
  const rawMessage =
    typeof input === 'string'
      ? input
      : String(input?.error?.message || input?.shortMessage || input?.message || '');

  for (const [code, hint] of Object.entries(PROTOCOL_ERROR_HINTS)) {
    if (rawMessage.includes(code)) {
      return {
        kind: 'PROTOCOL_ERROR',
        name: code,
        selector: null,
        message: `${code}: ${hint}`,
        rawData: null,
      };
    }
  }

  const rawData = extractRevertHex(input);
  if (rawData && rawData !== '0x') {
    const selector = rawData.slice(0, 10).toLowerCase();

    try {
      const parsedStd = standardErrorIface.parseError(rawData);
      if (parsedStd?.name === 'Error') {
        const reason = String(parsedStd.args[0]);
        return {
          kind: 'ERROR_STRING',
          name: 'Error',
          selector,
          message: reason,
          rawData,
        };
      }
      if (parsedStd?.name === 'Panic') {
        const panicCode = Number(parsedStd.args[0]);
        const panicHex = `0x${panicCode.toString(16).padStart(2, '0')}`;
        const desc = SOLIDITY_PANIC_CODES[panicCode] || 'Unknown Solidity panic';
        return {
          kind: 'PANIC',
          name: 'Panic',
          selector,
          panicCode: panicHex,
          message: `Panic(${panicHex}): ${desc}`,
          rawData,
        };
      }
    } catch {
      // Not a standard Error/Panic payload; try custom error interfaces next.
    }

    const interfaces = [
      ...extraInterfaces.map((iface) =>
        iface instanceof ethers.Interface ? iface : new ethers.Interface(iface)
      ),
      referenceAppIface,
      challengeErrorIface,
    ];

    for (const iface of interfaces) {
      try {
        const parsed = iface.parseError(rawData);
        if (parsed) {
          const args = parsed.args ? Array.from(parsed.args).map((a) => String(a)) : [];
          const formattedArgs = args.length > 0 ? args.join(', ') : '';
          return {
            kind: 'CUSTOM_ERROR',
            name: parsed.name,
            signature: parsed.signature,
            selector,
            args,
            message: `${parsed.name}(${formattedArgs})`,
            rawData,
          };
        }
      } catch {
        // Try next interface.
      }
    }

    return {
      kind: 'UNKNOWN_REVERT_DATA',
      name: `CustomError(${selector})`,
      selector,
      message: `Execution reverted with unrecognized custom error selector ${selector}`,
      rawData,
    };
  }

  const scrubbed = redactError(input);
  const cleanMsg = scrubbed.message || 'Execution reverted without revert data';
  return {
    kind: 'REVERT_NO_DATA',
    name: 'ExecutionReverted',
    selector: null,
    message: cleanMsg,
    rawData: null,
  };
}

/**
 * Serializes objects containing BigInt values safely to formatted JSON.
 */
export function toJsonSafe(value) {
  return JSON.stringify(value, (_, v) => (typeof v === 'bigint' ? v.toString() : v), 2);
}

/**
 * Formats a wei BigInt into a clean PROS string with explicit unit.
 * Preserves precision for small settled fees (e.g. 0.000034266 PROS) and never
 * silently rounds non-zero wei amounts down to "0 PROS".
 */
export function formatPros(wei, decimals = 9) {
  if (wei === null || wei === undefined) return 'n/a';
  const value = BigInt(wei);
  const sign = value < 0n ? '-' : '';
  const abs = value < 0n ? -value : value;
  if (abs === 0n) return '0 PROS';
  const full = ethers.formatEther(abs);
  const [whole, frac = ''] = full.split('.');
  if (!frac || /^0+$/.test(frac)) return `${sign}${whole} PROS`;
  const leadingZeros = frac.match(/^0*/)[0].length;
  const precision = whole === '0' ? Math.max(decimals, leadingZeros + 6) : decimals;
  const trimmed = frac.slice(0, precision).replace(/0+$/, '');
  return trimmed ? `${sign}${whole}.${trimmed} PROS` : `${sign}${whole} PROS`;
}

/**
 * Formats a wei BigInt into gwei.
 */
export function formatGwei(wei) {
  if (wei === null || wei === undefined) return 'n/a';
  return `${ethers.formatUnits(wei, 'gwei')} gwei`;
}

/**
 * Centralized SponsorRegistry water-level calculator shared by BeaconPreflightGuard
 * and SponsorPoolMonitor.
 *
 * Pharos protocol admission formula:
 *   water_level = max_transactions_per_block * max_gas_limit_per_tx * payer.maxGasPrice
 *
 * Distinguishes:
 *   - CONFIRMED_PROTOCOL: caller supplied confirmed protocol parameters
 *     (`confirmedWaterLevelWei` or `maxTransactionsPerBlock` + `maxGasLimitPerTx`)
 *   - ESTIMATED_PROTOCOL: derived from `estimatedWaterLevelGas * maxGasPriceWei`
 *     (defaults to Atlantic v0.19.0 guidance `20_000_000_000 * maxGasPriceWei` on Chain ID 688689)
 *   - UNAVAILABLE: neither confirmed nor estimated protocol gas capacity is available
 *     (or `maxGasPriceWei` is unavailable / zero)
 */
export function evaluateSponsorWaterLevel({
  lockedBalanceWei,
  maxGasPriceWei,
  minPoolWatermarkWei = null,
  chainId = null,
  confirmedWaterLevelWei = null,
  maxTransactionsPerBlock = null,
  maxGasLimitPerTx = null,
  estimatedWaterLevelGas = undefined,
  headroomWarningBps = 11000n,
}) {
  const locked = BigInt(lockedBalanceWei);
  const capWei =
    maxGasPriceWei !== null && maxGasPriceWei !== undefined ? BigInt(maxGasPriceWei) : null;
  const localFloorWei =
    minPoolWatermarkWei !== null && minPoolWatermarkWei !== undefined
      ? BigInt(minPoolWatermarkWei)
      : null;
  const warnBps = BigInt(headroomWarningBps ?? 11000n);

  let thresholdBasis = WATER_LEVEL_BASIS.UNAVAILABLE;
  let requiredBalanceWei = null;
  let gasCapacityFactor = null;

  if (confirmedWaterLevelWei !== null && confirmedWaterLevelWei !== undefined) {
    requiredBalanceWei = BigInt(confirmedWaterLevelWei);
    thresholdBasis = WATER_LEVEL_BASIS.CONFIRMED_PROTOCOL;
  } else if (
    maxTransactionsPerBlock !== null &&
    maxTransactionsPerBlock !== undefined &&
    maxGasLimitPerTx !== null &&
    maxGasLimitPerTx !== undefined &&
    capWei !== null &&
    capWei > 0n
  ) {
    gasCapacityFactor = BigInt(maxTransactionsPerBlock) * BigInt(maxGasLimitPerTx);
    requiredBalanceWei = gasCapacityFactor * capWei;
    thresholdBasis = WATER_LEVEL_BASIS.CONFIRMED_PROTOCOL;
  } else {
    const resolvedGasFactor =
      estimatedWaterLevelGas !== undefined
        ? estimatedWaterLevelGas !== null
          ? BigInt(estimatedWaterLevelGas)
          : null
        : chainId === null || chainId === undefined || BigInt(chainId) === ATLANTIC_CHAIN_ID
          ? ATLANTIC_ESTIMATED_WATER_LEVEL_GAS
          : null;

    if (resolvedGasFactor !== null && resolvedGasFactor > 0n && capWei !== null && capWei > 0n) {
      gasCapacityFactor = resolvedGasFactor;
      requiredBalanceWei = resolvedGasFactor * capWei;
      thresholdBasis = WATER_LEVEL_BASIS.ESTIMATED_PROTOCOL;
    }
  }

  const headroomWei = requiredBalanceWei !== null ? locked - requiredBalanceWei : null;
  const localHeadroomWei = localFloorWei !== null ? locked - localFloorWei : null;
  const belowLocalWatermark = localFloorWei !== null && locked < localFloorWei;
  const belowProtocolWaterLevel = requiredBalanceWei !== null && locked < requiredBalanceWei;

  const effectiveMinBalanceWei =
    requiredBalanceWei !== null && localFloorWei !== null
      ? requiredBalanceWei >= localFloorWei
        ? requiredBalanceWei
        : localFloorWei
      : requiredBalanceWei ?? localFloorWei;

  let nearWaterLevel = false;
  if (requiredBalanceWei !== null && requiredBalanceWei > 0n && !belowProtocolWaterLevel) {
    const nearThreshold = (requiredBalanceWei * warnBps) / 10_000n;
    nearWaterLevel = locked < nearThreshold;
  }

  let status;
  let sufficient;
  if (belowLocalWatermark && (thresholdBasis === WATER_LEVEL_BASIS.UNAVAILABLE || requiredBalanceWei === null)) {
    status = 'BELOW_LOCAL_WATERMARK';
    sufficient = false;
  } else if (belowProtocolWaterLevel && thresholdBasis === WATER_LEVEL_BASIS.CONFIRMED_PROTOCOL) {
    status = 'BELOW_CONFIRMED_WATER_LEVEL';
    sufficient = false;
  } else if (belowLocalWatermark) {
    status = 'BELOW_LOCAL_WATERMARK';
    sufficient = false;
  } else if (belowProtocolWaterLevel && thresholdBasis === WATER_LEVEL_BASIS.ESTIMATED_PROTOCOL) {
    status = 'BELOW_ESTIMATED_WATER_LEVEL';
    sufficient = false;
  } else if (thresholdBasis === WATER_LEVEL_BASIS.UNAVAILABLE) {
    status = 'PARAMETERS_UNAVAILABLE';
    sufficient = null;
  } else if (nearWaterLevel) {
    status =
      thresholdBasis === WATER_LEVEL_BASIS.CONFIRMED_PROTOCOL
        ? 'NEAR_CONFIRMED_WATER_LEVEL'
        : 'NEAR_ESTIMATED_WATER_LEVEL';
    sufficient = true;
  } else {
    status = 'HEALTHY';
    sufficient = true;
  }

  return {
    lockedBalanceWei: locked,
    lockedBalancePros: ethers.formatEther(locked),
    maxGasPriceWei: capWei,
    maxGasPriceGwei: capWei !== null ? ethers.formatUnits(capWei, 'gwei') : null,
    requiredBalanceWei,
    requiredBalancePros: requiredBalanceWei !== null ? ethers.formatEther(requiredBalanceWei) : null,
    headroomWei,
    headroomPros: headroomWei !== null ? ethers.formatEther(headroomWei) : null,
    minPoolWatermarkWei: localFloorWei,
    minPoolWatermarkPros: localFloorWei !== null ? ethers.formatEther(localFloorWei) : null,
    localHeadroomWei,
    localHeadroomPros: localHeadroomWei !== null ? ethers.formatEther(localHeadroomWei) : null,
    effectiveMinBalanceWei,
    effectiveMinBalancePros:
      effectiveMinBalanceWei !== null ? ethers.formatEther(effectiveMinBalanceWei) : null,
    gasCapacityFactor,
    thresholdBasis,
    status,
    sufficient,
    belowLocalWatermark,
    belowProtocolWaterLevel,
    nearWaterLevel,
  };
}

const RPC_TIMEOUT_CODES = new Set([
  'TIMEOUT',
  'ETIMEDOUT',
  'UND_ERR_CONNECT_TIMEOUT',
  'UND_ERR_HEADERS_TIMEOUT',
  'UND_ERR_BODY_TIMEOUT',
]);

const RPC_NETWORK_CODES = new Set([
  'NETWORK_ERROR',
  'SERVER_ERROR',
  'ECONNRESET',
  'ECONNREFUSED',
  'EAI_AGAIN',
  'ENOTFOUND',
  'EPIPE',
  'UND_ERR_SOCKET',
]);

const RPC_TIMEOUT_RE =
  /request timeout|timed out|\btimeout\b|deadline exceeded|etimedout|gateway timeout|\b(?:408|504)\b/i;
const RPC_RATE_LIMIT_RE = /too many requests|rate limit|rate-limit|throttle|\b429\b/i;
const RPC_NETWORK_RE =
  /fetch failed|socket hang up|network error|connection reset|connection refused|econnreset|econnrefused|enotfound|eai_again|bad gateway|service unavailable|temporarily unavailable|internal server error|\b(?:500|502|503)\b/i;
const RPC_UNSUPPORTED_RE =
  /method not found|method not available|unsupported method|not supported|does not exist|too many arguments|state override/i;
const RPC_PRUNED_RE =
  /missing trie node|state.*pruned|historical state|header not found|block not found|unknown block|old data not available|pruned/i;
const EVM_REVERT_RE =
  /execution reverted|\brevert(?:ed)?\b|invalid opcode|out of gas|stack underflow|stack overflow|invalid jump|panic/i;

/**
 * Classifies an error thrown during read-only RPC simulation into:
 *   - confirmed EVM execution revert (`kind: 'EVM_REVERT'`)
 *   - Pharos protocol admission rejection (`kind: 'PROTOCOL_REJECTION'`)
 *   - infrastructure / transport / RPC error (`kind: 'RPC_INFRASTRUCTURE'`, maps to INCONCLUSIVE)
 */
export function classifyRpcOrExecutionError(err, extraInterfaces = []) {
  const rawMessage = String(
    err?.error?.message || err?.info?.error?.message || err?.shortMessage || err?.message || err || ''
  );
  const scrubbed = redactError(err);
  const rpcCode = err?.error?.code ?? err?.info?.error?.code ?? null;
  const httpStatus = err?.statusCode ?? err?.status ?? err?.info?.responseStatus ?? null;
  const codes = [err?.code, err?.cause?.code, err?.error?.code, err?.info?.error?.code]
    .filter((c) => c !== undefined && c !== null)
    .map((c) => String(c));

  // 1. Chain ID mismatch (configured network vs RPC node)
  if (err?.code === 'NETWORK_CHAIN_ID_MISMATCH' || /chain id.*does not match/i.test(rawMessage)) {
    return {
      kind: 'NETWORK_CHAIN_ID_MISMATCH',
      isConfirmedRevert: false,
      isProtocolRejection: false,
      isInfrastructureError: false,
      reasonCode: PREFLIGHT_REASON.NETWORK_CHAIN_ID_MISMATCH,
      message: scrubbed.message,
      remediation: 'Verify PHAROS_RPC_URL points to the configured network (Pharos Atlantic Chain ID 688689).',
      revert: null,
    };
  }

  // 2. Explicit Pharos protocol admission error codes
  for (const [code, hint] of Object.entries(PROTOCOL_ERROR_HINTS)) {
    if (rawMessage.includes(code)) {
      return {
        kind: 'PROTOCOL_REJECTION',
        isConfirmedRevert: false,
        isProtocolRejection: true,
        isInfrastructureError: false,
        protocolCode: code,
        reasonCode:
          code === 'TX_SPONSOR_BELOW_WATER_LEVEL'
            ? PREFLIGHT_REASON.SPONSOR_BELOW_WATER_LEVEL
            : code === 'TX_SPONSOR_GASPRICE_TOO_HIGH'
              ? PREFLIGHT_REASON.SPONSOR_GAS_PRICE_TOO_HIGH
              : code === 'TX_SPONSOR_WITHDRAW_PENDING'
                ? PREFLIGHT_REASON.SPONSOR_WITHDRAW_PENDING
                : PREFLIGHT_REASON.SPONSORED_SIMULATION_FAILED,
        message: `${code}: ${hint}`,
        remediation: hint,
        revert: decodeRevertData(err, extraInterfaces),
      };
    }
  }

  // 3. Infrastructure / transport / rate-limit / unsupported / pruned checks MUST run
  // before falling back to generic revert classification so network failures NEVER masquerade as reverts.
  if (
    httpStatus === 408 ||
    httpStatus === 504 ||
    codes.some((c) => RPC_TIMEOUT_CODES.has(c)) ||
    RPC_TIMEOUT_RE.test(rawMessage)
  ) {
    return {
      kind: 'RPC_INFRASTRUCTURE',
      isConfirmedRevert: false,
      isProtocolRejection: false,
      isInfrastructureError: true,
      reasonCode: PREFLIGHT_REASON.RPC_TIMEOUT,
      message: scrubbed.message || 'RPC request timed out during simulation.',
      remediation:
        'Retry preflight or configure a dedicated low-latency RPC endpoint (PHAROS_RPC_URL) and/or increase --timeout-ms. Do not sign until simulation completes.',
      revert: null,
    };
  }

  if (httpStatus === 429 || rpcCode === -32005 || RPC_RATE_LIMIT_RE.test(rawMessage)) {
    return {
      kind: 'RPC_INFRASTRUCTURE',
      isConfirmedRevert: false,
      isProtocolRejection: false,
      isInfrastructureError: true,
      reasonCode: PREFLIGHT_REASON.RPC_RATE_LIMITED,
      message: scrubbed.message || 'RPC endpoint rate-limited the simulation request.',
      remediation:
        'Wait before retrying or switch PHAROS_RPC_URL to a dedicated ZAN/Alchemy RPC endpoint (public Atlantic RPC cap is 500 req / 5 min).',
      revert: null,
    };
  }

  if (
    (typeof httpStatus === 'number' && [500, 502, 503].includes(httpStatus)) ||
    codes.some((c) => RPC_NETWORK_CODES.has(c)) ||
    RPC_NETWORK_RE.test(rawMessage)
  ) {
    return {
      kind: 'RPC_INFRASTRUCTURE',
      isConfirmedRevert: false,
      isProtocolRejection: false,
      isInfrastructureError: true,
      reasonCode: PREFLIGHT_REASON.RPC_NETWORK_ERROR,
      message: scrubbed.message || 'RPC network or server error during simulation.',
      remediation:
        'Verify RPC endpoint connectivity and health, then re-run preflight before signing.',
      revert: null,
    };
  }

  if (RPC_PRUNED_RE.test(rawMessage)) {
    return {
      kind: 'RPC_INFRASTRUCTURE',
      isConfirmedRevert: false,
      isProtocolRejection: false,
      isInfrastructureError: true,
      reasonCode: PREFLIGHT_REASON.HISTORICAL_STATE_UNAVAILABLE,
      message: scrubbed.message || 'Historical block state unavailable or pruned on RPC node.',
      remediation:
        'Re-run against latest block or query an archive-capable RPC endpoint.',
      revert: null,
    };
  }

  if (rpcCode === -32601 || RPC_UNSUPPORTED_RE.test(rawMessage)) {
    return {
      kind: 'RPC_INFRASTRUCTURE',
      isConfirmedRevert: false,
      isProtocolRejection: false,
      isInfrastructureError: true,
      reasonCode: PREFLIGHT_REASON.RPC_UNSUPPORTED_METHOD,
      message: scrubbed.message || 'RPC endpoint does not support the requested simulation method or parameters.',
      remediation:
        'Verify the RPC endpoint supports Pharos 0x53 simulation parameters or use an official Atlantic-compatible endpoint.',
      revert: null,
    };
  }

  if (err?.code === 'BAD_DATA' || err?.code === 'RPC_MALFORMED_RESPONSE' || /invalid json|malformed rpc|unexpected token/i.test(rawMessage)) {
    return {
      kind: 'RPC_INFRASTRUCTURE',
      isConfirmedRevert: false,
      isProtocolRejection: false,
      isInfrastructureError: true,
      reasonCode: PREFLIGHT_REASON.RPC_MALFORMED_RESPONSE,
      message: scrubbed.message || 'Malformed or unreadable response from RPC node.',
      remediation: 'Verify RPC endpoint integrity and retry preflight before signing.',
      revert: null,
    };
  }

  // 4. Confirmed EVM execution revert (revert payload, CALL_EXCEPTION, EIP-1474 code 3, or explicit EVM revert error)
  const revertHex = extractRevertHex(err);
  const hasConfirmedRevertSignal =
    Boolean(revertHex && revertHex !== '0x') ||
    err?.code === 'CALL_EXCEPTION' ||
    rpcCode === 3 ||
    EVM_REVERT_RE.test(rawMessage);

  if (hasConfirmedRevertSignal) {
    const decoded = decodeRevertData(err, extraInterfaces);
    return {
      kind: 'EVM_REVERT',
      isConfirmedRevert: true,
      isProtocolRejection: false,
      isInfrastructureError: false,
      reasonCode: PREFLIGHT_REASON.TARGET_EXECUTION_REVERTED,
      message: decoded.message,
      remediation:
        'Fix the target calldata/parameters before retrying; approved reverts still deduct sponsor quota and payer gas on Pharos.',
      revert: decoded,
    };
  }

  // 5. Unknown/unclassified RPC error -> treat safely as INCONCLUSIVE (never fabricate a contract revert)
  return {
    kind: 'RPC_INFRASTRUCTURE',
    isConfirmedRevert: false,
    isProtocolRejection: false,
    isInfrastructureError: true,
    reasonCode: PREFLIGHT_REASON.RPC_NETWORK_ERROR,
    message: scrubbed.message || 'Unclassified RPC failure during simulation.',
    remediation: 'Inspect RPC connectivity/logs and re-run preflight; do not sign on an unclassified RPC error.',
    revert: null,
  };
}

/**
 * Calculates EVM intrinsic gas (base + creation + EIP-2028 calldata + EIP-2930 access list).
 */
export function calculateIntrinsicGas({ to = null, data = '0x', accessList = [] } = {}) {
  let gas = 21_000n;
  if (to === null || to === undefined || to === '') {
    gas += 32_000n;
  }
  const bytes = ethers.getBytes(data || '0x');
  for (const byte of bytes) {
    gas += byte === 0 ? 4n : 16n;
  }
  for (const entry of accessList || []) {
    gas += 2_400n;
    const keys = entry?.storageKeys || [];
    gas += BigInt(keys.length) * 1_900n;
  }
  return gas;
}
