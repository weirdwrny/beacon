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

// Heuristic block gas capacity implied by Atlantic v0.19.0 water-level guidance
// (~200 PROS at 10 gwei cap, ~400 PROS at 20 gwei cap => 20_000_000_000 gas units).
export const ATLANTIC_ESTIMATED_WATER_LEVEL_GAS = 20_000_000_000n;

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
  INVALID_SENDER: 'INVALID_SENDER',
  INVALID_PAYER: 'INVALID_PAYER',
  INVALID_TARGET: 'INVALID_TARGET',
  INVALID_VALUE: 'INVALID_VALUE',
  INVALID_DATA: 'INVALID_DATA',
  INVALID_PAYER_DATA: 'INVALID_PAYER_DATA',
  INVALID_TX_PARAM: 'INVALID_TX_PARAM',
  PAYER_HAS_NO_CODE: 'PAYER_HAS_NO_CODE',
  SENDER_NOT_ACTIVATED: 'SENDER_NOT_ACTIVATED',
  SPONSOR_WITHDRAW_PENDING: 'SPONSOR_WITHDRAW_PENDING',
  SPONSOR_GAS_PRICE_TOO_HIGH: 'SPONSOR_GAS_PRICE_TOO_HIGH',
  SPONSOR_POOL_BELOW_WATERMARK: 'SPONSOR_POOL_BELOW_WATERMARK',
  GAS_LIMIT_EXCEEDS_POLICY_CAP: 'GAS_LIMIT_EXCEEDS_POLICY_CAP',
  WILLPAY_DECLINED: 'WILLPAY_DECLINED',
  WILLPAY_REVERTED: 'WILLPAY_REVERTED',
  WILLPAY_MALFORMED_RETURN: 'WILLPAY_MALFORMED_RETURN',
  TARGET_EXECUTION_REVERTED: 'TARGET_EXECUTION_REVERTED',
  SPONSORED_ESTIMATE_FAILED: 'SPONSORED_ESTIMATE_FAILED',
  SPONSORED_SIMULATION_FAILED: 'SPONSORED_SIMULATION_FAILED',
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
