import { ethers } from 'ethers';
import { signSponsoredTransaction } from '../../../lib/sponsored_tx.js';
import {
  CHALLENGE_DECISIONS,
  challengeIface,
  isChallengeSponsor,
  isSameAddress,
} from '../../../lib/forensics.mjs';
import {
  CHALLENGE_DECISION_DETAILS,
  PREFLIGHT_REASON,
  PREFLIGHT_STAGE,
  PREFLIGHT_VERDICT,
  PRICED_ETH_CALL_BALANCE_OVERRIDE,
  UINT64_MAX,
  UINT256_MAX,
  WATER_LEVEL_BASIS,
  WILLPAY_SELECTOR,
  buildPaymentContext,
  calculateIntrinsicGas,
  classifyRpcOrExecutionError,
  decodeRevertData,
  evaluateSponsorWaterLevel,
  formatGwei,
  formatPros,
  isCanonicalFalseReturn,
  isCanonicalTrueReturn,
  registryIface,
  sponsorIface,
} from './constants.mjs';

function isProbablyRpcOverrideOrFeeError(err) {
  const msg = String(err?.error?.message || err?.shortMessage || err?.message || err).toLowerCase();
  if (msg.includes('revert') || msg.includes('panic')) return false;
  const classified = classifyRpcOrExecutionError(err);
  if (
    classified.reasonCode === PREFLIGHT_REASON.RPC_TIMEOUT ||
    classified.reasonCode === PREFLIGHT_REASON.RPC_RATE_LIMITED ||
    classified.reasonCode === PREFLIGHT_REASON.HISTORICAL_STATE_UNAVAILABLE ||
    classified.kind === 'NETWORK_CHAIN_ID_MISMATCH' ||
    classified.isConfirmedRevert
  ) {
    return false;
  }
  return (
    msg.includes('override') ||
    msg.includes('invalid param') ||
    msg.includes('insufficient funds') ||
    msg.includes('too many arguments') ||
    msg.includes('unexpected') ||
    msg.includes('not supported') ||
    msg.includes('gas price')
  );
}

function isUnsupportedBlockTagParamError(err) {
  const msg = String(err?.error?.message || err?.shortMessage || err?.message || err).toLowerCase();
  if (msg.includes('revert') || msg.includes('panic')) return false;
  const classified = classifyRpcOrExecutionError(err);
  if (
    classified.reasonCode === PREFLIGHT_REASON.RPC_TIMEOUT ||
    classified.reasonCode === PREFLIGHT_REASON.RPC_RATE_LIMITED ||
    classified.reasonCode === PREFLIGHT_REASON.HISTORICAL_STATE_UNAVAILABLE ||
    classified.isConfirmedRevert
  ) {
    return false;
  }
  return (
    msg.includes('too many arguments') ||
    msg.includes('invalid argument 1') ||
    msg.includes('block parameter') ||
    msg.includes('not supported')
  );
}

function parseNonNegativeBigInt(raw, fallback = null) {
  if (raw === undefined || raw === null || raw === '') {
    return { ok: true, value: fallback, unsafeInteger: false };
  }
  if (typeof raw === 'boolean' || typeof raw === 'symbol') {
    return { ok: false, value: null, unsafeInteger: false };
  }
  if (typeof raw === 'bigint') {
    return raw >= 0n
      ? { ok: true, value: raw, unsafeInteger: false }
      : { ok: false, value: null, unsafeInteger: false };
  }
  if (typeof raw === 'number') {
    if (!Number.isFinite(raw) || !Number.isInteger(raw)) {
      return { ok: false, value: null, unsafeInteger: false };
    }
    if (!Number.isSafeInteger(raw)) {
      return { ok: false, value: null, unsafeInteger: true };
    }
    if (raw < 0) {
      return { ok: false, value: null, unsafeInteger: false };
    }
    return { ok: true, value: BigInt(raw), unsafeInteger: false };
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!/^(?:0x[0-9a-fA-F]+|[0-9]+)$/.test(trimmed)) {
      return { ok: false, value: null, unsafeInteger: false };
    }
    try {
      const parsed = BigInt(trimmed);
      return parsed >= 0n
        ? { ok: true, value: parsed, unsafeInteger: false }
        : { ok: false, value: null, unsafeInteger: false };
    } catch {
      return { ok: false, value: null, unsafeInteger: false };
    }
  }
  return { ok: false, value: null, unsafeInteger: false };
}

function parseHexBytes(raw, fallback = '0x') {
  if (raw === undefined || raw === null || raw === '') {
    return { ok: true, value: fallback };
  }
  if (raw instanceof Uint8Array) {
    return { ok: true, value: ethers.hexlify(raw) };
  }
  if (typeof raw !== 'string') {
    return { ok: false, value: null };
  }
  const trimmed = raw.trim();
  if (!/^0x(?:[0-9a-fA-F]{2})*$/.test(trimmed)) {
    return { ok: false, value: null };
  }
  return { ok: true, value: trimmed === '0x' ? '0x' : ethers.hexlify(trimmed) };
}

function parseAccessList(raw) {
  if (raw === undefined || raw === null) {
    return { ok: true, value: [] };
  }
  if (!Array.isArray(raw)) {
    return { ok: false, value: null, error: 'accessList must be an array.' };
  }
  const normalized = [];
  for (let i = 0; i < raw.length; i += 1) {
    const item = raw[i];
    if (!item || typeof item !== 'object') {
      return { ok: false, value: null, error: `accessList[${i}] must be an object with address and storageKeys.` };
    }
    let address;
    try {
      if (typeof item.address !== 'string') throw new Error('missing address');
      address = ethers.getAddress(item.address);
    } catch {
      return { ok: false, value: null, error: `accessList[${i}].address is not a valid 20-byte address.` };
    }
    if (!Array.isArray(item.storageKeys)) {
      return { ok: false, value: null, error: `accessList[${i}].storageKeys must be an array of 32-byte hex slots.` };
    }
    const storageKeys = [];
    for (let j = 0; j < item.storageKeys.length; j += 1) {
      const key = item.storageKeys[j];
      if (typeof key !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(key.trim())) {
        return {
          ok: false,
          value: null,
          error: `accessList[${i}].storageKeys[${j}] must be a 32-byte 0x-prefixed hex string.`,
        };
      }
      storageKeys.push(key.trim().toLowerCase());
    }
    normalized.push({ address, storageKeys });
  }
  return { ok: true, value: normalized };
}

function parseRpcHexQuantity(raw, label) {
  if (typeof raw !== 'string' || !/^0x[0-9a-fA-F]+$/.test(raw)) {
    const err = new Error(`Malformed RPC hex quantity for ${label}: ${String(raw)}`);
    err.code = 'RPC_MALFORMED_RESPONSE';
    throw err;
  }
  return BigInt(raw);
}

function parseRpcHexData(raw, label) {
  if (typeof raw !== 'string' || !/^0x(?:[0-9a-fA-F]{2})*$/.test(raw)) {
    const err = new Error(`Malformed RPC hex data for ${label}: ${String(raw)}`);
    err.code = 'RPC_MALFORMED_RESPONSE';
    throw err;
  }
  return raw;
}

/**
 * Module 1 — Beacon Preflight Guard
 *
 * Simulates Pharos type 0x53 sponsored transactions before signing or broadcasting,
 * pinned to a single resolved simulation block and returning one of three distinct verdicts:
 *   - ALLOW: all input, admission, policy, and target checks passed at simulation block
 *   - REJECT: confirmed input error, protocol admission block, sponsor policy decline, or target revert
 *   - INCONCLUSIVE: RPC timeout/network/rate-limit/pruned/malformed failure, contradictory policy state,
 *                   unavailable water-level parameters, ambiguous unpriced BASEFEE check, or stale verdict
 *
 * Signing is permitted ONLY for fresh ALLOW verdicts.
 */
export class BeaconPreflightGuard {
  constructor(rpc, config, options = {}) {
    this.rpc = rpc;
    this.config = config;
    this.minPoolWatermarkWei =
      options.minPoolWatermarkWei !== undefined && options.minPoolWatermarkWei !== null
        ? BigInt(options.minPoolWatermarkWei)
        : ethers.parseEther('0.5');
    this.maxAllowedGasLimit = BigInt(options.maxAllowedGasLimit ?? 500_000n);
    this.extraInterfaces = options.extraInterfaces ?? [];
    this.usePricedWillPayCall = options.usePricedWillPayCall ?? true;
    this.useBalanceOverrideForWillPay = options.useBalanceOverrideForWillPay ?? true;
    this.allowUnpricedWillPayFallback = options.allowUnpricedWillPayFallback ?? false;

    // Water-level configuration (centralized via evaluateSponsorWaterLevel)
    this.confirmedWaterLevelWei =
      options.confirmedWaterLevelWei !== undefined && options.confirmedWaterLevelWei !== null
        ? BigInt(options.confirmedWaterLevelWei)
        : null;
    this.maxTransactionsPerBlock =
      options.maxTransactionsPerBlock !== undefined && options.maxTransactionsPerBlock !== null
        ? BigInt(options.maxTransactionsPerBlock)
        : null;
    this.maxGasLimitPerBlockTx =
      options.maxGasLimitPerBlockTx !== undefined && options.maxGasLimitPerBlockTx !== null
        ? BigInt(options.maxGasLimitPerBlockTx)
        : options.maxGasLimitPerTx !== undefined && options.maxGasLimitPerTx !== null
          ? BigInt(options.maxGasLimitPerTx)
          : null;
    this.estimatedWaterLevelGas = options.estimatedWaterLevelGas;
    this.allowUnknownWaterLevel = options.allowUnknownWaterLevel ?? false;
    this.headroomWarningBps = BigInt(options.headroomWarningBps ?? 11000n);

    // Simulation freshness policy (prevents signing stale evaluations)
    this.maxSimulationAgeMs = Number(options.maxSimulationAgeMs ?? 30_000);
    this.maxSimulationBlockDrift = BigInt(options.maxSimulationBlockDrift ?? 5n);
    this.now = typeof options.now === 'function' ? options.now : () => Date.now();
  }

  /**
   * Read-only evaluation of a sponsored transaction request (requires no private key).
   * Never broadcasts any transaction.
   */
  async evaluate(txRequest) {
    const checks = {
      senderActivated: null,
      payerIsContract: null,
      registryAdmission: null,
      gasSizing: null,
      willPay: null,
      targetSimulation: null,
    };
    const warnings = [];
    let simulationMeta = null;
    let noncePlan = null;

    const buildOutcome = ({
      verdict,
      stage,
      reasonCode,
      reason,
      remediation = null,
      savedQuotaBurn = false,
      savedPayerGasBurn = false,
      gasPlan = null,
      willPay = null,
      simulation = null,
      registry = null,
      revert = null,
      rpcError = null,
      extra = {},
    }) => {
      const isAllowed = verdict === PREFLIGHT_VERDICT.ALLOW;
      const isInconclusive = verdict === PREFLIGHT_VERDICT.INCONCLUSIVE;
      return {
        verdict,
        allowed: isAllowed,
        approved: isAllowed,
        inconclusive: isInconclusive,
        stage,
        reasonCode,
        reason,
        remediation,
        savedQuotaBurn: isInconclusive ? false : Boolean(savedQuotaBurn),
        savedPayerGasBurn: isInconclusive ? false : Boolean(savedPayerGasBurn),
        checks,
        simulationMeta,
        noncePlan,
        registry,
        gasPlan,
        willPay,
        simulation,
        revert: isInconclusive ? null : revert,
        rpcError,
        warnings,
        ...extra,
      };
    };

    const reject = (params) => buildOutcome({ ...params, verdict: PREFLIGHT_VERDICT.REJECT });
    const inconclusive = (params) =>
      buildOutcome({
        ...params,
        verdict: PREFLIGHT_VERDICT.INCONCLUSIVE,
        savedQuotaBurn: false,
        savedPayerGasBurn: false,
        revert: null,
      });

    const handleRpcFailure = (err, stage, context = {}) => {
      const classified = classifyRpcOrExecutionError(err, this.extraInterfaces);
      if (classified.kind === 'NETWORK_CHAIN_ID_MISMATCH') {
        return reject({
          stage,
          reasonCode: PREFLIGHT_REASON.NETWORK_CHAIN_ID_MISMATCH,
          reason: classified.message,
          remediation: classified.remediation,
          ...context,
        });
      }
      if (classified.isProtocolRejection) {
        return reject({
          stage,
          reasonCode: classified.reasonCode,
          reason: classified.message,
          remediation: classified.remediation,
          revert: classified.revert,
          ...context,
        });
      }
      return inconclusive({
        stage,
        reasonCode: classified.reasonCode,
        reason: `Simulation inconclusive at ${stage}: ${classified.message}`,
        remediation: classified.remediation,
        rpcError: {
          code: classified.reasonCode,
          message: classified.message,
        },
        ...context,
      });
    };

    // -------------------------------------------------------------------------
    // Stage 0 & 1A: Network config & strict offline input validation (zero RPC calls)
    // -------------------------------------------------------------------------
    const parsedConfigChainId = parseNonNegativeBigInt(this.config?.network?.chainId, null);
    if (
      !parsedConfigChainId.ok ||
      parsedConfigChainId.value === null ||
      parsedConfigChainId.value === 0n ||
      parsedConfigChainId.value > UINT256_MAX
    ) {
      return reject({
        stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
        reasonCode: PREFLIGHT_REASON.INVALID_NETWORK_CONFIG,
        reason: 'Missing or invalid network.chainId in Beacon configuration.',
        remediation: 'Configure a positive uint256 chainId (688689 for Pharos Atlantic).',
      });
    }
    const configuredChainId = parsedConfigChainId.value;

    let registryAddr;
    try {
      if (typeof this.config?.contracts?.sponsorRegistry !== 'string') {
        throw new Error('missing sponsorRegistry');
      }
      registryAddr = ethers.getAddress(this.config.contracts.sponsorRegistry);
      if (registryAddr === ethers.ZeroAddress) throw new Error('zero sponsorRegistry');
    } catch {
      return reject({
        stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
        reasonCode: PREFLIGHT_REASON.INVALID_NETWORK_CONFIG,
        reason: 'Missing or invalid contracts.sponsorRegistry address in Beacon configuration.',
        remediation: 'Set config.contracts.sponsorRegistry to a valid non-zero SponsorRegistry contract address.',
      });
    }

    if (!txRequest || typeof txRequest !== 'object') {
      return reject({
        stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
        reasonCode: PREFLIGHT_REASON.INVALID_SENDER,
        reason: 'Missing or malformed transaction request object.',
        remediation: 'Pass a transaction request object containing sender, payer, to, data, and value.',
      });
    }

    if (txRequest.chainId !== undefined && txRequest.chainId !== null) {
      const parsedReqChain = parseNonNegativeBigInt(txRequest.chainId, null);
      if (parsedReqChain.unsafeInteger) {
        return reject({
          stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
          reasonCode: PREFLIGHT_REASON.UNSAFE_INTEGER,
          reason: 'Transaction chainId is an unsafe JavaScript number; pass a BigInt or string instead.',
          remediation: 'Use BigInt (e.g. 688689n) or string for large integer fields.',
        });
      }
      if (!parsedReqChain.ok || parsedReqChain.value === 0n || parsedReqChain.value > UINT256_MAX) {
        return reject({
          stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
          reasonCode: PREFLIGHT_REASON.ABI_FIELD_OUT_OF_RANGE,
          reason: 'Invalid transaction chainId (must be a positive uint256).',
          remediation: `Use the configured chainId (${configuredChainId}).`,
        });
      }
      if (parsedReqChain.value !== configuredChainId) {
        return reject({
          stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
          reasonCode: PREFLIGHT_REASON.NETWORK_CHAIN_ID_MISMATCH,
          reason: `Transaction chainId (${parsedReqChain.value}) does not match configured network chainId (${configuredChainId}).`,
          remediation: `Set txRequest.chainId to ${configuredChainId} or connect to the matching network.`,
        });
      }
    }

    let sender;
    try {
      if (typeof txRequest.sender !== 'string') throw new Error('sender must be a string');
      sender = ethers.getAddress(txRequest.sender);
    } catch {
      return reject({
        stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
        reasonCode: PREFLIGHT_REASON.INVALID_SENDER,
        reason: 'Missing or invalid sender address.',
        remediation: 'Provide a valid checksummed or hex sender address.',
      });
    }

    let payer;
    try {
      if (typeof txRequest.payer !== 'string') throw new Error('payer must be a string');
      payer = ethers.getAddress(txRequest.payer);
    } catch {
      return reject({
        stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
        reasonCode: PREFLIGHT_REASON.INVALID_PAYER,
        reason: 'Missing or invalid payer address.',
        remediation: 'Specify a valid sponsor contract address as payer.',
      });
    }

    if (payer === ethers.ZeroAddress) {
      return reject({
        stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
        reasonCode: PREFLIGHT_REASON.INVALID_PAYER,
        reason: 'Zero-address payer is rejected by Pharos with TX_GAS_PAYER_AUTH_NULL (104).',
        remediation: 'Set payer to an active sponsor contract or EOA payer address.',
      });
    }

    const payerKind = txRequest.payerKind ?? 'contract';
    if (payerKind !== 'contract' && payerKind !== 'eoa') {
      return reject({
        stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
        reasonCode: PREFLIGHT_REASON.UNSUPPORTED_PAYER_KIND,
        reason: `Unsupported payerKind "${String(payerKind)}" (expected "contract" or "eoa").`,
        remediation: 'Set payerKind to "contract" for ISponsor contracts or "eoa" for EOA payers.',
      });
    }

    let to = null;
    if (txRequest.to !== undefined && txRequest.to !== null && txRequest.to !== '') {
      try {
        if (typeof txRequest.to !== 'string') throw new Error('to must be a string');
        to = ethers.getAddress(txRequest.to);
      } catch {
        return reject({
          stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
          reasonCode: PREFLIGHT_REASON.INVALID_TARGET,
          reason: 'Invalid target (to) address.',
          remediation: 'Provide a valid 20-byte checksummed or hex target address, or omit/null for contract creation.',
        });
      }
    }

    const parsedValue = parseNonNegativeBigInt(txRequest.value, 0n);
    if (parsedValue.unsafeInteger) {
      return reject({
        stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
        reasonCode: PREFLIGHT_REASON.UNSAFE_INTEGER,
        reason: 'Transaction value is an unsafe JavaScript number that may have lost wei precision.',
        remediation: 'Pass wei values as BigInt (e.g. 1000000000000000000n) or decimal/hex strings.',
      });
    }
    if (!parsedValue.ok) {
      return reject({
        stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
        reasonCode: PREFLIGHT_REASON.INVALID_VALUE,
        reason: 'Invalid transaction value (expected a non-negative integer in wei).',
        remediation: 'Provide value as a non-negative integer or hex quantity in wei (e.g. 0n or "0").',
      });
    }
    if (parsedValue.value > UINT256_MAX) {
      return reject({
        stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
        reasonCode: PREFLIGHT_REASON.ABI_FIELD_OUT_OF_RANGE,
        reason: 'Transaction value exceeds uint256 maximum.',
        remediation: 'Keep transaction value within uint256 bounds.',
      });
    }
    const value = parsedValue.value;

    const parsedData = parseHexBytes(txRequest.data, '0x');
    if (!parsedData.ok) {
      return reject({
        stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
        reasonCode: PREFLIGHT_REASON.INVALID_DATA,
        reason: 'Invalid calldata (data) hex payload.',
        remediation: 'Provide valid even-length 0x-prefixed hex bytes for data (e.g. "0x" or ABI-encoded calldata).',
      });
    }
    const data = parsedData.value;

    const parsedPayerData = parseHexBytes(txRequest.payerData, '0x');
    if (!parsedPayerData.ok) {
      return reject({
        stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
        reasonCode: PREFLIGHT_REASON.INVALID_PAYER_DATA,
        reason: 'Invalid payerData hex payload.',
        remediation: 'Provide valid even-length 0x-prefixed hex bytes for payerData (e.g. "0x").',
      });
    }
    const payerData = parsedPayerData.value;

    if (payerKind === 'eoa' && payerData !== '0x' && (payerData.length - 2) / 2 !== 65) {
      return reject({
        stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
        reasonCode: PREFLIGHT_REASON.INVALID_PAYER_DATA,
        reason: `EOA payerData must be either empty ("0x") or a 65-byte r||s||yParity authorization (got ${(payerData.length - 2) / 2} bytes).`,
        remediation: 'Pass a valid 65-byte EOA payer signature in payerData or omit it during pre-sign evaluation.',
      });
    }

    const parsedAccessList = parseAccessList(txRequest.accessList);
    if (!parsedAccessList.ok) {
      return reject({
        stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
        reasonCode: PREFLIGHT_REASON.INVALID_ACCESS_LIST,
        reason: `Invalid accessList: ${parsedAccessList.error}`,
        remediation: 'Provide accessList as an array of { address, storageKeys: [32-byte hex...] } entries.',
      });
    }
    const accessList = parsedAccessList.value;

    const numericFields = [
      ['nonce', parseNonNegativeBigInt(txRequest.nonce, null), UINT64_MAX],
      ['gasLimit', parseNonNegativeBigInt(txRequest.gasLimit, null), UINT64_MAX],
      ['maxFeePerGas', parseNonNegativeBigInt(txRequest.maxFeePerGas, null), UINT256_MAX],
      ['maxPriorityFeePerGas', parseNonNegativeBigInt(txRequest.maxPriorityFeePerGas, null), UINT256_MAX],
      ['estimateGasCeiling', parseNonNegativeBigInt(txRequest.estimateGasCeiling, null), UINT64_MAX],
    ];

    for (const [name, parsed, maxVal] of numericFields) {
      if (parsed.unsafeInteger) {
        return reject({
          stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
          reasonCode: PREFLIGHT_REASON.UNSAFE_INTEGER,
          reason: `Transaction parameter "${name}" is an unsafe JavaScript number that may have lost precision.`,
          remediation: `Pass ${name} as a BigInt or string instead of an unsafe JS Number.`,
        });
      }
      if (!parsed.ok) {
        return reject({
          stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
          reasonCode: PREFLIGHT_REASON.INVALID_TX_PARAM,
          reason: `Invalid transaction parameter "${name}" (expected a non-negative integer).`,
          remediation: `Provide a valid non-negative integer for ${name}.`,
        });
      }
      if (parsed.value !== null && parsed.value > maxVal) {
        const bitWidth = maxVal === UINT64_MAX ? 'uint64' : 'uint256';
        return reject({
          stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
          reasonCode: PREFLIGHT_REASON.ABI_FIELD_OUT_OF_RANGE,
          reason: `Transaction parameter "${name}" (${parsed.value}) exceeds ${bitWidth} maximum for PaymentContext/0x53 encoding.`,
          remediation: `Ensure ${name} fits within ${bitWidth} bounds.`,
        });
      }
    }

    const parsedNonce = numericFields[0][1];
    const parsedGasLimit = numericFields[1][1];
    const parsedMaxFee = numericFields[2][1];
    const parsedMaxTip = numericFields[3][1];
    const parsedEstimateCeiling = numericFields[4][1];

    if (parsedEstimateCeiling.value !== null && parsedEstimateCeiling.value === 0n) {
      return reject({
        stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
        reasonCode: PREFLIGHT_REASON.ABI_FIELD_OUT_OF_RANGE,
        reason: 'estimateGasCeiling must be greater than 0.',
        remediation: 'Provide a positive estimateGasCeiling or omit it to use the sponsor cap.',
      });
    }

    const intrinsicGas = calculateIntrinsicGas({ to, data, accessList });
    if (parsedGasLimit.value !== null && parsedGasLimit.value < intrinsicGas) {
      return reject({
        stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
        reasonCode: PREFLIGHT_REASON.GAS_LIMIT_BELOW_INTRINSIC,
        reason: `Explicit gasLimit (${parsedGasLimit.value}) is below intrinsic gas requirement (${intrinsicGas}).`,
        remediation: `Increase gasLimit to at least ${intrinsicGas} (or omit gasLimit to auto-size with +20% buffer).`,
      });
    }

    if (
      parsedMaxFee.value !== null &&
      parsedMaxTip.value !== null &&
      parsedMaxTip.value > parsedMaxFee.value
    ) {
      return reject({
        stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
        reasonCode: PREFLIGHT_REASON.PRIORITY_FEE_EXCEEDS_MAX_FEE,
        reason: `maxPriorityFeePerGas (${formatGwei(parsedMaxTip.value)}) exceeds maxFeePerGas (${formatGwei(parsedMaxFee.value)}).`,
        remediation: 'Ensure maxPriorityFeePerGas <= maxFeePerGas.',
      });
    }

    // -------------------------------------------------------------------------
    // Pin a single simulation block at the start so all state reads are consistent
    // -------------------------------------------------------------------------
    const requestedBlockTag =
      txRequest.simulationBlockNumber !== undefined && txRequest.simulationBlockNumber !== null
        ? ethers.toQuantity(BigInt(txRequest.simulationBlockNumber))
        : 'latest';

    let simBlock;
    try {
      simBlock = await this.rpc.call('eth_getBlockByNumber', [requestedBlockTag, false]);
      if (!simBlock || typeof simBlock !== 'object' || !simBlock.number) {
        const err = new Error('eth_getBlockByNumber returned null or missing block number.');
        err.code = 'RPC_MALFORMED_RESPONSE';
        throw err;
      }
      parseRpcHexQuantity(simBlock.number, 'block.number');
    } catch (err) {
      return handleRpcFailure(err, PREFLIGHT_STAGE.INPUT_AND_ACCOUNT);
    }

    const simulationBlockNumber = BigInt(simBlock.number);
    const simulationBlockTag = ethers.toQuantity(simulationBlockNumber);
    const simulationBlockHash = typeof simBlock.hash === 'string' ? simBlock.hash : null;
    const simulationBlockTimestamp =
      typeof simBlock.timestamp === 'string' && /^0x[0-9a-fA-F]+$/.test(simBlock.timestamp)
        ? BigInt(simBlock.timestamp)
        : null;
    const blockBaseFeePerGas =
      typeof simBlock.baseFeePerGas === 'string' && /^0x[0-9a-fA-F]+$/.test(simBlock.baseFeePerGas)
        ? BigInt(simBlock.baseFeePerGas)
        : null;
    const evaluatedAtMs = this.now();

    simulationMeta = {
      blockNumber: simulationBlockNumber,
      blockTag: simulationBlockTag,
      blockHash: simulationBlockHash,
      blockTimestamp: simulationBlockTimestamp,
      evaluatedAt: new Date(evaluatedAtMs).toISOString(),
      evaluatedAtMs,
      maxAgeMs: this.maxSimulationAgeMs,
      maxBlockDrift: this.maxSimulationBlockDrift,
      statePinned: true,
      estimateGasPinned: true,
      notes: [],
    };

    // -------------------------------------------------------------------------
    // Stage 1B: Account state, pending nonce separation & payer bytecode (pinned)
    // -------------------------------------------------------------------------
    let latestNonce;
    let pendingNonce;
    let senderBalanceWei;
    let payerCode;
    try {
      const [latestNonceHex, pendingNonceHex, senderBalanceHex, rawPayerCode] = await Promise.all([
        this.rpc.call('eth_getTransactionCount', [sender, simulationBlockTag]),
        this.rpc.call('eth_getTransactionCount', [sender, 'pending']),
        this.rpc.call('eth_getBalance', [sender, simulationBlockTag]),
        this.rpc.call('eth_getCode', [payer, simulationBlockTag]),
      ]);
      latestNonce = parseRpcHexQuantity(latestNonceHex, 'confirmedNonce');
      pendingNonce = parseRpcHexQuantity(pendingNonceHex, 'pendingNonce');
      senderBalanceWei = parseRpcHexQuantity(senderBalanceHex, 'senderBalance');
      payerCode = parseRpcHexData(rawPayerCode, 'payerCode');
    } catch (err) {
      return handleRpcFailure(err, PREFLIGHT_STAGE.INPUT_AND_ACCOUNT);
    }

    const payerHasCode = payerCode !== '0x' && payerCode.length > 2;
    checks.payerIsContract = payerHasCode;

    if (payerKind === 'contract' && !payerHasCode) {
      return reject({
        stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
        reasonCode: PREFLIGHT_REASON.PAYER_HAS_NO_CODE,
        reason: `Payer ${payer} has no contract bytecode on-chain at block #${simulationBlockNumber}.`,
        remediation: 'Pass a deployed ISponsor contract address (or set payerKind: "eoa" for EOA payers).',
      });
    }

    if (payerKind === 'eoa' && payerHasCode) {
      return reject({
        stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
        reasonCode: PREFLIGHT_REASON.UNSUPPORTED_PAYER_KIND,
        reason: `Payer ${payer} has contract bytecode on-chain; Pharos nodes treat contracts as ISponsor payers, not EOA payers.`,
        remediation: 'Use payerKind: "contract" for deployed sponsor contracts, or provide an EOA payer address.',
      });
    }

    // Verified Atlantic v0.19.0 activation rule (SKILL.md): account exists on-chain once funded or nonce > 0
    const senderActivated = latestNonce > 0n || senderBalanceWei > 0n;
    checks.senderActivated = senderActivated;
    if (!senderActivated) {
      return reject({
        stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
        reasonCode: PREFLIGHT_REASON.SENDER_NOT_ACTIVATED,
        reason: `Sender ${sender} has nonce 0 and 0 PROS balance at block #${simulationBlockNumber} (unactivated on Atlantic v0.19.0).`,
        remediation: 'Fund the sender once from the Atlantic faucet to create the account on-chain.',
      });
    }

    const inFlightCount = pendingNonce >= latestNonce ? pendingNonce - latestNonce : 0n;
    const chosenNonce = parsedNonce.value !== null ? parsedNonce.value : pendingNonce;
    if (chosenNonce > UINT64_MAX) {
      return reject({
        stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
        reasonCode: PREFLIGHT_REASON.ABI_FIELD_OUT_OF_RANGE,
        reason: `Resolved nonce (${chosenNonce}) exceeds uint64 maximum.`,
        remediation: 'Inspect sender nonce state before signing.',
      });
    }

    let nonceStatus = 'NEXT_PENDING';
    if (parsedNonce.value !== null) {
      if (chosenNonce < latestNonce) {
        noncePlan = {
          chosenNonce,
          confirmedNonce: latestNonce,
          pendingNonce,
          inFlightCount,
          status: 'STALE',
          isReplacement: false,
        };
        return reject({
          stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
          reasonCode: PREFLIGHT_REASON.NONCE_TOO_LOW,
          reason: `Requested nonce ${chosenNonce} is stale (confirmed on-chain nonce at block #${simulationBlockNumber} is already ${latestNonce}).`,
          remediation: `Omit nonce to use pending nonce ${pendingNonce}, or set nonce >= ${latestNonce}.`,
        });
      }
      if (chosenNonce < pendingNonce) {
        if (!txRequest.allowNonceReplacement) {
          noncePlan = {
            chosenNonce,
            confirmedNonce: latestNonce,
            pendingNonce,
            inFlightCount,
            status: 'PENDING_CONFLICT',
            isReplacement: false,
          };
          return reject({
            stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
            reasonCode: PREFLIGHT_REASON.NONCE_PENDING_CONFLICT,
            reason: `Requested nonce ${chosenNonce} conflicts with an in-flight pending transaction (confirmed=${latestNonce}, pending=${pendingNonce}).`,
            remediation: `Omit nonce to queue at ${pendingNonce}, or pass allowNonceReplacement: true with bumped fees for an explicit replacement.`,
          });
        }
        nonceStatus = 'EXPLICIT_REPLACEMENT';
        warnings.push({
          code: 'NONCE_REPLACEMENT',
          message: `Explicit nonce replacement requested for in-flight nonce ${chosenNonce} (pending nonce is ${pendingNonce}).`,
        });
      } else if (chosenNonce > pendingNonce) {
        if (!txRequest.allowFutureNonce) {
          noncePlan = {
            chosenNonce,
            confirmedNonce: latestNonce,
            pendingNonce,
            inFlightCount,
            status: 'FUTURE_GAP',
            isReplacement: false,
          };
          return reject({
            stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
            reasonCode: PREFLIGHT_REASON.NONCE_TOO_HIGH,
            reason: `Requested nonce ${chosenNonce} creates a nonce gap ahead of pending nonce ${pendingNonce}.`,
            remediation: `Use nonce ${pendingNonce} (or omit nonce). Future-gapped transactions stall until earlier nonces confirm, increasing state-drift risk.`,
          });
        }
        nonceStatus = 'FUTURE_ALLOWED';
        warnings.push({
          code: 'NONCE_FUTURE_GAP',
          message: `Future nonce ${chosenNonce} is ahead of pending nonce ${pendingNonce}; state may drift before execution.`,
        });
      }
    }

    noncePlan = {
      chosenNonce,
      confirmedNonce: latestNonce,
      pendingNonce,
      inFlightCount,
      status: nonceStatus,
      isReplacement: nonceStatus === 'EXPLICIT_REPLACEMENT',
    };
    const nonce = chosenNonce;

    // -------------------------------------------------------------------------
    // Stage 2: SponsorRegistry admission checks (pinned to simulationBlockTag)
    // -------------------------------------------------------------------------
    let lockedBalanceWei;
    let maxGasPriceWei;
    let pendingExitWei;
    let exitReadyBlock;
    let networkGasPrice;

    try {
      const [lockedRaw, maxGasPriceRaw, withdrawalRaw, networkGasPriceHex] = await Promise.all([
        this.rpc.call('eth_call', [
          { to: registryAddr, data: registryIface.encodeFunctionData('lockedBalanceOf', [payer]) },
          simulationBlockTag,
        ]),
        this.rpc.call('eth_call', [
          { to: registryAddr, data: registryIface.encodeFunctionData('maxGasPriceOf', [payer]) },
          simulationBlockTag,
        ]),
        this.rpc.call('eth_call', [
          { to: registryAddr, data: registryIface.encodeFunctionData('withdrawalOf', [payer]) },
          simulationBlockTag,
        ]),
        this.rpc.call('eth_gasPrice', []),
      ]);

      const lockedHex = parseRpcHexData(lockedRaw, 'lockedBalanceOf');
      const maxGasHex = parseRpcHexData(maxGasPriceRaw, 'maxGasPriceOf');
      const withdrawalHex = parseRpcHexData(withdrawalRaw, 'withdrawalOf');
      if (lockedHex === '0x' || maxGasHex === '0x' || withdrawalHex === '0x') {
        const err = new Error('SponsorRegistry returned empty 0x data for vault status query.');
        err.code = 'RPC_MALFORMED_RESPONSE';
        throw err;
      }

      [lockedBalanceWei] = registryIface.decodeFunctionResult('lockedBalanceOf', lockedHex);
      [maxGasPriceWei] = registryIface.decodeFunctionResult('maxGasPriceOf', maxGasHex);
      [pendingExitWei, exitReadyBlock] = registryIface.decodeFunctionResult('withdrawalOf', withdrawalHex);
      networkGasPrice = parseRpcHexQuantity(networkGasPriceHex, 'eth_gasPrice');
    } catch (err) {
      return handleRpcFailure(err, PREFLIGHT_STAGE.REGISTRY_ADMISSION);
    }

    const baseFeePerGas = blockBaseFeePerGas !== null ? blockBaseFeePerGas : networkGasPrice;
    const configuredMaxFee = ethers.parseUnits(String(this.config?.gas?.defaultMaxFeeGwei ?? '1'), 'gwei');
    const defaultTip = ethers.parseUnits(String(this.config?.gas?.defaultTipGwei ?? '0'), 'gwei');
    const maxPriorityFeePerGas = parsedMaxTip.value !== null ? parsedMaxTip.value : defaultTip;

    const floorFee =
      networkGasPrice > baseFeePerGas + maxPriorityFeePerGas
        ? networkGasPrice
        : baseFeePerGas + maxPriorityFeePerGas;
    const maxFeePerGas =
      parsedMaxFee.value !== null
        ? parsedMaxFee.value
        : configuredMaxFee >= floorFee
          ? configuredMaxFee
          : floorFee;

    const waterLevel = evaluateSponsorWaterLevel({
      lockedBalanceWei,
      maxGasPriceWei,
      minPoolWatermarkWei: this.minPoolWatermarkWei,
      chainId: configuredChainId,
      confirmedWaterLevelWei: this.confirmedWaterLevelWei,
      maxTransactionsPerBlock: this.maxTransactionsPerBlock,
      maxGasLimitPerTx: this.maxGasLimitPerBlockTx,
      estimatedWaterLevelGas: this.estimatedWaterLevelGas,
      headroomWarningBps: this.headroomWarningBps,
    });

    const registry = {
      sponsorRegistry: registryAddr,
      blockNumber: simulationBlockNumber,
      blockTag: simulationBlockTag,
      lockedBalanceWei,
      lockedBalancePros: ethers.formatEther(lockedBalanceWei),
      minPoolWatermarkWei: this.minPoolWatermarkWei,
      minPoolWatermarkPros: ethers.formatEther(this.minPoolWatermarkWei),
      requiredBalanceWei: waterLevel.requiredBalanceWei,
      requiredBalancePros: waterLevel.requiredBalancePros,
      headroomWei: waterLevel.headroomWei,
      headroomPros: waterLevel.headroomPros,
      waterLevelBasis: waterLevel.thresholdBasis,
      waterLevelStatus: waterLevel.status,
      waterLevel,
      maxGasPriceWei,
      maxGasPriceGwei: ethers.formatUnits(maxGasPriceWei, 'gwei'),
      pendingExitWei,
      pendingExitPros: ethers.formatEther(pendingExitWei),
      exitReadyBlock,
    };

    if (maxPriorityFeePerGas > maxFeePerGas) {
      checks.registryAdmission = false;
      return reject({
        stage: PREFLIGHT_STAGE.REGISTRY_ADMISSION,
        reasonCode: PREFLIGHT_REASON.PRIORITY_FEE_EXCEEDS_MAX_FEE,
        reason: `Resolved maxPriorityFeePerGas (${formatGwei(maxPriorityFeePerGas)}) exceeds maxFeePerGas (${formatGwei(maxFeePerGas)}).`,
        remediation: 'Lower maxPriorityFeePerGas or raise maxFeePerGas so tip <= maxFeePerGas.',
        registry,
      });
    }

    if (blockBaseFeePerGas !== null && maxFeePerGas < blockBaseFeePerGas) {
      checks.registryAdmission = false;
      return reject({
        stage: PREFLIGHT_STAGE.REGISTRY_ADMISSION,
        reasonCode: PREFLIGHT_REASON.MAX_FEE_BELOW_BASE_FEE,
        reason: `Transaction maxFeePerGas (${formatGwei(maxFeePerGas)}) is below block #${simulationBlockNumber} baseFeePerGas (${formatGwei(blockBaseFeePerGas)}).`,
        remediation: `Raise maxFeePerGas to at least ${formatGwei(blockBaseFeePerGas)} (and at most sponsor cap ${formatGwei(maxGasPriceWei)}).`,
        registry,
      });
    }

    if (pendingExitWei > 0n) {
      checks.registryAdmission = false;
      return reject({
        stage: PREFLIGHT_STAGE.REGISTRY_ADMISSION,
        reasonCode: PREFLIGHT_REASON.SPONSOR_WITHDRAW_PENDING,
        reason: `Sponsor ${payer} has a pending exit of ${formatPros(pendingExitWei)} (ready at block #${exitReadyBlock}); nodes reject with TX_SPONSOR_WITHDRAW_PENDING (161).`,
        remediation: 'Switch to an active sponsor or wait until the sponsor completes/cancels exit and re-locks funds.',
        registry,
      });
    }

    if (maxFeePerGas > maxGasPriceWei) {
      checks.registryAdmission = false;
      return reject({
        stage: PREFLIGHT_STAGE.REGISTRY_ADMISSION,
        reasonCode: PREFLIGHT_REASON.SPONSOR_GAS_PRICE_TOO_HIGH,
        reason: `Transaction maxFeePerGas (${formatGwei(maxFeePerGas)}) exceeds sponsor registry cap (${formatGwei(maxGasPriceWei)}); nodes reject with TX_SPONSOR_GASPRICE_TOO_HIGH (160).`,
        remediation: `Lower maxFeePerGas to <= ${formatGwei(maxGasPriceWei)} or pick a sponsor with a higher maxGasPrice cap.`,
        registry,
      });
    }

    if (waterLevel.status === 'BELOW_CONFIRMED_WATER_LEVEL') {
      checks.registryAdmission = false;
      return reject({
        stage: PREFLIGHT_STAGE.REGISTRY_ADMISSION,
        reasonCode: PREFLIGHT_REASON.SPONSOR_BELOW_WATER_LEVEL,
        reason: `Sponsor locked balance (${formatPros(lockedBalanceWei)}) is below confirmed protocol water level (${formatPros(waterLevel.requiredBalanceWei)} at ${formatGwei(maxGasPriceWei)} cap; headroom ${formatPros(waterLevel.headroomWei)}). Nodes reject with TX_SPONSOR_BELOW_WATER_LEVEL (159).`,
        remediation: `Lock at least ${formatPros(-waterLevel.headroomWei)} more PROS in SponsorRegistry or lower the sponsor maxGasPrice cap.`,
        registry,
      });
    }

    if (waterLevel.belowLocalWatermark) {
      checks.registryAdmission = false;
      return reject({
        stage: PREFLIGHT_STAGE.REGISTRY_ADMISSION,
        reasonCode: PREFLIGHT_REASON.SPONSOR_POOL_BELOW_WATERMARK,
        reason: `Sponsor locked balance (${formatPros(lockedBalanceWei)}) is below configured local safety watermark (${formatPros(this.minPoolWatermarkWei)}).`,
        remediation: 'Top up the sponsor locked balance in SponsorRegistry before broadcasting.',
        registry,
        extra: { poolBalancePros: ethers.formatEther(lockedBalanceWei) },
      });
    }

    if (waterLevel.status === 'BELOW_ESTIMATED_WATER_LEVEL') {
      checks.registryAdmission = false;
      return reject({
        stage: PREFLIGHT_STAGE.REGISTRY_ADMISSION,
        reasonCode: PREFLIGHT_REASON.SPONSOR_BELOW_WATER_LEVEL,
        reason: `Sponsor locked balance (${formatPros(lockedBalanceWei)}) is below estimated protocol water level (${formatPros(waterLevel.requiredBalanceWei)} at ${formatGwei(maxGasPriceWei)} cap; headroom ${formatPros(waterLevel.headroomWei)}). Atlantic nodes are expected to reject with TX_SPONSOR_BELOW_WATER_LEVEL (159).`,
        remediation: `Top up sponsor locked balance above ${formatPros(waterLevel.requiredBalanceWei)} (or supply confirmed protocol block-gas parameters if chain rules changed).`,
        registry,
      });
    }

    if (waterLevel.thresholdBasis === WATER_LEVEL_BASIS.UNAVAILABLE) {
      if (!this.allowUnknownWaterLevel) {
        checks.registryAdmission = null;
        return inconclusive({
          stage: PREFLIGHT_STAGE.REGISTRY_ADMISSION,
          reasonCode: PREFLIGHT_REASON.WATER_LEVEL_PARAMETERS_UNAVAILABLE,
          reason: `Cannot confirm SponsorRegistry water-level admission for chain ${configuredChainId}: locked balance is ${formatPros(lockedBalanceWei)} (cap ${formatGwei(maxGasPriceWei)}), but protocol block-gas parameters are unavailable.`,
          remediation:
            'Provide confirmedWaterLevelWei, (maxTransactionsPerBlock + maxGasLimitPerBlockTx), or estimatedWaterLevelGas — or pass allowUnknownWaterLevel: true if intentionally proceeding on a custom chain.',
          registry,
        });
      }
      warnings.push({
        code: 'WATER_LEVEL_PARAMETERS_UNAVAILABLE',
        message: `Protocol water-level parameters unavailable for chain ${configuredChainId}; only local safety watermark (${formatPros(this.minPoolWatermarkWei)}) was verified.`,
      });
    } else if (waterLevel.nearWaterLevel) {
      warnings.push({
        code: 'VAULT_NEAR_WATER_LEVEL',
        message: `Sponsor locked balance (${formatPros(lockedBalanceWei)}) has thin headroom (${formatPros(waterLevel.headroomWei)}) above ${waterLevel.thresholdBasis === WATER_LEVEL_BASIS.CONFIRMED_PROTOCOL ? 'confirmed' : 'estimated'} water level (${formatPros(waterLevel.requiredBalanceWei)}).`,
      });
    }

    checks.registryAdmission = true;

    // -------------------------------------------------------------------------
    // Stage 3: Gas sizing (+20% buffer), intrinsic floor & policy gas cap
    // -------------------------------------------------------------------------
    const isChallenge = isChallengeSponsor(this.config, payer);
    let estimateGasCeiling = parsedEstimateCeiling.value;
    if (estimateGasCeiling === null && isChallenge) {
      try {
        const capRaw = await this.rpc.call('eth_call', [
          { to: payer, data: challengeIface.encodeFunctionData('maxGasLimitPerTx') },
          simulationBlockTag,
        ]);
        const capHex = parseRpcHexData(capRaw, 'maxGasLimitPerTx');
        if (capHex !== '0x') {
          [estimateGasCeiling] = challengeIface.decodeFunctionResult('maxGasLimitPerTx', capHex);
        }
      } catch (err) {
        const classified = classifyRpcOrExecutionError(err, this.extraInterfaces);
        if (classified.isInfrastructureError || classified.kind === 'NETWORK_CHAIN_ID_MISMATCH') {
          return handleRpcFailure(err, PREFLIGHT_STAGE.GAS_SIZING, { registry });
        }
      }
    }

    const explicitGasLimit = parsedGasLimit.value;
    const estimateCallObj = {
      from: sender,
      ...(to ? { to } : {}),
      data,
      value: ethers.toQuantity(value),
      maxFeePerGas: ethers.toQuantity(maxFeePerGas),
      maxPriorityFeePerGas: ethers.toQuantity(maxPriorityFeePerGas),
      payer,
      payerData,
      ...(accessList.length > 0 ? { accessList } : {}),
      ...(estimateGasCeiling !== null ? { gas: ethers.toQuantity(estimateGasCeiling) } : {}),
    };

    let estimatedGas = null;
    let estimationError = null;
    let estimationFailureKind = null;

    try {
      let estHex;
      try {
        estHex = await this.rpc.call('eth_estimateGas', [estimateCallObj, simulationBlockTag]);
      } catch (pinnedEstErr) {
        if (isUnsupportedBlockTagParamError(pinnedEstErr)) {
          simulationMeta.estimateGasPinned = false;
          simulationMeta.notes.push(
            'RPC rejected block tag on eth_estimateGas; fell back to latest block for gas estimation.'
          );
          estHex = await this.rpc.call('eth_estimateGas', [estimateCallObj, 'latest']);
        } else {
          throw pinnedEstErr;
        }
      }
      estimatedGas = parseRpcHexQuantity(estHex, 'eth_estimateGas');
    } catch (estErr) {
      const classified = classifyRpcOrExecutionError(estErr, this.extraInterfaces);
      if (classified.kind === 'NETWORK_CHAIN_ID_MISMATCH') {
        return handleRpcFailure(estErr, PREFLIGHT_STAGE.GAS_SIZING, { registry });
      }
      if (classified.isInfrastructureError) {
        estimationFailureKind = 'INFRASTRUCTURE';
        estimationError = {
          kind: 'RPC_INFRASTRUCTURE',
          name: classified.reasonCode,
          selector: null,
          message: classified.message,
          rawData: null,
        };
        if (explicitGasLimit === null) {
          checks.gasSizing = null;
          return inconclusive({
            stage: PREFLIGHT_STAGE.GAS_SIZING,
            reasonCode: classified.reasonCode,
            reason: `Gas estimation inconclusive: ${classified.message}`,
            remediation: classified.remediation,
            registry,
            rpcError: { code: classified.reasonCode, message: classified.message },
          });
        }
      } else {
        estimationFailureKind = classified.isProtocolRejection ? 'PROTOCOL_REJECTION' : 'EVM_REVERT';
        estimationError = classified.revert || decodeRevertData(estErr, this.extraInterfaces);
      }
    }

    const bufferBps = BigInt(this.config?.gas?.estimateBufferBps || 12000);
    const fallbackGasLimit = BigInt(this.config?.gas?.fallbackGasLimit || 150_000n);
    const recommendedGasLimit =
      estimatedGas !== null
        ? (estimatedGas * bufferBps + 9999n) / 10000n
        : fallbackGasLimit;

    let chosenGasLimit = explicitGasLimit !== null ? explicitGasLimit : recommendedGasLimit;
    if (estimationError && explicitGasLimit === null && estimateGasCeiling !== null) {
      if (chosenGasLimit > estimateGasCeiling) {
        chosenGasLimit = estimateGasCeiling;
      }
    }

    if (chosenGasLimit > UINT64_MAX) {
      checks.gasSizing = false;
      return reject({
        stage: PREFLIGHT_STAGE.GAS_SIZING,
        reasonCode: PREFLIGHT_REASON.ABI_FIELD_OUT_OF_RANGE,
        reason: `Computed gasLimit (${chosenGasLimit}) exceeds uint64 maximum.`,
        remediation: 'Pass a bounded explicit gasLimit within uint64 range.',
        registry,
      });
    }

    const upfrontReserveWei = chosenGasLimit * maxFeePerGas;
    if (upfrontReserveWei > UINT256_MAX) {
      checks.gasSizing = false;
      return reject({
        stage: PREFLIGHT_STAGE.GAS_SIZING,
        reasonCode: PREFLIGHT_REASON.ABI_FIELD_OUT_OF_RANGE,
        reason: 'Computed upfront reservation (gasLimit * maxFeePerGas) exceeds uint256 maximum.',
        remediation: 'Lower gasLimit or maxFeePerGas to avoid uint256 overflow.',
        registry,
      });
    }

    const gasPlan = {
      estimatedGas,
      estimationError,
      estimationFailureKind,
      intrinsicGas,
      gasLimit: chosenGasLimit,
      bufferPercent: Number(bufferBps - 10000n) / 100,
      maxFeePerGas,
      maxPriorityFeePerGas,
      baseFeePerGas,
      networkGasPrice,
      estimateGasCeiling,
      upfrontReserveWei,
      upfrontReservePros: ethers.formatEther(upfrontReserveWei),
    };

    if (gasPlan.gasLimit < intrinsicGas) {
      checks.gasSizing = false;
      return reject({
        stage: PREFLIGHT_STAGE.GAS_SIZING,
        reasonCode: PREFLIGHT_REASON.GAS_LIMIT_BELOW_INTRINSIC,
        reason: `Resolved gasLimit (${gasPlan.gasLimit}) is below EVM intrinsic gas requirement (${intrinsicGas}).`,
        remediation: `Provide a gasLimit of at least ${intrinsicGas}.`,
        registry,
        gasPlan,
      });
    }

    if (gasPlan.gasLimit > this.maxAllowedGasLimit) {
      checks.gasSizing = false;
      return reject({
        stage: PREFLIGHT_STAGE.GAS_SIZING,
        reasonCode: PREFLIGHT_REASON.GAS_LIMIT_EXCEEDS_POLICY_CAP,
        reason: `Computed gasLimit (${gasPlan.gasLimit}) exceeds Beacon policy cap (${this.maxAllowedGasLimit}).`,
        remediation: 'Optimize the target call or raise maxAllowedGasLimit if intentional.',
        registry,
        gasPlan,
        extra: { computedGasLimit: gasPlan.gasLimit.toString() },
      });
    }
    checks.gasSizing = !gasPlan.estimationError;

    // Canonical execution-consistent transaction spec shared across Stages 4, 5, and signing
    const txFields = {
      chainId: configuredChainId,
      nonce,
      maxPriorityFeePerGas: gasPlan.maxPriorityFeePerGas,
      maxFeePerGas: gasPlan.maxFeePerGas,
      gasLimit: gasPlan.gasLimit,
      to,
      value,
      data,
      payer,
      payerData,
      accessList,
    };

    // -------------------------------------------------------------------------
    // Stage 4: Direct ISponsor.willPay(PaymentContext) [0x1e0cf379] evaluation
    // -------------------------------------------------------------------------
    let willPay = null;
    if (payerKind === 'contract') {
      const paymentCtx = buildPaymentContext({
        chainId: txFields.chainId,
        sender,
        nonce: txFields.nonce,
        gasLimit: txFields.gasLimit,
        maxFeePerGas: txFields.maxFeePerGas,
        effectivePriorityFeePerGas: txFields.maxPriorityFeePerGas,
        to: txFields.to,
        value: txFields.value,
        data: txFields.data,
        payerData: txFields.payerData,
      });

      willPay = await this._simulateWillPay({
        sender,
        payer,
        paymentCtx,
        simulationBlockTag,
        baseFeePerGas,
        maxFeePerGas: txFields.maxFeePerGas,
        maxPriorityFeePerGas: txFields.maxPriorityFeePerGas,
        senderBalanceWei,
        isChallenge,
      });

      if (willPay.infrastructureError) {
        checks.willPay = null;
        return inconclusive({
          stage: PREFLIGHT_STAGE.WILLPAY_POLICY,
          reasonCode: willPay.infrastructureError.reasonCode,
          reason: `Sponsor willPay (${WILLPAY_SELECTOR}) simulation inconclusive: ${willPay.infrastructureError.message}`,
          remediation: willPay.infrastructureError.remediation,
          registry,
          gasPlan,
          willPay,
          rpcError: {
            code: willPay.infrastructureError.reasonCode,
            message: willPay.infrastructureError.message,
          },
        });
      }

      if (willPay.chainIdMismatchError) {
        return reject({
          stage: PREFLIGHT_STAGE.WILLPAY_POLICY,
          reasonCode: PREFLIGHT_REASON.NETWORK_CHAIN_ID_MISMATCH,
          reason: willPay.chainIdMismatchError.message,
          remediation: willPay.chainIdMismatchError.remediation,
          registry,
          gasPlan,
          willPay,
        });
      }

      checks.willPay = willPay.approved;

      if (willPay.reverted) {
        return reject({
          stage: PREFLIGHT_STAGE.WILLPAY_POLICY,
          reasonCode: PREFLIGHT_REASON.WILLPAY_REVERTED,
          reason: `Sponsor willPay (${WILLPAY_SELECTOR}) reverted: ${willPay.revert?.message || 'execution reverted'}.`,
          remediation: 'Inspect the sponsor policy rules; a reverting willPay counts as a decline on-chain and charges the sender.',
          registry,
          gasPlan,
          willPay,
          revert: willPay.revert,
        });
      }

      if (willPay.malformedReturn) {
        return reject({
          stage: PREFLIGHT_STAGE.WILLPAY_POLICY,
          reasonCode: PREFLIGHT_REASON.WILLPAY_MALFORMED_RETURN,
          reason: `Sponsor willPay (${WILLPAY_SELECTOR}) returned non-canonical data (${willPay.rawReturn}); Pharos requires canonical 32-byte true (0x...01).`,
          remediation: 'Do not use this sponsor; Pharos treats non-canonical returns as declines that charge the sender.',
          registry,
          gasPlan,
          willPay,
        });
      }

      // Detect contradictory willPay vs checkPayment responses at the exact same pinned block
      if (
        willPay.challengeCheck &&
        willPay.approved !== willPay.challengeCheck.approved
      ) {
        checks.willPay = null;
        return inconclusive({
          stage: PREFLIGHT_STAGE.WILLPAY_POLICY,
          reasonCode: PREFLIGHT_REASON.CONFLICTING_SIMULATION_RESULTS,
          reason: `Contradictory sponsor policy results at block #${simulationBlockNumber}: willPay (${WILLPAY_SELECTOR}) returned ${willPay.approved} while checkPayment returned ${willPay.challengeCheck.decision} (approved=${willPay.challengeCheck.approved}).`,
          remediation: 'Re-run preflight against a consistent archive/synced RPC node and inspect the sponsor contract before signing.',
          registry,
          gasPlan,
          willPay,
        });
      }

      // Guard against unpriced BASEFEE=0 false approvals on fee-sensitive sponsors (e.g., FaucetSponsor)
      if (willPay.unpricedBaseFeeRisk && willPay.approved && !this.allowUnpricedWillPayFallback) {
        checks.willPay = null;
        return inconclusive({
          stage: PREFLIGHT_STAGE.WILLPAY_POLICY,
          reasonCode: PREFLIGHT_REASON.UNPRICED_WILLPAY_AMBIGUOUS,
          reason: `Sponsor willPay (${WILLPAY_SELECTOR}) could only be simulated unpriced (BASEFEE=0 with 0 tip), which can make BASEFEE-priced sponsors falsely appear to approve.`,
          remediation:
            'Use an RPC endpoint that supports priced eth_call (or balance state override for low-balance senders), or set allowUnpricedWillPayFallback: true only if the sponsor ignores block.basefee.',
          registry,
          gasPlan,
          willPay,
        });
      }

      if (!willPay.approved) {
        const challengeDecision = willPay.challengeCheck?.decision;
        const challengeDetail = challengeDecision ? CHALLENGE_DECISION_DETAILS[challengeDecision] : null;
        const budgetSuffix =
          challengeDecision === 'InsufficientBudget' && willPay.challengeCheck
            ? ` (requires ${formatPros(willPay.challengeCheck.reserveWei)}, remaining ${formatPros(willPay.challengeCheck.remainingWei)})`
            : '';
        const reason = challengeDecision
          ? `Sponsor willPay (${WILLPAY_SELECTOR}) declined: ChallengeSponsor.${challengeDecision}${budgetSuffix} — ${challengeDetail || 'policy check failed'}`
          : `Sponsor willPay (${WILLPAY_SELECTOR}) returned false (policy declined sponsorship).`;

        return reject({
          stage: PREFLIGHT_STAGE.WILLPAY_POLICY,
          reasonCode: PREFLIGHT_REASON.WILLPAY_DECLINED,
          reason,
          remediation: this._remediationForWillPayDecline(challengeDecision),
          registry,
          gasPlan,
          willPay,
        });
      }
    }

    // -------------------------------------------------------------------------
    // Stage 5: Full sponsored target execution simulation (pinned to simulationBlockTag)
    // -------------------------------------------------------------------------
    let simReturn = null;
    try {
      const rawSimReturn = await this.rpc.call('eth_call', [
        {
          from: sender,
          ...(txFields.to ? { to: txFields.to } : {}),
          data: txFields.data,
          value: ethers.toQuantity(txFields.value),
          gas: ethers.toQuantity(txFields.gasLimit),
          maxFeePerGas: ethers.toQuantity(txFields.maxFeePerGas),
          maxPriorityFeePerGas: ethers.toQuantity(txFields.maxPriorityFeePerGas),
          payer: txFields.payer,
          payerData: txFields.payerData,
          ...(txFields.accessList.length > 0 ? { accessList: txFields.accessList } : {}),
        },
        simulationBlockTag,
      ]);
      simReturn = parseRpcHexData(rawSimReturn, 'targetSimulation');
    } catch (simErr) {
      const classified = classifyRpcOrExecutionError(simErr, this.extraInterfaces);

      if (classified.kind === 'NETWORK_CHAIN_ID_MISMATCH') {
        return reject({
          stage: PREFLIGHT_STAGE.TARGET_SIMULATION,
          reasonCode: PREFLIGHT_REASON.NETWORK_CHAIN_ID_MISMATCH,
          reason: classified.message,
          remediation: classified.remediation,
          registry,
          gasPlan,
          willPay,
        });
      }

      // CRITICAL: Never misclassify RPC timeouts/network errors/rate limits/pruned state as contract reverts!
      if (classified.isInfrastructureError) {
        checks.targetSimulation = null;
        return inconclusive({
          stage: PREFLIGHT_STAGE.TARGET_SIMULATION,
          reasonCode: classified.reasonCode,
          reason: `Target simulation inconclusive at block #${simulationBlockNumber}: ${classified.message}`,
          remediation: classified.remediation,
          registry,
          gasPlan,
          willPay,
          simulation: {
            succeeded: null,
            returnData: null,
            revert: null,
            rpcError: { code: classified.reasonCode, message: classified.message },
          },
          rpcError: { code: classified.reasonCode, message: classified.message },
        });
      }

      if (classified.isProtocolRejection) {
        checks.targetSimulation = false;
        return reject({
          stage: PREFLIGHT_STAGE.TARGET_SIMULATION,
          reasonCode: classified.reasonCode,
          reason: classified.message,
          remediation: classified.remediation,
          savedQuotaBurn: false,
          savedPayerGasBurn: false,
          registry,
          gasPlan,
          willPay,
          simulation: { succeeded: false, returnData: null, revert: classified.revert },
          revert: classified.revert,
        });
      }

      // Confirmed EVM execution revert
      let decoded = classified.revert || decodeRevertData(simErr, this.extraInterfaces);

      // If the node's sponsored eth_call wrapper stripped custom error bytes,
      // replay a plain read-only target eth_call at the SAME pinned block to decode custom errors.
      if (decoded.kind === 'REVERT_NO_DATA' && txFields.to) {
        try {
          await this.rpc.call('eth_call', [
            {
              from: sender,
              to: txFields.to,
              data: txFields.data,
              value: ethers.toQuantity(txFields.value),
              ...(txFields.accessList.length > 0 ? { accessList: txFields.accessList } : {}),
            },
            simulationBlockTag,
          ]);
        } catch (directErr) {
          const directClassified = classifyRpcOrExecutionError(directErr, this.extraInterfaces);
          if (directClassified.isConfirmedRevert && directClassified.revert?.kind !== 'REVERT_NO_DATA') {
            decoded = directClassified.revert;
          }
        }
      }

      checks.targetSimulation = false;
      const simulation = {
        succeeded: false,
        returnData: null,
        revert: decoded,
      };

      const isTargeted = isSameAddress(this.config?.contracts?.targetedSponsor, payer);
      const sponsorApproved = payerKind === 'contract' && willPay?.approved === true && !willPay?.unpricedBaseFeeRisk;
      const quotaRiskEstablished = Boolean(
        sponsorApproved &&
          !isTargeted &&
          gasPlan.upfrontReserveWei > 0n &&
          (!isChallenge || (willPay?.challengeCheck ? willPay.challengeCheck.reserveWei > 0n : true))
      );
      const payerGasBurnSaved = Boolean(payerKind === 'eoa' || sponsorApproved);

      const burnMsg = quotaRiskEstablished
        ? `Blocked before signing to prevent burning ${formatPros(gasPlan.upfrontReserveWei)} of quota and payer gas.`
        : payerGasBurnSaved
          ? 'Blocked before signing to prevent wasting payer gas on a reverting target call.'
          : 'Blocked before signing due to confirmed target execution revert.';

      return reject({
        stage: PREFLIGHT_STAGE.TARGET_SIMULATION,
        reasonCode: PREFLIGHT_REASON.TARGET_EXECUTION_REVERTED,
        reason:
          payerKind === 'contract'
            ? `willPay (${WILLPAY_SELECTOR}) approved, but target execution reverted with ${decoded.message}. ${burnMsg}`
            : `Target execution reverted with ${decoded.message}. ${burnMsg}`,
        remediation:
          'Fix the target calldata/parameters before retrying; approved reverts still deduct sponsor quota and payer gas on Pharos.',
        savedQuotaBurn: quotaRiskEstablished,
        savedPayerGasBurn: payerGasBurnSaved,
        registry,
        gasPlan,
        willPay,
        simulation,
        revert: decoded,
        extra: { detail: decoded.message },
      });
    }

    checks.targetSimulation = true;
    const simulation = {
      succeeded: true,
      returnData: simReturn,
      revert: null,
    };

    // If gas estimation failed despite willPay + eth_call passing, refuse unless caller passed explicitGasLimit.
    if (gasPlan.estimationError && explicitGasLimit === null) {
      if (gasPlan.estimationFailureKind === 'INFRASTRUCTURE') {
        return inconclusive({
          stage: PREFLIGHT_STAGE.GAS_SIZING,
          reasonCode: gasPlan.estimationError.name || PREFLIGHT_REASON.RPC_NETWORK_ERROR,
          reason: `Sponsored eth_estimateGas failed due to an RPC error (${gasPlan.estimationError.message}) and no explicit gasLimit was provided.`,
          remediation: 'Retry preflight or supply an explicit gasLimit after verifying RPC health.',
          registry,
          gasPlan,
          willPay,
          simulation,
        });
      }
      return reject({
        stage: PREFLIGHT_STAGE.GAS_SIZING,
        reasonCode: PREFLIGHT_REASON.SPONSORED_ESTIMATE_FAILED,
        reason: `Sponsored eth_estimateGas failed (${gasPlan.estimationError.message}) and no explicit gasLimit was provided.`,
        remediation: 'Inspect RPC estimate error or supply an explicit gasLimit within the sponsor cap.',
        registry,
        gasPlan,
        willPay,
        simulation,
      });
    }

    return buildOutcome({
      verdict: PREFLIGHT_VERDICT.ALLOW,
      stage: PREFLIGHT_STAGE.COMPLETE,
      reasonCode: PREFLIGHT_REASON.ALLOWED,
      reason:
        payerKind === 'contract'
          ? `All preflight checks passed at block #${simulationBlockNumber}: sponsor willPay (${WILLPAY_SELECTOR}) approved and target simulation succeeded (upfront reserve ${formatPros(gasPlan.upfrontReserveWei)}).`
          : `All preflight checks passed at block #${simulationBlockNumber}: EOA-sponsored target simulation succeeded (upfront cap ${formatPros(gasPlan.upfrontReserveWei)}).`,
      remediation: null,
      savedQuotaBurn: false,
      savedPayerGasBurn: false,
      registry,
      gasPlan,
      willPay,
      simulation,
      revert: null,
      extra: {
        evaluatedSender: sender,
        txFields,
      },
    });
  }

  /**
   * Checks whether a previously evaluated ALLOW verdict is still within configured
   * wall-clock age and block-drift bounds.
   */
  isSimulationFresh(verdict, { currentBlockNumber = null, nowMs = this.now() } = {}) {
    const meta = verdict?.simulationMeta;
    if (!meta || typeof meta.evaluatedAtMs !== 'number' || meta.blockNumber === null || meta.blockNumber === undefined) {
      return {
        fresh: false,
        reason: 'Missing simulation metadata (block number or timestamp).',
        ageMs: null,
        blockDrift: null,
      };
    }

    const ageMs = nowMs - meta.evaluatedAtMs;
    if (ageMs < 0) {
      return {
        fresh: false,
        reason: `Simulation timestamp is in the future (${ageMs}ms).`,
        ageMs,
        blockDrift: null,
      };
    }
    if (this.maxSimulationAgeMs >= 0 && ageMs > this.maxSimulationAgeMs) {
      return {
        fresh: false,
        reason: `Simulation result is stale (${ageMs}ms old > maxSimulationAgeMs ${this.maxSimulationAgeMs}ms).`,
        ageMs,
        blockDrift: null,
      };
    }

    let blockDrift = null;
    if (currentBlockNumber !== null && currentBlockNumber !== undefined) {
      blockDrift = BigInt(currentBlockNumber) - BigInt(meta.blockNumber);
      if (blockDrift > this.maxSimulationBlockDrift) {
        return {
          fresh: false,
          reason: `Simulation block #${meta.blockNumber} drifted by ${blockDrift} blocks behind current block #${currentBlockNumber} (max ${this.maxSimulationBlockDrift}).`,
          ageMs,
          blockDrift,
        };
      }
    }

    return { fresh: true, reason: null, ageMs, blockDrift };
  }

  /**
   * Signs an already-evaluated ALLOW verdict ONLY if it is ALLOW, matches senderWallet,
   * and satisfies the configured simulation freshness policy. Never broadcasts.
   */
  signEvaluatedVerdict(senderWallet, verdict, options = {}) {
    if (!verdict || verdict.verdict !== PREFLIGHT_VERDICT.ALLOW || !verdict.allowed || !verdict.txFields) {
      return verdict;
    }

    if (
      verdict.evaluatedSender &&
      ethers.getAddress(senderWallet.address) !== ethers.getAddress(verdict.evaluatedSender)
    ) {
      return {
        ...verdict,
        verdict: PREFLIGHT_VERDICT.REJECT,
        allowed: false,
        approved: false,
        inconclusive: false,
        reasonCode: PREFLIGHT_REASON.INVALID_SENDER,
        reason: `Signer address (${senderWallet.address}) does not match evaluated sender (${verdict.evaluatedSender}).`,
        remediation: 'Re-run preflight with the exact wallet that will sign the transaction.',
      };
    }

    if (!options.ignoreFreshness) {
      const freshness = this.isSimulationFresh(verdict, {
        currentBlockNumber: options.currentBlockNumber ?? null,
        nowMs: options.nowMs ?? this.now(),
      });
      if (!freshness.fresh) {
        return {
          ...verdict,
          verdict: PREFLIGHT_VERDICT.INCONCLUSIVE,
          allowed: false,
          approved: false,
          inconclusive: true,
          savedQuotaBurn: false,
          savedPayerGasBurn: false,
          reasonCode: PREFLIGHT_REASON.SIMULATION_STALE,
          reason: `Refusing to sign stale simulation: ${freshness.reason}`,
          remediation: 'Re-run preflight against the latest block before signing.',
        };
      }
    }

    const signed = signSponsoredTransaction(senderWallet, verdict.txFields);
    return {
      ...verdict,
      signed,
    };
  }

  /**
   * Backwards-compatible drop-in replacement for SponsoredPreflightGuard.validateAndSign().
   * Evaluates all preflight checks and signs the 0x53 transaction ONLY when verdict === ALLOW and fresh.
   * Never broadcasts.
   */
  async validateAndSign(senderWallet, txRequest, options = {}) {
    const verdict = await this.evaluate({
      ...txRequest,
      sender: senderWallet.address,
    });

    if (verdict.verdict !== PREFLIGHT_VERDICT.ALLOW || !verdict.allowed) {
      return verdict;
    }

    return this.signEvaluatedVerdict(senderWallet, verdict, options);
  }

  async _simulateWillPay({
    sender,
    payer,
    paymentCtx,
    simulationBlockTag,
    baseFeePerGas,
    maxFeePerGas,
    maxPriorityFeePerGas,
    senderBalanceWei,
    isChallenge,
  }) {
    const willPayCalldata = sponsorIface.encodeFunctionData('willPay', [paymentCtx.tuple]);
    const effectiveGasPrice =
      maxFeePerGas >= baseFeePerGas
        ? baseFeePerGas +
          (maxFeePerGas - baseFeePerGas < maxPriorityFeePerGas
            ? maxFeePerGas - baseFeePerGas
            : maxPriorityFeePerGas)
        : maxFeePerGas;

    let rawReturn = null;
    let callMode = 'unpriced';
    let reverted = false;
    let revert = null;
    let infrastructureError = null;
    let chainIdMismatchError = null;

    const baseCallObj = {
      from: sender,
      to: payer,
      data: willPayCalldata,
    };

    const pricedCallObj =
      this.usePricedWillPayCall && effectiveGasPrice > 0n
        ? { ...baseCallObj, gasPrice: ethers.toQuantity(effectiveGasPrice) }
        : baseCallObj;

    const needsBalanceOverride =
      this.usePricedWillPayCall &&
      this.useBalanceOverrideForWillPay &&
      effectiveGasPrice > 0n &&
      senderBalanceWei < ethers.parseEther('0.1');

    const attempts = [];
    if (needsBalanceOverride) {
      attempts.push({
        mode: 'priced_with_balance_override',
        params: [pricedCallObj, simulationBlockTag, { [sender]: { balance: PRICED_ETH_CALL_BALANCE_OVERRIDE } }],
      });
    }
    if (this.usePricedWillPayCall && effectiveGasPrice > 0n) {
      attempts.push({
        mode: 'priced',
        params: [pricedCallObj, simulationBlockTag],
      });
    }
    attempts.push({
      mode: 'unpriced',
      params: [baseCallObj, simulationBlockTag],
    });

    for (let i = 0; i < attempts.length; i += 1) {
      const attempt = attempts[i];
      try {
        const res = await this.rpc.call('eth_call', attempt.params);
        rawReturn = parseRpcHexData(res, 'willPay');
        callMode = attempt.mode;
        reverted = false;
        revert = null;
        infrastructureError = null;
        break;
      } catch (err) {
        const classified = classifyRpcOrExecutionError(err, this.extraInterfaces);
        if (classified.kind === 'NETWORK_CHAIN_ID_MISMATCH') {
          chainIdMismatchError = classified;
          callMode = attempt.mode;
          break;
        }
        const isLast = i === attempts.length - 1;
        if (!isLast && isProbablyRpcOverrideOrFeeError(err)) {
          continue;
        }
        if (classified.isInfrastructureError) {
          infrastructureError = classified;
          callMode = attempt.mode;
          break;
        }
        reverted = true;
        callMode = attempt.mode;
        revert = classified.revert || decodeRevertData(err, this.extraInterfaces);
        break;
      }
    }

    let challengeCheck = null;
    if (isChallenge && !infrastructureError && !chainIdMismatchError) {
      try {
        const checkRaw = await this.rpc.call('eth_call', [
          {
            from: sender,
            to: payer,
            data: challengeIface.encodeFunctionData('checkPayment', [paymentCtx.tuple]),
          },
          simulationBlockTag,
        ]);
        const checkHex = parseRpcHexData(checkRaw, 'checkPayment');
        if (checkHex !== '0x') {
          const [decisionIdx, reserveWei, remainingWei] = challengeIface.decodeFunctionResult(
            'checkPayment',
            checkHex
          );
          const idx = Number(decisionIdx);
          challengeCheck = {
            decisionIndex: idx,
            decision: CHALLENGE_DECISIONS[idx] ?? `Unknown(${idx})`,
            approved: idx === 0,
            reserveWei,
            reservePros: ethers.formatEther(reserveWei),
            remainingWei,
            remainingPros: ethers.formatEther(remainingWei),
          };
        }
      } catch {
        // Non-fatal: generic ISponsor contracts do not implement checkPayment.
      }
    }

    const approved = !reverted && !infrastructureError && !chainIdMismatchError && isCanonicalTrueReturn(rawReturn);
    const canonicalFalse =
      !reverted && !infrastructureError && !chainIdMismatchError && isCanonicalFalseReturn(rawReturn);
    const malformedReturn =
      !reverted && !infrastructureError && !chainIdMismatchError && !approved && !canonicalFalse;

    // Unpriced eth_call sets BASEFEE=0 on standard EVM nodes; when tip == 0, BASEFEE-priced
    // sponsors (e.g. FaucetSponsor) can erroneously evaluate fee cost as 0.
    const unpricedBaseFeeRisk = Boolean(
      callMode === 'unpriced' &&
        !isChallenge &&
        effectiveGasPrice > 0n &&
        maxPriorityFeePerGas === 0n
    );

    return {
      selector: WILLPAY_SELECTOR,
      payer,
      sender,
      callMode,
      unpricedBaseFeeRisk,
      approved,
      reverted,
      malformedReturn,
      rawReturn,
      revert,
      infrastructureError,
      chainIdMismatchError,
      challengeCheck,
      paymentContext: paymentCtx.object,
    };
  }

  _remediationForWillPayDecline(challengeDecision) {
    switch (challengeDecision) {
      case 'Paused':
        return 'ChallengeSponsor is paused; wait for the owner to resume sponsorship.';
      case 'WrongChain':
        return 'Verify chainId matches Pharos Atlantic (688689).';
      case 'WrongTarget':
        return 'Call the sponsor allowlisted target contract (e.g. ReferenceApp for ChallengeSponsor).';
      case 'WrongSelector':
        return 'Use the allowlisted function selector (0xa444f5e9 / run(uint256) for ChallengeSponsor).';
      case 'NonZeroValue':
        return 'Set transaction value to 0 wei; ChallengeSponsor only sponsors zero-value calls.';
      case 'GasLimitTooHigh':
        return 'Reduce gasLimit to stay at or below ChallengeSponsor.maxGasLimitPerTx (300,000).';
      case 'InsufficientBudget':
        return 'Sender has insufficient ChallengeSponsor budget; check remainingBudgetWei or request an organizer budget grant/top-up.';
      default:
        return 'Review sponsor policy conditions before retrying; broadcasting a declined 0x53 tx still charges the sender nonce and gas.';
    }
  }
}
