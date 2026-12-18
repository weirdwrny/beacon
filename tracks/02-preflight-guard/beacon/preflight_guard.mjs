import { ethers } from 'ethers';
import { signSponsoredTransaction } from '../../../lib/sponsored_tx.js';
import { sizeSponsoredGas } from '../../../lib/gas_sizer.mjs';
import {
  CHALLENGE_DECISIONS,
  challengeIface,
  isChallengeSponsor,
} from '../../../lib/forensics.mjs';
import { readChallengeGasCap } from '../../../lib/sponsored_step.mjs';
import {
  CHALLENGE_DECISION_DETAILS,
  PREFLIGHT_REASON,
  PREFLIGHT_STAGE,
  PRICED_ETH_CALL_BALANCE_OVERRIDE,
  WILLPAY_SELECTOR,
  buildPaymentContext,
  decodeRevertData,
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

function parseNonNegativeBigInt(raw, fallback = null) {
  if (raw === undefined || raw === null || raw === '') {
    return { ok: true, value: fallback };
  }
  if (typeof raw === 'boolean' || typeof raw === 'symbol') {
    return { ok: false, value: null };
  }
  if (typeof raw === 'bigint') {
    return raw >= 0n ? { ok: true, value: raw } : { ok: false, value: null };
  }
  if (typeof raw === 'number') {
    if (!Number.isFinite(raw) || !Number.isInteger(raw) || raw < 0) {
      return { ok: false, value: null };
    }
    return { ok: true, value: BigInt(raw) };
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!/^(?:0x[0-9a-fA-F]+|[0-9]+)$/.test(trimmed)) {
      return { ok: false, value: null };
    }
    try {
      const parsed = BigInt(trimmed);
      return parsed >= 0n ? { ok: true, value: parsed } : { ok: false, value: null };
    } catch {
      return { ok: false, value: null };
    }
  }
  return { ok: false, value: null };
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

/**
 * Module 1 — Beacon Preflight Guard
 *
 * Simulates Pharos type 0x53 sponsored transactions before signing or broadcasting:
 *   1. Sender activation & payer contract verification
 *   2. SponsorRegistry admission checks (locked balance watermark, maxGasPrice cap, pending exit)
 *   3. Sponsored gas estimation (+20% buffer) & local policy gas limit cap
 *   4. Direct ISponsor.willPay(PaymentContext) [0x1e0cf379] + ChallengeSponsor.checkPayment preview
 *   5. Full sponsored target eth_call simulation with revert reason decoding
 */
export class BeaconPreflightGuard {
  constructor(rpc, config, options = {}) {
    this.rpc = rpc;
    this.config = config;
    this.minPoolWatermarkWei =
      options.minPoolWatermarkWei !== undefined
        ? BigInt(options.minPoolWatermarkWei)
        : ethers.parseEther('0.5');
    this.maxAllowedGasLimit = BigInt(options.maxAllowedGasLimit ?? 500_000n);
    this.extraInterfaces = options.extraInterfaces ?? [];
    this.usePricedWillPayCall = options.usePricedWillPayCall ?? true;
    this.useBalanceOverrideForWillPay = options.useBalanceOverrideForWillPay ?? true;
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

    const reject = ({
      stage,
      reasonCode,
      reason,
      remediation = null,
      savedQuotaBurn = false,
      gasPlan = null,
      willPay = null,
      simulation = null,
      registry = null,
      revert = null,
      extra = {},
    }) => ({
      allowed: false,
      approved: false,
      stage,
      reasonCode,
      reason,
      remediation,
      savedQuotaBurn,
      checks,
      registry,
      gasPlan,
      willPay,
      simulation,
      revert,
      ...extra,
    });

    // -------------------------------------------------------------------------
    // Stage 1: Input validation, payer bytecode & sender activation
    // -------------------------------------------------------------------------
    if (!txRequest || typeof txRequest !== 'object') {
      return reject({
        stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
        reasonCode: PREFLIGHT_REASON.INVALID_SENDER,
        reason: 'Missing or malformed transaction request object.',
        remediation: 'Pass a transaction request object containing sender, payer, to, data, and value.',
      });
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
    if (!parsedValue.ok) {
      return reject({
        stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
        reasonCode: PREFLIGHT_REASON.INVALID_VALUE,
        reason: 'Invalid transaction value (expected a non-negative integer in wei).',
        remediation: 'Provide value as a non-negative integer or hex quantity in wei (e.g. 0n or "0").',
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

    const parsedNonce = parseNonNegativeBigInt(txRequest.nonce, null);
    const parsedGasLimit = parseNonNegativeBigInt(txRequest.gasLimit, null);
    const parsedMaxFee = parseNonNegativeBigInt(txRequest.maxFeePerGas, null);
    const parsedMaxTip = parseNonNegativeBigInt(txRequest.maxPriorityFeePerGas, null);
    const parsedEstimateCeiling = parseNonNegativeBigInt(txRequest.estimateGasCeiling, null);
    const invalidNumeric = [
      ['nonce', parsedNonce],
      ['gasLimit', parsedGasLimit],
      ['maxFeePerGas', parsedMaxFee],
      ['maxPriorityFeePerGas', parsedMaxTip],
      ['estimateGasCeiling', parsedEstimateCeiling],
    ].find(([, parsed]) => !parsed.ok);

    if (invalidNumeric) {
      return reject({
        stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
        reasonCode: PREFLIGHT_REASON.INVALID_TX_PARAM,
        reason: `Invalid transaction parameter "${invalidNumeric[0]}" (expected a non-negative integer).`,
        remediation: `Provide a valid non-negative integer for ${invalidNumeric[0]}.`,
      });
    }

    const payerKind = txRequest.payerKind ?? 'contract';

    const [latestNonceHex, pendingNonceHex, senderBalanceHex, payerCode] = await Promise.all([
      this.rpc.call('eth_getTransactionCount', [sender, 'latest']),
      this.rpc.call('eth_getTransactionCount', [sender, 'pending']),
      this.rpc.call('eth_getBalance', [sender, 'latest']),
      this.rpc.call('eth_getCode', [payer, 'latest']),
    ]);

    const latestNonce = BigInt(latestNonceHex);
    const pendingNonce = BigInt(pendingNonceHex);
    const senderBalanceWei = BigInt(senderBalanceHex);
    const nonce = parsedNonce.value !== null ? parsedNonce.value : pendingNonce;
    const payerHasCode = typeof payerCode === 'string' && payerCode !== '0x' && payerCode.length > 2;

    checks.payerIsContract = payerHasCode;
    if (payerKind === 'contract' && !payerHasCode) {
      return reject({
        stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
        reasonCode: PREFLIGHT_REASON.PAYER_HAS_NO_CODE,
        reason: `Payer ${payer} has no contract bytecode on-chain.`,
        remediation: 'Pass a deployed ISponsor contract address (or set payerKind: "eoa" for EOA payers).',
      });
    }

    const senderActivated = latestNonce > 0n || senderBalanceWei > 0n;
    checks.senderActivated = senderActivated;
    if (!senderActivated) {
      return reject({
        stage: PREFLIGHT_STAGE.INPUT_AND_ACCOUNT,
        reasonCode: PREFLIGHT_REASON.SENDER_NOT_ACTIVATED,
        reason: `Sender ${sender} has nonce 0 and 0 PROS balance (unactivated on Atlantic v0.19.0).`,
        remediation: 'Fund the sender once from the Atlantic faucet to create the account on-chain.',
      });
    }

    // -------------------------------------------------------------------------
    // Stage 2: SponsorRegistry admission checks (locked balance, cap, pending exit)
    // -------------------------------------------------------------------------
    const registryAddr = this.config.contracts.sponsorRegistry;
    const [lockedRaw, maxGasPriceRaw, withdrawalRaw, latestBlock, networkGasPriceHex] = await Promise.all([
      this.rpc.call('eth_call', [
        { to: registryAddr, data: registryIface.encodeFunctionData('lockedBalanceOf', [payer]) },
        'latest',
      ]),
      this.rpc.call('eth_call', [
        { to: registryAddr, data: registryIface.encodeFunctionData('maxGasPriceOf', [payer]) },
        'latest',
      ]),
      this.rpc.call('eth_call', [
        { to: registryAddr, data: registryIface.encodeFunctionData('withdrawalOf', [payer]) },
        'latest',
      ]),
      this.rpc.call('eth_getBlockByNumber', ['latest', false]),
      this.rpc.call('eth_gasPrice', []),
    ]);

    const lockedBalanceWei = BigInt(lockedRaw);
    const maxGasPriceWei = BigInt(maxGasPriceRaw);
    const [pendingExitWei, exitReadyBlock] = registryIface.decodeFunctionResult('withdrawalOf', withdrawalRaw);
    const networkGasPrice = BigInt(networkGasPriceHex);
    const baseFeePerGas = latestBlock?.baseFeePerGas ? BigInt(latestBlock.baseFeePerGas) : networkGasPrice;

    const configuredMaxFee = ethers.parseUnits(String(this.config.gas.defaultMaxFeeGwei), 'gwei');
    const defaultTip = ethers.parseUnits(String(this.config.gas.defaultTipGwei), 'gwei');
    const maxPriorityFeePerGas = parsedMaxTip.value !== null ? parsedMaxTip.value : defaultTip;

    const floorFee = networkGasPrice > baseFeePerGas + maxPriorityFeePerGas
      ? networkGasPrice
      : baseFeePerGas + maxPriorityFeePerGas;
    const maxFeePerGas =
      parsedMaxFee.value !== null
        ? parsedMaxFee.value
        : configuredMaxFee >= floorFee
          ? configuredMaxFee
          : floorFee;

    const registry = {
      sponsorRegistry: ethers.getAddress(registryAddr),
      lockedBalanceWei,
      lockedBalancePros: ethers.formatEther(lockedBalanceWei),
      minPoolWatermarkWei: this.minPoolWatermarkWei,
      maxGasPriceWei,
      maxGasPriceGwei: ethers.formatUnits(maxGasPriceWei, 'gwei'),
      pendingExitWei,
      pendingExitPros: ethers.formatEther(pendingExitWei),
      exitReadyBlock,
    };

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

    if (lockedBalanceWei < this.minPoolWatermarkWei) {
      checks.registryAdmission = false;
      return reject({
        stage: PREFLIGHT_STAGE.REGISTRY_ADMISSION,
        reasonCode: PREFLIGHT_REASON.SPONSOR_POOL_BELOW_WATERMARK,
        reason: `Sponsor locked balance (${formatPros(lockedBalanceWei)}) is below configured watermark (${formatPros(this.minPoolWatermarkWei)}).`,
        remediation: 'Top up the sponsor locked balance in SponsorRegistry before broadcasting.',
        registry,
        extra: { poolBalancePros: ethers.formatEther(lockedBalanceWei) },
      });
    }
    checks.registryAdmission = true;

    // -------------------------------------------------------------------------
    // Stage 3: Gas sizing (+20% buffer) & policy gas cap
    // -------------------------------------------------------------------------
    const isChallenge = isChallengeSponsor(this.config, payer);
    const estimateGasCeiling =
      parsedEstimateCeiling.value !== null
        ? parsedEstimateCeiling.value
        : isChallenge
          ? await readChallengeGasCap(this.rpc, payer)
          : null;

    const explicitGasLimit = parsedGasLimit.value;

    const sizingConfig = {
      ...this.config,
      gas: {
        ...this.config.gas,
        defaultMaxFeeGwei: ethers.formatUnits(maxFeePerGas, 'gwei'),
        defaultTipGwei: ethers.formatUnits(maxPriorityFeePerGas, 'gwei'),
      },
    };

    const rawGasPlan = await sizeSponsoredGas(
      this.rpc,
      {
        from: sender,
        to,
        data,
        value,
        payer,
        payerData,
        estimateGasCeiling,
      },
      sizingConfig,
      explicitGasLimit
    );

    // Preserve explicit caller fees if passed; if estimation failed without explicit gasLimit,
    // clamp fallback gasLimit to estimateGasCeiling so Stage 4 surfaces the true willPay reason.
    let chosenGasLimit = rawGasPlan.gasLimit;
    if (rawGasPlan.estimationError && explicitGasLimit === null && estimateGasCeiling !== null) {
      if (chosenGasLimit > estimateGasCeiling) {
        chosenGasLimit = estimateGasCeiling;
      }
    }

    const upfrontReserveWei = chosenGasLimit * maxFeePerGas;
    const gasPlan = {
      ...rawGasPlan,
      gasLimit: chosenGasLimit,
      maxFeePerGas,
      maxPriorityFeePerGas,
      baseFeePerGas,
      networkGasPrice,
      estimateGasCeiling,
      upfrontReserveWei,
      upfrontReservePros: ethers.formatEther(upfrontReserveWei),
      estimationError: rawGasPlan.estimationError
        ? decodeRevertData(rawGasPlan.estimationError, this.extraInterfaces)
        : null,
    };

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

    // -------------------------------------------------------------------------
    // Stage 4: Direct ISponsor.willPay(PaymentContext) [0x1e0cf379] evaluation
    // -------------------------------------------------------------------------
    const paymentCtx = buildPaymentContext({
      chainId: BigInt(this.config.network.chainId),
      sender,
      nonce,
      gasLimit: gasPlan.gasLimit,
      maxFeePerGas: gasPlan.maxFeePerGas,
      effectivePriorityFeePerGas: gasPlan.maxPriorityFeePerGas,
      to,
      value,
      data,
      payerData,
    });

    const willPay = await this._simulateWillPay({
      sender,
      payer,
      paymentCtx,
      baseFeePerGas,
      maxFeePerGas,
      maxPriorityFeePerGas,
      senderBalanceWei,
      isChallenge,
    });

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

    // -------------------------------------------------------------------------
    // Stage 5: Full sponsored target execution simulation (blocks revert burn!)
    // -------------------------------------------------------------------------
    let simReturn = null;
    try {
      simReturn = await this.rpc.call('eth_call', [
        {
          from: sender,
          to,
          data,
          value: ethers.toQuantity(value),
          gas: ethers.toQuantity(gasPlan.gasLimit),
          maxFeePerGas: ethers.toQuantity(gasPlan.maxFeePerGas),
          maxPriorityFeePerGas: ethers.toQuantity(gasPlan.maxPriorityFeePerGas),
          payer,
          payerData,
        },
        'latest',
      ]);
    } catch (simErr) {
      let decoded = decodeRevertData(simErr, this.extraInterfaces);

      // If the node's sponsored eth_call wrapper stripped custom error bytes,
      // replay a plain read-only target eth_call purely to decode the custom error.
      if (decoded.kind === 'REVERT_NO_DATA' && to) {
        try {
          await this.rpc.call('eth_call', [
            {
              from: sender,
              to,
              data,
              value: ethers.toQuantity(value),
            },
            'latest',
          ]);
        } catch (directErr) {
          const directDecoded = decodeRevertData(directErr, this.extraInterfaces);
          if (directDecoded.kind !== 'REVERT_NO_DATA') {
            decoded = directDecoded;
          }
        }
      }

      checks.targetSimulation = false;
      const simulation = {
        succeeded: false,
        returnData: null,
        revert: decoded,
      };

      return reject({
        stage: PREFLIGHT_STAGE.TARGET_SIMULATION,
        reasonCode: PREFLIGHT_REASON.TARGET_EXECUTION_REVERTED,
        reason: `willPay (${WILLPAY_SELECTOR}) approved, but target execution reverted with ${decoded.message}. Blocked before signing to prevent burning ${gasPlan.upfrontReservePros} PROS of quota and payer gas.`,
        remediation: 'Fix the target calldata/parameters before retrying; approved reverts still deduct sponsor quota and payer gas on Pharos.',
        savedQuotaBurn: true,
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

    const txFields = {
      chainId: BigInt(this.config.network.chainId),
      nonce,
      maxPriorityFeePerGas: gasPlan.maxPriorityFeePerGas,
      maxFeePerGas: gasPlan.maxFeePerGas,
      gasLimit: gasPlan.gasLimit,
      to,
      value,
      data,
      payer,
      payerData,
      accessList: txRequest.accessList ?? [],
    };

    return {
      allowed: true,
      approved: true,
      stage: PREFLIGHT_STAGE.COMPLETE,
      reasonCode: PREFLIGHT_REASON.ALLOWED,
      reason: `All preflight checks passed: sponsor willPay (${WILLPAY_SELECTOR}) approved and target simulation succeeded (upfront reserve ${formatPros(gasPlan.upfrontReserveWei)}).`,
      remediation: null,
      savedQuotaBurn: false,
      checks,
      registry,
      gasPlan,
      willPay,
      simulation,
      revert: null,
      txFields,
    };
  }

  /**
   * Backwards-compatible drop-in replacement for SponsoredPreflightGuard.validateAndSign().
   * Evaluates all preflight checks and signs the 0x53 transaction ONLY when allowed === true.
   * Never broadcasts.
   */
  async validateAndSign(senderWallet, txRequest) {
    const verdict = await this.evaluate({
      ...txRequest,
      sender: senderWallet.address,
    });

    if (!verdict.allowed) {
      return verdict;
    }

    const signed = signSponsoredTransaction(senderWallet, verdict.txFields);
    return {
      ...verdict,
      signed,
    };
  }

  async _simulateWillPay({
    sender,
    payer,
    paymentCtx,
    baseFeePerGas,
    maxFeePerGas,
    maxPriorityFeePerGas,
    senderBalanceWei,
    isChallenge,
  }) {
    const willPayCalldata = sponsorIface.encodeFunctionData('willPay', [paymentCtx.tuple]);
    const effectiveGasPrice =
      maxFeePerGas >= baseFeePerGas
        ? baseFeePerGas + (maxFeePerGas - baseFeePerGas < maxPriorityFeePerGas ? maxFeePerGas - baseFeePerGas : maxPriorityFeePerGas)
        : maxFeePerGas;

    let rawReturn = null;
    let callMode = 'unpriced';
    let reverted = false;
    let revert = null;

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
        params: [pricedCallObj, 'latest', { [sender]: { balance: PRICED_ETH_CALL_BALANCE_OVERRIDE } }],
      });
    }
    if (this.usePricedWillPayCall && effectiveGasPrice > 0n) {
      attempts.push({
        mode: 'priced',
        params: [pricedCallObj, 'latest'],
      });
    }
    attempts.push({
      mode: 'unpriced',
      params: [baseCallObj, 'latest'],
    });

    for (let i = 0; i < attempts.length; i += 1) {
      const attempt = attempts[i];
      try {
        rawReturn = await this.rpc.call('eth_call', attempt.params);
        callMode = attempt.mode;
        reverted = false;
        revert = null;
        break;
      } catch (err) {
        const isLast = i === attempts.length - 1;
        if (!isLast && isProbablyRpcOverrideOrFeeError(err)) {
          continue;
        }
        reverted = true;
        callMode = attempt.mode;
        revert = decodeRevertData(err, this.extraInterfaces);
        break;
      }
    }

    let challengeCheck = null;
    if (isChallenge) {
      try {
        const checkRaw = await this.rpc.call('eth_call', [
          {
            from: sender,
            to: payer,
            data: challengeIface.encodeFunctionData('checkPayment', [paymentCtx.tuple]),
          },
          'latest',
        ]);
        const [decisionIdx, reserveWei, remainingWei] = challengeIface.decodeFunctionResult('checkPayment', checkRaw);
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
      } catch {
        // Non-fatal: generic ISponsor contracts do not implement checkPayment.
      }
    }

    const approved = !reverted && isCanonicalTrueReturn(rawReturn);
    const canonicalFalse = !reverted && isCanonicalFalseReturn(rawReturn);
    const malformedReturn = !reverted && !approved && !canonicalFalse;

    return {
      selector: WILLPAY_SELECTOR,
      payer,
      sender,
      callMode,
      approved,
      reverted,
      malformedReturn,
      rawReturn,
      revert,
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
