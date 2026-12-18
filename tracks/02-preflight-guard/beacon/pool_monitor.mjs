import { ethers } from 'ethers';
import { challengeIface } from '../../../lib/forensics.mjs';
import {
  WATER_LEVEL_BASIS,
  evaluateSponsorWaterLevel,
  formatGwei,
  formatPros,
} from './constants.mjs';

function normalizeAccountEntries(accounts = []) {
  const unique = [];
  const seen = new Set();
  const duplicateAccountsSkipped = [];

  for (let idx = 0; idx < accounts.length; idx += 1) {
    const entry = accounts[idx];
    const normalized =
      typeof entry === 'string'
        ? {
            slot: null,
            label: ethers.getAddress(entry),
            address: ethers.getAddress(entry),
            index: idx,
          }
        : {
            slot: entry.slot ?? null,
            label: entry.label || (entry.slot ? `Account ${entry.slot}` : ethers.getAddress(entry.address)),
            address: ethers.getAddress(entry.address),
            index: idx,
          };

    const key = normalized.address.toLowerCase();
    if (seen.has(key)) {
      duplicateAccountsSkipped.push(normalized.address);
      continue;
    }
    seen.add(key);
    unique.push(normalized);
  }

  return { accounts: unique, duplicateAccountsSkipped };
}

function parseBlockHeight(blockNumber) {
  if (blockNumber === null || blockNumber === undefined || blockNumber === 'latest') {
    return null;
  }
  const parsed = BigInt(blockNumber);
  if (parsed < 0n) {
    throw new Error(`Invalid block height: blockNumber must be non-negative (got ${blockNumber}).`);
  }
  return parsed;
}

function assertValidCallResult(raw, fnName, blockTag) {
  if (typeof raw !== 'string' || raw === '0x' || !/^0x(?:[0-9a-fA-F]{2})+$/.test(raw)) {
    throw new Error(
      `Incomplete or malformed historical data from ChallengeSponsor.${fnName}() at block ${blockTag} (received "${String(raw)}").`
    );
  }
  return raw;
}

/**
 * Module 3 — Beacon Sponsor Pool Monitor
 *
 * Reads ChallengeSponsor `remainingBudgetWei` and vault health (`vaultStatus`, `paused`, policy rules)
 * pinned to exact stated block heights so before/after diffs serve as reproducible on-chain evidence,
 * using the centralized SponsorRegistry water-level evaluator and emitting structured warnings.
 */
export class SponsorPoolMonitor {
  constructor(rpc, config, options = {}) {
    this.rpc = rpc;
    this.config = config;
    this.sponsorAddress = options.sponsorAddress
      ? ethers.getAddress(options.sponsorAddress)
      : config?.contracts?.challengeSponsor
        ? ethers.getAddress(config.contracts.challengeSponsor)
        : null;

    this.lowBudgetWei =
      options.lowBudgetWei !== undefined ? BigInt(options.lowBudgetWei) : ethers.parseEther('0.005');
    this.criticalBudgetWei =
      options.criticalBudgetWei !== undefined
        ? BigInt(options.criticalBudgetWei)
        : ethers.parseEther('0.0015');
    this.minCallsRemaining = Number(options.minCallsRemaining ?? 3);
    this.minVaultLockedWei =
      options.minVaultLockedWei !== undefined && options.minVaultLockedWei !== null
        ? BigInt(options.minVaultLockedWei)
        : null;
    this.waterLevelHeadroomBps = BigInt(options.waterLevelHeadroomBps ?? 11000n); // warn within +10% of water level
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
    this.explicitReservePerCallWei =
      options.reservePerCallWei !== undefined && options.reservePerCallWei !== null
        ? BigInt(options.reservePerCallWei)
        : null;
  }

  /**
   * Captures a single block-pinned snapshot of ChallengeSponsor vault state and account budgets.
   * All eth_call reads execute against the exact same numeric block height.
   */
  async snapshot({ accounts = [], blockNumber = 'latest', sponsorAddress = null } = {}) {
    const sponsor = sponsorAddress ? ethers.getAddress(sponsorAddress) : this.sponsorAddress;
    if (!sponsor) {
      throw new Error('ChallengeSponsor address is required for SponsorPoolMonitor.');
    }

    const explicitBlock = parseBlockHeight(blockNumber);
    const isHistoricalBlock = explicitBlock !== null;
    let pinnedBlock;
    if (explicitBlock !== null) {
      pinnedBlock = explicitBlock;
    } else {
      const headHex = await this.rpc.call('eth_blockNumber', []);
      if (typeof headHex !== 'string' || !/^0x[0-9a-fA-F]+$/.test(headHex)) {
        throw new Error(`Malformed eth_blockNumber response: "${String(headHex)}".`);
      }
      pinnedBlock = BigInt(headHex);
    }
    const blockTag = ethers.toQuantity(pinnedBlock);

    const { accounts: normalizedAccounts, duplicateAccountsSkipped } = normalizeAccountEntries(accounts);

    // Resolve per-call reserve basis: for pinned historical blocks, derive from that block's
    // baseFeePerGas (never live eth_gasPrice) and record the exact fee basis for reproducibility.
    const reserveInfo = await this._resolveReserveBasis({ blockTag, isHistoricalBlock });
    const reservePerCallWei = reserveInfo.reservePerCallWei;

    const [
      pausedRaw,
      allowedTargetRaw,
      allowedSelectorRaw,
      maxGasLimitRaw,
      vaultStatusRaw,
      ...accountRawResults
    ] = await Promise.all([
      this.rpc.call('eth_call', [{ to: sponsor, data: challengeIface.encodeFunctionData('paused') }, blockTag]),
      this.rpc.call('eth_call', [{ to: sponsor, data: challengeIface.encodeFunctionData('allowedTarget') }, blockTag]),
      this.rpc.call('eth_call', [{ to: sponsor, data: challengeIface.encodeFunctionData('allowedSelector') }, blockTag]),
      this.rpc.call('eth_call', [{ to: sponsor, data: challengeIface.encodeFunctionData('maxGasLimitPerTx') }, blockTag]),
      this.rpc.call('eth_call', [{ to: sponsor, data: challengeIface.encodeFunctionData('vaultStatus') }, blockTag]),
      ...normalizedAccounts.flatMap((acct) => [
        this.rpc.call('eth_call', [
          { to: sponsor, data: challengeIface.encodeFunctionData('remainingBudgetWei', [acct.address]) },
          blockTag,
        ]),
        this.rpc.call('eth_call', [
          { to: sponsor, data: challengeIface.encodeFunctionData('granted', [acct.address]) },
          blockTag,
        ]),
      ]),
    ]);

    const [paused] = challengeIface.decodeFunctionResult('paused', assertValidCallResult(pausedRaw, 'paused', blockTag));
    const [allowedTarget] = challengeIface.decodeFunctionResult(
      'allowedTarget',
      assertValidCallResult(allowedTargetRaw, 'allowedTarget', blockTag)
    );
    const [allowedSelector] = challengeIface.decodeFunctionResult(
      'allowedSelector',
      assertValidCallResult(allowedSelectorRaw, 'allowedSelector', blockTag)
    );
    const [maxGasLimitPerTx] = challengeIface.decodeFunctionResult(
      'maxGasLimitPerTx',
      assertValidCallResult(maxGasLimitRaw, 'maxGasLimitPerTx', blockTag)
    );
    const [lockedWei, maxGasPriceWei, pendingExitWei, exitReadyBlock] = challengeIface.decodeFunctionResult(
      'vaultStatus',
      assertValidCallResult(vaultStatusRaw, 'vaultStatus', blockTag)
    );

    const chainId = this.config?.network?.chainId !== undefined ? BigInt(this.config.network.chainId) : null;
    const waterLevel = evaluateSponsorWaterLevel({
      lockedBalanceWei: lockedWei,
      maxGasPriceWei,
      minPoolWatermarkWei: this.minVaultLockedWei,
      chainId,
      confirmedWaterLevelWei: this.confirmedWaterLevelWei,
      maxTransactionsPerBlock: this.maxTransactionsPerBlock,
      maxGasLimitPerTx: this.maxGasLimitPerBlockTx,
      estimatedWaterLevelGas: this.estimatedWaterLevelGas,
      headroomWarningBps: this.waterLevelHeadroomBps,
    });

    const vault = {
      paused,
      allowedTarget: ethers.getAddress(allowedTarget),
      allowedSelector,
      maxGasLimitPerTx,
      lockedWei,
      lockedPros: ethers.formatEther(lockedWei),
      maxGasPriceWei,
      maxGasPriceGwei: ethers.formatUnits(maxGasPriceWei, 'gwei'),
      pendingExitWei,
      pendingExitPros: ethers.formatEther(pendingExitWei),
      exitReadyBlock,
      estimatedWaterLevelWei: waterLevel.requiredBalanceWei ?? 0n,
      estimatedWaterLevelPros: waterLevel.requiredBalancePros ?? '0.0',
      headroomAboveWaterLevelWei: waterLevel.headroomWei ?? 0n,
      headroomAboveWaterLevelPros: waterLevel.headroomPros ?? '0.0',
      waterLevelBasis: waterLevel.thresholdBasis,
      waterLevelStatus: waterLevel.status,
      waterLevel,
    };

    const warnings = [];
    this._evaluateVaultWarnings(vault, sponsor, warnings);

    if (duplicateAccountsSkipped.length > 0) {
      warnings.push({
        severity: 'INFO',
        code: 'DUPLICATE_ACCOUNTS_DEDUPLICATED',
        target: sponsor,
        message: `Deduplicated ${duplicateAccountsSkipped.length} duplicate account address(es) from monitor input.`,
        details: { duplicateAccountsSkipped },
      });
    }

    const accountStates = [];
    for (let i = 0; i < normalizedAccounts.length; i += 1) {
      const meta = normalizedAccounts[i];
      const [remainingBudgetWei] = challengeIface.decodeFunctionResult(
        'remainingBudgetWei',
        assertValidCallResult(accountRawResults[i * 2], 'remainingBudgetWei', blockTag)
      );
      const [granted] = challengeIface.decodeFunctionResult(
        'granted',
        assertValidCallResult(accountRawResults[i * 2 + 1], 'granted', blockTag)
      );

      const callsAffordable = reservePerCallWei > 0n ? remainingBudgetWei / reservePerCallWei : null;
      const status = this._classifyAccountStatus({
        slot: meta.slot,
        granted,
        remainingBudgetWei,
        callsAffordable,
      });

      const entry = {
        slot: meta.slot,
        label: meta.label,
        address: meta.address,
        blockNumber: pinnedBlock,
        blockTag,
        granted,
        remainingBudgetWei,
        remainingBudgetPros: ethers.formatEther(remainingBudgetWei),
        callsAffordable,
        status,
      };
      accountStates.push(entry);
      this._evaluateAccountWarnings(entry, warnings);
    }

    const totalRemainingBudgetWei = accountStates.reduce((acc, a) => acc + a.remainingBudgetWei, 0n);

    return {
      capturedAt: new Date().toISOString(),
      chainId: this.config?.network?.chainId ?? null,
      sponsorAddress: sponsor,
      blockNumber: pinnedBlock,
      blockTag,
      reservePerCallWei,
      reservePerCallPros: ethers.formatEther(reservePerCallWei),
      reserveBasis: {
        gasLimit: reserveInfo.gasLimit,
        gasPriceWei: reserveInfo.gasPriceWei,
        gasPriceGwei:
          reserveInfo.gasPriceWei !== null ? ethers.formatUnits(reserveInfo.gasPriceWei, 'gwei') : null,
        blockBaseFeeWei: reserveInfo.blockBaseFeeWei,
        blockBaseFeeGwei:
          reserveInfo.blockBaseFeeWei !== null ? ethers.formatUnits(reserveInfo.blockBaseFeeWei, 'gwei') : null,
        source: reserveInfo.source,
      },
      vault,
      accounts: accountStates,
      warnings,
      summary: {
        monitoredAccounts: accountStates.length,
        duplicateAccountsSkipped: duplicateAccountsSkipped.length,
        grantedAccounts: accountStates.filter((a) => a.granted).length,
        totalRemainingBudgetWei,
        totalRemainingBudgetPros: ethers.formatEther(totalRemainingBudgetWei),
        criticalWarnings: warnings.filter((w) => w.severity === 'CRITICAL').length,
        warningsCount: warnings.filter((w) => w.severity === 'WARNING').length,
        infoCount: warnings.filter((w) => w.severity === 'INFO').length,
      },
    };
  }

  /**
   * Computes a verifiable before/after net state diff between two block-pinned snapshots.
   * Rejects reversed block ranges, different sponsors, different networks, and incomplete snapshots.
   */
  compareSnapshots(beforeSnapshot, afterSnapshot) {
    if (!beforeSnapshot || typeof beforeSnapshot !== 'object' || !afterSnapshot || typeof afterSnapshot !== 'object') {
      throw new Error('compareSnapshots requires both beforeSnapshot and afterSnapshot objects.');
    }
    if (
      beforeSnapshot.blockNumber === undefined ||
      beforeSnapshot.blockNumber === null ||
      afterSnapshot.blockNumber === undefined ||
      afterSnapshot.blockNumber === null
    ) {
      throw new Error('Incomplete snapshot: both beforeSnapshot and afterSnapshot require a numeric blockNumber.');
    }
    if (!beforeSnapshot.sponsorAddress || !afterSnapshot.sponsorAddress) {
      throw new Error('Incomplete snapshot: both snapshots require sponsorAddress.');
    }
    if (!beforeSnapshot.vault || !afterSnapshot.vault || beforeSnapshot.vault.lockedWei === undefined || afterSnapshot.vault.lockedWei === undefined) {
      throw new Error('Incomplete snapshot: both snapshots require vault.lockedWei.');
    }

    const beforeSponsor = ethers.getAddress(beforeSnapshot.sponsorAddress);
    const afterSponsor = ethers.getAddress(afterSnapshot.sponsorAddress);
    if (beforeSponsor.toLowerCase() !== afterSponsor.toLowerCase()) {
      throw new Error(
        `Cannot compare snapshots from different sponsors (${beforeSponsor} vs ${afterSponsor}).`
      );
    }

    if (
      beforeSnapshot.chainId !== undefined &&
      beforeSnapshot.chainId !== null &&
      afterSnapshot.chainId !== undefined &&
      afterSnapshot.chainId !== null &&
      BigInt(beforeSnapshot.chainId) !== BigInt(afterSnapshot.chainId)
    ) {
      throw new Error(
        `Cannot compare snapshots from different networks (chainId ${beforeSnapshot.chainId} vs ${afterSnapshot.chainId}).`
      );
    }

    const beforeBlock = BigInt(beforeSnapshot.blockNumber);
    const afterBlock = BigInt(afterSnapshot.blockNumber);
    if (afterBlock < beforeBlock) {
      throw new Error(
        `Reversed historical block comparison rejected: afterBlock (#${afterBlock}) is less than beforeBlock (#${beforeBlock}).`
      );
    }
    const blockSpan = afterBlock - beforeBlock;

    const beforeByAddr = new Map(
      (beforeSnapshot.accounts || []).map((a) => [a.address.toLowerCase(), a])
    );
    const afterByAddr = new Map(
      (afterSnapshot.accounts || []).map((a) => [a.address.toLowerCase(), a])
    );

    const orderedKeys = [];
    for (const a of beforeSnapshot.accounts || []) {
      const k = a.address.toLowerCase();
      if (!orderedKeys.includes(k)) orderedKeys.push(k);
    }
    for (const a of afterSnapshot.accounts || []) {
      const k = a.address.toLowerCase();
      if (!orderedKeys.includes(k)) orderedKeys.push(k);
    }

    const accountDiffs = orderedKeys.map((key) => {
      const before = beforeByAddr.get(key) || null;
      const after = afterByAddr.get(key) || null;
      const beforeWei = before ? BigInt(before.remainingBudgetWei) : null;
      const afterWei = after ? BigInt(after.remainingBudgetWei) : null;
      const deltaWei = beforeWei !== null && afterWei !== null ? afterWei - beforeWei : null;
      const netDecreaseWei = deltaWei !== null && deltaWei < 0n ? -deltaWei : 0n;
      const netIncreaseWei = deltaWei !== null && deltaWei > 0n ? deltaWei : 0n;

      return {
        slot: after?.slot ?? before?.slot ?? null,
        label: after?.label ?? before?.label ?? key,
        address: after?.address ?? before?.address ?? key,
        grantedBefore: before?.granted ?? null,
        grantedAfter: after?.granted ?? null,
        beforeWei,
        beforePros: beforeWei !== null ? ethers.formatEther(beforeWei) : null,
        afterWei,
        afterPros: afterWei !== null ? ethers.formatEther(afterWei) : null,
        deltaWei,
        deltaPros: deltaWei !== null ? ethers.formatEther(deltaWei) : null,
        netDecreaseWei,
        netDecreasePros: ethers.formatEther(netDecreaseWei),
        netIncreaseWei,
        netIncreasePros: ethers.formatEther(netIncreaseWei),
        // Backwards-compatible aliases (state diff reflects net change, not gross event sum)
        spentWei: netDecreaseWei,
        spentPros: ethers.formatEther(netDecreaseWei),
        toppedUpWei: netIncreaseWei,
        toppedUpPros: ethers.formatEther(netIncreaseWei),
        callsBefore: before?.callsAffordable ?? null,
        callsAfter: after?.callsAffordable ?? null,
        statusAfter: after?.status ?? null,
        changed: deltaWei !== null ? deltaWei !== 0n : before?.granted !== after?.granted,
      };
    });

    const beforeVaultLocked = BigInt(beforeSnapshot.vault.lockedWei);
    const afterVaultLocked = BigInt(afterSnapshot.vault.lockedWei);
    const vaultLockedDeltaWei = afterVaultLocked - beforeVaultLocked;

    const warnings = [...(afterSnapshot.warnings || [])];

    return {
      chainId: afterSnapshot.chainId ?? beforeSnapshot.chainId ?? null,
      sponsorAddress: afterSponsor,
      beforeBlock,
      beforeBlockTag: beforeSnapshot.blockTag,
      afterBlock,
      afterBlockTag: afterSnapshot.blockTag,
      blockSpan,
      reserveBasisBefore: beforeSnapshot.reserveBasis ?? null,
      reserveBasisAfter: afterSnapshot.reserveBasis ?? null,
      vaultDelta: {
        beforeLockedWei: beforeVaultLocked,
        beforeLockedPros: ethers.formatEther(beforeVaultLocked),
        afterLockedWei: afterVaultLocked,
        afterLockedPros: ethers.formatEther(afterVaultLocked),
        lockedDeltaWei: vaultLockedDeltaWei,
        lockedDeltaPros: ethers.formatEther(vaultLockedDeltaWei),
        pausedBefore: beforeSnapshot.vault.paused,
        pausedAfter: afterSnapshot.vault.paused,
        pendingExitAfterWei: BigInt(afterSnapshot.vault.pendingExitWei ?? 0n),
      },
      accountDiffs,
      warnings,
      accountingNote:
        'Block-pinned state diff measures net remainingBudgetWei change (after - before). Gross quota spending can exceed net decrease if BudgetToppedUp or BudgetGranted occurred within the block window.',
      evidenceNote:
        `ChallengeSponsor remainingBudgetWei verified at stated block heights #${beforeBlock} (${beforeSnapshot.blockTag}) ` +
        `and #${afterBlock} (${afterSnapshot.blockTag}) [span: ${blockSpan} blocks].`,
    };
  }

  /**
   * Convenience wrapper: reads ChallengeSponsor snapshots at two stated block heights and diffs them.
   */
  async compareBlocks({ accounts = [], beforeBlock, afterBlock = 'latest', sponsorAddress = null }) {
    if (beforeBlock === undefined || beforeBlock === null) {
      throw new Error('compareBlocks requires a concrete beforeBlock height.');
    }
    const parsedBefore = parseBlockHeight(beforeBlock);
    const parsedAfter = parseBlockHeight(afterBlock);
    if (parsedBefore === null) {
      throw new Error('compareBlocks requires a concrete numeric beforeBlock height (not "latest").');
    }
    if (parsedAfter !== null && parsedAfter < parsedBefore) {
      throw new Error(
        `Reversed historical block comparison rejected: afterBlock (#${parsedAfter}) is less than beforeBlock (#${parsedBefore}).`
      );
    }

    const [before, after] = await Promise.all([
      this.snapshot({ accounts, blockNumber: parsedBefore, sponsorAddress }),
      this.snapshot({ accounts, blockNumber: afterBlock, sponsorAddress }),
    ]);
    return {
      before,
      after,
      diff: this.compareSnapshots(before, after),
    };
  }

  async _resolveReserveBasis({ blockTag, isHistoricalBlock }) {
    const fallbackGas = BigInt(this.config?.gas?.fallbackGasLimit ?? 150_000n);
    if (this.explicitReservePerCallWei !== null) {
      const impliedGasPriceWei = fallbackGas > 0n ? this.explicitReservePerCallWei / fallbackGas : null;
      return {
        reservePerCallWei: this.explicitReservePerCallWei,
        gasLimit: fallbackGas,
        gasPriceWei: impliedGasPriceWei,
        blockBaseFeeWei: null,
        source: 'explicit_reserve_override',
      };
    }

    const configuredMaxFee = ethers.parseUnits(
      String(this.config?.gas?.defaultMaxFeeGwei ?? '1'),
      'gwei'
    );
    const defaultTip = ethers.parseUnits(
      String(this.config?.gas?.defaultTipGwei ?? '0'),
      'gwei'
    );

    let blockBaseFeeWei = null;
    try {
      const block = await this.rpc.call('eth_getBlockByNumber', [blockTag, false]);
      if (block?.baseFeePerGas !== undefined && block?.baseFeePerGas !== null) {
        blockBaseFeeWei = BigInt(block.baseFeePerGas);
      }
    } catch {
      // Historical header may be unavailable on some RPC providers.
    }

    if (isHistoricalBlock) {
      if (blockBaseFeeWei !== null) {
        const historicalFloor = blockBaseFeeWei + defaultTip;
        const feeBasis = configuredMaxFee >= historicalFloor ? configuredMaxFee : historicalFloor;
        const source =
          configuredMaxFee > historicalFloor ? 'config_default_max_fee' : 'pinned_block_base_fee';
        return {
          reservePerCallWei: fallbackGas * feeBasis,
          gasLimit: fallbackGas,
          gasPriceWei: feeBasis,
          blockBaseFeeWei,
          source,
        };
      }
      return {
        reservePerCallWei: fallbackGas * configuredMaxFee,
        gasLimit: fallbackGas,
        gasPriceWei: configuredMaxFee,
        blockBaseFeeWei: null,
        source: 'config_default_max_fee_historical_fallback',
      };
    }

    let networkGasPrice = null;
    try {
      const hex = await this.rpc.call('eth_gasPrice', []);
      networkGasPrice = BigInt(hex);
    } catch {
      // Keep baseFee or default 10 gwei estimate if gasPrice call unavailable.
    }

    const blockFloor = blockBaseFeeWei !== null ? blockBaseFeeWei + defaultTip : null;
    let feeBasis;
    let source;

    if (networkGasPrice !== null) {
      if (blockFloor !== null && blockFloor > networkGasPrice) {
        feeBasis = configuredMaxFee >= blockFloor ? configuredMaxFee : blockFloor;
        source = configuredMaxFee > blockFloor ? 'config_default_max_fee' : 'pinned_block_base_fee';
      } else {
        feeBasis = configuredMaxFee >= networkGasPrice ? configuredMaxFee : networkGasPrice;
        source = configuredMaxFee > networkGasPrice ? 'config_default_max_fee' : 'live_eth_gas_price';
      }
    } else if (blockFloor !== null) {
      feeBasis = configuredMaxFee >= blockFloor ? configuredMaxFee : blockFloor;
      source = configuredMaxFee > blockFloor ? 'config_default_max_fee' : 'pinned_block_base_fee';
    } else {
      const fallbackPrice = ethers.parseUnits('10', 'gwei');
      feeBasis = configuredMaxFee >= fallbackPrice ? configuredMaxFee : fallbackPrice;
      source = configuredMaxFee >= fallbackPrice ? 'config_default_max_fee' : 'fallback_10_gwei';
    }

    return {
      reservePerCallWei: fallbackGas * feeBasis,
      gasLimit: fallbackGas,
      gasPriceWei: feeBasis,
      blockBaseFeeWei,
      source,
    };
  }

  _classifyAccountStatus({ slot, granted, remainingBudgetWei, callsAffordable }) {
    if (!granted) {
      return slot?.toUpperCase() === 'C' ? 'UNGRANTED_CONTROL' : 'NOT_GRANTED';
    }
    if (remainingBudgetWei === 0n) return 'DEPLETED';
    if (remainingBudgetWei < this.criticalBudgetWei) return 'CRITICAL';
    if (
      remainingBudgetWei < this.lowBudgetWei ||
      (callsAffordable !== null && callsAffordable < BigInt(this.minCallsRemaining))
    ) {
      return 'LOW';
    }
    return 'HEALTHY';
  }

  _evaluateVaultWarnings(vault, sponsor, warnings) {
    if (vault.paused) {
      warnings.push({
        severity: 'CRITICAL',
        code: 'SPONSOR_PAUSED',
        target: sponsor,
        message: 'ChallengeSponsor is paused; all willPay calls will decline with Decision.Paused.',
      });
    }

    if (vault.pendingExitWei > 0n) {
      warnings.push({
        severity: 'CRITICAL',
        code: 'VAULT_EXIT_PENDING',
        target: sponsor,
        message: `Sponsor has pending exit of ${formatPros(vault.pendingExitWei)} (ready at block #${vault.exitReadyBlock}); nodes will reject txs with TX_SPONSOR_WITHDRAW_PENDING.`,
        details: {
          pendingExitWei: vault.pendingExitWei,
          exitReadyBlock: vault.exitReadyBlock,
        },
      });
    }

    if (this.minVaultLockedWei !== null && vault.lockedWei < this.minVaultLockedWei) {
      warnings.push({
        severity: 'CRITICAL',
        code: 'VAULT_BELOW_WATERMARK',
        target: sponsor,
        message: `Vault locked balance (${formatPros(vault.lockedWei)}) is below configured minimum (${formatPros(this.minVaultLockedWei)}).`,
        details: {
          lockedWei: vault.lockedWei,
          minVaultLockedWei: this.minVaultLockedWei,
        },
      });
    }

    const wl = vault.waterLevel;
    if (wl.thresholdBasis === WATER_LEVEL_BASIS.UNAVAILABLE) {
      warnings.push({
        severity: 'WARNING',
        code: 'WATER_LEVEL_PARAMETERS_UNAVAILABLE',
        target: sponsor,
        message: `Protocol water-level parameters are unavailable for vault (${formatPros(vault.lockedWei)} locked, cap ${formatGwei(vault.maxGasPriceWei)}); admission headroom cannot be verified automatically.`,
        details: {
          lockedWei: vault.lockedWei,
          maxGasPriceWei: vault.maxGasPriceWei,
        },
      });
    } else if (wl.belowProtocolWaterLevel) {
      const isConfirmed = wl.thresholdBasis === WATER_LEVEL_BASIS.CONFIRMED_PROTOCOL;
      warnings.push({
        severity: 'CRITICAL',
        code: isConfirmed ? 'VAULT_BELOW_CONFIRMED_WATER_LEVEL' : 'VAULT_BELOW_ESTIMATED_WATER_LEVEL',
        target: sponsor,
        message: `Vault locked balance (${formatPros(vault.lockedWei)}) is below ${isConfirmed ? 'confirmed' : 'estimated'} water level (${formatPros(wl.requiredBalanceWei)} at ${formatGwei(vault.maxGasPriceWei)} cap); risk of TX_SPONSOR_BELOW_WATER_LEVEL (159).`,
        details: {
          lockedWei: vault.lockedWei,
          requiredBalanceWei: wl.requiredBalanceWei,
          estimatedWaterLevelWei: wl.requiredBalanceWei,
          headroomWei: wl.headroomWei,
          thresholdBasis: wl.thresholdBasis,
        },
      });
    } else if (wl.nearWaterLevel) {
      const isConfirmed = wl.thresholdBasis === WATER_LEVEL_BASIS.CONFIRMED_PROTOCOL;
      warnings.push({
        severity: 'WARNING',
        code: isConfirmed ? 'VAULT_NEAR_CONFIRMED_WATER_LEVEL' : 'VAULT_NEAR_ESTIMATED_WATER_LEVEL',
        target: sponsor,
        message: `Vault locked balance (${formatPros(vault.lockedWei)}) has thin headroom (${formatPros(wl.headroomWei)}) above ${isConfirmed ? 'confirmed' : 'estimated'} water level (${formatPros(wl.requiredBalanceWei)} at ${formatGwei(vault.maxGasPriceWei)} cap).`,
        details: {
          lockedWei: vault.lockedWei,
          requiredBalanceWei: wl.requiredBalanceWei,
          estimatedWaterLevelWei: wl.requiredBalanceWei,
          headroomWei: wl.headroomWei,
          thresholdBasis: wl.thresholdBasis,
        },
      });
    }
  }

  _evaluateAccountWarnings(entry, warnings) {
    const tag = entry.slot ? `Account ${entry.slot} (${entry.address})` : entry.address;
    if (!entry.granted) {
      const isExpectedZeroSlot = entry.slot?.toUpperCase() === 'C';
      warnings.push({
        severity: isExpectedZeroSlot ? 'INFO' : 'WARNING',
        code: 'ACCOUNT_NOT_GRANTED',
        target: entry.address,
        message: isExpectedZeroSlot
          ? `${tag} has no ChallengeSponsor grant (expected for Account C zero-quota control).`
          : `${tag} has not been granted a ChallengeSponsor budget yet (remainingBudgetWei = 0).`,
        details: { slot: entry.slot, remainingBudgetWei: entry.remainingBudgetWei },
      });
      return;
    }

    if (entry.remainingBudgetWei === 0n) {
      warnings.push({
        severity: 'CRITICAL',
        code: 'ACCOUNT_BUDGET_ZERO',
        target: entry.address,
        message: `${tag} ChallengeSponsor budget is depleted (0 PROS remaining).`,
        details: { slot: entry.slot, remainingBudgetWei: 0n },
      });
      return;
    }

    if (entry.remainingBudgetWei < this.criticalBudgetWei) {
      warnings.push({
        severity: 'CRITICAL',
        code: 'ACCOUNT_BUDGET_CRITICAL',
        target: entry.address,
        message: `${tag} budget is critically low: ${formatPros(entry.remainingBudgetWei)} (~${entry.callsAffordable} calls left).`,
        details: {
          slot: entry.slot,
          remainingBudgetWei: entry.remainingBudgetWei,
          criticalBudgetWei: this.criticalBudgetWei,
          callsAffordable: entry.callsAffordable,
        },
      });
      return;
    }

    if (
      entry.remainingBudgetWei < this.lowBudgetWei ||
      (entry.callsAffordable !== null && entry.callsAffordable < BigInt(this.minCallsRemaining))
    ) {
      warnings.push({
        severity: 'WARNING',
        code: 'ACCOUNT_BUDGET_LOW',
        target: entry.address,
        message: `${tag} budget is low: ${formatPros(entry.remainingBudgetWei)} (~${entry.callsAffordable} calls left; threshold ${formatPros(this.lowBudgetWei)} / ${this.minCallsRemaining} calls).`,
        details: {
          slot: entry.slot,
          remainingBudgetWei: entry.remainingBudgetWei,
          lowBudgetWei: this.lowBudgetWei,
          callsAffordable: entry.callsAffordable,
        },
      });
    }
  }
}
