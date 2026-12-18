import { ethers } from 'ethers';
import { challengeIface } from '../../../lib/forensics.mjs';
import {
  ATLANTIC_ESTIMATED_WATER_LEVEL_GAS,
  formatGwei,
  formatPros,
} from './constants.mjs';

function normalizeAccountEntries(accounts = []) {
  return accounts.map((entry, idx) => {
    if (typeof entry === 'string') {
      const address = ethers.getAddress(entry);
      return { slot: null, label: address, address };
    }
    const address = ethers.getAddress(entry.address);
    return {
      slot: entry.slot ?? null,
      label: entry.label || (entry.slot ? `Account ${entry.slot}` : address),
      address,
      index: idx,
    };
  });
}

function parseBlockHeight(blockNumber) {
  if (blockNumber === null || blockNumber === undefined || blockNumber === 'latest') {
    return null;
  }
  return BigInt(blockNumber);
}

/**
 * Module 3 — Beacon Sponsor Pool Monitor
 *
 * Reads ChallengeSponsor `remainingBudgetWei` and vault health (`vaultStatus`, `paused`, policy rules)
 * pinned to exact stated block heights so before/after diffs serve as reproducible on-chain evidence,
 * and emits structured low-budget & vault-health warnings.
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
    this.waterLevelHeadroomBps = BigInt(options.waterLevelHeadroomBps ?? 11000n); // warn within +10% of estimated water level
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
    const pinnedBlock =
      explicitBlock !== null ? explicitBlock : BigInt(await this.rpc.call('eth_blockNumber', []));
    const blockTag = ethers.toQuantity(pinnedBlock);

    const normalizedAccounts = normalizeAccountEntries(accounts);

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

    const [paused] = challengeIface.decodeFunctionResult('paused', pausedRaw);
    const [allowedTarget] = challengeIface.decodeFunctionResult('allowedTarget', allowedTargetRaw);
    const [allowedSelector] = challengeIface.decodeFunctionResult('allowedSelector', allowedSelectorRaw);
    const [maxGasLimitPerTx] = challengeIface.decodeFunctionResult('maxGasLimitPerTx', maxGasLimitRaw);
    const [lockedWei, maxGasPriceWei, pendingExitWei, exitReadyBlock] =
      challengeIface.decodeFunctionResult('vaultStatus', vaultStatusRaw);

    const estimatedWaterLevelWei = maxGasPriceWei * ATLANTIC_ESTIMATED_WATER_LEVEL_GAS;
    const headroomAboveWaterLevelWei = lockedWei - estimatedWaterLevelWei;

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
      estimatedWaterLevelWei,
      estimatedWaterLevelPros: ethers.formatEther(estimatedWaterLevelWei),
      headroomAboveWaterLevelWei,
      headroomAboveWaterLevelPros: ethers.formatEther(headroomAboveWaterLevelWei),
    };

    const warnings = [];
    this._evaluateVaultWarnings(vault, sponsor, warnings);

    const accountStates = [];
    for (let i = 0; i < normalizedAccounts.length; i += 1) {
      const meta = normalizedAccounts[i];
      const [remainingBudgetWei] = challengeIface.decodeFunctionResult(
        'remainingBudgetWei',
        accountRawResults[i * 2]
      );
      const [granted] = challengeIface.decodeFunctionResult('granted', accountRawResults[i * 2 + 1]);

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
   * Computes a verifiable before/after diff between two block-pinned snapshots.
   */
  compareSnapshots(beforeSnapshot, afterSnapshot) {
    if (!beforeSnapshot || !afterSnapshot) {
      throw new Error('compareSnapshots requires both beforeSnapshot and afterSnapshot.');
    }

    const beforeBlock = BigInt(beforeSnapshot.blockNumber);
    const afterBlock = BigInt(afterSnapshot.blockNumber);
    const blockSpan = afterBlock - beforeBlock;

    const beforeByAddr = new Map(
      (beforeSnapshot.accounts || []).map((a) => [a.address.toLowerCase(), a])
    );
    const afterByAddr = new Map(
      (afterSnapshot.accounts || []).map((a) => [a.address.toLowerCase(), a])
    );

    const orderedKeys = [];
    for (const a of beforeSnapshot.accounts || []) {
      orderedKeys.push(a.address.toLowerCase());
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
      const spentWei = deltaWei !== null && deltaWei < 0n ? -deltaWei : 0n;
      const toppedUpWei = deltaWei !== null && deltaWei > 0n ? deltaWei : 0n;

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
        spentWei,
        spentPros: ethers.formatEther(spentWei),
        toppedUpWei,
        toppedUpPros: ethers.formatEther(toppedUpWei),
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
    if (
      beforeSnapshot.sponsorAddress.toLowerCase() !== afterSnapshot.sponsorAddress.toLowerCase()
    ) {
      warnings.unshift({
        severity: 'CRITICAL',
        code: 'SPONSOR_ADDRESS_MISMATCH',
        target: afterSnapshot.sponsorAddress,
        message: `Snapshots compare different sponsors (${beforeSnapshot.sponsorAddress} vs ${afterSnapshot.sponsorAddress}).`,
      });
    }

    return {
      sponsorAddress: afterSnapshot.sponsorAddress,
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
        pendingExitAfterWei: BigInt(afterSnapshot.vault.pendingExitWei),
      },
      accountDiffs,
      warnings,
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
    const [before, after] = await Promise.all([
      this.snapshot({ accounts, blockNumber: beforeBlock, sponsorAddress }),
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

    if (vault.estimatedWaterLevelWei > 0n) {
      const nearThreshold = (vault.estimatedWaterLevelWei * this.waterLevelHeadroomBps) / 10_000n;
      if (vault.lockedWei < vault.estimatedWaterLevelWei) {
        warnings.push({
          severity: 'CRITICAL',
          code: 'VAULT_BELOW_ESTIMATED_WATER_LEVEL',
          target: sponsor,
          message: `Vault locked balance (${formatPros(vault.lockedWei)}) is below estimated Atlantic water level (${formatPros(vault.estimatedWaterLevelWei)} at ${formatGwei(vault.maxGasPriceWei)} cap); risk of TX_SPONSOR_BELOW_WATER_LEVEL (159).`,
          details: {
            lockedWei: vault.lockedWei,
            estimatedWaterLevelWei: vault.estimatedWaterLevelWei,
          },
        });
      } else if (vault.lockedWei < nearThreshold) {
        warnings.push({
          severity: 'WARNING',
          code: 'VAULT_NEAR_ESTIMATED_WATER_LEVEL',
          target: sponsor,
          message: `Vault locked balance (${formatPros(vault.lockedWei)}) has thin headroom (${formatPros(vault.headroomAboveWaterLevelWei)}) above estimated water level (${formatPros(vault.estimatedWaterLevelWei)} at ${formatGwei(vault.maxGasPriceWei)} cap).`,
          details: {
            lockedWei: vault.lockedWei,
            estimatedWaterLevelWei: vault.estimatedWaterLevelWei,
            headroomWei: vault.headroomAboveWaterLevelWei,
          },
        });
      }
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
