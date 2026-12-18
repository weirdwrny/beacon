import { ethers } from 'ethers';
import {
  CHALLENGE_DECISIONS,
  TOPIC_CHALLENGE_QUOTA_RESERVED,
  TOPIC_QUOTA_SPONSORED,
  TOPIC_TARGETED_SPONSORED,
  challengeIface,
  decodeSponsorLogs,
  isChallengeSponsor,
} from '../../../lib/forensics.mjs';
import {
  ATTRIBUTION_CONFIDENCE,
  CHALLENGE_DECISION_DETAILS,
  WILLPAY_SELECTOR,
  buildPaymentContext,
  classifyRpcOrExecutionError,
  decodeRevertData,
  formatPros,
  isCanonicalTrueReturn,
} from './constants.mjs';

const KNOWN_SPONSOR_TOPICS = new Set([
  TOPIC_QUOTA_SPONSORED.toLowerCase(),
  TOPIC_CHALLENGE_QUOTA_RESERVED.toLowerCase(),
  TOPIC_TARGETED_SPONSORED.toLowerCase(),
]);

function toBigIntOrNull(value) {
  if (value === null || value === undefined || value === '') return null;
  try {
    return BigInt(value);
  } catch {
    return null;
  }
}

function tryNormalizeAddress(value) {
  if (typeof value !== 'string' || !value.trim()) return null;
  try {
    return ethers.getAddress(value.trim());
  } catch {
    return null;
  }
}

function safeDecodePayerLogs(logs, payer) {
  if (!payer || !Array.isArray(logs)) {
    return { sponsorLogs: [], malformedLogs: [] };
  }
  const payerLower = payer.toLowerCase();
  const sponsorLogs = [];
  const malformedLogs = [];

  for (let i = 0; i < logs.length; i += 1) {
    const log = logs[i];
    if (!log || typeof log !== 'object' || typeof log.address !== 'string') {
      continue;
    }
    if (log.address.toLowerCase() !== payerLower) {
      continue;
    }
    if (!Array.isArray(log.topics) || typeof log.data !== 'string') {
      malformedLogs.push({
        logIndex: log.logIndex ?? i,
        address: log.address,
        topic0: Array.isArray(log.topics) ? (log.topics[0] ?? null) : null,
        error: 'Malformed log entry: missing topics array or hex data string.',
      });
      continue;
    }
    const topic0 = typeof log.topics[0] === 'string' ? log.topics[0].toLowerCase() : null;
    if (!topic0 || !KNOWN_SPONSOR_TOPICS.has(topic0)) {
      continue;
    }
    try {
      const decoded = decodeSponsorLogs([log]);
      sponsorLogs.push(...decoded);
    } catch (err) {
      malformedLogs.push({
        logIndex: log.logIndex ?? i,
        address: log.address,
        topic0,
        error: String(err?.shortMessage || err?.message || err),
      });
    }
  }

  return { sponsorLogs, malformedLogs };
}

function summarizeBlockContext(block, txHash, sender) {
  if (!block || typeof block !== 'object' || !Array.isArray(block.transactions)) {
    return null;
  }
  const txHashLower = txHash ? String(txHash).toLowerCase() : null;
  const senderLower = sender ? String(sender).toLowerCase() : null;
  const txCount = block.transactions.length;
  let otherSenderTxCount = 0;
  let inspectedTxObjects = false;

  for (const item of block.transactions) {
    if (item && typeof item === 'object') {
      inspectedTxObjects = true;
      const itemHash = item.hash ? String(item.hash).toLowerCase() : null;
      if (txHashLower && itemHash === txHashLower) continue;
      const fromLower = typeof item.from === 'string' ? item.from.toLowerCase() : null;
      const toLower = typeof item.to === 'string' ? item.to.toLowerCase() : null;
      if (senderLower && (fromLower === senderLower || toLower === senderLower)) {
        otherSenderTxCount += 1;
      }
    }
  }

  return {
    txCount,
    otherTxCount: Math.max(0, txCount - 1),
    otherSenderTxCount: inspectedTxObjects ? otherSenderTxCount : null,
    minerMatchesSender:
      Boolean(senderLower) && typeof block.miner === 'string' && block.miner.toLowerCase() === senderLower,
  };
}

/**
 * Module 2 — Beacon Diagnostic Receipt Parser
 *
 * Decodes a Pharos tx hash or pre-fetched tx/receipt pair into:
 *   - Who paid gas with explicit attribution confidence (`CONFIRMED` | `INFERRED` | `UNRESOLVED`),
 *     prioritizing transaction-specific evidence (0x53 success, verified Payer policy logs)
 *     over ambiguous block-level sender balance deltas
 *   - Quota reserved vs. actual settled fee (`gasUsed * effectiveGasPrice`) and over-reservation overhead
 *   - Clear separation between original on-chain evidence and supplementary historical replay diagnostics
 *   - Honest failure / revert classification without inventing certainty when evidence is incomplete
 */
export class DiagnosticReceiptParser {
  constructor(rpc = null, config = null, options = {}) {
    this.rpc = rpc;
    this.config = config;
    this.extraInterfaces = options.extraInterfaces ?? [];
    this.enableTrace = options.enableTrace ?? true;
    this.enableRevertReplay = options.enableRevertReplay ?? true;
    // Non-standard `trace.sponsorWillPay` fields are disabled by default; opt in explicitly
    // only when targeting a node known to emit that custom tracer extension.
    this.allowCustomSponsorTrace = options.allowCustomSponsorTrace ?? false;
  }

  /**
   * Fetches transaction, receipt, adjacent sender balances, block context, and optional
   * trace/replay diagnostics from RPC, then delegates to the pure offline `parseReceipt()` parser.
   */
  async parseTxHash(txHash, options = {}) {
    if (!this.rpc) {
      throw new Error('DiagnosticReceiptParser.parseTxHash requires an RPC client.');
    }

    const [tx, receipt] = await Promise.all([
      this.rpc.call('eth_getTransactionByHash', [txHash]),
      this.rpc.call('eth_getTransactionReceipt', [txHash]),
    ]);

    if (!receipt) {
      return {
        found: false,
        txHash,
        status: 'PENDING_OR_NOT_FOUND',
        summary: null,
        whoPaid: {
          party: 'UNCONFIRMED',
          confidence: ATTRIBUTION_CONFIDENCE.UNRESOLVED,
          label: 'Receipt not found on-chain',
          verifiedByBalanceDelta: false,
          evidenceSources: [],
          conflictingEvidence: [],
        },
        gasAndFees: null,
        quota: null,
        failure: {
          category: 'RECEIPT_NOT_FOUND',
          sponsorApproved: null,
          sponsorDecisionSource: 'unavailable',
          policyDeclineReason: null,
          revert: null,
          explanation: 'No transaction receipt found on-chain (transaction may still be pending or dropped).',
        },
        replayDiagnostics: null,
        limitations: ['Transaction receipt was not returned by the RPC node.'],
        remediation: 'Wait for confirmation or verify the transaction hash on the Atlantic explorer.',
      };
    }

    const blockNum = toBigIntOrNull(receipt.blockNumber);
    const sender = tryNormalizeAddress(receipt.from);
    if (blockNum === null || !sender) {
      return this.parseReceipt({ tx, receipt, prePostSnapshots: options.prePostSnapshots ?? null });
    }

    const payer = tryNormalizeAddress(receipt.payer || tx?.payer);
    const txType = String(receipt.type || tx?.type || '0x0').toLowerCase();
    const isSponsored = txType === '0x53';
    const statusRaw = toBigIntOrNull(receipt.status);
    const statusSuccess = statusRaw === 1n;

    let adjacentSenderBalances = null;
    let blockContext = options.blockContext ?? null;
    if (!options.prePostSnapshots && blockNum > 0n) {
      const [balRes, blockRes] = await Promise.allSettled([
        Promise.all([
          this.rpc.call('eth_getBalance', [sender, ethers.toQuantity(blockNum - 1n)]),
          this.rpc.call('eth_getBalance', [sender, ethers.toQuantity(blockNum)]),
        ]),
        blockContext
          ? Promise.resolve(null)
          : this.rpc.call('eth_getBlockByNumber', [ethers.toQuantity(blockNum), true]),
      ]);

      if (balRes.status === 'fulfilled') {
        const [beforeHex, afterHex] = balRes.value;
        const beforeWei = toBigIntOrNull(beforeHex);
        const afterWei = toBigIntOrNull(afterHex);
        if (beforeWei !== null && afterWei !== null) {
          adjacentSenderBalances = {
            beforeWei,
            afterWei,
            beforeBlock: blockNum - 1n,
            afterBlock: blockNum,
          };
        } else {
          adjacentSenderBalances = { pruned: true };
        }
      } else {
        adjacentSenderBalances = { pruned: true };
      }

      if (!blockContext && blockRes.status === 'fulfilled' && blockRes.value) {
        blockContext = summarizeBlockContext(blockRes.value, txHash, sender);
      }
    }

    let trace = null;
    let targetReplayError = null;
    let challengeReplayDecision = null;

    if (!statusSuccess && statusRaw === 0n) {
      if (this.enableTrace) {
        try {
          trace = await this.rpc.call('debug_traceTransaction', [txHash, { tracer: 'callTracer' }]);
        } catch {
          // Public RPCs often disable debug_traceTransaction.
        }
      }

      // Preliminary pass to decide whether supplementary historical replay is helpful.
      const prelim = this.parseReceipt({
        tx,
        receipt,
        prePostSnapshots: options.prePostSnapshots ?? null,
        adjacentSenderBalances,
        blockContext,
        trace,
      });

      const needsTargetReplay =
        this.enableRevertReplay &&
        !prelim.failure?.revert?.rawData &&
        tx &&
        receipt.to &&
        (!isSponsored || prelim.failure?.sponsorApproved === true);

      if (needsTargetReplay) {
        const replayData = tx.input ?? tx.data ?? '0x';
        const replayValue = ethers.toQuantity(toBigIntOrNull(tx.value) ?? 0n);
        const targetAddr = tryNormalizeAddress(receipt.to);
        if (targetAddr) {
          const callObj = {
            from: sender,
            to: targetAddr,
            data: replayData,
            value: replayValue,
          };
          const replayBlocks =
            blockNum > 0n
              ? [ethers.toQuantity(blockNum), ethers.toQuantity(blockNum - 1n)]
              : [ethers.toQuantity(blockNum)];

          for (const tag of replayBlocks) {
            try {
              await this.rpc.call('eth_call', [callObj, tag]);
            } catch (replayErr) {
              const classified = classifyRpcOrExecutionError(replayErr, this.extraInterfaces);
              if (classified.isConfirmedRevert) {
                targetReplayError = replayErr;
                break;
              }
            }
          }
        }
      }

      const needsChallengeReplay =
        this.enableRevertReplay &&
        isSponsored &&
        payer &&
        this.config &&
        isChallengeSponsor(this.config, payer) &&
        prelim.failure?.sponsorApproved !== true &&
        tx &&
        blockNum > 0n;

      if (needsChallengeReplay) {
        try {
          const ctx = buildPaymentContext({
            chainId: toBigIntOrNull(tx.chainId) ?? BigInt(this.config.network.chainId),
            sender,
            nonce: toBigIntOrNull(tx.nonce) ?? 0n,
            gasLimit: toBigIntOrNull(tx.gas) ?? toBigIntOrNull(receipt.gasUsed) ?? 0n,
            maxFeePerGas: toBigIntOrNull(tx.maxFeePerGas) ?? toBigIntOrNull(receipt.effectiveGasPrice) ?? 0n,
            effectivePriorityFeePerGas: toBigIntOrNull(tx.maxPriorityFeePerGas) ?? 0n,
            to: tryNormalizeAddress(receipt.to) ?? tryNormalizeAddress(tx.to) ?? ethers.ZeroAddress,
            value: toBigIntOrNull(tx.value) ?? 0n,
            data: tx.input ?? tx.data ?? '0x',
            payerData: tx.payerData ?? '0x',
          });
          const checkRaw = await this.rpc.call('eth_call', [
            {
              from: sender,
              to: payer,
              data: challengeIface.encodeFunctionData('checkPayment', [ctx.tuple]),
            },
            ethers.toQuantity(blockNum - 1n),
          ]);
          const [decisionIdx, reserveWei, remainingWei] = challengeIface.decodeFunctionResult(
            'checkPayment',
            checkRaw
          );
          const idx = Number(decisionIdx);
          challengeReplayDecision = {
            blockNumber: blockNum - 1n,
            decisionIndex: idx,
            decision: CHALLENGE_DECISIONS[idx] ?? `Unknown(${idx})`,
            reserveWei,
            remainingWei,
          };
        } catch {
          // Historical state may be pruned on public RPCs.
        }
      }
    }

    return this.parseReceipt({
      tx,
      receipt,
      prePostSnapshots: options.prePostSnapshots ?? null,
      adjacentSenderBalances,
      blockContext,
      trace,
      targetReplayError,
      challengeReplayDecision,
    });
  }

  /**
   * Pure offline diagnostic parser. Accepts a raw or normalized receipt + optional tx/snapshots/trace.
   * Handles malformed or incomplete receipts safely without throwing uncaught exceptions.
   */
  parseReceipt({
    tx = null,
    receipt,
    prePostSnapshots = null,
    adjacentSenderBalances = null,
    blockContext = null,
    trace = null,
    targetReplayError = null,
    challengeReplayDecision = null,
  } = {}) {
    if (!receipt || typeof receipt !== 'object') {
      return this._buildMalformedReceiptReport(tx?.hash ?? null, ['receipt object is missing or not an object']);
    }

    const malformedFields = [];
    const txHash = receipt.transactionHash || tx?.hash || null;
    const sender = tryNormalizeAddress(receipt.from);
    if (!sender) malformedFields.push('receipt.from');

    const gasUsed = toBigIntOrNull(receipt.gasUsed);
    if (gasUsed === null || gasUsed < 0n) malformedFields.push('receipt.gasUsed');

    const statusBig = toBigIntOrNull(receipt.status);
    if (statusBig === null || (statusBig !== 0n && statusBig !== 1n)) {
      malformedFields.push('receipt.status');
    }

    if (receipt.to !== undefined && receipt.to !== null && receipt.to !== '' && !tryNormalizeAddress(receipt.to)) {
      malformedFields.push('receipt.to');
    }

    const rawPayerField = receipt.payer ?? tx?.payer ?? null;
    const payer = rawPayerField ? tryNormalizeAddress(rawPayerField) : null;
    if (rawPayerField && !payer) {
      malformedFields.push('payer');
    }

    if (malformedFields.length > 0) {
      return this._buildMalformedReceiptReport(txHash, malformedFields);
    }

    const blockNumber = toBigIntOrNull(receipt.blockNumber);
    const transactionIndex =
      receipt.transactionIndex !== undefined && receipt.transactionIndex !== null
        ? Number(toBigIntOrNull(receipt.transactionIndex) ?? 0n)
        : null;
    const txType = String(receipt.type || tx?.type || '0x0').toLowerCase();
    const isSponsored = txType === '0x53';
    const statusRaw = Number(statusBig);
    const statusSuccess = statusRaw === 1;

    const to = tryNormalizeAddress(receipt.to) || tryNormalizeAddress(tx?.to) || null;
    const gasLimit = toBigIntOrNull(tx?.gas ?? tx?.gasLimit);
    const effectiveGasPriceWei = toBigIntOrNull(receipt.effectiveGasPrice ?? tx?.gasPrice) ?? 0n;
    const maxFeePerGasWei = toBigIntOrNull(tx?.maxFeePerGas) ?? effectiveGasPriceWei;
    const txValueWei = toBigIntOrNull(tx?.value) ?? 0n;
    const txNonce = toBigIntOrNull(tx?.nonce);

    const actualGasFeeWei = gasUsed * effectiveGasPriceWei;
    const upfrontBudgetWei = gasLimit !== null ? gasLimit * maxFeePerGasWei : null;
    const outOfGasLikely = gasLimit !== null && gasLimit > 0n && gasUsed === gasLimit;
    const gasUsedPercent =
      gasLimit !== null && gasLimit > 0n ? Number((gasUsed * 10_000n) / gasLimit) / 100 : null;

    const evidenceSources = [];
    const conflictingEvidence = [];
    const limitations = [];

    evidenceSources.push(isSponsored ? 'tx_type_0x53' : `tx_type_standard_${txType}`);
    evidenceSources.push(statusSuccess ? 'receipt_status_success' : 'receipt_status_reverted');

    // Cross-validate tx object vs receipt context when both are available
    if (tx && typeof tx === 'object') {
      const txFrom = tryNormalizeAddress(tx.from);
      if (txFrom && txFrom.toLowerCase() !== sender.toLowerCase()) {
        conflictingEvidence.push(`Transaction sender (${txFrom}) differs from receipt.from (${sender}).`);
      }
      const receiptPayer = tryNormalizeAddress(receipt.payer);
      const txPayer = tryNormalizeAddress(tx.payer);
      if (receiptPayer && txPayer && receiptPayer.toLowerCase() !== txPayer.toLowerCase()) {
        conflictingEvidence.push(`Transaction payer (${txPayer}) differs from receipt.payer (${receiptPayer}).`);
      }
      if (tx.type && receipt.type && String(tx.type).toLowerCase() !== String(receipt.type).toLowerCase()) {
        conflictingEvidence.push(`Transaction type (${tx.type}) differs from receipt type (${receipt.type}).`);
      }
    }

    if (isSponsored && !payer) {
      conflictingEvidence.push('Type 0x53 sponsored receipt is missing a valid payer address.');
    }

    // Sender balance delta resolution
    let senderDeltaWei = null;
    let senderDeltaSource = 'unavailable';
    if (
      prePostSnapshots?.before?.senderBalanceWei !== undefined &&
      prePostSnapshots?.after?.senderBalanceWei !== undefined
    ) {
      const beforeW = toBigIntOrNull(prePostSnapshots.before.senderBalanceWei);
      const afterW = toBigIntOrNull(prePostSnapshots.after.senderBalanceWei);
      if (beforeW !== null && afterW !== null) {
        senderDeltaWei = afterW - beforeW;
        senderDeltaSource = 'pre_post_snapshot';
      }
    } else if (adjacentSenderBalances?.pruned) {
      senderDeltaSource = 'pruned_historical_state';
      limitations.push('Historical sender balance state was pruned or unavailable on the RPC node.');
    } else if (
      adjacentSenderBalances &&
      adjacentSenderBalances.beforeWei !== undefined &&
      adjacentSenderBalances.afterWei !== undefined
    ) {
      const beforeW = toBigIntOrNull(adjacentSenderBalances.beforeWei);
      const afterW = toBigIntOrNull(adjacentSenderBalances.afterWei);
      if (beforeW !== null && afterW !== null) {
        senderDeltaWei = afterW - beforeW;
        senderDeltaSource = 'adjacent_block_state';
      }
    }

    // Evaluate whether other transactions in the same block/window could affect sender balance delta
    let senderDeltaScope = 'unavailable';
    let sameBlockOtherTxCount = null;
    let balanceDeltaCaveat = null;
    let balanceDeltaIsolated = false;

    if (senderDeltaWei !== null) {
      if (senderDeltaSource === 'pre_post_snapshot') {
        senderDeltaScope = 'snapshot_window_net_delta';
        balanceDeltaCaveat =
          'Pre/post snapshot sender balance delta spans a block window and could include other transactions affecting the sender balance.';
        limitations.push(balanceDeltaCaveat);
        evidenceSources.push('snapshot_window_balance_delta_ambiguous');
      } else if (senderDeltaSource === 'adjacent_block_state') {
        if (blockContext && typeof blockContext.txCount === 'number') {
          sameBlockOtherTxCount = Math.max(0, blockContext.txCount - 1);
          if (sameBlockOtherTxCount === 0 && !blockContext.minerMatchesSender) {
            senderDeltaScope = 'sole_tx_in_block';
            balanceDeltaIsolated = true;
            balanceDeltaCaveat = null;
            evidenceSources.push('sole_tx_block_balance_delta');
          } else if (sameBlockOtherTxCount === 0 && blockContext.minerMatchesSender) {
            senderDeltaScope = 'block_coinbase_sender';
            balanceDeltaCaveat =
              'Sender matches block coinbase/miner; adjacent-block balance delta may include block fee rewards.';
            limitations.push(balanceDeltaCaveat);
            evidenceSources.push('coinbase_block_balance_delta_ambiguous');
          } else {
            senderDeltaScope = 'shared_block_net_delta';
            const directNote =
              typeof blockContext.otherSenderTxCount === 'number' && blockContext.otherSenderTxCount > 0
                ? ` (${blockContext.otherSenderTxCount} directly referencing sender)`
                : '';
            balanceDeltaCaveat = `Block #${blockNumber ?? '?'} contains ${sameBlockOtherTxCount} other transaction(s)${directNote}; adjacent-block sender balance delta reflects net block-level change and may be affected by other same-block transactions.`;
            limitations.push(balanceDeltaCaveat);
            evidenceSources.push('shared_block_balance_delta_ambiguous');
          }
        } else {
          senderDeltaScope = 'block_level_net_delta_unverified';
          balanceDeltaCaveat =
            'Adjacent-block sender balance delta reflects net balance change across the entire block; other transactions in the same block were not inspected and could affect the balance.';
          limitations.push(balanceDeltaCaveat);
          evidenceSources.push('unverified_block_balance_delta_ambiguous');
        }
      }
    }

    // Decode all verified Payer policy logs emitted during willPay (defensive against malformed logs)
    const { sponsorLogs, malformedLogs } = safeDecodePayerLogs(receipt.logs, payer);
    if (malformedLogs.length > 0) {
      limitations.push(`${malformedLogs.length} malformed payer log(s) could not be ABI-decoded and were skipped.`);
    }

    const matchingSenderLogs = [];
    for (const log of sponsorLogs) {
      const senderMatches = !log.sender || log.sender.toLowerCase() === sender.toLowerCase();
      if (!senderMatches) continue;
      if (
        log.kind === 'CHALLENGE_QUOTA_RESERVED' &&
        txNonce !== null &&
        log.nonce !== null &&
        log.nonce !== undefined &&
        BigInt(log.nonce) !== txNonce
      ) {
        conflictingEvidence.push(
          `ChallengeSponsor QuotaReserved log nonce (${log.nonce}) does not match transaction nonce (${txNonce}).`
        );
        continue;
      }
      matchingSenderLogs.push(log);
    }

    const quotaLog =
      matchingSenderLogs.find((l) => l.kind === 'CHALLENGE_QUOTA_RESERVED') ||
      matchingSenderLogs.find((l) => l.kind === 'QUOTA_SPONSOR_LOG') ||
      null;

    const reservedWei = quotaLog
      ? quotaLog.kind === 'CHALLENGE_QUOTA_RESERVED'
        ? BigInt(quotaLog.reservedWei)
        : BigInt(quotaLog.upfrontReservedWei)
      : null;
    const remainingWei = quotaLog
      ? quotaLog.kind === 'CHALLENGE_QUOTA_RESERVED'
        ? BigInt(quotaLog.remainingWei)
        : BigInt(quotaLog.remainingAllowanceWei)
      : null;
    const quotaOverheadWei = reservedWei !== null ? reservedWei - actualGasFeeWei : null;

    // -------------------------------------------------------------------------
    // Layered Sponsor Approval & Gas Payer Attribution (Transaction-Specific First)
    // -------------------------------------------------------------------------
    let sponsorApproved = null;
    let sponsorDecisionSource = 'unavailable';

    if (isSponsored) {
      if (statusSuccess && payer) {
        sponsorApproved = true;
        sponsorDecisionSource = 'successful_0x53_receipt';
      } else {
        if (this.allowCustomSponsorTrace) {
          const willPayFrame = trace?.sponsorWillPay;
          if (
            willPayFrame &&
            typeof willPayFrame === 'object' &&
            payer &&
            typeof willPayFrame.to === 'string' &&
            willPayFrame.to.toLowerCase() === payer.toLowerCase() &&
            typeof willPayFrame.input === 'string' &&
            willPayFrame.input.slice(0, 10).toLowerCase() === WILLPAY_SELECTOR
          ) {
            sponsorApproved = !willPayFrame.error && isCanonicalTrueReturn(willPayFrame.output ?? '');
            sponsorDecisionSource = 'custom_sponsor_trace';
            evidenceSources.push('custom_sponsor_trace');
          }
        }

        if (sponsorApproved === null && matchingSenderLogs.length > 0) {
          // Approved willPay writes/logs survive target reverts; declined willPay rolls them back.
          sponsorApproved = true;
          sponsorDecisionSource = 'payer_approval_log';
          evidenceSources.push('payer_approval_log');
        }

        if (sponsorApproved === null && senderDeltaWei !== null && actualGasFeeWei > 0n) {
          if (balanceDeltaIsolated) {
            if (senderDeltaWei === 0n) {
              sponsorApproved = true;
              sponsorDecisionSource = 'sole_tx_block_zero_sender_delta';
            } else if (senderDeltaWei === -actualGasFeeWei) {
              sponsorApproved = false;
              sponsorDecisionSource = 'sole_tx_block_sender_paid_gas';
            }
          } else {
            // Unisolated / shared-block balance delta: NEVER treat zero net delta as proof of sponsorship!
            const directSenderSharedConflict =
              senderDeltaScope === 'shared_block_net_delta' &&
              typeof blockContext?.otherSenderTxCount === 'number' &&
              blockContext.otherSenderTxCount > 0;
            const coinbaseAmbiguous = senderDeltaScope === 'block_coinbase_sender';

            if (
              senderDeltaWei === -actualGasFeeWei &&
              !directSenderSharedConflict &&
              !coinbaseAmbiguous
            ) {
              sponsorApproved = false;
              sponsorDecisionSource = 'inferred_sender_paid_gas_block_delta';
            }
          }
        }

        const quotaBefore = prePostSnapshots?.before?.challengeQuota;
        const quotaAfter = prePostSnapshots?.after?.challengeQuota;
        if (
          payer &&
          this.config &&
          isChallengeSponsor(this.config, payer) &&
          quotaBefore?.remainingWei !== undefined &&
          quotaAfter?.remainingWei !== undefined
        ) {
          const unchanged = BigInt(quotaBefore.remainingWei) === BigInt(quotaAfter.remainingWei);
          if (sponsorApproved === null && unchanged && !outOfGasLikely) {
            sponsorApproved = false;
            sponsorDecisionSource = 'challenge_quota_unchanged_without_approval_log';
            evidenceSources.push('challenge_quota_unchanged');
          } else if (sponsorApproved === true && unchanged && reservedWei !== null && reservedWei > 0n) {
            conflictingEvidence.push(
              'QuotaReserved log reports non-zero reservation, but pre/post ChallengeSponsor remainingBudgetWei was unchanged.'
            );
          }
        }
      }
    }

    const expectedIfPayerPaid = statusSuccess ? -txValueWei : 0n;
    const expectedIfSenderPaid = statusSuccess ? -(txValueWei + actualGasFeeWei) : -actualGasFeeWei;

    let party = 'UNCONFIRMED';
    let confidence = ATTRIBUTION_CONFIDENCE.UNRESOLVED;
    let label = 'Unconfirmed (insufficient unambiguous evidence)';
    const verifiedByBalanceDelta = Boolean(senderDeltaWei !== null && balanceDeltaIsolated);

    if (!isSponsored) {
      // Standard non-0x53 transaction: sender always pays gas by protocol rule.
      party = 'SENDER';
      confidence = ATTRIBUTION_CONFIDENCE.CONFIRMED;
      label = `Sender (${sender})`;
      if (senderDeltaWei !== null && balanceDeltaIsolated && !statusSuccess && senderDeltaWei !== expectedIfSenderPaid) {
        conflictingEvidence.push(
          `Isolated block sender balance delta (${formatPros(senderDeltaWei)}) does not match expected reverted gas charge (${formatPros(expectedIfSenderPaid)}).`
        );
        confidence = ATTRIBUTION_CONFIDENCE.UNRESOLVED;
      }
    } else if (statusSuccess && payer) {
      // Successful 0x53 receipt: protocol guarantees payer settled gas via SponsorRegistry.
      party = 'PAYER';
      confidence = ATTRIBUTION_CONFIDENCE.CONFIRMED;
      label = `Payer (${payer}) via SponsorRegistry`;
      if (senderDeltaWei !== null && balanceDeltaIsolated && senderDeltaWei !== expectedIfPayerPaid) {
        if (senderDeltaWei === expectedIfSenderPaid && actualGasFeeWei > 0n) {
          conflictingEvidence.push(
            `Isolated block sender balance delta (${formatPros(senderDeltaWei)}) reflects full gas charge despite successful 0x53 receipt.`
          );
          confidence = ATTRIBUTION_CONFIDENCE.UNRESOLVED;
        } else {
          limitations.push(
            `Isolated block sender balance delta (${formatPros(senderDeltaWei)}) differs from -tx.value (${formatPros(expectedIfPayerPaid)}), likely due to an internal native transfer during target execution.`
          );
        }
      }
    } else if (sponsorApproved === true && payer) {
      // Reverted 0x53 where willPay approval was established (log, opt-in trace, or isolated sole-tx balance delta).
      const hasTxSpecificProof =
        sponsorDecisionSource === 'payer_approval_log' ||
        sponsorDecisionSource === 'custom_sponsor_trace' ||
        balanceDeltaIsolated;

      party = 'PAYER';
      confidence = hasTxSpecificProof ? ATTRIBUTION_CONFIDENCE.CONFIRMED : ATTRIBUTION_CONFIDENCE.INFERRED;
      label = `Payer (${payer}) via SponsorRegistry`;

      if (senderDeltaWei !== null && actualGasFeeWei > 0n && senderDeltaWei === expectedIfSenderPaid) {
        if (balanceDeltaIsolated) {
          conflictingEvidence.push(
            `Conflicting evidence: ${sponsorDecisionSource} indicates Payer paid gas, but sole-tx block balance delta (${formatPros(senderDeltaWei)}) matches sender gas payment.`
          );
          party = 'UNCONFIRMED';
          confidence = ATTRIBUTION_CONFIDENCE.UNRESOLVED;
          label = 'Conflicting attribution evidence (payer approval signal vs. isolated sender gas debit)';
        } else {
          conflictingEvidence.push(
            `Block-level sender balance delta (${formatPros(senderDeltaWei)}) equals -actualGasFeeWei while ${sponsorDecisionSource} indicates Payer paid (possible concurrent same-block tx).`
          );
        }
      }
    } else if (sponsorApproved === false) {
      party = 'SENDER';
      const isConfirmedDecline =
        balanceDeltaIsolated || sponsorDecisionSource === 'custom_sponsor_trace';
      confidence = isConfirmedDecline ? ATTRIBUTION_CONFIDENCE.CONFIRMED : ATTRIBUTION_CONFIDENCE.INFERRED;
      label = `Sender (${sender})`;

      if (senderDeltaWei !== null && senderDeltaWei === 0n && actualGasFeeWei > 0n) {
        conflictingEvidence.push(
          `Conflicting evidence: ${sponsorDecisionSource} indicates sponsor decline, but observed sender balance delta is 0 PROS.`
        );
        party = 'UNCONFIRMED';
        confidence = ATTRIBUTION_CONFIDENCE.UNRESOLVED;
        label = 'Conflicting attribution evidence (decline signal vs. zero sender balance delta)';
      }
    } else if (senderDeltaWei !== null && actualGasFeeWei > 0n) {
      // Reverted 0x53 without approval logs and without isolated confirmation
      if (senderDeltaWei === 0n) {
        party = 'UNCONFIRMED';
        confidence = ATTRIBUTION_CONFIDENCE.UNRESOLVED;
        label = 'Unconfirmed (zero net block-level sender delta without payer approval log or block isolation)';
        limitations.push(
          'Zero net sender balance delta in a shared or unverified block is not conclusive proof of sponsorship because another same-block transfer could offset gas.'
        );
      } else if (senderDeltaWei === expectedIfSenderPaid) {
        party = 'UNCONFIRMED';
        confidence = ATTRIBUTION_CONFIDENCE.UNRESOLVED;
        label = `Unconfirmed (block-level sender delta matches gas fee, but same-block activity involving sender/miner prevents confirmation)`;
      } else {
        party = 'MIXED';
        confidence = ATTRIBUTION_CONFIDENCE.UNRESOLVED;
        label = `Mixed or concurrent sender balance delta (${formatPros(senderDeltaWei)})`;
        limitations.push(
          'Sender balance delta does not match either pure Payer or pure Sender gas settlement; concurrent same-block transfers or transactions likely affected the balance.'
        );
      }
    }

    // Downgrade confidence if header/context fields conflicted
    if (conflictingEvidence.length > 0 && confidence === ATTRIBUTION_CONFIDENCE.CONFIRMED) {
      confidence = ATTRIBUTION_CONFIDENCE.UNRESOLVED;
    }

    const deltaQualifier =
      senderDeltaScope === 'shared_block_net_delta' && (party === 'PAYER' || party === 'SENDER')
        ? ` (block-level delta; ${sameBlockOtherTxCount} other tx(s) in same block)`
        : senderDeltaScope === 'block_coinbase_sender' && (party === 'PAYER' || party === 'SENDER')
          ? ' (block-level delta; sender is block miner)'
          : '';
    if (deltaQualifier && !label.includes('block-level delta')) {
      label = `${label}${deltaQualifier}`;
    }

    const quotaBurnedOnRevert = Boolean(
      isSponsored &&
        !statusSuccess &&
        sponsorApproved === true &&
        (reservedWei !== null || matchingSenderLogs.length > 0)
    );

    // Supplementary replay diagnostics (explicitly separated from original execution evidence)
    const targetRevertFromTrace = this._extractTraceRevertReason(trace);
    const targetRevertFromReplay = targetReplayError ? decodeRevertData(targetReplayError, this.extraInterfaces) : null;
    if (targetRevertFromTrace) evidenceSources.push('standard_call_tracer_revert');
    if (targetRevertFromReplay) evidenceSources.push('historical_target_revert_replay');
    if (challengeReplayDecision) evidenceSources.push('historical_check_payment_replay');

    if (
      challengeReplayDecision &&
      sponsorApproved === false &&
      challengeReplayDecision.decision === 'Approved'
    ) {
      conflictingEvidence.push(
        `Historical checkPayment replay at block #${challengeReplayDecision.blockNumber} returned Approved, contradicting observed on-chain decline (state may have changed earlier in block #${blockNumber ?? '?'}).`
      );
    }

    const replayDiagnostics = {
      performed: Boolean(targetRevertFromReplay || challengeReplayDecision),
      targetRevertReplay: targetRevertFromReplay,
      challengePolicyReplay: challengeReplayDecision,
      disclaimer:
        'Historical eth_call / checkPayment replays are supplementary diagnostics against prior block state and are not original execution trace proof.',
    };

    // Decode failure / revert diagnostics
    let failure = null;
    let remediation = null;

    if (!statusSuccess) {
      const decodedRevert = targetRevertFromTrace || targetRevertFromReplay || null;
      const revertSource = targetRevertFromTrace
        ? 'debug_trace'
        : targetRevertFromReplay
          ? 'historical_replay'
          : null;
      const policyDeclineReason =
        challengeReplayDecision && challengeReplayDecision.decision !== 'Approved'
          ? challengeReplayDecision.decision
          : null;

      let category;
      let explanation;

      if (!isSponsored) {
        category = 'SELF_PAID_REVERTED';
        explanation = decodedRevert
          ? `Standard self-paid transaction reverted (${decodedRevert.message}; source: ${revertSource}). Sender paid ${formatPros(actualGasFeeWei)}.`
          : `Standard self-paid transaction reverted. Sender paid ${formatPros(actualGasFeeWei)}.`;
        remediation = 'Inspect the target contract revert condition before retrying.';
      } else if (sponsorApproved === true) {
        category = 'APPROVED_TARGET_REVERTED';
        const revertText = decodedRevert
          ? ` (${decodedRevert.message}; source: ${revertSource})`
          : outOfGasLikely
            ? ' (probable target out-of-gas: gasUsed == gasLimit)'
            : '';
        const quotaText =
          reservedWei !== null
            ? ` Quota reservation of ${formatPros(reservedWei)} still applied and was NOT refunded.`
            : '';
        explanation =
          `Sponsor approved willPay (${WILLPAY_SELECTOR}), then target execution reverted${revertText}. ` +
          `Payer paid ${formatPros(actualGasFeeWei)} in settled gas.${quotaText}`;
        remediation =
          'Run BeaconPreflightGuard before signing to catch target reverts and avoid burning sponsor quota and payer gas.';
      } else if (sponsorApproved === false && outOfGasLikely) {
        category = 'WILLPAY_OUT_OF_GAS';
        explanation =
          `All gasLimit (${gasUsed}) was consumed and sender balance evidence points to a sponsor decline without approval logs — probable willPay out-of-gas (not definitive without execution trace). ` +
          `Sender paid ${formatPros(actualGasFeeWei)}.`;
        remediation =
          'Inspect execution trace if available and ensure gasLimit covers both willPay and target execution.';
      } else if (sponsorApproved === false) {
        category = 'SPONSOR_DECLINED_POLICY';
        const policyText = policyDeclineReason
          ? ` Historical checkPayment replay at #${challengeReplayDecision.blockNumber} suggests: ChallengeSponsor.${policyDeclineReason} (${CHALLENGE_DECISION_DETAILS[policyDeclineReason] || 'declined'}).`
          : '';
        explanation =
          `Sponsor declined in willPay (${WILLPAY_SELECTOR}); willPay state rolled back and target did not run.${policyText} ` +
          `Sender paid ${formatPros(actualGasFeeWei)} up to the decline and consumed nonce.`;
        remediation =
          'Run BeaconPreflightGuard before broadcasting to surface sponsor policy declines before consuming sender nonce and gas.';
      } else if (outOfGasLikely) {
        // Honest attribution: gasUsed == gasLimit alone CANNOT distinguish willPay OOG from target OOG!
        category = 'OUT_OF_GAS_UNRESOLVED';
        explanation =
          `Sponsored transaction consumed 100% of gasLimit (${gasUsed}) and reverted, but without a trace, payer approval log, or isolated single-tx balance delta, Beacon cannot definitively distinguish willPay out-of-gas (sender pays) from approved target out-of-gas (payer pays).`;
        remediation =
          'Query an archive/trace-enabled RPC or check per-sender sponsor budget before/after this block to confirm whether willPay approved.';
      } else {
        category = 'SPONSORED_FAILURE_UNRESOLVED';
        const replayHint = policyDeclineReason
          ? ` (Supplementary replay at #${challengeReplayDecision.blockNumber} returned ChallengeSponsor.${policyDeclineReason}, which is probable rather than definitive.)`
          : '';
        explanation =
          `Sponsored transaction reverted, but available evidence (no payer approval log, no execution trace, and ambiguous or unavailable sender balance delta) is insufficient to confirm whether willPay approved or declined.${replayHint}`;
        remediation =
          'Check per-sender sponsor quota at block N-1 vs N using SponsorPoolMonitor (beacon:diff) or query a trace-capable RPC node.';
      }

      failure = {
        category,
        sponsorApproved,
        sponsorDecisionSource,
        policyDeclineReason,
        policyDeclineSource: policyDeclineReason ? 'historical_replay' : null,
        challengeReplayDecision,
        revert: decodedRevert,
        revertSource,
        explanation,
      };
    } else if (confidence !== ATTRIBUTION_CONFIDENCE.CONFIRMED) {
      remediation =
        'Re-verify attribution with an archive node or SponsorPoolMonitor block-pinned budget diff due to conflicting or incomplete signals.';
    }

    const explorerBase = this.config?.network?.explorerUrl || 'https://atlantic.pharosscan.xyz';

    return {
      found: true,
      txHash,
      summary: {
        txHash,
        explorerUrl: txHash ? `${explorerBase}/tx/${txHash}` : null,
        blockNumber,
        transactionIndex,
        txType,
        isSponsored,
        status: statusSuccess ? 'SUCCESS' : 'REVERTED',
        statusRaw,
        sender,
        to,
        payer,
      },
      whoPaid: {
        party,
        confidence,
        label,
        verifiedByBalanceDelta,
        evidenceSources,
        conflictingEvidence,
        senderBalanceDeltaWei: senderDeltaWei,
        senderBalanceDeltaPros: senderDeltaWei !== null ? ethers.formatEther(senderDeltaWei) : null,
        senderDeltaSource,
        senderDeltaScope,
        sameBlockOtherTxCount,
        balanceDeltaCaveat,
        txValueWei,
        txValuePros: ethers.formatEther(txValueWei),
      },
      gasAndFees: {
        gasLimit,
        gasUsed,
        gasUsedPercent,
        effectiveGasPriceWei,
        effectiveGasPriceGwei: ethers.formatUnits(effectiveGasPriceWei, 'gwei'),
        maxFeePerGasWei,
        maxFeePerGasGwei: ethers.formatUnits(maxFeePerGasWei, 'gwei'),
        actualGasFeeWei,
        actualGasFeePros: ethers.formatEther(actualGasFeeWei),
        upfrontBudgetWei,
        upfrontBudgetPros: upfrontBudgetWei !== null ? ethers.formatEther(upfrontBudgetWei) : null,
        outOfGasLikely,
      },
      quota: {
        sponsorApproved: isSponsored ? sponsorApproved : null,
        sponsorDecisionSource: isSponsored ? sponsorDecisionSource : null,
        reservedWei,
        reservedPros: reservedWei !== null ? ethers.formatEther(reservedWei) : null,
        remainingWei,
        remainingPros: remainingWei !== null ? ethers.formatEther(remainingWei) : null,
        quotaOverheadWei,
        quotaOverheadPros: quotaOverheadWei !== null ? ethers.formatEther(quotaOverheadWei) : null,
        quotaBurnedOnRevert,
        decodedLogs: sponsorLogs,
        malformedLogs,
      },
      failure,
      replayDiagnostics,
      limitations,
      remediation,
      attributionRuleNote:
        'Attributed from transaction-specific evidence (0x53 receipt status, verified Payer logs) and isolated sender balance deltas adjusted for tx value — never from shared Vault deltas alone or ambiguous zero net block deltas.',
    };
  }

  _buildMalformedReceiptReport(txHash, malformedFields) {
    return {
      found: false,
      txHash,
      status: 'MALFORMED_RECEIPT',
      malformedFields,
      summary: null,
      whoPaid: {
        party: 'UNCONFIRMED',
        confidence: ATTRIBUTION_CONFIDENCE.UNRESOLVED,
        label: 'Malformed or incomplete receipt cannot be attributed',
        verifiedByBalanceDelta: false,
        evidenceSources: [],
        conflictingEvidence: [`Malformed receipt fields: ${malformedFields.join(', ')}`],
      },
      gasAndFees: null,
      quota: null,
      failure: {
        category: 'MALFORMED_RECEIPT',
        sponsorApproved: null,
        sponsorDecisionSource: 'unavailable',
        policyDeclineReason: null,
        revert: null,
        explanation: `Receipt is incomplete or malformed (${malformedFields.join(', ')}).`,
      },
      replayDiagnostics: null,
      limitations: [`Receipt validation failed on fields: ${malformedFields.join(', ')}.`],
      remediation: 'Re-fetch the receipt from a healthy RPC node before attributing gas fees.',
    };
  }

  _extractTraceRevertReason(trace) {
    if (!trace || typeof trace !== 'object') return null;
    if (trace.output && typeof trace.output === 'string' && trace.output.length >= 10) {
      return decodeRevertData(trace.output, this.extraInterfaces);
    }
    if (trace.revertReason) {
      return {
        kind: 'TRACE_REVERT_REASON',
        name: 'Revert',
        selector: null,
        message: String(trace.revertReason),
        rawData: trace.output ?? null,
      };
    }
    if (trace.error) {
      return decodeRevertData(trace.error, this.extraInterfaces);
    }
    return null;
  }
}
