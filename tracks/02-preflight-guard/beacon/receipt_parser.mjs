import { ethers } from 'ethers';
import {
  CHALLENGE_DECISIONS,
  challengeIface,
  decodeSponsorLogs,
  isChallengeSponsor,
} from '../../../lib/forensics.mjs';
import {
  CHALLENGE_DECISION_DETAILS,
  WILLPAY_SELECTOR,
  buildPaymentContext,
  decodeRevertData,
  formatGwei,
  formatPros,
  isCanonicalTrueReturn,
} from './constants.mjs';

function toBigIntOrNull(value) {
  if (value === null || value === undefined || value === '') return null;
  return BigInt(value);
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
    try {
      const decoded = decodeSponsorLogs([log]);
      sponsorLogs.push(...decoded);
    } catch (err) {
      malformedLogs.push({
        logIndex: log.logIndex ?? i,
        address: log.address,
        topic0: typeof log.topics[0] === 'string' ? log.topics[0] : null,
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
 *   - Who paid gas (3-layer attribution: 0x53 receipt type, sender balance delta, Payer logs)
 *   - Quota reserved vs. actual settled fee (`gasUsed * effectiveGasPrice`) and over-reservation overhead
 *   - Exact failure / revert classification (sponsor policy decline vs. willPay OOG vs. approved target revert)
 *     including decoded revert reasons (`ZeroInput()`, `Error(string)`, `Panic`, custom ABI errors).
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
   * Fetches transaction, receipt, adjacent sender balances, and optional trace/replay diagnostics
   * from RPC, then delegates to the pure offline `parseReceipt()` parser.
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
        whoPaid: null,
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
      };
    }

    const blockNum = BigInt(receipt.blockNumber);
    const sender = ethers.getAddress(receipt.from);
    const payer = receipt.payer || tx?.payer || null;
    const txType = String(receipt.type || tx?.type || '0x0').toLowerCase();
    const isSponsored = txType === '0x53';
    const statusSuccess = BigInt(receipt.status) === 1n;

    let adjacentSenderBalances = null;
    let blockContext = options.blockContext ?? null;
    if (!options.prePostSnapshots && blockNum > 0n) {
      const [balRes, blockRes] = await Promise.allSettled([
        Promise.all([
          this.rpc.call('eth_getBalance', [sender, ethers.toQuantity(blockNum - 1n)]),
          this.rpc.call('eth_getBalance', [sender, ethers.toQuantity(blockNum)]),
        ]),
        blockContext ? Promise.resolve(null) : this.rpc.call('eth_getBlockByNumber', [ethers.toQuantity(blockNum), true]),
      ]);

      if (balRes.status === 'fulfilled') {
        const [beforeHex, afterHex] = balRes.value;
        adjacentSenderBalances = {
          beforeWei: BigInt(beforeHex),
          afterWei: BigInt(afterHex),
          beforeBlock: blockNum - 1n,
          afterBlock: blockNum,
        };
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

    if (!statusSuccess) {
      if (this.enableTrace) {
        try {
          trace = await this.rpc.call('debug_traceTransaction', [txHash, { tracer: 'callTracer' }]);
        } catch {
          // Public RPCs often disable debug_traceTransaction.
        }
      }

      // Preliminary pass to decide whether to replay target revert or ChallengeSponsor policy decision.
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
        const callObj = {
          from: sender,
          to: ethers.getAddress(receipt.to),
          data: replayData,
          value: replayValue,
        };
        const replayBlocks = blockNum > 0n
          ? [ethers.toQuantity(blockNum), ethers.toQuantity(blockNum - 1n)]
          : [ethers.toQuantity(blockNum)];

        for (const tag of replayBlocks) {
          try {
            await this.rpc.call('eth_call', [callObj, tag]);
          } catch (replayErr) {
            targetReplayError = replayErr;
            break;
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
            gasLimit: toBigIntOrNull(tx.gas) ?? BigInt(receipt.gasUsed),
            maxFeePerGas: toBigIntOrNull(tx.maxFeePerGas) ?? toBigIntOrNull(receipt.effectiveGasPrice) ?? 0n,
            effectivePriorityFeePerGas: toBigIntOrNull(tx.maxPriorityFeePerGas) ?? 0n,
            to: receipt.to ?? tx.to ?? ethers.ZeroAddress,
            value: toBigIntOrNull(tx.value) ?? 0n,
            data: tx.input ?? tx.data ?? '0x',
            payerData: tx.payerData ?? '0x',
          });
          const checkRaw = await this.rpc.call('eth_call', [
            {
              from: sender,
              to: ethers.getAddress(payer),
              data: challengeIface.encodeFunctionData('checkPayment', [ctx.tuple]),
            },
            ethers.toQuantity(blockNum - 1n),
          ]);
          const [decisionIdx, reserveWei, remainingWei] = challengeIface.decodeFunctionResult('checkPayment', checkRaw);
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
  }) {
    if (!receipt) {
      throw new Error('DiagnosticReceiptParser.parseReceipt requires a receipt object.');
    }

    const txHash = receipt.transactionHash || tx?.hash || null;
    const blockNumber = toBigIntOrNull(receipt.blockNumber);
    const transactionIndex = receipt.transactionIndex !== undefined ? Number(BigInt(receipt.transactionIndex)) : null;
    const txType = String(receipt.type || tx?.type || '0x0').toLowerCase();
    const isSponsored = txType === '0x53';
    const statusRaw = Number(BigInt(receipt.status));
    const statusSuccess = statusRaw === 1;

    const sender = ethers.getAddress(receipt.from);
    const to = receipt.to ? ethers.getAddress(receipt.to) : tx?.to ? ethers.getAddress(tx.to) : null;
    const rawPayer = receipt.payer || tx?.payer || null;
    const payer = rawPayer ? ethers.getAddress(rawPayer) : null;

    const gasUsed = BigInt(receipt.gasUsed);
    const gasLimit = toBigIntOrNull(tx?.gas ?? tx?.gasLimit);
    const effectiveGasPriceWei = toBigIntOrNull(receipt.effectiveGasPrice ?? tx?.gasPrice) ?? 0n;
    const maxFeePerGasWei = toBigIntOrNull(tx?.maxFeePerGas) ?? effectiveGasPriceWei;
    const txValueWei = toBigIntOrNull(tx?.value) ?? 0n;

    const actualGasFeeWei = gasUsed * effectiveGasPriceWei;
    const upfrontBudgetWei = gasLimit !== null ? gasLimit * maxFeePerGasWei : null;
    const outOfGasLikely = gasLimit !== null && gasUsed === gasLimit;
    const gasUsedPercent =
      gasLimit !== null && gasLimit > 0n
        ? Number((gasUsed * 10_000n) / gasLimit) / 100
        : null;

    // Sender balance delta resolution
    let senderDeltaWei = null;
    let senderDeltaSource = 'unavailable';
    if (prePostSnapshots?.before && prePostSnapshots?.after) {
      senderDeltaWei =
        BigInt(prePostSnapshots.after.senderBalanceWei) - BigInt(prePostSnapshots.before.senderBalanceWei);
      senderDeltaSource = 'pre_post_snapshot';
    } else if (adjacentSenderBalances?.pruned) {
      senderDeltaSource = 'pruned_historical_state';
    } else if (
      adjacentSenderBalances &&
      adjacentSenderBalances.beforeWei !== undefined &&
      adjacentSenderBalances.afterWei !== undefined
    ) {
      senderDeltaWei = BigInt(adjacentSenderBalances.afterWei) - BigInt(adjacentSenderBalances.beforeWei);
      senderDeltaSource = 'adjacent_block_state';
    }

    // Decode all Payer policy logs emitted during willPay (defensive against malformed logs)
    const { sponsorLogs, malformedLogs } = safeDecodePayerLogs(receipt.logs, payer);
    const matchingSenderLogs = sponsorLogs.filter(
      (log) => !log.sender || log.sender.toLowerCase() === sender.toLowerCase()
    );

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

    // Determine sponsor approval with strict layered attribution
    let sponsorApproved = null;
    let sponsorDecisionSource = 'unavailable';

    if (isSponsored) {
      if (statusSuccess) {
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
          }
        }

        if (sponsorApproved === null && matchingSenderLogs.length > 0) {
          // Approved willPay writes/logs survive target reverts; declined willPay rolls them back.
          sponsorApproved = true;
          sponsorDecisionSource = 'payer_approval_log';
        }

        if (sponsorApproved === null && senderDeltaWei !== null && actualGasFeeWei > 0n) {
          if (senderDeltaWei === 0n) {
            sponsorApproved = true;
            sponsorDecisionSource = 'sender_balance_zero_delta';
          } else if (senderDeltaWei === -actualGasFeeWei) {
            sponsorApproved = false;
            sponsorDecisionSource = 'sender_paid_gas_on_decline';
          }
        }

        const quotaBefore = prePostSnapshots?.before?.challengeQuota;
        const quotaAfter = prePostSnapshots?.after?.challengeQuota;
        if (
          sponsorApproved === null &&
          payer &&
          this.config &&
          isChallengeSponsor(this.config, payer) &&
          quotaBefore?.remainingWei !== undefined &&
          quotaAfter?.remainingWei !== undefined
        ) {
          if (BigInt(quotaBefore.remainingWei) === BigInt(quotaAfter.remainingWei) && !outOfGasLikely) {
            sponsorApproved = false;
            sponsorDecisionSource = 'challenge_quota_unchanged_without_approval_log';
          }
        }
      }
    }

    // Evaluate whether other transactions in the same block/window could affect sender balance delta
    let senderDeltaScope = 'unavailable';
    let sameBlockOtherTxCount = null;
    let balanceDeltaCaveat = null;

    if (senderDeltaWei !== null) {
      if (senderDeltaSource === 'pre_post_snapshot') {
        senderDeltaScope = 'snapshot_window_net_delta';
        balanceDeltaCaveat =
          'Pre/post snapshot sender balance delta spans a block window and could include other transactions affecting the sender balance.';
      } else if (senderDeltaSource === 'adjacent_block_state') {
        if (blockContext && typeof blockContext.txCount === 'number') {
          sameBlockOtherTxCount = Math.max(0, blockContext.txCount - 1);
          if (sameBlockOtherTxCount === 0 && !blockContext.minerMatchesSender) {
            senderDeltaScope = 'sole_tx_in_block';
            balanceDeltaCaveat = null;
          } else if (sameBlockOtherTxCount === 0 && blockContext.minerMatchesSender) {
            senderDeltaScope = 'block_coinbase_sender';
            balanceDeltaCaveat =
              'Sender matches block coinbase/miner; adjacent-block balance delta may include block fee rewards.';
          } else {
            senderDeltaScope = 'shared_block_net_delta';
            const directNote =
              typeof blockContext.otherSenderTxCount === 'number' && blockContext.otherSenderTxCount > 0
                ? ` (${blockContext.otherSenderTxCount} directly referencing sender)`
                : '';
            balanceDeltaCaveat = `Block #${blockNumber ?? '?'} contains ${sameBlockOtherTxCount} other transaction(s)${directNote}; adjacent-block sender balance delta reflects net block-level change and may be affected by other same-block transactions.`;
          }
        } else {
          senderDeltaScope = 'block_level_net_delta_unverified';
          balanceDeltaCaveat =
            'Adjacent-block sender balance delta reflects net balance change across the entire block; other transactions in the same block were not inspected and could affect the balance.';
        }
      }
    }

    // Fee attribution (explicitly accounting for msg.value on successful txs)
    let party = 'UNCONFIRMED';
    let label = 'Unconfirmed (sender balance delta unavailable)';
    let verifiedByBalanceDelta = false;

    if (senderDeltaWei !== null) {
      verifiedByBalanceDelta = true;
      const expectedIfPayerPaid = statusSuccess ? -txValueWei : 0n;
      const expectedIfSenderPaid = statusSuccess ? -(txValueWei + actualGasFeeWei) : -actualGasFeeWei;
      const deltaQualifier =
        senderDeltaScope === 'shared_block_net_delta'
          ? ` (block-level delta; ${sameBlockOtherTxCount} other tx(s) in same block)`
          : senderDeltaScope === 'block_coinbase_sender'
            ? ' (block-level delta; sender is block miner)'
            : '';

      if (senderDeltaWei === expectedIfPayerPaid && (isSponsored || actualGasFeeWei === 0n)) {
        party = 'PAYER';
        label = payer
          ? `Payer (${payer}) via SponsorRegistry${deltaQualifier}`
          : `No gas charge observed on sender${deltaQualifier}`;
      } else if (senderDeltaWei === expectedIfSenderPaid) {
        party = 'SENDER';
        label = `Sender (${sender})${deltaQualifier}`;
      } else {
        party = 'MIXED';
        label = `Mixed or concurrent sender balance delta (${formatPros(senderDeltaWei)})${deltaQualifier}`;
      }
    } else if (!isSponsored) {
      party = 'SENDER';
      label = `Sender (${sender}) (standard non-0x53 transaction)`;
    } else if (statusSuccess && payer) {
      party = 'PAYER';
      label = `Payer (${payer}) via SponsorRegistry (inferred from successful 0x53 receipt; balance delta unavailable)`;
    } else if (sponsorApproved === true && payer) {
      party = 'PAYER';
      label = `Payer (${payer}) via SponsorRegistry (inferred from persisted willPay approval; balance delta unavailable)`;
    } else if (sponsorApproved === false) {
      party = 'SENDER';
      label = `Sender (${sender}) (inferred from sponsor decline; balance delta unavailable)`;
    }

    const quotaBurnedOnRevert = Boolean(
      isSponsored && !statusSuccess && sponsorApproved === true && (reservedWei !== null || matchingSenderLogs.length > 0)
    );

    // Decode failure / revert diagnostics
    let failure = null;
    if (!statusSuccess) {
      const decodedRevert = this._extractRevertReason({ trace, targetReplayError });
      const policyDeclineReason =
        challengeReplayDecision && challengeReplayDecision.decision !== 'Approved'
          ? challengeReplayDecision.decision
          : null;

      let category;
      let explanation;

      if (!isSponsored) {
        category = 'SELF_PAID_REVERTED';
        explanation = decodedRevert
          ? `Standard self-paid transaction reverted: ${decodedRevert.message}. Sender paid ${formatPros(actualGasFeeWei)}.`
          : `Standard self-paid transaction reverted. Sender paid ${formatPros(actualGasFeeWei)}.`;
      } else if (sponsorApproved === true) {
        category = 'APPROVED_TARGET_REVERTED';
        const revertText = decodedRevert ? ` (${decodedRevert.message})` : '';
        const quotaText =
          reservedWei !== null
            ? ` Quota reservation of ${formatPros(reservedWei)} still applied and was NOT refunded.`
            : '';
        explanation =
          `Sponsor approved willPay (${WILLPAY_SELECTOR}), then target execution reverted${revertText}. ` +
          `Payer paid ${formatPros(actualGasFeeWei)} in settled gas.${quotaText}`;
      } else if (sponsorApproved === false && outOfGasLikely) {
        category = 'WILLPAY_OUT_OF_GAS';
        explanation =
          `willPay likely ran out of gas (gasUsed == gasLimit == ${gasUsed}), which Pharos treats as a decline. ` +
          `Sender paid ${formatPros(actualGasFeeWei)}.`;
      } else if (sponsorApproved === false) {
        category = 'SPONSOR_DECLINED_POLICY';
        const policyText = policyDeclineReason
          ? ` ChallengeSponsor policy reason: ${policyDeclineReason} (${CHALLENGE_DECISION_DETAILS[policyDeclineReason] || 'declined'}).`
          : '';
        explanation =
          `Sponsor declined in willPay (${WILLPAY_SELECTOR}); willPay state rolled back and target did not run.${policyText} ` +
          `Sender paid ${formatPros(actualGasFeeWei)} up to the decline and consumed nonce.`;
      } else if (outOfGasLikely) {
        category = 'WILLPAY_OUT_OF_GAS';
        explanation =
          `Sponsored transaction consumed 100% of gasLimit (${gasUsed}) and reverted; inspect trace or increase gasLimit.`;
      } else {
        category = 'SPONSORED_FAILURE_UNRESOLVED';
        explanation =
          'Sponsored transaction reverted, but neither trace, payer approval logs, nor sender balance delta were available to confirm whether willPay approved or declined.';
      }

      failure = {
        category,
        sponsorApproved,
        sponsorDecisionSource,
        policyDeclineReason,
        challengeReplayDecision,
        revert: decodedRevert,
        explanation,
      };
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
        label,
        verifiedByBalanceDelta,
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
      attributionRuleNote:
        'Attributed from receipt type (0x53), gasUsed * effectiveGasPrice, sender balance delta (adjusted for tx value), and per-tx Payer logs — never from shared Vault deltas alone.',
    };
  }

  _extractRevertReason({ trace, targetReplayError }) {
    if (trace) {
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
    }

    if (targetReplayError) {
      return decodeRevertData(targetReplayError, this.extraInterfaces);
    }

    return null;
  }
}
