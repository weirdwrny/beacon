import { ethers } from 'ethers';

// Verified on-chain event topic[0] hashes from Pharos Sponsor contracts
export const TOPIC_QUOTA_SPONSORED =
  '0x7aeb3a6fc5527c1e9210b99d13a68b8456610b8d2d24aa64cf8ae060a911f372';
export const TOPIC_TARGETED_SPONSORED =
  '0xb0cea34ae7776e233b4853d167b84e1b3c2cf280c406f3686b704fe85a9cf47b';
// ChallengeSponsor: QuotaReserved(address indexed sender, uint64 indexed nonce, uint256 reservedWei, uint256 remainingWei)
export const TOPIC_CHALLENGE_QUOTA_RESERVED = ethers.id('QuotaReserved(address,uint64,uint256,uint256)');

// Index order matches ChallengeSponsor.Decision.
export const CHALLENGE_DECISIONS = [
  'Approved',
  'Paused',
  'WrongChain',
  'SenderMismatch',
  'NotSingleCall',
  'WrongTarget',
  'NonZeroValue',
  'WrongSelector',
  'GasLimitTooHigh',
  'InsufficientBudget',
];

export const PAYMENT_CONTEXT_TUPLE =
  'tuple(uint256 chainId, address sender, uint64 nonce, uint64 gasLimit, uint256 maxFeePerGas, uint256 effectivePriorityFeePerGas, tuple(address to, uint256 value, bytes data)[] calls, bytes payerData)';

export const challengeIface = new ethers.Interface([
  'function remainingBudgetWei(address account) view returns (uint256)',
  'function granted(address account) view returns (bool)',
  'function paused() view returns (bool)',
  'function allowedTarget() view returns (address)',
  'function allowedSelector() view returns (bytes4)',
  'function maxGasLimitPerTx() view returns (uint64)',
  'function vaultStatus() view returns (uint256 lockedWei, uint256 maxGasPriceWei, uint256 pendingExitWei, uint256 exitReadyBlock)',
  `function checkPayment(${PAYMENT_CONTEXT_TUPLE} ctx) view returns (uint8 decision, uint256 reserveWei, uint256 remainingWei)`,
]);

export function isSameAddress(a, b) {
  return Boolean(a && b && a.toLowerCase() === b.toLowerCase());
}

export function isChallengeSponsor(config, payerAddress) {
  return isSameAddress(config.contracts.challengeSponsor, payerAddress);
}

const abiCoder = ethers.AbiCoder.defaultAbiCoder();
const registryIface = new ethers.Interface([
  'function lockedBalanceOf(address sponsor) view returns (uint256)',
]);
const faucetIface = new ethers.Interface([
  'function allowanceOf(address user) view returns (uint256 remainingWei, uint256 periodId)',
  'function lockedBalance() view returns (uint256)',
]);
const targetedIface = new ethers.Interface([
  'function sponsoredTarget(address target) view returns (address)',
  'function lockedBalance() view returns (uint256)',
]);

/**
 * Decodes Payer policy logs emitted inside `willPay(PaymentContext)`.
 * Matches directly by verified topic[0] hash so decoding never breaks on unverified contracts.
 */
export function decodeSponsorLogs(logs = []) {
  const decoded = [];
  for (const log of logs) {
    const topic0 = (log.topics?.[0] || '').toLowerCase();
    if (topic0 === TOPIC_QUOTA_SPONSORED) {
      const sender = log.topics[1] ? ethers.getAddress('0x' + log.topics[1].slice(-40)) : null;
      const period = log.topics[2] ? BigInt(log.topics[2]) : null;
      const [txCount, upfrontReservedWei, remainingAllowanceWei] = abiCoder.decode(
        ['uint256', 'uint256', 'uint256'],
        log.data
      );
      decoded.push({
        kind: 'QUOTA_SPONSOR_LOG',
        payer: ethers.getAddress(log.address),
        sender,
        period,
        txCount,
        upfrontReservedWei,
        upfrontReservedPros: ethers.formatEther(upfrontReservedWei),
        remainingAllowanceWei,
        remainingAllowancePros: ethers.formatEther(remainingAllowanceWei),
      });
    } else if (topic0 === TOPIC_CHALLENGE_QUOTA_RESERVED) {
      const sender = log.topics[1] ? ethers.getAddress('0x' + log.topics[1].slice(-40)) : null;
      const nonce = log.topics[2] ? BigInt(log.topics[2]) : null;
      const [reservedWei, remainingWei] = abiCoder.decode(['uint256', 'uint256'], log.data);
      decoded.push({
        kind: 'CHALLENGE_QUOTA_RESERVED',
        payer: ethers.getAddress(log.address),
        sender,
        nonce,
        reservedWei,
        reservedPros: ethers.formatEther(reservedWei),
        remainingWei,
        remainingPros: ethers.formatEther(remainingWei),
      });
    } else if (topic0 === TOPIC_TARGETED_SPONSORED) {
      const sender = log.topics[1] ? ethers.getAddress('0x' + log.topics[1].slice(-40)) : null;
      const target = log.topics[2] ? ethers.getAddress('0x' + log.topics[2].slice(-40)) : null;
      const words =
        log.data && log.data.length >= 130
          ? abiCoder.decode(['uint256', 'uint256'], log.data)
          : [];
      decoded.push({
        kind: 'TARGETED_SPONSOR_LOG',
        payer: ethers.getAddress(log.address),
        sender,
        target,
        mode: words[0] ?? null,
        gasLimitLogged: words[1] ?? null,
      });
    }
  }
  return decoded;
}

/**
 * Captures an account & payer state snapshot before/after a test step.
 * Never relies solely on shared Vault/Registry balance deltas for attribution.
 * Pass `options.target` to record whether TargetedSponsor allowlists that destination.
 */
export async function captureStateSnapshot(rpc, config, senderAddress, payerAddress = null, options = {}) {
  const [balanceHex, latestNonceHex, pendingNonceHex] = await Promise.all([
    rpc.call('eth_getBalance', [senderAddress, 'latest']),
    rpc.call('eth_getTransactionCount', [senderAddress, 'latest']),
    rpc.call('eth_getTransactionCount', [senderAddress, 'pending']),
  ]);

  const snap = {
    sender: ethers.getAddress(senderAddress),
    senderBalanceWei: BigInt(balanceHex),
    senderBalancePros: ethers.formatEther(balanceHex),
    latestNonce: BigInt(latestNonceHex),
    pendingNonce: BigInt(pendingNonceHex),
    isLikelyActivated: BigInt(latestNonceHex) > 0n || BigInt(balanceHex) > 0n,
    payer: payerAddress ? ethers.getAddress(payerAddress) : null,
    blockNumber: null,
    faucetAllowance: null,
    targetedTargetAllowed: null,
    challengeQuota: null,
    registryLockedBalanceWei: null,
  };

  try {
    snap.blockNumber = BigInt(await rpc.call('eth_blockNumber', []));
  } catch {
    // optional diagnostic only
  }

  if (payerAddress && config.contracts.sponsorRegistry) {
    try {
      const data = registryIface.encodeFunctionData('lockedBalanceOf', [payerAddress]);
      const raw = await rpc.call('eth_call', [{ to: config.contracts.sponsorRegistry, data }, 'latest']);
      snap.registryLockedBalanceWei = BigInt(raw);
    } catch {
      // optional diagnostic only
    }
  }

  if (
    payerAddress &&
    config.contracts.faucetSponsor &&
    payerAddress.toLowerCase() === config.contracts.faucetSponsor.toLowerCase()
  ) {
    try {
      const data = faucetIface.encodeFunctionData('allowanceOf', [senderAddress]);
      const raw = await rpc.call('eth_call', [{ to: payerAddress, data }, 'latest']);
      const [remainingWei, periodId] = faucetIface.decodeFunctionResult('allowanceOf', raw);
      snap.faucetAllowance = {
        remainingWei,
        remainingPros: ethers.formatEther(remainingWei),
        periodId,
      };
    } catch {
      // optional
    }
  }

  // TargetedSponsor allowlists destinations. `sponsoredTarget(target)` returns the target when allowed.
  if (isSameAddress(payerAddress, config.contracts.targetedSponsor) && options.target) {
    try {
      const data = targetedIface.encodeFunctionData('sponsoredTarget', [options.target]);
      const raw = await rpc.call('eth_call', [{ to: payerAddress, data }, 'latest']);
      const [allowed] = targetedIface.decodeFunctionResult('sponsoredTarget', raw);
      snap.targetedTargetAllowed = {
        target: ethers.getAddress(options.target),
        allowed: isSameAddress(allowed, options.target),
      };
    } catch {
      // optional
    }
  }

  if (isChallengeSponsor(config, payerAddress)) {
    snap.challengeQuota = await readChallengeQuota(rpc, payerAddress, senderAddress, snap.blockNumber);
  }

  return snap;
}

/**
 * Reads one account's ChallengeSponsor budget. Pins the read to `blockNumber` when given so the
 * value can be reproduced later with `eth_call` at the same height.
 */
export async function readChallengeQuota(rpc, sponsorAddress, account, blockNumber = null) {
  const tag = blockNumber !== null ? ethers.toQuantity(blockNumber) : 'latest';
  try {
    const [remainingRaw, grantedRaw] = await Promise.all([
      rpc.call('eth_call', [
        { to: sponsorAddress, data: challengeIface.encodeFunctionData('remainingBudgetWei', [account]) },
        tag,
      ]),
      rpc.call('eth_call', [
        { to: sponsorAddress, data: challengeIface.encodeFunctionData('granted', [account]) },
        tag,
      ]),
    ]);
    const [remainingWei] = challengeIface.decodeFunctionResult('remainingBudgetWei', remainingRaw);
    const [granted] = challengeIface.decodeFunctionResult('granted', grantedRaw);
    return {
      account: ethers.getAddress(account),
      blockTag: tag,
      remainingWei,
      remainingPros: ethers.formatEther(remainingWei),
      granted,
    };
  } catch (err) {
    return { account: ethers.getAddress(account), blockTag: tag, error: String(err?.shortMessage || err?.message || err).slice(0, 200) };
  }
}

/**
 * Asks ChallengeSponsor which decision it would make for this exact transaction, and why.
 * The node builds the real PaymentContext at execution time; this rebuilds the same fields.
 */
export async function previewChallengeDecision(rpc, config, { sender, nonce, gasLimit, maxFeePerGas, maxPriorityFeePerGas = 0n, to, value = 0n, data = '0x', payerData = '0x' }) {
  const payer = config.contracts.challengeSponsor;
  if (!payer) return null;
  const ctx = [
    BigInt(config.network.chainId),
    sender,
    BigInt(nonce),
    BigInt(gasLimit),
    BigInt(maxFeePerGas),
    BigInt(maxPriorityFeePerGas),
    [[to, BigInt(value), data]],
    payerData,
  ];
  try {
    const raw = await rpc.call('eth_call', [
      { to: payer, data: challengeIface.encodeFunctionData('checkPayment', [ctx]) },
      'latest',
    ]);
    const [decision, reserveWei, remainingWei] = challengeIface.decodeFunctionResult('checkPayment', raw);
    const index = Number(decision);
    return {
      payer: ethers.getAddress(payer),
      decision: CHALLENGE_DECISIONS[index] ?? `Unknown(${index})`,
      approved: index === 0,
      reserveWei,
      remainingWei,
      note: 'Read-only preview at the latest block. Execution in a later block is binding.',
    };
  } catch (err) {
    return { payer: ethers.getAddress(payer), error: String(err?.shortMessage || err?.message || err).slice(0, 200) };
  }
}

/**
 * Reconstructs exact per-transaction fee attribution from receipt, tx object, and sender balances.
 * Explicitly satisfies the Challenge Rule: "shared Vault balance deltas alone are not accepted."
 */
export async function inspectTransactionForensics(rpc, config, txHash, prePostSnapshots = null) {
  const [tx, receipt] = await Promise.all([
    rpc.call('eth_getTransactionByHash', [txHash]),
    rpc.call('eth_getTransactionReceipt', [txHash]),
  ]);

  if (!receipt) {
    return { found: false, txHash, note: 'Transaction receipt not found (pending or dropped).' };
  }

  const blockNum = BigInt(receipt.blockNumber);
  const gasUsed = BigInt(receipt.gasUsed);
  const effectiveGasPrice = BigInt(receipt.effectiveGasPrice || tx?.gasPrice || '0x0');
  const actualGasFeeWei = gasUsed * effectiveGasPrice;
  const gasLimit = tx?.gas ? BigInt(tx.gas) : null;
  const maxFeePerGas = tx?.maxFeePerGas ? BigInt(tx.maxFeePerGas) : effectiveGasPrice;
  const upfrontBudgetWei = gasLimit !== null ? gasLimit * maxFeePerGas : null;

  const txType = (receipt.type || tx?.type || '0x0').toLowerCase();
  const isSponsoredType = txType === '0x53';
  const statusSuccess = BigInt(receipt.status) === 1n;
  const payer = receipt.payer || tx?.payer || null;
  const sender = ethers.getAddress(receipt.from);

  // Query exact sender balance at block N-1 vs block N when historical state is available
  let senderDeltaWei = null;
  let senderDeltaSource = 'unavailable';
  if (prePostSnapshots?.before && prePostSnapshots?.after) {
    senderDeltaWei = prePostSnapshots.after.senderBalanceWei - prePostSnapshots.before.senderBalanceWei;
    senderDeltaSource = 'pre_post_snapshot';
  } else if (blockNum > 0n) {
    try {
      const [balBefore, balAfter] = await Promise.all([
        rpc.call('eth_getBalance', [sender, ethers.toQuantity(blockNum - 1n)]),
        rpc.call('eth_getBalance', [sender, ethers.toQuantity(blockNum)]),
      ]);
      senderDeltaWei = BigInt(balAfter) - BigInt(balBefore);
      senderDeltaSource = 'adjacent_block_state';
    } catch {
      senderDeltaSource = 'pruned_historical_state';
    }
  }

  const payerLogs = (receipt.logs || []).filter(
    (log) => payer && log.address.toLowerCase() === payer.toLowerCase()
  );
  const sponsorLogs = decodeSponsorLogs(payerLogs);
  let sponsorApproved = isSponsoredType && statusSuccess ? true : null;
  let sponsorDecisionSource = null;
  if (isSponsoredType && !statusSuccess && payer) {
    // A receipt names the requested payer even when the execution-time policy declines.
    try {
      const trace = await rpc.call('debug_traceTransaction', [txHash, { tracer: 'callTracer' }]);
      const frame = trace?.sponsorWillPay;
      if (frame?.to?.toLowerCase() === payer.toLowerCase() &&
          frame.input?.slice(0, 10) === '0x1e0cf379') {
        sponsorApproved = !frame.error && /^0x0{63}1$/i.test(frame.output ?? '');
      }
    } catch {
      // Some public RPCs do not expose transaction tracing.
    }
    if (sponsorApproved === null && sponsorLogs.some((log) => log.sender === sender)) {
      // Approved willPay writes and logs persist when the target reverts.
      sponsorApproved = true;
      sponsorDecisionSource = 'payer_approval_log';
    } else if (sponsorApproved !== null) {
      sponsorDecisionSource = 'debug_trace';
    }

    // ChallengeSponsor fallback when tracing is unavailable: a decline rolls back the willPay frame,
    // so there is no QuotaReserved log and the sender's budget is unchanged.
    const quotaBefore = prePostSnapshots?.before?.challengeQuota;
    const quotaAfter = prePostSnapshots?.after?.challengeQuota;
    if (
      sponsorApproved === null &&
      isChallengeSponsor(config, payer) &&
      quotaBefore?.remainingWei !== undefined &&
      quotaAfter?.remainingWei !== undefined
    ) {
      const burnedAllGas = gasLimit !== null && gasUsed === gasLimit;
      if (quotaBefore.remainingWei === quotaAfter.remainingWei && !burnedAllGas) {
        sponsorApproved = false;
        sponsorDecisionSource = 'challenge_quota_unchanged_without_approval_log';
      }
    }
  } else if (sponsorApproved) {
    sponsorDecisionSource = 'successful_0x53_receipt';
  }

  // Attribute the fee from the sender's balance change rather than assuming who pays.
  let feeBearer = 'Unconfirmed';
  if (senderDeltaWei !== null) {
    if (senderDeltaWei === 0n) {
      feeBearer = payer ? `Payer (${ethers.getAddress(payer)}) via SponsorRegistry` : 'No sender charge observed';
    } else if (senderDeltaWei === -actualGasFeeWei) {
      feeBearer = `Sender (${sender})`;
    } else {
      feeBearer = `Mixed or unexplained sender delta (${ethers.formatEther(senderDeltaWei)} PROS)`;
    }
  } else if (!isSponsoredType) {
    feeBearer = `Sender (${sender})`;
  }

  let classification;
  if (!isSponsoredType) {
    classification = statusSuccess ? 'SELF_PAID_STANDARD_TX' : 'SELF_PAID_REVERTED_TX';
  } else if (sponsorApproved === false) {
    classification = 'SPONSOR_DECLINED_AT_EXECUTION';
  } else if (sponsorApproved && payer) {
    classification = statusSuccess ? 'SPONSORED_EXECUTION_SUCCESS' : 'SPONSORED_EXECUTION_REVERTED';
  } else {
    classification = 'SPONSORED_FEE_ATTRIBUTION_UNRESOLVED';
  }

  return {
    found: true,
    txHash,
    explorerUrl: `${config.network.explorerUrl}/tx/${txHash}`,
    blockNumber: blockNum,
    transactionIndex: Number(BigInt(receipt.transactionIndex)),
    type: txType,
    status: statusSuccess ? 'SUCCESS (0x1)' : 'REVERTED (0x0)',
    statusRaw: Number(BigInt(receipt.status)),
    sender,
    to: receipt.to ? ethers.getAddress(receipt.to) : null,
    payer: payer ? ethers.getAddress(payer) : null,
    gasLimit,
    gasUsed,
    effectiveGasPriceGwei: ethers.formatUnits(effectiveGasPrice, 'gwei'),
    upfrontBudgetWei,
    upfrontBudgetPros: upfrontBudgetWei !== null ? ethers.formatEther(upfrontBudgetWei) : null,
    actualGasFeeWei,
    actualGasFeePros: ethers.formatEther(actualGasFeeWei),
    senderDeltaWei,
    senderDeltaPros: senderDeltaWei !== null ? ethers.formatEther(senderDeltaWei) : null,
    senderDeltaSource,
    feeBearer,
    classification,
    sponsorApproved,
    sponsorDecisionSource,
    sponsorLogs,
    attributionRuleNote:
      'Attributed via tx type (0x53), receipt gasUsed * effectiveGasPrice, sender balance delta, and per-tx Payer logs (independent of shared Vault noise).',
  };
}
