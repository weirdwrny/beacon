import { existsSync } from 'node:fs';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { ethers } from 'ethers';
import { signSponsoredTransaction } from './sponsored_tx.js';
import { KIT_ROOT, redactError } from './env_and_rpc.mjs';
import { sizeSponsoredGas } from './gas_sizer.mjs';
import {
  captureStateSnapshot,
  challengeIface,
  inspectTransactionForensics,
  isChallengeSponsor,
  previewChallengeDecision,
} from './forensics.mjs';

const gasCapCache = new Map();

/** ChallengeSponsor's per-transaction gas cap, used as the eth_estimateGas ceiling. */
export async function readChallengeGasCap(rpc, sponsor) {
  const key = sponsor.toLowerCase();
  if (!gasCapCache.has(key)) {
    try {
      const raw = await rpc.call('eth_call', [
        { to: sponsor, data: challengeIface.encodeFunctionData('maxGasLimitPerTx') },
        'latest',
      ]);
      gasCapCache.set(key, challengeIface.decodeFunctionResult('maxGasLimitPerTx', raw)[0]);
    } catch {
      gasCapCache.set(key, null);
    }
  }
  return gasCapCache.get(key);
}

/**
 * Outcomes a sponsored submission can reach. Only INCLUDED carries a receipt.
 * - INCLUDED: a receipt exists. Read `forensics.classification` for approval and status.
 * - REJECTED_BEFORE_INCLUSION: the RPC refused the raw transaction (e.g. water level, gas-price cap,
 *   encoding). This is not a policy decision by the sponsor.
 * - INCONCLUSIVE_TIMEOUT: no receipt before the deadline. Never treat this as a pass or a decline.
 */
export const OUTCOME = Object.freeze({
  PREVIEW: 'PREVIEW_ONLY',
  INCLUDED: 'INCLUDED',
  REJECTED: 'REJECTED_BEFORE_INCLUSION',
  TIMEOUT: 'INCONCLUSIVE_TIMEOUT',
});

export function payerLabel(config, payer) {
  const entries = Object.entries(config.contracts).filter(([, addr]) => addr);
  const match = entries.find(([, addr]) => addr.toLowerCase() === String(payer).toLowerCase());
  return match ? match[0] : 'custom';
}

/**
 * Resolves the payer for the quota exercises. There is deliberately no fallback: TargetedSponsor
 * allowlists destinations for every sender, so using it would make Account C's decline test meaningless.
 */
export function requireChallengeSponsor(config) {
  const payer = config.contracts.challengeSponsor;
  if (!payer) {
    throw new Error(
      'ChallengeSponsor is not configured. Set PHAROS_CHALLENGE_SPONSOR in .env to the address in the Step 2 guide, ' +
        'or pull the latest starter kit. The quota exercises do not fall back to TargetedSponsor, which sponsors every sender.'
    );
  }
  return ethers.getAddress(payer);
}

async function pollReceipt(rpc, txHash, timeoutSeconds) {
  const deadline = Date.now() + timeoutSeconds * 1000;
  while (Date.now() < deadline) {
    const receipt = await rpc.call('eth_getTransactionReceipt', [txHash]);
    if (receipt) return receipt;
    await new Promise((r) => setTimeout(r, 2000));
  }
  return null;
}

/**
 * Signs, optionally broadcasts, and classifies one sponsored transaction.
 * Prints the chain, sender, target and payer so builders can see which policy they exercised.
 */
export async function submitSponsoredStep(rpc, config, wallet, params, { broadcast = false } = {}) {
  const value = params.value ?? 0n;
  const data = params.data ?? '0x';
  const payerData = params.payerData ?? '0x';
  const snapshotOpts = { target: params.to };

  const before = await captureStateSnapshot(rpc, config, wallet.address, params.payer, snapshotOpts);
  const estimateGasCeiling = isChallengeSponsor(config, params.payer)
    ? await readChallengeGasCap(rpc, params.payer)
    : null;
  const gas = await sizeSponsoredGas(
    rpc,
    { from: wallet.address, to: params.to, data, value, payer: params.payer, payerData, estimateGasCeiling },
    config,
    params.explicitGasLimit ?? null
  );

  const txFields = {
    chainId: BigInt(config.network.chainId),
    nonce: before.pendingNonce,
    maxPriorityFeePerGas: gas.maxPriorityFeePerGas,
    maxFeePerGas: gas.maxFeePerGas,
    gasLimit: gas.gasLimit,
    to: params.to,
    value,
    data,
    payer: params.payer,
    payerData,
    accessList: [],
  };
  const signed = signSponsoredTransaction(wallet, txFields);

  const policyPreview = isChallengeSponsor(config, params.payer)
    ? await previewChallengeDecision(rpc, config, {
        sender: wallet.address,
        nonce: txFields.nonce,
        gasLimit: txFields.gasLimit,
        maxFeePerGas: txFields.maxFeePerGas,
        maxPriorityFeePerGas: txFields.maxPriorityFeePerGas,
        to: params.to,
        value,
        data,
        payerData,
      })
    : null;

  const step = {
    label: params.label,
    chainId: config.network.chainId,
    broadcast,
    sender: wallet.address,
    to: ethers.getAddress(params.to),
    payer: ethers.getAddress(params.payer),
    payerLabel: payerLabel(config, params.payer),
    valueWei: value,
    data,
    payerData,
    nonce: txFields.nonce,
    gasSizing: {
      estimatedGas: gas.estimatedGas,
      estimationRejected: gas.estimationError ? redactError(gas.estimationError) : null,
      chosenGasLimit: gas.gasLimit,
      maxFeePerGas: gas.maxFeePerGas,
      upfrontReserveWei: gas.upfrontReserveWei,
      upfrontReservePros: gas.upfrontReservePros,
    },
    policyPreview,
    precomputedTxHash: signed.hash,
    snapshotBefore: before,
  };

  if (!broadcast) {
    step.outcome = OUTCOME.PREVIEW;
    step.note = 'Dry-run preview only. Add --broadcast to submit the raw 0x53 transaction.';
    return step;
  }

  try {
    step.broadcastHash = await rpc.call('eth_sendRawTransaction', [signed.raw]);
  } catch (err) {
    step.outcome = OUTCOME.REJECTED;
    step.rpcError = redactError(err, [signed.hash]);
    step.snapshotAfter = await captureStateSnapshot(rpc, config, wallet.address, params.payer, snapshotOpts);
    return step;
  }

  let receipt = null;
  try {
    receipt = await pollReceipt(rpc, signed.hash, config.gas.receiptTimeoutSeconds || 90);
  } catch (err) {
    step.pollError = redactError(err, [signed.hash]);
  }
  step.snapshotAfter = await captureStateSnapshot(rpc, config, wallet.address, params.payer, snapshotOpts);

  if (!receipt) {
    step.outcome = OUTCOME.TIMEOUT;
    step.note = `No receipt yet. Run ./lab inspect ${signed.hash} before retrying; this step proves nothing.`;
    return step;
  }

  step.outcome = OUTCOME.INCLUDED;
  step.forensics = await inspectTransactionForensics(rpc, config, signed.hash, {
    before,
    after: step.snapshotAfter,
  });
  return step;
}

/** True when a step is a confirmed, sponsor-paid, successful 0x53 control transaction. */
export function isCleanControl(step) {
  const f = step?.forensics;
  return Boolean(
    step?.outcome === OUTCOME.INCLUDED &&
      f?.type === '0x53' &&
      f?.statusRaw === 1 &&
      f?.senderDeltaWei !== null &&
      f?.senderDeltaWei !== undefined &&
      BigInt(f.senderDeltaWei) === 0n
  );
}

export const toJson = (obj) =>
  JSON.stringify(obj, (_, v) => (typeof v === 'bigint' ? v.toString() : v), 2);

const B_CONTROL_FILE = path.join(KIT_ROOT, 'evidence', 'b-control.json');

/**
 * Returns Account B's successful control transaction, sending it at most once.
 * A saved control is reused only when it matches this sender, payer, target and calldata and its
 * receipt still reads as a successful 0x53 transaction. Pass `fresh: true` to send a new one.
 */
export async function obtainBControl(rpc, config, walletB, params, { broadcast = false, fresh = false } = {}) {
  if (!fresh && existsSync(B_CONTROL_FILE)) {
    const saved = JSON.parse(await readFile(B_CONTROL_FILE, 'utf8'));
    const matches =
      saved.sender === walletB.address &&
      saved.payer?.toLowerCase() === params.payer.toLowerCase() &&
      saved.to?.toLowerCase() === params.to.toLowerCase() &&
      saved.data?.toLowerCase() === params.data.toLowerCase();
    if (matches && isCleanControl(saved)) {
      const receipt = await rpc.call('eth_getTransactionReceipt', [saved.forensics.txHash]);
      if (receipt && BigInt(receipt.status) === 1n && String(receipt.type).toLowerCase() === '0x53') {
        return { ...saved, reused: true, reuseSource: 'evidence/b-control.json' };
      }
    }
  }

  const step = await submitSponsoredStep(rpc, config, walletB, { label: 'b-control', ...params }, { broadcast });
  if (broadcast && isCleanControl(step)) {
    await mkdir(path.dirname(B_CONTROL_FILE), { recursive: true });
    await writeFile(B_CONTROL_FILE, `${toJson(step)}\n`);
  }
  return { ...step, reused: false };
}
