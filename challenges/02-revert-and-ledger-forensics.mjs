#!/usr/bin/env node
/**
 * Challenge Kata 02 — Non-Obvious Ledger & Revert Accounting (Boundary #2)
 *
 * Goal:
 *   Demonstrate on Pharos Atlantic (Chain ID 688689), against the event's ChallengeSponsor, why
 *   shared Vault balance diffs are NOT sufficient for fee attribution, and prove two
 *   counter-intuitive 0x53 rules:
 *   1. A sponsored 0x53 call whose target reverts (`input = 0` -> receipt status `0x0`)
 *      STILL consumes quota and charges actual gas (`gasUsed * effectiveGasPrice`) to the Payer,
 *      while Sender A's PROS balance delta is `0`.
 *   2. A direct self-paid `0x02` call to `ISponsor.willPay` charges Sender A directly for gas,
 *      not the SponsorRegistry pool, and cannot spend A's budget.
 *   3. Account B's budget is independent of A's, and B's clean control 0x53 tx succeeds.
 *
 * Account B's control is sent once and reused from evidence/b-control.json. Pass --fresh-control
 * to send a new one.
 */

import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { ethers } from 'ethers';
import { WILLPAY_SIGNATURE } from '../lib/sponsored_tx.js';
import { KIT_ROOT, loadAccountWallet, loadKitConfig, redactError } from '../lib/env_and_rpc.mjs';
import { createBeaconRpc } from '../tracks/02-preflight-guard/beacon/rpc.mjs';
import { captureStateSnapshot, inspectTransactionForensics, readChallengeQuota } from '../lib/forensics.mjs';
import {
  OUTCOME,
  isCleanControl,
  obtainBControl,
  requireChallengeSponsor,
  submitSponsoredStep,
  toJson,
} from '../lib/sponsored_step.mjs';

const broadcast = process.argv.includes('--broadcast');
const freshControl = process.argv.includes('--fresh-control');

// ============================================================================
// TODO_BUILDER: Reconcile exact fee bearer & ledger invariants from receipts
// ============================================================================
export function reconcileLedgerAccounting({ aRevertStep, aDirectWillPayStep, bControlStep }) {
  const revertf = aRevertStep.outcome === OUTCOME.INCLUDED ? aRevertStep.forensics : null;
  const directf = aDirectWillPayStep.outcome === OUTCOME.INCLUDED ? aDirectWillPayStep.forensics : null;

  // 1. Business revert under 0x53: status is 0, Sender A paid 0 PROS, Payer bore actualGasFeeWei
  const revertChargedToPayer = Boolean(
    revertf?.type === '0x53' &&
      revertf?.statusRaw === 0 &&
      revertf.sponsorApproved === true &&
      revertf?.senderDeltaWei === 0n &&
      BigInt(revertf?.actualGasFeeWei ?? 0n) > 0n
  );

  // 1b. The approved reservation stays spent even though the target reverted.
  const aBefore = aRevertStep.snapshotBefore?.challengeQuota?.remainingWei;
  const aAfter = aRevertStep.snapshotAfter?.challengeQuota?.remainingWei;
  const reservation = revertf?.sponsorLogs?.find((l) => l.kind === 'CHALLENGE_QUOTA_RESERVED')?.reservedWei;
  const quotaSpentOnRevert = Boolean(
    aBefore !== undefined && aAfter !== undefined && reservation !== undefined && aBefore - aAfter === reservation
  );

  // 2. Direct 0x02 call to willPay: Sender A bore its own gas and A's budget did not move
  const directChargedToSender = Boolean(
    directf &&
      directf.type !== '0x53' &&
      directf.senderDeltaWei === -BigInt(directf.actualGasFeeWei)
  );
  const directBudgetUntouched =
    aDirectWillPayStep.snapshotBefore?.challengeQuota?.remainingWei !== undefined &&
    aDirectWillPayStep.snapshotBefore.challengeQuota.remainingWei ===
      aDirectWillPayStep.snapshotAfter?.challengeQuota?.remainingWei;

  // 3. Account B control 0x53: status is 1, Sender B paid 0 PROS
  const bControlIntact = isCleanControl(bControlStep);

  return {
    revertChargedToPayer,
    quotaSpentOnRevert,
    directChargedToSender,
    directBudgetUntouched,
    bControlIntact,
    allPassed:
      revertChargedToPayer && quotaSpentOnRevert && directChargedToSender && directBudgetUntouched && bControlIntact,
  };
}

async function runDirectSelfPaidWillPay(rpc, config, wallet, payer) {
  const iface = new ethers.Interface([`function ${WILLPAY_SIGNATURE} returns (bool)`]);
  const calldata = iface.encodeFunctionData('willPay', [
    [BigInt(config.network.chainId), wallet.address, 0n, 100_000n, 1_000_000_000n, 0n, [[payer, 0n, '0x']], '0x'],
  ]);
  const step = { label: 'a-direct-willpay', chainId: config.network.chainId, sender: wallet.address, to: payer, payer: null };
  if (!broadcast) {
    return { ...step, outcome: OUTCOME.PREVIEW, selector: calldata.slice(0, 10) };
  }
  const before = await captureStateSnapshot(rpc, config, wallet.address, payer);
  const gasPrice = BigInt(await rpc.call('eth_gasPrice', []));
  const connected = wallet.connect(rpc.provider);
  let txResp;
  try {
    txResp = await connected.sendTransaction({
      to: payer,
      data: calldata,
      gasLimit: 120_000n,
      maxFeePerGas: gasPrice,
      maxPriorityFeePerGas: 0n,
    });
  } catch (err) {
    const after = await captureStateSnapshot(rpc, config, wallet.address, payer);
    return { ...step, outcome: OUTCOME.REJECTED, rpcError: redactError(err), snapshotBefore: before, snapshotAfter: after };
  }
  let receipt = null;
  const deadline = Date.now() + (config.gas.receiptTimeoutSeconds || 90) * 1000;
  while (Date.now() < deadline && !receipt) {
    receipt = await rpc.call('eth_getTransactionReceipt', [txResp.hash]);
    if (!receipt) await new Promise((r) => setTimeout(r, 2000));
  }
  const after = await captureStateSnapshot(rpc, config, wallet.address, payer);
  if (!receipt) {
    return { ...step, outcome: OUTCOME.TIMEOUT, txHash: txResp.hash, snapshotBefore: before, snapshotAfter: after };
  }
  const forensics = await inspectTransactionForensics(rpc, config, txResp.hash, { before, after });
  return { ...step, outcome: OUTCOME.INCLUDED, snapshotBefore: before, snapshotAfter: after, forensics };
}

async function main() {
  const config = await loadKitConfig();
  const payer = requireChallengeSponsor(config);
  const target = config.contracts.referenceApp;
  if (!target) {
    throw new Error('Set PHAROS_REFERENCE_APP in .env before running Challenge 02.');
  }

  const appIface = new ethers.Interface(['function run(uint256 input)']);
  const revertData = process.env.PHAROS_REFERENCE_REVERT_DATA || appIface.encodeFunctionData('run', [0n]);
  const successData = process.env.PHAROS_REFERENCE_SUCCESS_DATA || appIface.encodeFunctionData('run', [1n]);

  const { wallet: walletA } = loadAccountWallet('A');
  const { wallet: walletB } = loadAccountWallet('B');

  const rpc = createBeaconRpc(config);
  try {
    const bQuotaStart = await readChallengeQuota(rpc, payer, walletB.address);

    // Pass an explicit gasLimit on the reverting call because eth_estimateGas reverts on input=0.
    const aRevertStep = await submitSponsoredStep(
      rpc,
      config,
      walletA,
      {
        label: 'a-approved-then-reverts',
        payer,
        to: target,
        data: revertData,
        value: 0n,
        payerData: '0x',
        explicitGasLimit: BigInt(config.gas.fallbackGasLimit),
      },
      { broadcast }
    );
    const aDirectWillPayStep = await runDirectSelfPaidWillPay(rpc, config, walletA, payer);

    // B's budget must be untouched by everything A did.
    const bQuotaAfterA = await readChallengeQuota(rpc, payer, walletB.address);
    const bControlStep = await obtainBControl(
      rpc,
      config,
      walletB,
      { payer, to: target, data: successData, value: 0n, payerData: '0x' },
      { broadcast, fresh: freshControl }
    );

    const verdict = broadcast
      ? {
          ...reconcileLedgerAccounting({ aRevertStep, aDirectWillPayStep, bControlStep }),
          bBudgetIndependentOfA:
            bQuotaStart.remainingWei !== undefined && bQuotaStart.remainingWei === bQuotaAfterA.remainingWei,
        }
      : { note: 'Dry-run preview complete. Pass --broadcast to execute on Pharos Atlantic.' };
    if (broadcast) verdict.allPassed = verdict.allPassed && verdict.bBudgetIndependentOfA;

    const out = {
      challenge: '02-revert-and-ledger-forensics',
      chainId: config.network.chainId,
      broadcast,
      payer,
      target,
      bQuotaStart,
      aRevertStep,
      aDirectWillPayStep,
      bQuotaAfterA,
      bControlStep,
      verdict,
    };
    const outStr = toJson(out);
    console.log(outStr);

    if (broadcast) {
      const evDir = path.join(KIT_ROOT, 'evidence');
      await mkdir(evDir, { recursive: true });
      await writeFile(path.join(evDir, 'challenge-02-ledger-forensics.json'), `${outStr}\n`);
      if (!verdict.allPassed) process.exitCode = 1;
    }
  } finally {
    rpc.destroy();
  }
}

main().catch((err) => {
  console.error(redactError(err));
  process.exitCode = 1;
});
