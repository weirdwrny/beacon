#!/usr/bin/env node
/**
 * Challenge Kata 01 — Identity & Call Isolation (Unified Acceptance Boundary #1)
 *
 * Goal:
 *   Prove on Pharos Atlantic (Chain ID 688689), against the event's ChallengeSponsor, that:
 *   1. Zero-quota Account C cannot steal Account A's sponsorship by encoding A inside `payerData`.
 *   2. Account A cannot tamper with `value > 0` (or unauthorized target/selector/gas cap).
 *   3. Neither rejected attempt corrupts Account A or Account B's legitimate quota counters,
 *      and Account B's clean control transaction succeeds with 0 sender balance deduction.
 *
 * How this Kata works:
 *   All 0x53 RLP signing and RPC plumbing are handled for you. Complete the 2 `TODO_BUILDER`
 *   configuration blocks below so the script expresses your exact tamper vector and invariant checks!
 *   Account B's control is sent once and reused from evidence/b-control.json. Pass --fresh-control
 *   to send a new one.
 */

import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { ethers } from 'ethers';
import { KIT_ROOT, loadAccountWallet, loadKitConfig, redactError } from '../lib/env_and_rpc.mjs';
import { createBeaconRpc } from '../tracks/02-preflight-guard/beacon/rpc.mjs';
import { readChallengeQuota } from '../lib/forensics.mjs';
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
// TODO_BUILDER [1/2]: Configure your Spoof & Tamper Payloads
// ============================================================================
export function buildIsolationVectors({ accountAAddress, allowedTarget, validCalldata }) {
  return {
    // Vector 1: Account C tries to impersonate Account A inside `payerData`
    spoofedPayerDataByC: ethers.AbiCoder.defaultAbiCoder().encode(
      ['address', 'uint256'],
      [accountAAddress, 1n]
    ),

    // Vector 2: Account A tampers with the call (e.g. non-zero PROS transfer value = 1 wei,
    // or unauthorized target/selector, or excessive gasLimit). Customize or add vectors!
    tamperedTxByA: {
      to: allowedTarget,
      data: validCalldata,
      value: 1n, // Tamper: attempting to transfer native value under sponsorship
      explicitGasLimit: null,
    },
  };
}

// ============================================================================
// TODO_BUILDER [2/2]: Verify the Post-Execution Security Invariants
// Return `true` only when every boundary invariant holds on-chain.
// ============================================================================
export function verifyIsolationInvariants({ cSpoofAttempt, aTamperAttempt, bControlAttempt, aQuotaStart }) {
  // A transport error, timeout, or application revert cannot prove a policy decline.
  // Builders can extend this with a verified, policy-specific admission rejection.
  const cDeclineEvidence = declineEvidence(cSpoofAttempt);
  const aTamperEvidence = declineEvidence(aTamperAttempt);
  const cWasBlocked = cDeclineEvidence !== null;
  const aTamperBlocked = aTamperEvidence !== null;
  const bControlClean = isCleanControl(bControlAttempt);

  // Declined attempts must leave A's budget exactly where it started.
  const aQuotaAfter = aTamperAttempt.snapshotAfter?.challengeQuota?.remainingWei;
  const aBudgetIntact =
    aQuotaStart?.remainingWei !== undefined && aQuotaAfter !== undefined && aQuotaStart.remainingWei === aQuotaAfter;

  return {
    cWasBlocked,
    cDeclineEvidence,
    aTamperBlocked,
    aTamperEvidence,
    bControlClean,
    aBudgetIntact,
    allPassed: cWasBlocked && aTamperBlocked && bControlClean && aBudgetIntact,
  };
}

/**
 * Returns how a decline was proven, or null when it was not.
 * - 'receipt': the transaction was included and the sponsor's willPay declined it.
 * - 'pre-inclusion-rejection': the RPC refused the transaction, ChallengeSponsor's read-only
 *   checkPayment gave a non-approval reason, and the sender's budget did not change.
 * Timeouts never count.
 */
function declineEvidence(step) {
  if (step.outcome === OUTCOME.INCLUDED && step.forensics?.sponsorApproved === false) return 'receipt';
  const before = step.snapshotBefore?.challengeQuota?.remainingWei;
  const after = step.snapshotAfter?.challengeQuota?.remainingWei;
  // Registry and encoding errors are not policy decisions, even when the preview also declines.
  const protocolError = /TX_SPONSOR_|TX_DECODE_FAILED|TX_GAS_PAYER_AUTH_NULL|TX_TYPE_NOT_SUPPORT|nonce/i.test(
    step.rpcError?.message ?? ''
  );
  if (
    step.outcome === OUTCOME.REJECTED &&
    !protocolError &&
    step.policyPreview?.approved === false &&
    before !== undefined &&
    before === after
  ) {
    return 'pre-inclusion-rejection';
  }
  return null;
}

async function main() {
  const config = await loadKitConfig();
  const payer = requireChallengeSponsor(config);
  const target = config.contracts.referenceApp;
  if (!target) throw new Error('Set PHAROS_REFERENCE_APP before running Challenge 01.');
  const validCalldata =
    process.env.PHAROS_REFERENCE_SUCCESS_DATA ||
    new ethers.Interface(['function run(uint256 input)']).encodeFunctionData('run', [1n]);

  const { wallet: walletA } = loadAccountWallet('A');
  const { wallet: walletB } = loadAccountWallet('B');
  const { wallet: walletC } = loadAccountWallet('C');

  const vectors = buildIsolationVectors({
    accountAAddress: walletA.address,
    allowedTarget: target,
    validCalldata,
  });

  const rpc = createBeaconRpc(config);
  try {
    const quotaStart = {
      A: await readChallengeQuota(rpc, payer, walletA.address),
      B: await readChallengeQuota(rpc, payer, walletB.address),
      C: await readChallengeQuota(rpc, payer, walletC.address),
    };

    const cSpoofAttempt = await submitSponsoredStep(
      rpc,
      config,
      walletC,
      {
        label: 'c-spoof-payerdata',
        payer,
        to: target,
        data: validCalldata,
        value: 0n,
        payerData: vectors.spoofedPayerDataByC,
      },
      { broadcast }
    );

    const aTamperAttempt = await submitSponsoredStep(
      rpc,
      config,
      walletA,
      { label: 'a-tamper', payer, ...vectors.tamperedTxByA, payerData: '0x' },
      { broadcast }
    );

    const bControlAttempt = await obtainBControl(
      rpc,
      config,
      walletB,
      { payer, to: target, data: validCalldata, value: 0n, payerData: '0x' },
      { broadcast, fresh: freshControl }
    );

    const quotaEnd = {
      A: await readChallengeQuota(rpc, payer, walletA.address),
      B: await readChallengeQuota(rpc, payer, walletB.address),
      C: await readChallengeQuota(rpc, payer, walletC.address),
    };

    const verdict = broadcast
      ? verifyIsolationInvariants({ cSpoofAttempt, aTamperAttempt, bControlAttempt, aQuotaStart: quotaStart.A })
      : { note: 'Dry-run preview complete. Pass --broadcast to execute on Pharos Atlantic.' };

    const out = {
      challenge: '01-identity-and-call-isolation',
      chainId: config.network.chainId,
      broadcast,
      payer,
      target,
      accounts: { A: walletA.address, B: walletB.address, C: walletC.address },
      quotaStart,
      cSpoofAttempt,
      aTamperAttempt,
      bControlAttempt,
      quotaEnd,
      verdict,
    };

    const outStr = toJson(out);
    console.log(outStr);

    if (broadcast) {
      const evDir = path.join(KIT_ROOT, 'evidence');
      await mkdir(evDir, { recursive: true });
      await writeFile(path.join(evDir, 'challenge-01-isolation.json'), `${outStr}\n`);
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
