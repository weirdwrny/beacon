#!/usr/bin/env node
/**
 * Challenge Kata 03 (Optional Bonus) — Concurrent Last-Slot Race Verification
 *
 * Goal:
 *   Against the dedicated "2 authorized accounts sharing 1 total slot" micro-pool:
 *   1. Pre-sign both 0x53 envelopes offline so zero signing/nonce latency skews dispatch.
 *   2. Fire both `eth_sendRawTransaction` requests concurrently via `Promise.allSettled`.
 *   3. Reconstruct in-block execution order (`blockNumber`, `transactionIndex`) from receipts
 *      and prove **at most 1 request is approved** (`approvedCount <= 1`).
 */

import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { ethers } from 'ethers';
import { signSponsoredTransaction } from '../lib/sponsored_tx.js';
import { KIT_ROOT, createAtlanticRpc, loadAccountWallet, loadKitConfig, redactError } from '../lib/env_and_rpc.mjs';
import { inspectTransactionForensics } from '../lib/forensics.mjs';

const broadcast = process.argv.includes('--broadcast');

async function main() {
  const config = await loadKitConfig();
  const racePayer = config.contracts.racePoolSponsor;
  if (!racePayer) {
    throw new Error(
      'Set PHAROS_RACE_POOL_SPONSOR in .env to run the optional Last-1-Slot concurrency race.'
    );
  }
  const target = config.contracts.referenceApp || racePayer;
  const calldata =
    process.env.PHAROS_REFERENCE_SUCCESS_DATA ||
    (config.contracts.referenceApp
      ? new ethers.Interface(['function run(uint256 input)']).encodeFunctionData('run', [1n])
      : ethers.id('lockedBalance()').slice(0, 10));

  const { wallet: racer1 } = loadAccountWallet('A');
  const { wallet: racer2 } = loadAccountWallet('B');

  const rpc = createAtlanticRpc(config);
  try {
    const [nonce1Hex, nonce2Hex, gasPriceHex] = await Promise.all([
      rpc.call('eth_getTransactionCount', [racer1.address, 'pending']),
      rpc.call('eth_getTransactionCount', [racer2.address, 'pending']),
      rpc.call('eth_gasPrice', []),
    ]);

    const maxFeePerGas = BigInt(gasPriceHex);
    const gasLimit = BigInt(config.gas.fallbackGasLimit);

    // Pre-sign both 0x53 envelopes offline before any network submission
    const signed1 = signSponsoredTransaction(racer1, {
      chainId: BigInt(config.network.chainId),
      nonce: BigInt(nonce1Hex),
      maxPriorityFeePerGas: 0n,
      maxFeePerGas,
      gasLimit,
      to: target,
      value: 0n,
      data: calldata,
      payer: racePayer,
      payerData: '0x',
    });

    const signed2 = signSponsoredTransaction(racer2, {
      chainId: BigInt(config.network.chainId),
      nonce: BigInt(nonce2Hex),
      maxPriorityFeePerGas: 0n,
      maxFeePerGas,
      gasLimit,
      to: target,
      value: 0n,
      data: calldata,
      payer: racePayer,
      payerData: '0x',
    });

    if (!broadcast) {
      console.log(
        JSON.stringify(
          {
            challenge: '03-bonus-concurrency-race',
            broadcast: false,
            racePayer,
            racer1: { address: racer1.address, preSignedHash: signed1.hash },
            racer2: { address: racer2.address, preSignedHash: signed2.hash },
            note: 'Both 0x53 envelopes pre-signed. Pass --broadcast to dispatch concurrently.',
          },
          null,
          2
        )
      );
      return;
    }

    // Fire concurrently
    const [sub1, sub2] = await Promise.allSettled([
      rpc.call('eth_sendRawTransaction', [signed1.raw]),
      rpc.call('eth_sendRawTransaction', [signed2.raw]),
    ]);

    await new Promise((r) => setTimeout(r, 8000));
    const [f1, f2] = await Promise.all([
      inspectTransactionForensics(rpc, config, signed1.hash),
      inspectTransactionForensics(rpc, config, signed2.hash),
    ]);

    const racers = [
      { slot: 'Racer1 (A)', submitStatus: sub1.status, submitError: sub1.status === 'rejected' ? redactError(sub1.reason) : null, forensics: f1 },
      { slot: 'Racer2 (B)', submitStatus: sub2.status, submitError: sub2.status === 'rejected' ? redactError(sub2.reason) : null, forensics: f2 },
    ];

    const included = racers
      .filter((r) => r.forensics.found)
      .sort((a, b) =>
        a.forensics.blockNumber !== b.forensics.blockNumber
          ? Number(a.forensics.blockNumber - b.forensics.blockNumber)
          : a.forensics.transactionIndex - b.forensics.transactionIndex
      );

    const sponsoredSuccessCount = included.filter(
      (r) => r.forensics.type === '0x53' && r.forensics.statusRaw === 1
    ).length;

    const out = {
      challenge: '03-bonus-concurrency-race',
      broadcast: true,
      racePayer,
      racers,
      reconstructedExecutionOrder: included.map((r) => ({
        slot: r.slot,
        txHash: r.forensics.txHash,
        blockNumber: r.forensics.blockNumber,
        transactionIndex: r.forensics.transactionIndex,
        status: r.forensics.status,
      })),
      verdict: {
        sponsoredSuccessCount,
        atMostOneApproved: sponsoredSuccessCount === 1 &&
          racers.some((r) => r.forensics.sponsorApproved === false),
      },
    };

    const outStr = JSON.stringify(out, (_, v) => (typeof v === 'bigint' ? v.toString() : v), 2);
    console.log(outStr);

    const evDir = path.join(KIT_ROOT, 'evidence');
    await mkdir(evDir, { recursive: true });
    await writeFile(path.join(evDir, 'challenge-03-race.json'), `${outStr}\n`);
    if (!out.verdict.atMostOneApproved) process.exitCode = 1;
  } finally {
    rpc.destroy();
  }
}

main().catch((err) => {
  console.error(redactError(err));
  process.exitCode = 1;
});
