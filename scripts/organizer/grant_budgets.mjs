#!/usr/bin/env node
/**
 * Organizer tool: grant ChallengeSponsor budgets in batches and verify them.
 *
 *   node scripts/organizer/grant_budgets.mjs grant  --file grants.csv --budget-pros 0.01 [--batch 100] [--broadcast]
 *   node scripts/organizer/grant_budgets.mjs verify --file grants.csv [--zero-file c-addresses.csv]
 *
 * The file holds public addresses only: one per line, or a CSV with an `address` column.
 * `grant` is a dry run unless --broadcast is passed. It calls grantInitialBudget, which skips
 * accounts already granted, so an interrupted run can be repeated safely.
 * The signing key comes from ORGANIZER_PRIVATE_KEY in the environment and is never written anywhere.
 */
import { readFile } from 'node:fs/promises';
import { ethers } from 'ethers';
import { createAtlanticRpc, loadKitConfig, redactError } from '../../lib/env_and_rpc.mjs';
import { challengeIface } from '../../lib/forensics.mjs';

const GRANT_ABI = ['function grantInitialBudget(address[] accounts, uint256 amountWei)'];

function parseArgs(argv) {
  const [command, ...rest] = argv;
  const flags = {};
  for (let i = 0; i < rest.length; i++) {
    const key = rest[i].replace(/^--/, '');
    if (key === 'broadcast') flags.broadcast = true;
    else flags[key] = rest[++i];
  }
  return { command, flags };
}

async function readAddresses(file) {
  const lines = (await readFile(file, 'utf8')).split(/\r?\n/).filter((l) => l.trim());
  const header = lines[0].split(',').map((h) => h.trim().toLowerCase());
  const col = header.indexOf('address');
  const rows = col >= 0 ? lines.slice(1).map((l) => l.split(',')[col]) : lines;
  const seen = new Set();
  const out = [];
  for (const raw of rows) {
    const addr = ethers.getAddress(raw.trim());
    if (!seen.has(addr)) {
      seen.add(addr);
      out.push(addr);
    }
  }
  return out;
}

async function readQuota(rpc, sponsor, account) {
  const call = async (fn) => {
    // Retry with backoff: the public RPC allows about 500 requests per 5 minutes.
    for (let attempt = 0; ; attempt++) {
      try {
        const raw = await rpc.call('eth_call', [{ to: sponsor, data: challengeIface.encodeFunctionData(fn, [account]) }, 'latest']);
        return challengeIface.decodeFunctionResult(fn, raw)[0];
      } catch (err) {
        if (attempt >= 5) throw err;
        await new Promise((r) => setTimeout(r, 2000 * 2 ** attempt));
      }
    }
  };
  return { remainingWei: await call('remainingBudgetWei'), granted: await call('granted') };
}

async function verify(rpc, sponsor, addresses, expectGranted) {
  const problems = [];
  for (const account of addresses) {
    const q = await readQuota(rpc, sponsor, account);
    const ok = expectGranted ? q.granted : !q.granted && q.remainingWei === 0n;
    if (!ok) problems.push({ account, granted: q.granted, remainingPros: ethers.formatEther(q.remainingWei) });
  }
  return problems;
}

async function main() {
  const { command, flags } = parseArgs(process.argv.slice(2));
  const config = await loadKitConfig();
  const sponsor = config.contracts.challengeSponsor;
  if (!sponsor) throw new Error('Set PHAROS_CHALLENGE_SPONSOR first.');
  if (!flags.file) throw new Error('Pass --file with the public addresses to grant or verify.');
  const addresses = await readAddresses(flags.file);
  const rpc = createAtlanticRpc(config);

  try {
    if (command === 'verify') {
      const problems = await verify(rpc, sponsor, addresses, true);
      const zero = flags['zero-file'] ? await readAddresses(flags['zero-file']) : [];
      const zeroProblems = zero.length ? await verify(rpc, sponsor, zero, false) : [];
      console.log(JSON.stringify({ sponsor, checked: addresses.length, notGranted: problems, zeroChecked: zero.length, notZero: zeroProblems }, null, 2));
      if (problems.length || zeroProblems.length) process.exitCode = 1;
      return;
    }
    if (command !== 'grant') throw new Error('Command must be grant or verify.');

    const budgetWei = ethers.parseEther(String(flags['budget-pros'] ?? ''));
    const batchSize = Number(flags.batch ?? 100);
    const iface = new ethers.Interface(GRANT_ABI);
    const batches = [];
    for (let i = 0; i < addresses.length; i += batchSize) batches.push(addresses.slice(i, i + batchSize));

    const plan = { sponsor, accounts: addresses.length, budgetPros: ethers.formatEther(budgetWei), batches: batches.length, broadcast: Boolean(flags.broadcast) };
    if (!flags.broadcast) {
      console.log(JSON.stringify({ ...plan, note: 'Dry run. Add --broadcast to send. Already-granted accounts are skipped on-chain.' }, null, 2));
      return;
    }

    const key = (process.env.ORGANIZER_PRIVATE_KEY || '').trim();
    if (!/^(0x)?[0-9a-fA-F]{64}$/.test(key)) throw new Error('Set ORGANIZER_PRIVATE_KEY in the environment (owner or operator).');
    const signer = new ethers.Wallet(key.startsWith('0x') ? key : `0x${key}`, rpc.provider);
    const results = [];
    // Track the nonce locally: load-balanced RPCs can briefly report a stale count after a receipt.
    let nonce = await rpc.provider.getTransactionCount(signer.address, 'pending');
    for (const [i, batch] of batches.entries()) {
      const tx = await signer.sendTransaction({
        to: sponsor,
        nonce: nonce++,
        data: iface.encodeFunctionData('grantInitialBudget', [batch, budgetWei]),
      });
      const receipt = await tx.wait(1, 120_000);
      results.push({ batch: i + 1, size: batch.length, txHash: tx.hash, status: receipt?.status });
      if (receipt?.status !== 1) throw new Error(`Batch ${i + 1} failed: ${tx.hash}. Fix and rerun; granted accounts are skipped.`);
    }
    const problems = await verify(rpc, sponsor, addresses, true);
    console.log(JSON.stringify({ ...plan, results, notGranted: problems }, null, 2));
    if (problems.length) process.exitCode = 1;
  } finally {
    rpc.destroy();
  }
}

main().catch((err) => {
  console.error(JSON.stringify({ error: redactError(err) }, null, 2));
  process.exitCode = 1;
});
