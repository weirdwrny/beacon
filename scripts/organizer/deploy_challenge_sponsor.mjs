#!/usr/bin/env node
/**
 * Organizer tool: deploy and configure ChallengeSponsor. Every step is skipped when already done,
 * so the script can be re-run after an interruption with --resume <sponsor>.
 *
 *   forge build
 *   node scripts/organizer/deploy_challenge_sponsor.mjs [--deployer 0x...]          # dry run / plan
 *   DEPLOYER_PRIVATE_KEY=... node scripts/organizer/deploy_challenge_sponsor.mjs --broadcast \
 *       [--lock-pros 410] [--vault-cap-gwei 20] [--gas-cap 300000] [--operator 0x...] \
 *       [--pilot-file pilot.csv --pilot-budget-pros 0.01] [--unpause] [--resume 0xSponsor]
 *
 * Order: deploy (paused) -> set vault gas-price cap -> lock funds -> pilot grants -> unpause.
 * The key is read from DEPLOYER_PRIVATE_KEY and never written anywhere. Output lists public data only.
 */
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { ethers } from 'ethers';
import { KIT_ROOT, createAtlanticRpc, loadKitConfig, redactError } from '../../lib/env_and_rpc.mjs';

const REGISTRY_ABI = [
  'function lockedBalanceOf(address) view returns (uint256)',
  'function maxGasPriceOf(address) view returns (uint256)',
  'function withdrawalOf(address) view returns (uint256,uint256)',
];

function parseArgs(argv) {
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const key = argv[i].replace(/^--/, '');
    if (['broadcast', 'unpause'].includes(key)) flags[key] = true;
    else flags[key] = argv[++i];
  }
  return flags;
}

async function readAddresses(file) {
  const lines = (await readFile(file, 'utf8')).split(/\r?\n/).filter((l) => l.trim());
  const header = lines[0].split(',').map((h) => h.trim().toLowerCase());
  const col = header.indexOf('address');
  const rows = col >= 0 ? lines.slice(1).map((l) => l.split(',')[col]) : lines;
  return [...new Set(rows.map((r) => ethers.getAddress(r.trim())))];
}

async function main() {
  const flags = parseArgs(process.argv.slice(2));
  const config = await loadKitConfig();
  const rpc = createAtlanticRpc(config);
  const provider = rpc.provider;

  const lockWei = ethers.parseEther(String(flags['lock-pros'] ?? '410'));
  const vaultCapWei = ethers.parseUnits(String(flags['vault-cap-gwei'] ?? '20'), 'gwei');
  const gasCap = BigInt(flags['gas-cap'] ?? 300000);
  const registry = ethers.getAddress(config.contracts.sponsorRegistry);
  const target = ethers.getAddress(config.contracts.referenceApp);
  const selector = ethers.id('run(uint256)').slice(0, 10);
  const pilot = flags['pilot-file'] ? await readAddresses(flags['pilot-file']) : [];
  const pilotBudgetWei = ethers.parseEther(String(flags['pilot-budget-pros'] ?? '0.01'));

  const artifactPath = path.join(KIT_ROOT, 'out', 'ChallengeSponsor.sol', 'ChallengeSponsor.json');
  const artifact = JSON.parse(await readFile(artifactPath, 'utf8').catch(() => {
    throw new Error('Run `forge build` first to produce out/ChallengeSponsor.sol/ChallengeSponsor.json.');
  }));
  const factoryIface = new ethers.Interface(artifact.abi);

  try {
    const key = (process.env.DEPLOYER_PRIVATE_KEY || '').trim();
    const signer = key ? new ethers.Wallet(key.startsWith('0x') ? key : `0x${key}`, provider) : null;
    const deployer = signer ? signer.address : flags.deployer ? ethers.getAddress(flags.deployer) : null;
    const operator = flags.operator ? ethers.getAddress(flags.operator) : deployer;

    // ---- Pre-checks (read-only)
    const [gasPrice, targetCode, registryCode, balance] = await Promise.all([
      provider.send('eth_gasPrice', []).then(BigInt),
      provider.getCode(target),
      provider.getCode(registry),
      deployer ? provider.getBalance(deployer) : Promise.resolve(null),
    ]);
    const problems = [];
    if (targetCode === '0x') problems.push(`No code at ReferenceApp ${target}.`);
    if (registryCode === '0x') problems.push(`No code at SponsorRegistry ${registry}.`);
    if (gasPrice > vaultCapWei) problems.push(`Live gas price ${ethers.formatUnits(gasPrice, 'gwei')} gwei exceeds the vault cap.`);
    if (gasCap < BigInt(config.gas.fallbackGasLimit)) problems.push(`Gas cap ${gasCap} is below the kit's fallbackGasLimit ${config.gas.fallbackGasLimit}.`);
    const gasMargin = ethers.parseEther('0.5');
    if (balance !== null && !flags.resume && balance < lockWei + gasMargin) {
      problems.push(`Deployer holds ${ethers.formatEther(balance)} PROS; needs at least ${ethers.formatEther(lockWei + gasMargin)} (lock + 0.5 gas margin).`);
    }

    const plan = {
      network: { chainId: config.network.chainId, rpcHost: new URL(config.rpcUrl).hostname, gasPriceGwei: ethers.formatUnits(gasPrice, 'gwei') },
      deployer,
      deployerBalancePros: balance !== null ? ethers.formatEther(balance) : 'unknown (pass --deployer or set DEPLOYER_PRIVATE_KEY)',
      constructorArgs: { registry, target, selector, maxGasLimitPerTx: gasCap.toString(), operator },
      vaultCapGwei: ethers.formatUnits(vaultCapWei, 'gwei'),
      lockPros: ethers.formatEther(lockWei),
      pilotAccounts: pilot,
      pilotBudgetPros: ethers.formatEther(pilotBudgetWei),
      unpause: Boolean(flags.unpause),
      resume: flags.resume ?? null,
      problems,
    };

    if (!flags.broadcast) {
      console.log(JSON.stringify({ ...plan, note: 'Dry run. Add --broadcast with DEPLOYER_PRIVATE_KEY to execute.' }, null, 2));
      if (problems.length) process.exitCode = 1;
      return;
    }
    if (!signer) throw new Error('Set DEPLOYER_PRIVATE_KEY in the environment to broadcast.');
    if (problems.length) throw new Error(`Pre-checks failed:\n- ${problems.join('\n- ')}`);

    const steps = [];
    let nonce = await provider.getTransactionCount(signer.address, 'pending');
    const send = async (label, txRequest) => {
      const tx = await signer.sendTransaction({ ...txRequest, nonce: nonce++ });
      const receipt = await tx.wait(1, 180_000);
      if (receipt?.status !== 1) throw new Error(`${label} failed: ${tx.hash}`);
      steps.push({ step: label, txHash: tx.hash, block: receipt.blockNumber });
      return receipt;
    };

    // 1. Deploy (paused) unless resuming
    let sponsor = flags.resume ? ethers.getAddress(flags.resume) : null;
    if (!sponsor) {
      const factory = new ethers.ContractFactory(artifact.abi, artifact.bytecode.object, signer);
      const deployTx = await factory.getDeployTransaction(registry, target, selector, gasCap, operator);
      const receipt = await send('deploy', deployTx);
      sponsor = ethers.getAddress(receipt.contractAddress);
    }
    const c = new ethers.Contract(sponsor, artifact.abi, signer);
    const reg = new ethers.Contract(registry, REGISTRY_ABI, provider);
    if ((await c.owner()) !== signer.address) throw new Error(`Signer is not the owner of ${sponsor}.`);

    // 2. Vault gas-price cap (before locking)
    if ((await reg.maxGasPriceOf(sponsor)) !== vaultCapWei) {
      await send('setVaultMaxGasPrice', { to: sponsor, data: factoryIface.encodeFunctionData('setVaultMaxGasPrice', [vaultCapWei]) });
    }

    // 3. Lock funds up to the target amount
    const locked = await reg.lockedBalanceOf(sponsor);
    if (locked < lockWei) {
      await send('fundAndLock', { to: sponsor, value: lockWei - locked, data: factoryIface.encodeFunctionData('fundAndLock') });
    }

    // 4. Pilot grants (grantInitialBudget skips accounts already granted)
    if (pilot.length) {
      const pending = [];
      for (const account of pilot) if (!(await c.granted(account))) pending.push(account);
      if (pending.length) {
        await send('grantInitialBudget(pilot)', { to: sponsor, data: factoryIface.encodeFunctionData('grantInitialBudget', [pending, pilotBudgetWei]) });
      }
    }

    // 5. Unpause
    if (flags.unpause && (await c.paused())) {
      await send('setPaused(false)', { to: sponsor, data: factoryIface.encodeFunctionData('setPaused', [false]) });
    }

    const [lockedAfter, capAfter, [pendingExit]] = await Promise.all([
      reg.lockedBalanceOf(sponsor), reg.maxGasPriceOf(sponsor), reg.withdrawalOf(sponsor),
    ]);
    const record = {
      chainId: config.network.chainId,
      challengeSponsor: sponsor,
      owner: signer.address,
      operator: await c.operator(),
      allowedTarget: await c.allowedTarget(),
      allowedSelector: await c.allowedSelector(),
      maxGasLimitPerTx: (await c.maxGasLimitPerTx()).toString(),
      paused: await c.paused(),
      vaultLockedPros: ethers.formatEther(lockedAfter),
      vaultMaxGasPriceGwei: ethers.formatUnits(capAfter, 'gwei'),
      vaultPendingExitPros: ethers.formatEther(pendingExit),
      pilotAccounts: pilot,
      steps,
      recordedAt: new Date().toISOString(),
    };
    const outDir = path.join(KIT_ROOT, 'deployments');
    await mkdir(outDir, { recursive: true });
    const outFile = path.join(outDir, `challenge-sponsor-${config.network.chainId}.json`);
    await writeFile(outFile, `${JSON.stringify(record, null, 2)}\n`);
    console.log(JSON.stringify({ ...record, savedTo: path.relative(KIT_ROOT, outFile) }, null, 2));
  } finally {
    rpc.destroy();
  }
}

main().catch((err) => {
  console.error(JSON.stringify({ error: redactError(err) }, null, 2));
  process.exitCode = 1;
});
