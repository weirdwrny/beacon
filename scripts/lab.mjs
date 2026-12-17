#!/usr/bin/env node
import { mkdir, readdir, readFile, stat, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import path from 'node:path';
import readline from 'node:readline/promises';
import { stdin as input, stdout as output } from 'node:process';
import { ethers } from 'ethers';

import sponsored, {
  TX_TYPE,
  WILLPAY_SELECTOR,
  WILLPAY_SIGNATURE,
  decodeSponsoredTransaction,
  signSponsoredTransaction,
} from '../lib/sponsored_tx.js';
import {
  KIT_ROOT,
  createAtlanticRpc,
  listConfiguredAccounts,
  loadAccountWallet,
  loadKitConfig,
  redactError,
} from '../lib/env_and_rpc.mjs';
import { sizeSponsoredGas } from '../lib/gas_sizer.mjs';
import { captureStateSnapshot, challengeIface, inspectTransactionForensics } from '../lib/forensics.mjs';
import { requireChallengeSponsor, submitSponsoredStep } from '../lib/sponsored_step.mjs';

const HELP = `Pharos Atlantic Sponsored TX Challenge Starter Kit CLI

Usage:
  ./lab selfcheck                              Offline 0x53 RLP & 8-field willPay (0x1e0cf379) verification
  ./lab preflight                              Live read-only check of Atlantic (688689), proxies & .env accounts
  ./lab activate [--account warmup] [--broadcast]
                                               "Activate once, run gasless after" check + 1-time self-tx activation
  ./lab warmup [--account warmup] [--broadcast] [--ci]
                                               Step 1 guided warmup: 1 valid 0x53 tx + 1 rejected tx w/ predictions
  ./lab probe <revert|spoof|direct-willpay> [--account A|C] [--payer challenge|0x...] [--broadcast] [--ci]
                                               Interactive "Broken EVM Assumption" probes (default payer: ChallengeSponsor)
  ./lab send --payer faucet|targeted|challenge|race|0x... [--account A|B|C|warmup] [--to 0x...] [--data 0x...]
             [--value 0] [--payer-data 0x] [--gas-limit N] [--broadcast]
                                               Preview or broadcast a custom 0x53 sponsored transaction
  ./lab inspect <txHash>                       3-layer Envelope / willPay Log / Settlement forensics for any tx
  ./lab proof-pack                             Scan repo for leaked keys & compile SUBMISSION_PROOF.md from reports

Notes:
  - Every mutating command defaults to DRY-RUN PREVIEW unless --broadcast is passed.
  - Private keys stay in memory only; reports/ are scrubbed and gitignored; evidence/ is safe for PRs.
`;

function parseArgs(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith('--')) {
      positional.push(arg);
      continue;
    }
    const key = arg.slice(2);
    if (['broadcast', 'ci', 'help'].includes(key)) {
      flags[key] = true;
      continue;
    }
    if (i + 1 >= argv.length || argv[i + 1].startsWith('--')) {
      throw new Error(`Flag --${key} requires a value.`);
    }
    flags[key] = argv[++i];
  }
  return { positional, flags };
}

const toJson = (obj) =>
  JSON.stringify(obj, (_, v) => (typeof v === 'bigint' ? v.toString() : v), 2);

async function saveLocalReport(tag, payload) {
  const dir = path.join(KIT_ROOT, 'reports');
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const ts = new Date().toISOString().replace(/[:.]/g, '-');
  const file = path.join(dir, `${ts}-${tag}.json`);
  await writeFile(file, `${toJson(payload)}\n`, { mode: 0o600 });
  return file;
}

async function askPrediction(promptText, validChoices, expectedChoice, explanation, skipInteractive) {
  console.log('\n' + promptText);
  if (skipInteractive || !input.isTTY) {
    console.log(`[--ci / non-TTY] Hypothesis target: Option [${expectedChoice}] — ${explanation}\n`);
    return { chosen: null, expectedChoice };
  }
  const rl = readline.createInterface({ input, output });
  try {
    const ans = (await rl.question(`Select [${validChoices.join('/')}]: `)).trim();
    const matched = ans === String(expectedChoice);
    console.log(
      matched
        ? `\n[Sharp call] Option [${expectedChoice}] matches Pharos Atlantic mechanics: ${explanation}\n`
        : `\n[Watch the receipt!] Most EVM devs guess [${ans || '?'}], but on Pharos Atlantic it's [${expectedChoice}]: ${explanation}\n`
    );
    return { chosen: ans, expectedChoice };
  } finally {
    rl.close();
  }
}

async function waitReceipt(rpc, txHash, timeoutSeconds = 90) {
  const deadline = Date.now() + timeoutSeconds * 1000;
  while (Date.now() < deadline) {
    const receipt = await rpc.call('eth_getTransactionReceipt', [txHash]);
    if (receipt) return receipt;
    await new Promise((r) => setTimeout(r, 2000));
  }
  throw new Error(
    `Receipt timeout after ${timeoutSeconds}s for ${txHash}. Query ./lab inspect ${txHash} before retrying.`
  );
}

function resolvePayerAddress(config, payerFlag) {
  if (!payerFlag || payerFlag === 'faucet') return config.contracts.faucetSponsor;
  if (payerFlag === 'targeted') return config.contracts.targetedSponsor;
  if (payerFlag === 'challenge') return requireChallengeSponsor(config);
  if (payerFlag === 'race') {
    if (!config.contracts.racePoolSponsor) {
      throw new Error('PHAROS_RACE_POOL_SPONSOR is not configured in .env or config.atlantic.json');
    }
    return config.contracts.racePoolSponsor;
  }
  return ethers.getAddress(payerFlag);
}

async function cmdSelfcheck() {
  // 1. Verify 8-field willPay selector matches the selector expected by Atlantic nodes (0x1e0cf379)
  const computedSelector = ethers.id(WILLPAY_SIGNATURE).slice(0, 10);
  if (computedSelector !== WILLPAY_SELECTOR) {
    throw new Error(`willPay selector mismatch: expected ${WILLPAY_SELECTOR}, got ${computedSelector}`);
  }

  // 2. Verify canonical leading-zero stripping on signature scalars
  if (sponsored.rlpSignatureScalar('0x00ab' + '11'.repeat(30)) !== '0xab' + '11'.repeat(30)) {
    throw new Error('rlpSignatureScalar failed to strip leading zero byte');
  }
  if (sponsored.rlpUint(0n) !== '0x') {
    throw new Error('rlpUint(0) must be canonical empty bytes 0x');
  }

  // 3. Run 256 deterministic nonce roundtrips to catch RLP high-zero-byte edge cases
  const wallet = new ethers.Wallet('0x' + '42'.repeat(32));
  let shortenedScalars = 0;
  for (let nonce = 0n; nonce < 256n; nonce++) {
    const signed = signSponsoredTransaction(wallet, {
      chainId: 688689n,
      nonce,
      maxPriorityFeePerGas: 0n,
      maxFeePerGas: 1_000_000_000n,
      gasLimit: 150_000n,
      to: '0x0873E89858D3B08da1B7Bd63a8846a12FfdB1356',
      value: 0n,
      data: '0x5c36b186',
      accessList: [],
      payer: '0x78e4F60a08118F57b63f063bAC296cC38a4adA66',
      payerData: '0x',
    });
    const rawFields = ethers.decodeRlp('0x' + signed.raw.slice(4));
    if (rawFields[12].length < 66 || rawFields[13].length < 66) {
      shortenedScalars += 1;
    }
    const decoded = decodeSponsoredTransaction(signed.raw);
    if (decoded.sender !== wallet.address || decoded.hash !== signed.hash) {
      throw new Error(`Envelope roundtrip failed at nonce ${nonce}`);
    }
  }

  const result = {
    passed: true,
    txType: `0x${TX_TYPE.toString(16)}`,
    willPaySignature: WILLPAY_SIGNATURE,
    willPaySelector: WILLPAY_SELECTOR,
    roundtripsVerified: 256,
    leadingZeroScalarCasesHandled: shortenedScalars,
  };
  console.log(toJson(result));
}

async function cmdPreflight(config) {
  const rpc = createAtlanticRpc(config);
  try {
    const [chainIdHex, block, gasPriceHex] = await Promise.all([
      rpc.call('eth_chainId', []),
      rpc.call('eth_getBlockByNumber', ['latest', false]),
      rpc.call('eth_gasPrice', []),
    ]);
    const chainId = Number(BigInt(chainIdHex));
    if (chainId !== config.network.chainId) {
      throw new Error(`Expected Chain ID ${config.network.chainId}, got ${chainId}`);
    }

    const contractChecks = {};
    for (const [label, addr] of Object.entries(config.contracts)) {
      if (!addr) {
        contractChecks[label] = { configured: false, note: 'Optional / set via .env when announced' };
        continue;
      }
      const code = await rpc.call('eth_getCode', [addr, 'latest']);
      if (!code || code === '0x') {
        throw new Error(`No bytecode found at ${label} (${addr})`);
      }
      contractChecks[label] = {
        address: ethers.getAddress(addr),
        codeBytes: (code.length - 2) / 2,
      };
    }

    // Query live SponsorRegistry locked balances & FaucetSponsor parameters
    const regIface = new ethers.Interface([
      'function lockedBalanceOf(address sponsor) view returns (uint256)',
    ]);
    const faucetIface = new ethers.Interface([
      'function periodSeconds() view returns (uint256)',
      'function currentPeriod() view returns (uint256)',
      'function allowanceOf(address user) view returns (uint256 remainingWei, uint256 periodId)',
    ]);

    const [faucetPoolRaw, targetedPoolRaw, periodSecRaw, curPeriodRaw, sampleAllowanceRaw] =
      await Promise.all([
        rpc.call('eth_call', [
          {
            to: config.contracts.sponsorRegistry,
            data: regIface.encodeFunctionData('lockedBalanceOf', [config.contracts.faucetSponsor]),
          },
          'latest',
        ]),
        rpc.call('eth_call', [
          {
            to: config.contracts.sponsorRegistry,
            data: regIface.encodeFunctionData('lockedBalanceOf', [config.contracts.targetedSponsor]),
          },
          'latest',
        ]),
        rpc.call('eth_call', [
          { to: config.contracts.faucetSponsor, data: faucetIface.encodeFunctionData('periodSeconds') },
          'latest',
        ]),
        rpc.call('eth_call', [
          { to: config.contracts.faucetSponsor, data: faucetIface.encodeFunctionData('currentPeriod') },
          'latest',
        ]),
        rpc.call('eth_call', [
          {
            to: config.contracts.faucetSponsor,
            data: faucetIface.encodeFunctionData('allowanceOf', [
              '0x000000000000000000000000000000000000dEaD',
            ]),
          },
          'latest',
        ]),
      ]);

    const [defaultQuotaWei] = faucetIface.decodeFunctionResult('allowanceOf', sampleAllowanceRaw);

    const configuredAccounts = listConfiguredAccounts();
    const accountSnapshots = [];
    for (const acc of configuredAccounts) {
      const payer =
        acc.slot === 'WARMUP' ? config.contracts.faucetSponsor : config.contracts.challengeSponsor || null;
      accountSnapshots.push({
        slot: acc.slot,
        ...(await captureStateSnapshot(rpc, config, acc.address, payer)),
      });
    }

    const challengeSponsor = await readChallengeSponsorStatus(rpc, config, BigInt(gasPriceHex), accountSnapshots);

    const summary = {
      status: 'ATLANTIC_PREFLIGHT_OK',
      rpcHost: new URL(config.rpcUrl).hostname,
      rpcAdvisory: config.isDefaultPublicRpc
        ? 'Using public RPC (500 req / 5 min, 64 max pending). Set PHAROS_RPC_URL in .env to a free ZAN or Alchemy endpoint before heavy testing.'
        : 'Custom RPC configured.',
      chainId,
      latestBlock: Number(BigInt(block.number)),
      gasPriceGwei: ethers.formatUnits(BigInt(gasPriceHex), 'gwei'),
      contracts: contractChecks,
      liveSponsorPools: {
        faucetSponsorLockedPros: ethers.formatEther(BigInt(faucetPoolRaw)),
        targetedSponsorLockedPros: ethers.formatEther(BigInt(targetedPoolRaw)),
        faucetDefaultAllowancePros: ethers.formatEther(defaultQuotaWei),
        faucetWindowSeconds: Number(BigInt(periodSecRaw)),
        faucetCurrentEpoch: Number(BigInt(curPeriodRaw)),
      },
      challengeSponsor,
      configuredAccounts:
        accountSnapshots.length > 0
          ? accountSnapshots
          : 'None configured yet. Copy .env.example to .env to add Warmup or A/B/C keys.',
    };

    const file = await saveLocalReport('preflight', summary);
    console.log(toJson(summary));
    console.log(`\nSaved local report: ${file}`);
  } finally {
    rpc.destroy();
  }
}

async function readChallengeSponsorStatus(rpc, config, networkGasPrice, accountSnapshots) {
  const address = config.contracts.challengeSponsor;
  if (!address) {
    return {
      configured: false,
      note: 'Published with the Step 2 guide. The A/B/C quota exercises need it and never fall back to TargetedSponsor.',
    };
  }
  const read = async (fn, args = []) => {
    const raw = await rpc.call('eth_call', [
      { to: address, data: challengeIface.encodeFunctionData(fn, args) },
      'latest',
    ]);
    return challengeIface.decodeFunctionResult(fn, raw);
  };
  try {
    const [[paused], [target], [selector], [gasCap], vault] = await Promise.all([
      read('paused'),
      read('allowedTarget'),
      read('allowedSelector'),
      read('maxGasLimitPerTx'),
      read('vaultStatus'),
    ]);
    const configuredMaxFee = ethers.parseUnits(String(config.gas.defaultMaxFeeGwei), 'gwei');
    const kitMaxFee = configuredMaxFee > networkGasPrice ? configuredMaxFee : networkGasPrice;
    const revertGasLimit = BigInt(config.gas.fallbackGasLimit);
    const reservePerRevertCall = revertGasLimit * kitMaxFee;
    const warnings = [];
    if (paused) warnings.push('ChallengeSponsor is paused. Wait for the organizer before broadcasting.');
    if (vault.pendingExitWei > 0n) warnings.push('ChallengeSponsor vault exit is pending. It no longer sponsors transactions.');
    if (vault.maxGasPriceWei < kitMaxFee) {
      warnings.push(`The kit would sign maxFeePerGas ${ethers.formatUnits(kitMaxFee, 'gwei')} gwei, above the vault cap of ${ethers.formatUnits(vault.maxGasPriceWei, 'gwei')} gwei. The RPC will reject it.`);
    }
    if (revertGasLimit > gasCap) {
      warnings.push(`fallbackGasLimit ${revertGasLimit} exceeds the sponsor's per-transaction cap ${gasCap}. Lower it for the run(0) exercise.`);
    }
    if (config.contracts.referenceApp && target.toLowerCase() !== config.contracts.referenceApp.toLowerCase()) {
      warnings.push(`ChallengeSponsor targets ${target}, but PHAROS_REFERENCE_APP is ${config.contracts.referenceApp}.`);
    }
    const accounts = accountSnapshots
      .filter((snap) => snap.challengeQuota)
      .map((snap) => ({
        slot: snap.slot,
        address: snap.sender,
        granted: snap.challengeQuota.granted ?? null,
        remainingPros: snap.challengeQuota.remainingPros ?? null,
        revertCallsAffordable:
          snap.challengeQuota.remainingWei !== undefined && reservePerRevertCall > 0n
            ? snap.challengeQuota.remainingWei / reservePerRevertCall
            : null,
      }));
    return {
      configured: true,
      address: ethers.getAddress(address),
      paused,
      allowedTarget: target,
      allowedSelector: selector,
      maxGasLimitPerTx: gasCap,
      vaultLockedPros: ethers.formatEther(vault.lockedWei),
      vaultMaxGasPriceGwei: ethers.formatUnits(vault.maxGasPriceWei, 'gwei'),
      vaultPendingExitPros: ethers.formatEther(vault.pendingExitWei),
      kitMaxFeePerGasGwei: ethers.formatUnits(kitMaxFee, 'gwei'),
      reservePerRevertCallPros: ethers.formatEther(reservePerRevertCall),
      accounts,
      warnings,
    };
  } catch (err) {
    return {
      configured: true,
      address,
      error: redactError(err),
      note: 'Could not read ChallengeSponsor. Check PHAROS_CHALLENGE_SPONSOR against the Step 2 guide and retry with a dedicated RPC.',
    };
  }
}

async function cmdActivate(config, flags) {
  const slot = flags.account || 'warmup';
  const { wallet } = loadAccountWallet(slot);
  const rpc = createAtlanticRpc(config);
  try {
    const snapBefore = await captureStateSnapshot(rpc, config, wallet.address, config.contracts.faucetSponsor);
    if (snapBefore.latestNonce > 0n) {
      console.log(
        toJson({
          status: 'ALREADY_ACTIVATED',
          slot,
          address: wallet.address,
          latestNonce: snapBefore.latestNonce,
          balancePros: snapBefore.senderBalancePros,
          note: 'Address already has on-chain history (nonce > 0). Ready for 0x53 gasless transactions.',
        })
      );
      return;
    }

    const gasPrice = BigInt(await rpc.call('eth_gasPrice', []));
    const gasLimit = BigInt(config.gas.activationGasLimit || 21000);
    const activationFeeWei = gasLimit * gasPrice;

    if (snapBefore.senderBalanceWei < activationFeeWei) {
      throw new Error(
        `Address ${wallet.address} has ${snapBefore.senderBalancePros} PROS (nonce=0), which is below the 1-time activation fee (~${ethers.formatEther(activationFeeWei)} PROS). Claim once from the Atlantic faucet, then rerun ./lab activate.`
      );
    }

    if (!flags.broadcast) {
      console.log(
        toJson({
          status: 'ACTIVATION_PREVIEW',
          slot,
          address: wallet.address,
          currentBalancePros: snapBefore.senderBalancePros,
          estimatedOneTimeFeePros: ethers.formatEther(activationFeeWei),
          framing: 'Activate once, run gasless after (0x53 preserves msg.sender with 0 sender gas afterwards).',
          nextStep: `Rerun with --broadcast: ./lab activate --account ${slot} --broadcast`,
        })
      );
      return;
    }

    const connected = wallet.connect(rpc.provider);
    const txResp = await connected.sendTransaction({
      to: wallet.address,
      value: 0n,
      gasLimit,
      maxFeePerGas: gasPrice,
      maxPriorityFeePerGas: 0n,
    });
    const receipt = await waitReceipt(rpc, txResp.hash, config.gas.receiptTimeoutSeconds);
    const snapAfter = await captureStateSnapshot(rpc, config, wallet.address, config.contracts.faucetSponsor);

    const out = {
      status: BigInt(receipt.status) === 1n ? 'ACTIVATED_OK' : 'ACTIVATION_FAILED',
      slot,
      address: wallet.address,
      txHash: txResp.hash,
      explorerUrl: `${config.network.explorerUrl}/tx/${txResp.hash}`,
      nonceAfter: snapAfter.latestNonce,
      balanceAfterPros: snapAfter.senderBalancePros,
    };
    const file = await saveLocalReport('activate', out);
    console.log(toJson(out));
    console.log(`\nSaved local report: ${file}`);
  } finally {
    rpc.destroy();
  }
}

async function executeSponsoredStep(rpc, config, wallet, params, broadcast) {
  const pendingCheck = await rpc.checkPendingCap(wallet.address);
  if (pendingCheck.atCap) {
    throw new Error(
      `Sender ${wallet.address} has ${pendingCheck.inFlightCount} pending txs (public RPC cap is 64). Wait for confirmations before broadcasting.`
    );
  }
  return submitSponsoredStep(rpc, config, wallet, params, { broadcast });
}

async function cmdWarmup(config, flags) {
  const slot = flags.account || 'warmup';
  const { wallet } = loadAccountWallet(slot);
  const rpc = createAtlanticRpc(config);
  const payer = config.contracts.faucetSponsor;
  // Safe zero-value target for warmup: call FaucetSponsor.currentPeriod() (read-only view, always succeeds with 0 value)
  const validTo = flags.to ? ethers.getAddress(flags.to) : payer;
  const validData = flags.data || ethers.id('currentPeriod()').slice(0, 10);

  try {
    console.log(`=== Pharos Atlantic Step 1 Warmup (Account [${slot}]: ${wallet.address}) ===`);
    await askPrediction(
      `[Warmup 1/2 — Valid 0x53 Sponsored Call via FaucetSponsor]\n` +
        `If gasLimit (+20% buffer) reserves 0.00012 PROS upfront, while actual execution uses 48,000 gas (0.000048 PROS),\n` +
        `how are Sender balance, FaucetSponsor daily quota, and SponsorRegistry pool debited?`,
      [1, 2, 3],
      2,
      'Sender pays 0 PROS; FaucetSponsor.willPay deducts upfront gasLimit*effectiveGasPrice from your daily quota (whereas strict policies like ChallengeSponsor reserve gasLimit*maxFeePerGas), while SponsorRegistry settles actual gasUsed*effectiveGasPrice.',
      Boolean(flags.ci)
    );

    const happyStep = await executeSponsoredStep(
      rpc,
      config,
      wallet,
      {
        label: 'warmup-1-valid-sponsored-tx',
        payer,
        to: validTo,
        data: validData,
        value: 0n,
        payerData: '0x',
      },
      Boolean(flags.broadcast)
    );

    if (flags.broadcast && happyStep.forensics?.classification !== 'SPONSORED_EXECUTION_SUCCESS') {
      const file = await saveLocalReport('warmup', { steps: [happyStep] });
      throw new Error(`Warmup success was not confirmed. Inspect the report before retrying: ${file}`);
    }
    const [latestBlock, liveGasPriceHex] = await Promise.all([
      rpc.call('eth_getBlockByNumber', ['latest', false]),
      rpc.call('eth_gasPrice', []),
    ]);
    const liveGasPrice = BigInt(liveGasPriceHex);
    const baseFee = latestBlock?.baseFeePerGas ? BigInt(latestBlock.baseFeePerGas) : liveGasPrice;
    const tip = ethers.parseUnits(String(config.gas.defaultTipGwei || 0), 'gwei');
    const configuredMaxFee = ethers.parseUnits(String(config.gas.defaultMaxFeeGwei || 1), 'gwei');
    const floorFee = liveGasPrice > baseFee + tip ? liveGasPrice : baseFee + tip;
    const maxFee = configuredMaxFee >= floorFee ? configuredMaxFee : floorFee;
    // FaucetSponsor reserves gasLimit * min(maxFeePerGas, block.basefee + effectivePriorityFeePerGas).
    const effectivePrice = maxFee < baseFee + tip ? maxFee : baseFee + tip;
    const rawOverQuotaGas =
      ethers.parseEther('0.015') / (effectivePrice > 0n ? effectivePrice : 1_000_000_000n);
    const overQuotaGasLimit = rawOverQuotaGas > 19_000_000n ? 19_000_000n : rawOverQuotaGas;

    await askPrediction(
      `[Warmup 2/2 — Intentional Sponsor Rejection]\n` +
        `Next we craft a 0x53 tx requesting gasLimit = ${overQuotaGasLimit} (~0.015 PROS at the current effective gas price),\n` +
        `which exceeds FaucetSponsor's 0.01 PROS/day allowance while staying under the 20M frame cap. What happens?`,
      [1, 2],
      1,
      'FaucetSponsor.willPay rejects the over-quota upfront budget, declining sponsorship. If included, the failed transaction can charge the sender.',
      Boolean(flags.ci)
    );

    const rejectedStep = await executeSponsoredStep(
      rpc,
      config,
      wallet,
      {
        label: 'warmup-2-over-quota-rejection',
        payer,
        to: validTo,
        data: validData,
        value: 0n,
        payerData: '0x',
        explicitGasLimit: overQuotaGasLimit,
      },
      Boolean(flags.broadcast)
    );

    const out = {
      command: 'warmup',
      broadcast: Boolean(flags.broadcast),
      accountSlot: slot,
      sender: wallet.address,
      steps: [happyStep, rejectedStep],
    };
    if (flags.broadcast && rejectedStep.forensics?.sponsorApproved !== false) {
      out.note = 'Sponsor decline unconfirmed. Inspect the receipt or supply policy-specific admission evidence.';
      process.exitCode = 1;
    }
    const file = await saveLocalReport('warmup', out);
    console.log(toJson(out));
    console.log(`\nSaved local report: ${file}`);
  } finally {
    rpc.destroy();
  }
}

async function cmdProbe(config, mode, flags) {
  if (!['revert', 'spoof', 'direct-willpay'].includes(mode)) {
    throw new Error('Usage: ./lab probe <revert|spoof|direct-willpay> [--account A|C] [--broadcast]');
  }
  const defaultSlot = mode === 'spoof' ? 'C' : 'A';
  const slot = (flags.account || defaultSlot).toUpperCase();
  if (slot === 'B') {
    throw new Error(
      'Refusing to run destructive/negative probes with Account B! Reserve Account B for your clean control sponsored tx.'
    );
  }

  const { wallet } = loadAccountWallet(slot);
  const rpc = createAtlanticRpc(config);
  const payer = resolvePayerAddress(config, flags.payer || 'challenge');
  const successData =
    process.env.PHAROS_REFERENCE_SUCCESS_DATA ||
    new ethers.Interface(['function run(uint256 input)']).encodeFunctionData('run', [1n]);

  try {
    if (mode === 'spoof') {
      const spoofedVictim = flags.victim || '0x000000000000000000000000000000000000BEEF';
      const target = flags.to || config.contracts.referenceApp || payer;
      const spoofedPayerData = ethers.AbiCoder.defaultAbiCoder().encode(['address'], [spoofedVictim]);

      await askPrediction(
        `[Probe: Identity Spoofing in payerData]\n` +
          `Zero-quota Account [${slot}] (${wallet.address}) encodes ${spoofedVictim} inside payerData.\n` +
          `Which address does the payer's willPay(PaymentContext) actually evaluate?`,
        [1, 2],
        2,
        'The Pharos node derives PaymentContext.sender from the signed transaction.',
        Boolean(flags.ci)
      );

      const res = await executeSponsoredStep(
        rpc,
        config,
        wallet,
        {
          label: 'probe-spoof-payerdata',
          payer,
          to: target,
          data: flags.data || successData,
          value: 0n,
          payerData: spoofedPayerData,
        },
        Boolean(flags.broadcast)
      );
      const file = await saveLocalReport('probe-spoof', res);
      console.log(toJson(res));
      console.log(`\nSaved local report: ${file}`);
    } else if (mode === 'revert') {
      const target = flags.to || config.contracts.referenceApp;
      if (!target) {
        throw new Error(
          'Set PHAROS_REFERENCE_APP in .env (or pass --to 0x...) to probe business-layer revert.'
        );
      }
      const revertData =
        flags.data ||
        process.env.PHAROS_REFERENCE_REVERT_DATA ||
        new ethers.Interface(['function run(uint256 input)']).encodeFunctionData('run', [0n]);

      await askPrediction(
        `[Probe: Business-Layer Revert (Input = 0)]\n` +
          `Account [${slot}] sends a valid 0x53 call that passes the payer's willPay, ` +
          `but the target contract reverts during execution. What happens to quota & gas?`,
        [1, 2],
        2,
        'Receipt status is 0x0 (reverted), yet willPay quota deduction persists AND the Payer still pays gasUsed!',
        Boolean(flags.ci)
      );

      const res = await executeSponsoredStep(
        rpc,
        config,
        wallet,
        {
          label: 'probe-business-revert',
          payer,
          to: target,
          data: revertData,
          value: 0n,
          payerData: '0x',
          explicitGasLimit: flags['gas-limit'] || config.gas.fallbackGasLimit,
        },
        Boolean(flags.broadcast)
      );
      const file = await saveLocalReport('probe-revert', res);
      console.log(toJson(res));
      console.log(`\nSaved local report: ${file}`);
    } else if (mode === 'direct-willpay') {
      await askPrediction(
        `[Probe: Direct Self-Paid Call (0x02) to ISponsor.willPay]\n` +
          `Instead of a 0x53 envelope, Account [${slot}] sends a normal EIP-1559 tx calling payer.willPay(ctx) directly.\n` +
          `Who pays gas, and does the node treat this as native sponsorship?`,
        [1, 2],
        1,
        'Standard 0x02 tx charges Sender directly for gas (no SponsorRegistry settlement), and the direct caller can only be trusted to describe its own account.',
        Boolean(flags.ci)
      );

      const iface = new ethers.Interface([`function ${WILLPAY_SIGNATURE} returns (bool)`]);
      const dummyCtx = [
        BigInt(config.network.chainId),
        wallet.address,
        0n,
        100_000n,
        1_000_000_000n,
        0n,
        [[payer, 0n, '0x']],
        '0x',
      ];
      const calldata = iface.encodeFunctionData('willPay', [dummyCtx]);
      const before = await captureStateSnapshot(rpc, config, wallet.address, payer);

      let simResult;
      try {
        const ret = await rpc.call('eth_call', [{ from: wallet.address, to: payer, data: calldata }, 'latest']);
        simResult = { ok: true, returnData: ret };
      } catch (err) {
        simResult = { ok: false, error: redactError(err) };
      }

      const out = {
        label: 'probe-direct-willpay',
        broadcast: Boolean(flags.broadcast),
        sender: wallet.address,
        payer,
        willPaySelector: WILLPAY_SELECTOR,
        readOnlyCallResult: simResult,
        snapshotBefore: before,
      };

      if (flags.broadcast) {
        const gasPrice = BigInt(await rpc.call('eth_gasPrice', []));
        const connected = wallet.connect(rpc.provider);
        const txResp = await connected.sendTransaction({
          to: payer,
          data: calldata,
          gasLimit: 120_000n,
          maxFeePerGas: gasPrice,
          maxPriorityFeePerGas: 0n,
        });
        await waitReceipt(rpc, txResp.hash, config.gas.receiptTimeoutSeconds);
        const after = await captureStateSnapshot(rpc, config, wallet.address, payer);
        out.snapshotAfter = after;
        out.forensics = await inspectTransactionForensics(rpc, config, txResp.hash, { before, after });
      }

      const file = await saveLocalReport('probe-direct-willpay', out);
      console.log(toJson(out));
      console.log(`\nSaved local report: ${file}`);
    }
  } finally {
    rpc.destroy();
  }
}

async function cmdSend(config, flags) {
  const slot = flags.account || 'A';
  const { wallet } = loadAccountWallet(slot);
  const payer = resolvePayerAddress(config, flags.payer || 'targeted');
  const to = ethers.getAddress(flags.to || config.contracts.referenceApp || payer);
  const data =
    flags.data ||
    process.env.PHAROS_REFERENCE_SUCCESS_DATA ||
    new ethers.Interface(['function run(uint256 input)']).encodeFunctionData('run', [1n]);
  const value = flags.value ? BigInt(flags.value) : 0n;
  const payerData = flags['payer-data'] || '0x';
  const explicitGasLimit = flags['gas-limit'] ? BigInt(flags['gas-limit']) : null;

  if (slot.toUpperCase() === 'B' && value > 0n) {
    throw new Error('Safety guard: refusing to send tampered value > 0 from control Account B.');
  }

  const rpc = createAtlanticRpc(config);
  try {
    const res = await executeSponsoredStep(
      rpc,
      config,
      wallet,
      {
        label: `send-slot-${slot.toUpperCase()}`,
        payer,
        to,
        data,
        value,
        payerData,
        explicitGasLimit,
      },
      Boolean(flags.broadcast)
    );
    const file = await saveLocalReport(`send-${slot.toLowerCase()}`, res);
    console.log(toJson(res));
    console.log(`\nSaved local report: ${file}`);
  } finally {
    rpc.destroy();
  }
}

async function cmdInspect(config, txHash) {
  if (!txHash || !/^0x[0-9a-fA-F]{64}$/.test(txHash)) {
    throw new Error('Usage: ./lab inspect <0x-64-char-txHash>');
  }
  const rpc = createAtlanticRpc(config);
  try {
    const forensics = await inspectTransactionForensics(rpc, config, txHash);
    console.log(toJson(forensics));
  } finally {
    rpc.destroy();
  }
}

async function scanWorkspaceForLeakedKeys() {
  const skipDirs = new Set(['node_modules', '.git', 'reports', '.secrets']);
  const skipFiles = new Set(['.env', 'package-lock.json']);
  const envRawKeys = [];
  for (const k of ['PRIVATE_KEY_WARMUP', 'PRIVATE_KEY_A', 'PRIVATE_KEY_B', 'PRIVATE_KEY_C', 'PRIVATE_KEY', 'ORGANIZER_PRIVATE_KEY']) {
    const val = (process.env[k] || '').trim().replace(/^0x/i, '').toLowerCase();
    if (val.length === 64) envRawKeys.push(val);
  }

  const findings = [];
  async function walk(dir) {
    const entries = await readdir(dir, { withFileTypes: true });
    for (const ent of entries) {
      if (ent.isDirectory()) {
        if (!skipDirs.has(ent.name)) await walk(path.join(dir, ent.name));
        continue;
      }
      if (!ent.isFile() || skipFiles.has(ent.name)) continue;
      const full = path.join(dir, ent.name);
      const st = await stat(full);
      if (st.size > 512_000) continue;
      const content = await readFile(full, 'utf8').catch(() => '');
      const lower = content.toLowerCase();
      for (const secret of envRawKeys) {
        if (lower.includes(secret)) {
          findings.push({ file: path.relative(KIT_ROOT, full), reason: 'Matches configured .env private key!' });
        }
      }
      if (/PRIVATE_KEY(?:_WARMUP|_A|_B|_C)?\s*=\s*(?:0x)?[0-9a-fA-F]{64}/.test(content)) {
        findings.push({
          file: path.relative(KIT_ROOT, full),
          reason: 'Contains hardcoded 32-byte PRIVATE_KEY assignment!',
        });
      }
    }
  }
  await walk(KIT_ROOT);
  return findings;
}

async function cmdProofPack(config) {
  const leaks = await scanWorkspaceForLeakedKeys();
  if (leaks.length > 0) {
    throw new Error(
      `[SECURITY BLOCK] Private key leak detected! Remove secrets before packaging:\n${toJson(leaks)}`
    );
  }

  const reportsDir = path.join(KIT_ROOT, 'reports');
  const confirmedTxs = [];
  if (existsSync(reportsDir)) {
    const files = (await readdir(reportsDir)).filter((f) => f.endsWith('.json')).sort();
    for (const f of files) {
      const data = JSON.parse(await readFile(path.join(reportsDir, f), 'utf8'));
      const candidates = data.steps ? data.steps : [data];
      for (const item of candidates) {
        if (item?.forensics?.found) {
          confirmedTxs.push({
            label: item.label || data.command || f,
            ...item.forensics,
          });
        }
      }
    }
  }

  const evidenceDir = path.join(KIT_ROOT, 'evidence');
  await mkdir(evidenceDir, { recursive: true });
  for (const name of ['challenge-01-isolation.json', 'challenge-02-ledger-forensics.json', 'challenge-03-race.json']) {
    const file = path.join(evidenceDir, name);
    if (!existsSync(file)) continue;
    const kata = JSON.parse(await readFile(file, 'utf8'));
    const steps = kata.racers ? kata.racers.map((r) => [r.slot, r]) : Object.entries(kata);
    for (const [label, step] of steps) {
      const receipt = step?.forensics;
      if (receipt?.found && !confirmedTxs.some((tx) => tx.txHash === receipt.txHash)) {
        confirmedTxs.push({ ...receipt, label: `${kata.challenge}/${label}` });
      }
    }
  }
  const summaryPath = path.join(evidenceDir, 'boundary-summary.json');
  const summaryPayload = {
    generatedAt: new Date().toISOString(),
    chainId: config.network.chainId,
    secretScanPassed: true,
    confirmedTransactionCount: confirmedTxs.length,
    transactions: confirmedTxs,
  };
  await writeFile(summaryPath, `${toJson(summaryPayload)}\n`);

  const rows =
    confirmedTxs.length > 0
      ? confirmedTxs
          .map(
            (t) =>
              `| \`${t.label}\` | \`${t.type}\` | ${t.status} | \`${t.sender.slice(0, 10)}...\` | \`${t.actualGasFeePros} PROS\` | ${t.feeBearer} | [${t.txHash.slice(0, 12)}...](${t.explorerUrl}) |`
          )
          .join('\n')
      : '| *(Run challenges with `--broadcast` first)* | - | - | - | - | - | - |';

  const md = `# Submission Boundary & Fee Attribution Proof

- **Environment**: ${config.network.name} (Chain ID \`${config.network.chainId}\`)
- **Secret Scan**: Passed configured-key and assignment checks
- **Attribution Method**: Per-transaction \`0x53\` envelope, \`receipt.gasUsed * effectiveGasPrice\`, sender balance delta, and decoded Payer policy logs (independent of shared Vault balance noise).

## Confirmed On-Chain Transactions

| Step / Boundary | Type | Receipt Status | Sender | Actual Gas Fee | Fee Bearer | Explorer Link |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
${rows}

## Reproduction Commands

\`\`\`bash
cp .env.example .env   # Reviewer populates held-back A / B / C test keys
npm ci
./lab preflight
npm run challenge:01 -- --broadcast
npm run challenge:02 -- --broadcast
\`\`\`
`;
  const proofMdPath = path.join(KIT_ROOT, 'SUBMISSION_PROOF.md');
  await writeFile(proofMdPath, md);

  console.log(
    toJson({
      status: 'PROOF_PACK_READY',
      secretScanPassed: true,
      confirmedTransactions: confirmedTxs.length,
      filesWritten: ['evidence/boundary-summary.json', 'SUBMISSION_PROOF.md'],
    })
  );
}

async function main() {
  const { positional, flags } = parseArgs(process.argv.slice(2));
  const command = positional[0] || 'help';
  if (flags.help || command === 'help') {
    console.log(HELP);
    return;
  }

  const config = await loadKitConfig();
  switch (command) {
    case 'selfcheck':
      await cmdSelfcheck();
      break;
    case 'preflight':
      await cmdPreflight(config);
      break;
    case 'activate':
      await cmdActivate(config, flags);
      break;
    case 'warmup':
      await cmdWarmup(config, flags);
      break;
    case 'probe':
      await cmdProbe(config, positional[1], flags);
      break;
    case 'send':
      await cmdSend(config, flags);
      break;
    case 'inspect':
      await cmdInspect(config, positional[1]);
      break;
    case 'proof-pack':
      await cmdProofPack(config);
      break;
    default:
      throw new Error(`Unknown command "${command}". Run ./lab --help for usage.`);
  }
}

main().catch((err) => {
  console.error(toJson({ error: redactError(err) }));
  process.exitCode = 1;
});
