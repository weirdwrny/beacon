#!/usr/bin/env node
/**
 * Beacon Read-Only CLI for Pharos Atlantic Sponsored Transactions (0x53)
 *
 * Subcommands:
 *   preflight  Simulate a 0x53 tx via SponsorRegistry, willPay (0x1e0cf379), and eth_call
 *   parse      Decode a Pharos tx hash into who paid gas, quota reserved, and failure reason
 *   monitor    Capture a block-pinned ChallengeSponsor pool & account budget snapshot
 *   diff       Compare ChallengeSponsor remainingBudgetWei across two stated block heights
 *
 * Safety: This CLI is strictly read-only. It never broadcasts transactions and never prints private keys.
 */

import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ethers } from 'ethers';
import {
  listConfiguredAccounts,
  loadKitConfig,
} from '../../../lib/env_and_rpc.mjs';
import {
  BeaconPreflightGuard,
  DEFAULT_PUBLIC_ACCOUNTS,
  DiagnosticReceiptParser,
  SponsorPoolMonitor,
  createBeaconRpc,
  formatGwei,
  formatPros,
  referenceAppIface,
  toJsonSafe,
} from './index.mjs';

const BOOLEAN_FLAGS = new Set(['help', 'json', 'ping', 'strict', 'no-trace', 'no-replay']);
const BOOLEAN_TOKEN_RE = /^(?:true|false|1|0|yes|no|on|off)$/i;

export function parseBooleanFlag(raw, defaultValue = false, flagName = '') {
  if (raw === undefined) return defaultValue;
  if (typeof raw === 'boolean') return raw;
  const normalized = String(raw).trim().toLowerCase();
  if (['true', '1', 'yes', 'on'].includes(normalized)) return true;
  if (['false', '0', 'no', 'off', ''].includes(normalized)) return false;
  throw new Error(
    `Invalid boolean value for ${flagName ? `--${flagName}` : 'flag'}: "${raw}" (expected true or false).`
  );
}

export function parseCliArgs(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === '--') {
      continue;
    }
    if (token.startsWith('--')) {
      const eq = token.indexOf('=');
      if (eq !== -1) {
        const key = token.slice(2, eq);
        const val = token.slice(eq + 1);
        flags[key] = BOOLEAN_FLAGS.has(key) ? parseBooleanFlag(val, false, key) : val;
      } else {
        const key = token.slice(2);
        if (key === 'no-strict') {
          flags.strict = false;
          continue;
        }
        const next = argv[i + 1];
        if (BOOLEAN_FLAGS.has(key)) {
          if (next !== undefined && !next.startsWith('--') && BOOLEAN_TOKEN_RE.test(next)) {
            flags[key] = parseBooleanFlag(next, true, key);
            i += 1;
          } else {
            flags[key] = true;
          }
        } else if (next !== undefined && !next.startsWith('--')) {
          flags[key] = next;
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else if (token === '-h') {
      flags.help = true;
    } else {
      positionals.push(token);
    }
  }
  return { command: positionals[0] || 'help', positionals: positionals.slice(1), flags };
}

function printHelp() {
  console.log(`
Beacon — Pharos Sponsored TX (0x53) Preflight, Forensics & Pool Monitor CLI (Read-Only)

Usage:
  node tracks/02-preflight-guard/beacon/cli.mjs <command> [options]

Commands:
  preflight   Simulate a 0x53 sponsored tx (SponsorRegistry + willPay 0x1e0cf379 + eth_call)
  parse       Decode a tx hash into who paid gas, quota reserved, and failure/revert reason
  monitor     Snapshot ChallengeSponsor remainingBudgetWei & vault health at a pinned block
  diff        Compare ChallengeSponsor remainingBudgetWei between two stated block heights

Common Options:
  --json                 Output structured JSON (safe BigInt serialization for boundary proofs)
  --out <path>           Write JSON report to a file (works with or without --json)
  --timeout-ms <ms>      RPC request timeout in ms (default: 30000)
  --retries <n>          Read-only retry count on transient timeout/5xx errors (default: 3)
  --help, -h             Show this help message

Preflight Options:
  --account <A|B|C|warmup>   Use public address of a configured .env wallet slot (default: A)
  --sender <0x...>           Explicit sender address (overrides --account)
  --payer <alias|0x...>      challenge (default) | faucet | targeted | 0x... address
  --to <alias|0x...>         reference (default) | 0x... target contract address
  --input <uint256>          Encode ReferenceApp.run(input) calldata (default: 1)
  --ping                     Encode ReferenceApp.ping() calldata (tests WrongSelector)
  --data <0x...>             Explicit hex calldata (overrides --input / --ping)
  --value <wei>              Native value in wei (default: 0)
  --gas-limit <uint>         Explicit gas limit override
  --max-fee-gwei <num>       Explicit maxFeePerGas in gwei
  --tip-gwei <num>           Explicit maxPriorityFeePerGas in gwei
  --payer-data <0x...>       Opaque payerData hex (default: 0x)
  --watermark-pros <num>     Min vault locked watermark in PROS (default: 0.5)
  --max-allowed-gas <uint>   Beacon local policy gas cap (default: 500000)
  --strict                   Exit with code 1 when verdict is REJECT or INCONCLUSIVE (useful in CI)

Parse Options:
  parse <0x_tx_hash>         (or --tx <0x_tx_hash>)
  --no-trace                 Skip debug_traceTransaction lookup
  --no-replay                Skip historical revert / checkPayment replay

Monitor & Diff Options:
  --accounts <list>          Comma-separated slots (A,B,C) and/or 0x... addresses (default: A,B,C)
  --block <num|latest>       Pinned block height for monitor (default: latest)
  --before-block <num>       Starting stated block height for diff (required)
  --after-block <num|latest> Ending stated block height for diff (default: latest)
  --sponsor <0x...>          Override ChallengeSponsor address
  --low-pros <num>           Low account budget warning threshold in PROS (default: 0.005)
  --critical-pros <num>      Critical account budget threshold in PROS (default: 0.0015)
  --min-calls <num>          Low remaining calls warning threshold (default: 3)
  --min-vault-pros <num>     Explicit minimum vault locked balance warning in PROS
`.trim());
}

function resolveAddressAlias(value, config, kind) {
  if (!value) return null;
  const lower = String(value).toLowerCase();
  if (kind === 'payer') {
    if (lower === 'challenge') return config.contracts.challengeSponsor;
    if (lower === 'faucet') return config.contracts.faucetSponsor;
    if (lower === 'targeted') return config.contracts.targetedSponsor;
  }
  if (kind === 'to') {
    if (lower === 'reference' || lower === 'referenceapp') return config.contracts.referenceApp;
  }
  return ethers.getAddress(value);
}

function buildAccountSlotMap(config = null, configuredAccounts = null) {
  const bySlot = new Map();

  // 1. Keyless public defaults (from SUBMISSION_PROOF.md) so read-only commands work without .env
  for (const [slot, address] of Object.entries(DEFAULT_PUBLIC_ACCOUNTS)) {
    bySlot.set(slot.toUpperCase(), {
      slot: slot.toUpperCase(),
      address: ethers.getAddress(address),
      source: 'default_public',
    });
  }

  // 2. Optional config.defaultAccounts overrides
  if (config?.defaultAccounts && typeof config.defaultAccounts === 'object') {
    for (const [slot, address] of Object.entries(config.defaultAccounts)) {
      if (typeof address === 'string' && /^0x[0-9a-fA-F]{40}$/.test(address.trim())) {
        bySlot.set(slot.toUpperCase(), {
          slot: slot.toUpperCase(),
          address: ethers.getAddress(address.trim()),
          source: 'config_default',
        });
      }
    }
  }

  // 3. Configured .env private-key slots take precedence when present
  const configured = configuredAccounts ?? listConfiguredAccounts();
  for (const acc of configured) {
    bySlot.set(acc.slot.toUpperCase(), {
      slot: acc.slot.toUpperCase(),
      address: ethers.getAddress(acc.address),
      source: 'env_wallet',
    });
  }

  return bySlot;
}

export function resolveAccountsList(accountsFlag, config = null, configuredAccounts = null) {
  const bySlot = buildAccountSlotMap(config, configuredAccounts);

  if (!accountsFlag) {
    const abc = ['A', 'B', 'C'].filter((s) => bySlot.has(s)).map((s) => bySlot.get(s));
    if (abc.length > 0) return abc;
    return Array.from(bySlot.values());
  }

  return String(accountsFlag)
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
    .map((token) => {
      const upper = token.toUpperCase();
      if (bySlot.has(upper)) {
        return bySlot.get(upper);
      }
      if (/^0x[0-9a-fA-F]{40}$/.test(token)) {
        return { slot: null, address: ethers.getAddress(token), source: 'cli_flag' };
      }
      throw new Error(`Unknown account slot or invalid address: "${token}"`);
    });
}

export function resolveSenderAddress(flags, config = null, configuredAccounts = null) {
  if (flags.sender) {
    return { slot: null, address: ethers.getAddress(flags.sender), source: 'cli_flag' };
  }
  const bySlot = buildAccountSlotMap(config, configuredAccounts);
  const desiredSlot = String(flags.account || 'A').toUpperCase();
  const match = bySlot.get(desiredSlot);
  if (match) return match;
  throw new Error(
    `Account slot "${desiredSlot}" is not configured in .env and has no default public address. Pass --sender 0x... or configure PRIVATE_KEY_${desiredSlot}.`
  );
}

function padRight(str, len) {
  const s = String(str);
  return s.length >= len ? s : s + ' '.repeat(len - s.length);
}

function shortAddr(addr) {
  if (!addr) return 'n/a';
  return `${addr.slice(0, 8)}...${addr.slice(-6)}`;
}

function checkGlyph(val) {
  if (val === true) return 'PASS';
  if (val === false) return 'FAIL';
  return 'SKIP';
}

function formatPreflightHuman(result, requestMeta) {
  const lines = [];
  const verdictTag = result.verdict || (result.allowed ? 'ALLOW' : 'REJECT');
  lines.push(`=== Beacon Preflight Guard: ${verdictTag} ===`);
  lines.push(`Stage:        ${result.stage}`);
  lines.push(`Reason Code:  ${result.reasonCode}`);
  lines.push(`Verdict:      ${result.reason}`);
  if (result.simulationMeta) {
    const hashSuffix = result.simulationMeta.blockHash
      ? ` [${result.simulationMeta.blockHash.slice(0, 12)}...]`
      : '';
    lines.push(
      `Sim Block:    #${result.simulationMeta.blockNumber} (${result.simulationMeta.blockTag})${hashSuffix}`
    );
  }
  if (result.savedQuotaBurn) {
    lines.push('Protection:   SAVED QUOTA BURN (blocked target revert before signing)');
  }
  if (result.rpcError) {
    lines.push(`RPC Error:    ${result.rpcError.code} — ${result.rpcError.message}`);
  }
  if (result.remediation) {
    lines.push(`Remediation:  ${result.remediation}`);
  }

  lines.push('');
  lines.push('--- Request ---');
  lines.push(`Sender:       ${requestMeta.senderLabel}`);
  lines.push(`Payer:        ${requestMeta.payer}`);
  lines.push(`Target:       ${requestMeta.to || '(contract creation)'}`);
  lines.push(`Calldata:     ${requestMeta.callSummary} (${requestMeta.data.slice(0, 10)})`);
  lines.push(`Value:        ${formatPros(BigInt(requestMeta.value))}`);
  lines.push(`Payer Data:   ${requestMeta.payerData}`);

  lines.push('');
  lines.push('--- Check Pipeline ---');
  lines.push(`1. Payer Contract:     [${checkGlyph(result.checks.payerIsContract)}]`);
  lines.push(`2. Sender Activated:   [${checkGlyph(result.checks.senderActivated)}]`);
  lines.push(`3. Registry Admission: [${checkGlyph(result.checks.registryAdmission)}]`);
  lines.push(`4. Gas Sizing (+20%):  [${checkGlyph(result.checks.gasSizing)}]`);
  lines.push(`5. willPay 0x1e0cf379: [${checkGlyph(result.checks.willPay)}]`);
  lines.push(`6. Target eth_call:    [${checkGlyph(result.checks.targetSimulation)}]`);

  if (result.registry) {
    lines.push('');
    lines.push('--- SponsorRegistry ---');
    lines.push(`Locked Balance: ${formatPros(result.registry.lockedBalanceWei)} (local floor: ${formatPros(result.registry.minPoolWatermarkWei)})`);
    if (result.registry.requiredBalanceWei !== null && result.registry.requiredBalanceWei !== undefined) {
      lines.push(
        `Water Level:    ${formatPros(result.registry.requiredBalanceWei)} (${result.registry.waterLevelBasis}, headroom: ${formatPros(result.registry.headroomWei)})`
      );
    } else if (result.registry.waterLevelBasis) {
      lines.push(`Water Level:    unavailable (${result.registry.waterLevelBasis})`);
    }
    lines.push(`Max Gas Price:  ${formatGwei(result.registry.maxGasPriceWei)}`);
    lines.push(`Pending Exit:   ${formatPros(result.registry.pendingExitWei)}`);
  }

  if (result.gasPlan) {
    lines.push('');
    lines.push('--- Gas & Upfront Reservation ---');
    lines.push(`Estimated Gas:  ${result.gasPlan.estimatedGas !== null ? result.gasPlan.estimatedGas.toString() : 'failed (fallback used for policy check)'}`);
    lines.push(`Gas Limit:      ${result.gasPlan.gasLimit.toString()}${result.gasPlan.estimateGasCeiling ? ` (sponsor cap: ${result.gasPlan.estimateGasCeiling})` : ''}`);
    lines.push(`Max Fee:        ${formatGwei(result.gasPlan.maxFeePerGas)} (tip: ${formatGwei(result.gasPlan.maxPriorityFeePerGas)})`);
    lines.push(`Upfront Reserve:${' '}${formatPros(result.gasPlan.upfrontReserveWei)}`);
  }

  if (result.willPay) {
    lines.push('');
    lines.push(`--- willPay (${result.willPay.selector}) ---`);
    lines.push(`Approved:       ${result.willPay.approved ? 'YES (canonical true)' : 'NO'}`);
    lines.push(`Call Mode:      ${result.willPay.callMode}`);
    if (result.willPay.challengeCheck) {
      const cc = result.willPay.challengeCheck;
      lines.push(`ChallengeCheck: ${cc.decision} (reserve: ${formatPros(cc.reserveWei)}, remaining: ${formatPros(cc.remainingWei)})`);
    }
    if (result.willPay.revert) {
      lines.push(`willPay Revert: ${result.willPay.revert.message}`);
    }
  }

  if (result.revert && result.stage === 'TARGET_SIMULATION') {
    lines.push('');
    lines.push('--- Target Revert Decoded ---');
    lines.push(`Error:          ${result.revert.message}`);
    if (result.revert.selector) {
      lines.push(`Selector:       ${result.revert.selector}`);
    }
  }

  return lines.join('\n');
}

function formatParseHuman(report) {
  const lines = [];
  if (!report.found) {
    lines.push('=== Beacon Diagnostic Receipt Parser ===');
    lines.push(`Tx Hash:  ${report.txHash}`);
    lines.push(`Status:   ${report.status}`);
    lines.push(`Note:     ${report.failure?.explanation || 'Receipt not found.'}`);
    return lines.join('\n');
  }

  const { summary, whoPaid, gasAndFees, quota, failure } = report;
  lines.push(`=== Beacon Diagnostic Receipt Parser: ${summary.status} ===`);
  lines.push(`Tx Hash:      ${summary.txHash}`);
  lines.push(`Explorer:     ${summary.explorerUrl || 'n/a'}`);
  lines.push(`Block / Idx:  #${summary.blockNumber} (tx index ${summary.transactionIndex})`);
  lines.push(`Type:         ${summary.txType} (${summary.isSponsored ? 'Pharos Sponsored 0x53' : 'Standard'})`);
  lines.push(`Sender:       ${summary.sender}`);
  lines.push(`Target (to):  ${summary.to || '(contract creation)'}`);
  lines.push(`Payer:        ${summary.payer || 'none'}`);

  lines.push('');
  lines.push('--- Who Paid Gas ---');
  lines.push(`Fee Bearer:   ${whoPaid.party} — ${whoPaid.label}`);
  if (whoPaid.confidence) {
    lines.push(`Confidence:   ${whoPaid.confidence}`);
  }
  if (Array.isArray(whoPaid.evidenceSources) && whoPaid.evidenceSources.length > 0) {
    lines.push(`Evidence:     ${whoPaid.evidenceSources.join(', ')}`);
  }
  if (Array.isArray(whoPaid.conflictingEvidence) && whoPaid.conflictingEvidence.length > 0) {
    lines.push(`Conflicts:    ${whoPaid.conflictingEvidence.join(' | ')}`);
  }
  lines.push(`Sender Delta: ${whoPaid.senderBalanceDeltaWei !== null ? formatPros(whoPaid.senderBalanceDeltaWei) : 'unavailable'} (source: ${whoPaid.senderDeltaSource}${whoPaid.senderDeltaScope ? `, scope: ${whoPaid.senderDeltaScope}` : ''})`);
  if (whoPaid.balanceDeltaCaveat) {
    lines.push(`Delta Note:   ${whoPaid.balanceDeltaCaveat}`);
  }
  lines.push(`Tx Value:     ${formatPros(whoPaid.txValueWei)}`);

  lines.push('');
  lines.push('--- Gas & Quota Accounting ---');
  lines.push(
    `Gas Used:     ${gasAndFees.gasUsed.toString()}${gasAndFees.gasLimit !== null ? ` / ${gasAndFees.gasLimit.toString()} (${gasAndFees.gasUsedPercent}%)` : ''}${gasAndFees.outOfGasLikely ? ' [OUT OF GAS]' : ''}`
  );
  lines.push(`Eff GasPrice: ${formatGwei(gasAndFees.effectiveGasPriceWei)}`);
  lines.push(`Settled Fee:  ${formatPros(gasAndFees.actualGasFeeWei)}`);
  if (gasAndFees.upfrontBudgetWei !== null) {
    lines.push(`Upfront Cap:  ${formatPros(gasAndFees.upfrontBudgetWei)}`);
  }
  if (summary.isSponsored) {
    lines.push(`willPay Ok:   ${quota.sponsorApproved === true ? 'YES' : quota.sponsorApproved === false ? 'NO (declined)' : 'UNRESOLVED'} (source: ${quota.sponsorDecisionSource})`);
    lines.push(`Quota Resv:   ${quota.reservedWei !== null ? formatPros(quota.reservedWei) : 'none (no QuotaReserved log)'}`);
    if (quota.remainingWei !== null) {
      lines.push(`Quota Left:   ${formatPros(quota.remainingWei)}`);
    }
    if (quota.quotaOverheadWei !== null) {
      lines.push(`Over-Reserve: ${formatPros(quota.quotaOverheadWei)} (reserved minus settled gas)`);
    }
    if (quota.quotaBurnedOnRevert) {
      lines.push('Revert Burn:  YES — approved willPay quota deduction survived target revert');
    }
    if (Array.isArray(quota.malformedLogs) && quota.malformedLogs.length > 0) {
      lines.push(`MalformedLog: ${quota.malformedLogs.length} malformed payer log(s) skipped safely`);
    }
  }

  if (failure) {
    lines.push('');
    lines.push('--- Failure / Revert Diagnosis ---');
    lines.push(`Category:     ${failure.category}`);
    if (failure.policyDeclineReason) {
      lines.push(`Policy Deny:  ChallengeSponsor.${failure.policyDeclineReason}`);
    }
    if (failure.revert) {
      lines.push(`Revert Data:  ${failure.revert.message}`);
    }
    lines.push(`Explanation:  ${failure.explanation}`);
  }

  if (report.replayDiagnostics?.performed) {
    lines.push('');
    lines.push(`Replay Note:  ${report.replayDiagnostics.disclaimer}`);
  }

  if (Array.isArray(report.limitations) && report.limitations.length > 0) {
    lines.push('');
    lines.push('--- Limitations ---');
    for (const lim of report.limitations) {
      lines.push(`- ${lim}`);
    }
  }

  if (report.remediation) {
    lines.push('');
    lines.push(`Remediation:  ${report.remediation}`);
  }

  return lines.join('\n');
}

function formatMonitorHuman(snap) {
  const lines = [];
  lines.push(`=== Beacon Sponsor Pool Monitor (Block #${snap.blockNumber} / ${snap.blockTag}) ===`);
  lines.push(`Sponsor:      ${snap.sponsorAddress}`);
  lines.push(`Captured At:  ${snap.capturedAt}`);
  const basisNote = snap.reserveBasis
    ? `${snap.reserveBasis.gasLimit} gas @ ${snap.reserveBasis.gasPriceGwei ?? 'n/a'} gwei, source: ${snap.reserveBasis.source}`
    : 'estimate basis';
  lines.push(`Call Reserve: ${formatPros(snap.reservePerCallWei)} per call (${basisNote})`);

  lines.push('');
  lines.push('--- Vault & Policy Health ---');
  lines.push(`Paused:       ${snap.vault.paused ? 'YES (PAUSED!)' : 'No'}`);
  lines.push(`Vault Locked: ${formatPros(snap.vault.lockedWei)} (cap: ${formatGwei(snap.vault.maxGasPriceWei)})`);
  const wlLabel = snap.vault.waterLevelBasis === 'CONFIRMED_PROTOCOL'
    ? `Confirmed: ${formatPros(snap.vault.waterLevel?.requiredBalanceWei)} (headroom: ${formatPros(snap.vault.waterLevel?.headroomWei)})`
    : snap.vault.waterLevelBasis === 'ESTIMATED_PROTOCOL'
      ? `~${formatPros(snap.vault.estimatedWaterLevelWei)} [estimated] (headroom: ${formatPros(snap.vault.headroomAboveWaterLevelWei)})`
      : 'unavailable (protocol block-gas parameters not configured)';
  lines.push(`Water Level:  ${wlLabel}`);
  lines.push(`Pending Exit: ${formatPros(snap.vault.pendingExitWei)}${snap.vault.pendingExitWei > 0n ? ` (ready block #${snap.vault.exitReadyBlock})` : ''}`);
  lines.push(`Policy Scope: target=${shortAddr(snap.vault.allowedTarget)}, selector=${snap.vault.allowedSelector}, maxGasLimit=${snap.vault.maxGasLimitPerTx}`);

  lines.push('');
  lines.push('--- Account Budgets ---');
  const header = `${padRight('Slot', 6)} ${padRight('Address', 44)} ${padRight('Granted', 9)} ${padRight('Remaining', 20)} ${padRight('~Calls', 8)} Status`;
  lines.push(header);
  lines.push('-'.repeat(header.length + 12));
  for (const a of snap.accounts) {
    lines.push(
      `${padRight(a.slot || '-', 6)} ${padRight(a.address, 44)} ${padRight(a.granted ? 'yes' : 'no', 9)} ${padRight(formatPros(a.remainingBudgetWei), 20)} ${padRight(a.callsAffordable !== null ? a.callsAffordable.toString() : 'n/a', 8)} ${a.status}`
    );
  }

  lines.push('');
  lines.push(`--- Warnings (${snap.warnings.length}) ---`);
  if (snap.warnings.length === 0) {
    lines.push('None — vault and monitored accounts are healthy.');
  } else {
    for (const w of snap.warnings) {
      lines.push(`[${w.severity}] ${w.code}: ${w.message}`);
    }
  }

  return lines.join('\n');
}

function formatDiffHuman(diff) {
  const lines = [];
  lines.push(`=== Beacon Sponsor Pool Diff (Block #${diff.beforeBlock} -> #${diff.afterBlock}) ===`);
  lines.push(`Sponsor:      ${diff.sponsorAddress}`);
  lines.push(`Block Span:   ${diff.blockSpan.toString()} blocks (${diff.beforeBlockTag} -> ${diff.afterBlockTag})`);
  lines.push(`Vault Locked: ${formatPros(diff.vaultDelta.beforeLockedWei)} -> ${formatPros(diff.vaultDelta.afterLockedWei)} (delta: ${formatPros(diff.vaultDelta.lockedDeltaWei)})`);

  lines.push('');
  lines.push('--- Account Budget Deltas ---');
  const header = `${padRight('Slot', 6)} ${padRight('Address', 44)} ${padRight('Before', 20)} ${padRight('After', 20)} ${padRight('Delta', 20)} Status`;
  lines.push(header);
  lines.push('-'.repeat(header.length + 12));
  for (const a of diff.accountDiffs) {
    lines.push(
      `${padRight(a.slot || '-', 6)} ${padRight(a.address, 44)} ${padRight(formatPros(a.beforeWei), 20)} ${padRight(formatPros(a.afterWei), 20)} ${padRight(formatPros(a.deltaWei), 20)} ${a.statusAfter || '-'}`
    );
  }

  lines.push('');
  lines.push(`Evidence:     ${diff.evidenceNote}`);
  if (diff.accountingNote) {
    lines.push(`Accounting:   ${diff.accountingNote}`);
  }

  if (diff.warnings.length > 0) {
    lines.push('');
    lines.push(`--- Active Warnings at #${diff.afterBlock} (${diff.warnings.length}) ---`);
    for (const w of diff.warnings) {
      lines.push(`[${w.severity}] ${w.code}: ${w.message}`);
    }
  }

  return lines.join('\n');
}

async function maybeWriteOutput(outPath, payload) {
  if (!outPath) return;
  const resolved = path.resolve(String(outPath));
  await mkdir(path.dirname(resolved), { recursive: true });
  await writeFile(resolved, `${toJsonSafe(payload)}\n`, 'utf8');
}

async function run() {
  const { command, positionals, flags } = parseCliArgs(process.argv.slice(2));
  if (flags.help || command === 'help') {
    printHelp();
    return;
  }

  const config = await loadKitConfig();
  const rpc = createBeaconRpc(config, {
    ...(flags['timeout-ms'] !== undefined ? { timeoutMs: Number(flags['timeout-ms']) } : {}),
    ...(flags.retries !== undefined ? { maxRetries: Number(flags.retries) } : {}),
  });

  try {
    if (command === 'preflight') {
      const senderInfo = resolveSenderAddress(flags, config);
      const payer = resolveAddressAlias(flags.payer || 'challenge', config, 'payer');
      const to = resolveAddressAlias(flags.to || 'reference', config, 'to');
      const usePing = parseBooleanFlag(flags.ping, false, 'ping');
      const outputJson = parseBooleanFlag(flags.json, false, 'json');
      const strictMode = parseBooleanFlag(flags.strict, false, 'strict');

      let data = flags.data ? ethers.hexlify(flags.data) : null;
      let callSummary = 'raw calldata';
      if (!data) {
        if (usePing) {
          data = referenceAppIface.encodeFunctionData('ping', []);
          callSummary = 'ReferenceApp.ping()';
        } else {
          const inputVal = flags.input !== undefined ? BigInt(flags.input) : 1n;
          data = referenceAppIface.encodeFunctionData('run', [inputVal]);
          callSummary = `ReferenceApp.run(${inputVal})`;
        }
      }

      const value = flags.value !== undefined ? BigInt(flags.value) : 0n;
      const payerData = flags['payer-data'] ? ethers.hexlify(flags['payer-data']) : '0x';

      const guardOptions = {};
      if (flags['watermark-pros'] !== undefined) {
        guardOptions.minPoolWatermarkWei = ethers.parseEther(String(flags['watermark-pros']));
      }
      if (flags['max-allowed-gas'] !== undefined) {
        guardOptions.maxAllowedGasLimit = BigInt(flags['max-allowed-gas']);
      }

      const guard = new BeaconPreflightGuard(rpc, config, guardOptions);
      const txRequest = {
        sender: senderInfo.address,
        payer,
        to,
        data,
        value,
        payerData,
        ...(flags['gas-limit'] !== undefined ? { gasLimit: BigInt(flags['gas-limit']) } : {}),
        ...(flags['max-fee-gwei'] !== undefined
          ? { maxFeePerGas: ethers.parseUnits(String(flags['max-fee-gwei']), 'gwei') }
          : {}),
        ...(flags['tip-gwei'] !== undefined
          ? { maxPriorityFeePerGas: ethers.parseUnits(String(flags['tip-gwei']), 'gwei') }
          : {}),
      };

      const verdict = await guard.evaluate(txRequest);
      const payload = {
        beaconModule: 'PreflightGuard',
        readOnly: true,
        request: {
          slot: senderInfo.slot,
          sender: senderInfo.address,
          payer,
          to,
          data,
          callSummary,
          value,
          payerData,
        },
        verdict,
      };

      await maybeWriteOutput(flags.out, payload);

      if (outputJson) {
        console.log(toJsonSafe(payload));
      } else {
        console.log(
          formatPreflightHuman(verdict, {
            senderLabel: senderInfo.slot
              ? `Account ${senderInfo.slot} (${senderInfo.address})`
              : senderInfo.address,
            payer,
            to,
            data,
            callSummary,
            value,
            payerData,
          })
        );
        if (flags.out) {
          console.log(`\nSaved JSON report: ${path.resolve(String(flags.out))}`);
        }
      }

      if (strictMode && !verdict.allowed) {
        process.exitCode = 1;
      }
      return;
    }

    if (command === 'parse') {
      const txHash = positionals[0] || flags.tx;
      if (!txHash || !/^0x[0-9a-fA-F]{64}$/.test(String(txHash))) {
        throw new Error('Provide a valid 32-byte transaction hash: beacon:parse -- <0x_tx_hash>');
      }

      const noTrace = parseBooleanFlag(flags['no-trace'], false, 'no-trace');
      const noReplay = parseBooleanFlag(flags['no-replay'], false, 'no-replay');
      const outputJson = parseBooleanFlag(flags.json, false, 'json');

      const parser = new DiagnosticReceiptParser(rpc, config, {
        enableTrace: !noTrace,
        enableRevertReplay: !noReplay,
      });
      const report = await parser.parseTxHash(txHash);
      const payload = {
        beaconModule: 'DiagnosticReceiptParser',
        readOnly: true,
        report,
      };

      await maybeWriteOutput(flags.out, payload);

      if (outputJson) {
        console.log(toJsonSafe(payload));
      } else {
        console.log(formatParseHuman(report));
        if (flags.out) {
          console.log(`\nSaved JSON report: ${path.resolve(String(flags.out))}`);
        }
      }
      return;
    }

    if (command === 'monitor') {
      const accounts = resolveAccountsList(flags.accounts, config);
      const outputJson = parseBooleanFlag(flags.json, false, 'json');
      const monitor = new SponsorPoolMonitor(rpc, config, {
        ...(flags.sponsor ? { sponsorAddress: flags.sponsor } : {}),
        ...(flags['low-pros'] !== undefined ? { lowBudgetWei: ethers.parseEther(String(flags['low-pros'])) } : {}),
        ...(flags['critical-pros'] !== undefined
          ? { criticalBudgetWei: ethers.parseEther(String(flags['critical-pros'])) }
          : {}),
        ...(flags['min-calls'] !== undefined ? { minCallsRemaining: Number(flags['min-calls']) } : {}),
        ...(flags['min-vault-pros'] !== undefined
          ? { minVaultLockedWei: ethers.parseEther(String(flags['min-vault-pros'])) }
          : {}),
      });

      const snapshot = await monitor.snapshot({
        accounts,
        blockNumber: flags.block ?? 'latest',
      });
      const payload = {
        beaconModule: 'SponsorPoolMonitor',
        readOnly: true,
        snapshot,
      };

      await maybeWriteOutput(flags.out, payload);

      if (outputJson) {
        console.log(toJsonSafe(payload));
      } else {
        console.log(formatMonitorHuman(snapshot));
        if (flags.out) {
          console.log(`\nSaved JSON report: ${path.resolve(String(flags.out))}`);
        }
      }
      return;
    }

    if (command === 'diff') {
      if (flags['before-block'] === undefined) {
        throw new Error('diff requires --before-block <number> (and optional --after-block <number|latest>).');
      }
      const accounts = resolveAccountsList(flags.accounts, config);
      const outputJson = parseBooleanFlag(flags.json, false, 'json');
      const monitor = new SponsorPoolMonitor(rpc, config, {
        ...(flags.sponsor ? { sponsorAddress: flags.sponsor } : {}),
        ...(flags['low-pros'] !== undefined ? { lowBudgetWei: ethers.parseEther(String(flags['low-pros'])) } : {}),
        ...(flags['critical-pros'] !== undefined
          ? { criticalBudgetWei: ethers.parseEther(String(flags['critical-pros'])) }
          : {}),
        ...(flags['min-calls'] !== undefined ? { minCallsRemaining: Number(flags['min-calls']) } : {}),
        ...(flags['min-vault-pros'] !== undefined
          ? { minVaultLockedWei: ethers.parseEther(String(flags['min-vault-pros'])) }
          : {}),
      });

      const comparison = await monitor.compareBlocks({
        accounts,
        beforeBlock: flags['before-block'],
        afterBlock: flags['after-block'] ?? 'latest',
      });
      const payload = {
        beaconModule: 'SponsorPoolMonitor',
        mode: 'diff',
        readOnly: true,
        ...comparison,
      };

      await maybeWriteOutput(flags.out, payload);

      if (outputJson) {
        console.log(toJsonSafe(payload));
      } else {
        console.log(formatDiffHuman(comparison.diff));
        if (flags.out) {
          console.log(`\nSaved JSON report: ${path.resolve(String(flags.out))}`);
        }
      }
      return;
    }

    throw new Error(`Unknown command "${command}". Run with --help for usage.`);
  } finally {
    rpc.destroy();
  }
}

const isMainModule =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]).toLowerCase() ===
    path.resolve(fileURLToPath(import.meta.url)).toLowerCase();

if (isMainModule) {
  run().catch((err) => {
    console.error(`[Beacon Error] ${err?.message || err}`);
    process.exitCode = 1;
  });
}
