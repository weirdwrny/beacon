# Beacon — Track 2 Modules & CLI Reference

> For the project overview, live burn-block demo, verified Atlantic explorer links, and limitations, see the [root README](../../README.md) and [`SUBMISSION_PROOF.md`](../../SUBMISSION_PROOF.md).

**Beacon** extends `tracks/02-preflight-guard` into reusable, zero-extra-dependency **Modules & CLI** for **Pharos Atlantic sponsored transactions (`0x53` / `ISponsor.willPay` selector `0x1e0cf379`)**.

## Modules Overview

On Pharos Atlantic (`v0.19.0`, Chain ID `688689`), `willPay` runs and commits **before** the target call:
- If `willPay` approves and the target reverts (e.g., `ReferenceApp.run(0)` → `ZeroInput()`), the sender's quota is **still decremented** and the payer **still pays gas**.
- If `willPay` declines (e.g., `InsufficientBudget`, `WrongSelector`, `WrongTarget`, `NonZeroValue`), the transaction still lands with `status = 0x0`, consumes the sender's nonce, and **charges the sender** for gas up to the decline.
- On-chain fee attribution requires layered evidence (`0x53` receipt type, sender balance delta, `gasUsed * effectiveGasPrice`, and Payer logs) rather than shared `SponsorRegistry` balance deltas alone.

Beacon provides three reusable modules to prevent silent quota burn, explain on-chain outcomes honestly, and monitor sponsor budgets at stated block heights:

1. **`BeaconPreflightGuard`** (`beacon/preflight_guard.mjs`) — Pins a single simulation block and runs a 5-stage pre-broadcast pipeline (`INPUT_AND_ACCOUNT` → `REGISTRY_ADMISSION` → `GAS_SIZING` → `WILLPAY_POLICY (0x1e0cf379)` → `TARGET_SIMULATION`) returning **`ALLOW`**, **`REJECT`**, or **`INCONCLUSIVE`**:
   - Validates network config, addresses, calldata, `payerData`, `payerKind` (`contract` / `eoa`), `accessList` (propagated consistently through gas estimation, simulation, and signing), unsafe JS integers, ABI `uint64`/`uint256` bounds, intrinsic gas floor, fee caps, and stale/pending/future nonces before or against the pinned block.
   - Evaluates `SponsorRegistry` admission with centralized gas-price-scaled water-level math (`evaluateSponsorWaterLevel`: `CONFIRMED_PROTOCOL`, `ESTIMATED_PROTOCOL`, or `UNAVAILABLE`) plus configurable local safety floor (`minPoolWatermarkWei`).
   - Separates confirmed EVM reverts and sponsor policy declines from RPC timeouts, network errors, rate limits, unsupported methods/overrides, pruned historical state, malformed responses, and contradictory `willPay` vs. `checkPayment` results (`INCONCLUSIVE`, `savedQuotaBurn: false`, signing blocked).
   - Enforces a simulation freshness policy (`maxSimulationAgeMs`, `maxSimulationBlockDrift`) in `signEvaluatedVerdict()` / `validateAndSign()` so stale or inconclusive evaluations can never be signed. Backwards-compatible `SponsoredPreflightGuard` is preserved in `preflight_guard.mjs`.
2. **`DiagnosticReceiptParser`** (`beacon/receipt_parser.mjs`) — Decodes any Pharos tx hash (via RPC) or raw receipt object (offline) into **who paid gas** with explicit attribution confidence (**`CONFIRMED`**, **`INFERRED`**, **`UNRESOLVED`**), evidence sources, conflicting evidence, verified `QuotaReserved` vs. settled fee overhead, malformed-receipt/log guards, supplementary historical replays (`replayDiagnostics`), limitations, and remediation guidance. Only sets `verifiedByBalanceDelta: true` on isolated single-tx blocks (`sender !== miner`) and never treats ambiguous zero net block deltas or `gasUsed == gasLimit` alone as conclusive proof.
3. **`SponsorPoolMonitor`** (`beacon/pool_monitor.mjs`) — Reads `ChallengeSponsor.remainingBudgetWei`, `granted`, `paused`, and `vaultStatus` pinned to exact stated block heights (`snapshot`, `compareSnapshots`, `compareBlocks`), using pinned block `baseFeePerGas` for reproducible historical affordability math, centralized water-level reporting, duplicate-account deduplication, reversed/mismatched snapshot validation, and explicit net-vs-gross accounting notes.

## Preflight Verdicts & Error Classification

| Verdict | `allowed` | `savedQuotaBurn` | Signing Permitted? | When Emitted |
| :--- | :---: | :---: | :---: | :--- |
| **`ALLOW`** | `true` | `false` | Yes (while fresh) | All validation, admission, policy, and target checks succeeded at the pinned simulation block. |
| **`REJECT`** | `false` | `true` *only* on confirmed approved target revert with quota risk | No | Malformed inputs/fees/nonces, paused/insufficient registry water level, sponsor policy decline, or confirmed target EVM revert. |
| **`INCONCLUSIVE`** | `false` | `false` | No | RPC timeout/network/rate-limit/malformed error, unsupported override/pruned state, contradictory `willPay` vs. `checkPayment`, missing water-level parameters, unpriced fee-sensitive `willPay` ambiguity, or stale simulation. |

## CLI Reference (Read-Only, Keyless Defaults)

> Every CLI command is strictly **read-only**, never broadcasts transactions, and works keyless on a fresh clone (falling back to the public Atlantic A/B/C addresses when `.env` is absent). Pass CLI flags after `--`.

```bash
# Run offline unit tests (25 tests, no RPC / no broadcast)
npm run beacon:test

# Run canonical 0x53 RLP & selector self-check (256 roundtrips)
npm run selfcheck

# Monitor Wallets A, B, C & ChallengeSponsor vault health at a pinned block
npm run beacon:monitor
npm run beacon:monitor -- --json

# Compare ChallengeSponsor budgets across two stated block heights
npm run beacon:diff -- --before-block 34884997 --after-block 34890245 --json

# Preflight simulate a sponsored tx (read-only, never signs or broadcasts)
npm run beacon:preflight -- --account A --input 1
npm run beacon:preflight -- --account A --input 0
npm run beacon:preflight -- --account A --ping
npm run beacon:preflight -- --account C --input 1 --json

# Parse any Pharos Atlantic tx hash into fee attribution, quota, and revert diagnosis
npm run beacon:parse -- 0x<tx_hash>
npm run beacon:parse -- 0x<tx_hash> --json
```

## Programmatic Module Usage

```js
import { loadKitConfig } from '../../lib/env_and_rpc.mjs';
import { createBeacon, createBeaconRpc } from './beacon/index.mjs';

const config = await loadKitConfig();
const rpc = createBeaconRpc(config); // 30s timeout + read-only retry/backoff
const { preflightGuard, receiptParser, poolMonitor } = createBeacon(rpc, config);

// 1. Read-only preflight check (no private key needed)
const verdict = await preflightGuard.evaluate({
  sender: '0x...',
  payer: config.contracts.challengeSponsor,
  to: config.contracts.referenceApp,
  data: '0xa444f5e90000000000000000000000000000000000000000000000000000000000000001',
});

// 2. Parse a transaction receipt
const diagnosis = await receiptParser.parseTxHash('0x...');

// 3. Capture block-pinned before/after budget snapshots
const snap = await poolMonitor.snapshot({ accounts: [{ slot: 'A', address: '0x...' }] });
```
