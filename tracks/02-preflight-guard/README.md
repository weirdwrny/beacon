# Beacon — Track 2 Preflight Guard, Receipt Parser & Pool Monitor

**Beacon** extends `tracks/02-preflight-guard` into a reusable, zero-extra-dependency SDK and read-only CLI for **Pharos Atlantic sponsored transactions (`0x53` / `ISponsor.willPay` selector `0x1e0cf379`)**.

## Why Beacon

On Pharos Atlantic (`v0.19.0`, Chain ID `688689`), `willPay` runs and commits **before** the target call:
- If `willPay` approves and the target reverts (e.g., `ReferenceApp.run(0)` -> `ZeroInput()`), the sender's quota is **still decremented** and the payer **still pays gas**.
- If `willPay` declines (e.g., `InsufficientBudget`, `WrongSelector`, `WrongTarget`), the transaction still lands with `status = 0x0`, consumes the sender's nonce, and **charges the sender** for gas up to the decline.
- On-chain fee attribution requires layered evidence (`0x53` receipt type, sender balance delta, `gasUsed * effectiveGasPrice`, and Payer logs) rather than shared `SponsorRegistry` balance deltas alone.

Beacon provides three reusable modules to prevent silent quota burn, explain on-chain outcomes, and monitor sponsor budgets at stated block heights:

1. **`BeaconPreflightGuard`** (`beacon/preflight_guard.mjs`) — 5-stage pre-broadcast simulation (`INPUT_AND_ACCOUNT` -> `REGISTRY_ADMISSION` -> `GAS_SIZING` -> `WILLPAY_POLICY (0x1e0cf379)` -> `TARGET_SIMULATION`). Separates protocol admission blocks, sponsor policy declines, and target reverts before signing. Backwards-compatible `SponsoredPreflightGuard` is preserved in `preflight_guard.mjs`.
2. **`DiagnosticReceiptParser`** (`beacon/receipt_parser.mjs`) — Decodes any Pharos tx hash (via RPC) or raw receipt object (offline) into **who paid gas**, **quota reserved vs. settled fee**, and **exact failure/revert reason** (`ZeroInput()`, `Error(string)`, `Panic`, custom ABI errors, or `ChallengeSponsor` policy declines).
3. **`SponsorPoolMonitor`** (`beacon/pool_monitor.mjs`) — Reads `ChallengeSponsor.remainingBudgetWei`, `granted`, `paused`, and `vaultStatus` pinned to exact stated block heights (`snapshot`, `compareSnapshots`, `compareBlocks`), producing reproducible before/after boundary evidence plus low-budget and vault-health warnings.

## Quick Commands (Read-Only CLI)

> On Windows PowerShell, use `npm.cmd run ...`. Pass CLI flags after `--`.
> Every CLI command is strictly **read-only** and never broadcasts transactions.

```powershell
# Run offline unit tests (no RPC / no broadcast)
npm.cmd run beacon:test

# Monitor Wallets A, B, C & ChallengeSponsor vault health at a pinned block
npm.cmd run beacon:monitor
npm.cmd run beacon:monitor -- --json

# Compare ChallengeSponsor budgets across two stated block heights
npm.cmd run beacon:diff -- --before-block 34745270 --after-block latest --json

# Preflight simulate a sponsored tx (read-only, never signs or broadcasts)
npm.cmd run beacon:preflight -- --account A --input 1
npm.cmd run beacon:preflight -- --account A --input 0
npm.cmd run beacon:preflight -- --account A --ping
npm.cmd run beacon:preflight -- --account C --input 1 --json

# Parse any Pharos Atlantic tx hash into fee attribution, quota, and revert diagnosis
npm.cmd run beacon:parse -- 0x<tx_hash>
npm.cmd run beacon:parse -- 0x<tx_hash> --json
```

## Programmatic SDK Usage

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
