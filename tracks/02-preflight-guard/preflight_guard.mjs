/**
 * Track 2 — Beacon (Extended Preflight Guard, Receipt Parser & Sponsor Pool Monitor)
 *
 * Backwards-compatible entry point preserving `SponsoredPreflightGuard` while exporting
 * the full Beacon SDK (`BeaconPreflightGuard`, `DiagnosticReceiptParser`, `SponsorPoolMonitor`,
 * and `createBeacon`).
 *
 * Problem Beacon solves on Pharos Atlantic (0x53 / willPay selector 0x1e0cf379):
 *   1. Pre-broadcast guard: separates protocol admission blocks, willPay policy declines,
 *      and target execution reverts BEFORE signing so users don't burn quota or gas.
 *   2. Diagnostic receipt parser: proves who paid gas, decodes reserved quota vs. settled gas,
 *      and surfaces exact failure/revert causes from receipts, balances, logs, traces, or replays.
 *   3. Sponsor pool monitor: captures reproducible ChallengeSponsor remainingBudgetWei snapshots
 *      and before/after diffs pinned to exact stated block heights with low-budget warnings.
 */

import {
  BeaconPreflightGuard,
  DiagnosticReceiptParser,
  READ_ONLY_RPC_METHODS,
  SponsorPoolMonitor,
  createBeacon,
  createBeaconRpc,
  isTransientRpcError,
  wrapRpcWithRetry,
} from './beacon/index.mjs';

export class SponsoredPreflightGuard extends BeaconPreflightGuard {
  constructor(rpc, config, options = {}) {
    super(rpc, config, options);
  }
}

export {
  BeaconPreflightGuard,
  DiagnosticReceiptParser,
  READ_ONLY_RPC_METHODS,
  SponsorPoolMonitor,
  createBeacon,
  createBeaconRpc,
  isTransientRpcError,
  wrapRpcWithRetry,
};

export * from './beacon/constants.mjs';
