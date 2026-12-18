import { BeaconPreflightGuard } from './preflight_guard.mjs';
import { DiagnosticReceiptParser } from './receipt_parser.mjs';
import { SponsorPoolMonitor } from './pool_monitor.mjs';
import {
  READ_ONLY_RPC_METHODS,
  createBeaconRpc,
  isTransientRpcError,
  wrapRpcWithRetry,
} from './rpc.mjs';
import * as constants from './constants.mjs';

export {
  BeaconPreflightGuard,
  DiagnosticReceiptParser,
  SponsorPoolMonitor,
  READ_ONLY_RPC_METHODS,
  createBeaconRpc,
  isTransientRpcError,
  wrapRpcWithRetry,
  constants,
};

export {
  TX_TYPE,
  WILLPAY_SELECTOR,
  WILLPAY_SIGNATURE,
  DEFAULT_PUBLIC_ACCOUNTS,
  PREFLIGHT_STAGE,
  PREFLIGHT_REASON,
  CHALLENGE_DECISIONS,
  CHALLENGE_DECISION_DETAILS,
  PROTOCOL_ERROR_HINTS,
  sponsorIface,
  registryIface,
  referenceAppIface,
  challengeIface,
  buildPaymentContext,
  decodeRevertData,
  extractRevertHex,
  isCanonicalTrueReturn,
  isCanonicalFalseReturn,
  toJsonSafe,
  formatPros,
  formatGwei,
} from './constants.mjs';

/**
 * Factory creating all three Beacon modules wired to the same RPC client and network config.
 */
export function createBeacon(rpc, config, options = {}) {
  return {
    preflightGuard: new BeaconPreflightGuard(rpc, config, options.preflight ?? {}),
    receiptParser: new DiagnosticReceiptParser(rpc, config, options.parser ?? {}),
    poolMonitor: new SponsorPoolMonitor(rpc, config, options.monitor ?? {}),
  };
}
