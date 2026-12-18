/**
 * Track 3 Starter — "Activate Once, Run Gasless After" Minimal Agent Loop
 *
 * Demonstrates a clean state machine for autonomous agents or dApp frontends on Pharos Atlantic:
 *   State 1: Check if agent address is activated (`nonce > 0`).
 *   State 2: Perform 1-time self-activation if funded; otherwise surface actionable faucet prompt.
 *   State 3: Execute actions via `0x53` sponsorship while preserving the agent's own `msg.sender`.
 *   State 4: Distinguish sponsor quota exhaustion from target reverts and trigger clean fallback.
 */

import { SponsoredPreflightGuard } from '../02-preflight-guard/preflight_guard.mjs';

export async function runGaslessAgentAction({ rpc, config, agentWallet, payer, to, data, broadcast = false }) {
  const guard = new SponsoredPreflightGuard(rpc, config);
  const check = await guard.validateAndSign(agentWallet, { payer, to, data, value: 0n });

  if (!check.approved) {
    if (check.reasonCode === 'SENDER_NOT_ACTIVATED') {
      return {
        stage: 'NEEDS_ONE_TIME_ACTIVATION',
        agent: agentWallet.address,
        nextAction: 'Fund the sender from the Atlantic faucet, then retry.',
      };
    }
    return {
      stage: 'PREFLIGHT_ABORTED_NO_QUOTA_BURNED',
      agent: agentWallet.address,
      reasonCode: check.reasonCode,
      reason: check.reason,
      detail: check.detail ?? null,
    };
  }

  if (!broadcast) {
    return {
      stage: 'READY_FOR_GASLESS_EXECUTION',
      agent: agentWallet.address,
      txHash: check.signed.hash,
      upfrontReservePros: check.gasPlan.upfrontReservePros,
    };
  }

  // TODO [Builder]: Broadcast `check.signed.raw`, poll receipt, and add quota-exhausted fallback UX!
  const hash = await rpc.call('eth_sendRawTransaction', [check.signed.raw]);
  return {
    stage: 'BROADCASTED_0X53',
    agent: agentWallet.address,
    txHash: hash,
    explorerUrl: `${config.network.explorerUrl}/tx/${hash}`,
  };
}
