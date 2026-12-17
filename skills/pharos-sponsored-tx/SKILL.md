---
name: pharos-sponsored-tx
description: Guide to Pharos sponsored transactions (type 0x53) on Pharos Atlantic testnet v0.19.0 and to writing ISponsor.willPay sponsor contracts. Covers building and sending a transaction whose gas is paid by another account, contract payers and EOA payers, locking funds in SponsorRegistry, previewing with eth_call before sending, diagnosing declines and reverts, judging third-party sponsors, and writing willPay policies: interface and selector 0x1e0cf379, per-sender quota accounting, keeping a payer's transactions parallel, and why approved accounting survives a target revert. Use when the user mentions sponsored transactions, gasless transactions, 0x53, payer, payerData, willPay, ISponsor, sponsor contracts, SponsorRegistry, gas sponsorship, who pays gas, sponsor quotas, sponsor declines, or water level on Pharos.
---

# Pharos sponsored transactions (0x53): Atlantic testnet v0.19.0

> This skill describes Pharos Atlantic testnet **v0.19.0**. If the testnet is upgraded, recheck the `willPay` selector, the `PaymentContext` fields, and the SponsorRegistry address before relying on it.

## Overview

A sponsored transaction is transaction type `0x53`. **The sender signs its own transaction, and gas is paid from another account's (the payer's) locked balance in SponsorRegistry.** The sender is still `msg.sender`, still uses its own nonce, and still pays any `value` itself. Only the gas payer changes.

There are two kinds of payer. The node tells them apart by whether the payer account has code:

| Payer | `payerData` | How the node decides |
| --- | --- | --- |
| Contract (sponsor) | Opaque bytes for the policy, usually `0x` | The node builds a `PaymentContext` from the signed transaction and calls `willPay(ctx)` on the payer, before the target call |
| EOA | 65 bytes `r ‖ s ‖ yParity` | Signature check: it must recover to the payer address |

A sponsor that declines doesn't drop the transaction. A well-formed sponsored transaction is included, gets a receipt with `status = 0x0`, consumes the sender's nonce, and **charges the sender** for the gas used up to the decline. A sender with no balance can't pay for a decline. Preview before sending; see [Preview before sending](#preview-before-sending).

## Pharos Atlantic reference

| Item | Value |
| --- | --- |
| Network version | Atlantic testnet v0.19.0 |
| Chain ID / token | `688689` / `PROS` |
| Public RPC | `https://atlantic.dplabs-internal.com` (500 requests per 5 minutes, 64 pending per sender) |
| Explorer | https://atlantic.pharosscan.xyz |
| SponsorRegistry | `0x6971878d08a820dcd2ac83a879752788ade4f6c5` |
| `willPay` selector | `0x1e0cf379` |
| FaucetSponsor | `0x0873E89858D3B08da1B7Bd63a8846a12FfdB1356`: small per-sender daily allowance |
| TargetedSponsor | `0x78e4F60a08118F57b63f063bAC296cC38a4adA66`: any sender calling an allowlisted contract |

## When to use

- Let users with zero balance send transactions, with your app paying gas.
- Run your own payer: lock funds, set a gas-price cap, withdraw.
- Diagnose a sponsored transaction that the RPC rejected or that landed with `status = 0x0`.
- Decide whether a third-party sponsor contract is safe to use.
- Write a sponsor contract: implement `willPay`, keep quota accounting, and avoid serialising every sponsored transaction.

## Prerequisites

| Requirement | Notes |
| --- | --- |
| Activated sender | On v0.19.0 the sender account must already exist on-chain. Receiving funds once (for example from the faucet) activates it, even at nonce 0 |
| A payer above the water level | See [Running a payer](#running-a-payer) |
| A client that can send raw transactions | ethers, web3.js and viem don't know `0x53` and will reject it or drop the `payer` field. Encode the bytes yourself and use `eth_sendRawTransaction` |
| ethers v6 | The examples use `encodeRlp`, `keccak256` and `Interface` from ethers v6 |

## Transaction format

Envelope:

```
0x53 ‖ rlp([chain_id, nonce, max_priority_fee_per_gas, max_fee_per_gas,
            gas_limit, to, value, data, access_list,
            payer, payer_data,
            y_parity, r, s])
```

Sender digest:

```
sender_digest = keccak256(0x53 ‖ rlp([chain_id, nonce, max_priority_fee_per_gas,
                                     max_fee_per_gas, gas_limit, to, value, data,
                                     access_list, payer, payer_data]))
```

`payer` and `payer_data` are covered by the sender's signature, so nobody can swap the payer in transit.

EOA payer digest (includes `sender` and `gas_limit`, excludes the access list):

```
auth_digest = keccak256(0x53 ‖ 0x00 ‖ rlp([chain_id, sender, nonce,
                                           max_priority_fee_per_gas, max_fee_per_gas,
                                           gas_limit, to, value, data]))
```

The authorization is bound to one specific transaction from one sender. It can't be reused with a different sender, nonce, or target.

The `0x00` after `0x53` is a domain separator. In a transaction preimage the second byte is an RLP list prefix (`0xc0`–`0xff`), never `0x00`. A payer authorization therefore can never be replayed as a sender signature, or the reverse, however the field lists change. Put the two bytes `0x53 0x00` in front of the RLP payload; `0x00` isn't an RLP list item.

Encoding pitfalls:

- Encode envelope `r` and `s` as **minimal RLP integers**, with leading zero bytes stripped. Otherwise about 1 in 128 transactions is rejected with `TX_DECODE_FAILED`. The 65-byte EOA `payer_data` is fixed-length and keeps its zeros.
- `y_parity` is 0 or 1, not 27 or 28 (use ethers' `yParity`, not `v`).
- For contract creation, `to` is the empty string `0x`, not 20 zero bytes.

## Encoder

```js
import { ethers } from 'ethers';

const TX_TYPE = 0x53;
const PAYER_AUTH_MAGIC = 0x00;

// Minimal RLP integers: 0 is the empty string, never 0x00.
const rlpUint = (v) => (BigInt(v) === 0n ? '0x' : ethers.toBeHex(BigInt(v)));
const rlpAddr = (a) => (a ? ethers.getAddress(a).toLowerCase() : '0x');
const rlpAccessList = (list) => (list || []).map(({ address, storageKeys }) =>
  [rlpAddr(address), (storageKeys || []).map((k) => ethers.zeroPadValue(k, 32))]);

function payerAuthDigest(tx, sender) {
  const payload = ethers.encodeRlp([
    rlpUint(tx.chainId), rlpAddr(sender), rlpUint(tx.nonce),
    rlpUint(tx.maxPriorityFeePerGas), rlpUint(tx.maxFeePerGas), rlpUint(tx.gasLimit),
    rlpAddr(tx.to), rlpUint(tx.value || 0), ethers.hexlify(tx.data || '0x'),
  ]);
  return ethers.keccak256(ethers.concat([new Uint8Array([TX_TYPE, PAYER_AUTH_MAGIC]), payload]));
}

function senderDigest(tx, payerData) {
  const payload = ethers.encodeRlp([
    rlpUint(tx.chainId), rlpUint(tx.nonce),
    rlpUint(tx.maxPriorityFeePerGas), rlpUint(tx.maxFeePerGas), rlpUint(tx.gasLimit),
    rlpAddr(tx.to), rlpUint(tx.value || 0), ethers.hexlify(tx.data || '0x'),
    rlpAccessList(tx.accessList), rlpAddr(tx.payer), ethers.hexlify(payerData),
  ]);
  return ethers.keccak256(ethers.concat([new Uint8Array([TX_TYPE]), payload]));
}

const sign = (wallet, digest) => {
  const s = ethers.Signature.from(wallet.signingKey.sign(digest));
  return { r: s.r, s: s.s, yParity: s.yParity };
};

/**
 * tx: { chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gasLimit, to, value,
 *       data, accessList, payer, payerData? }
 * Contract payer: set tx.payer and (optionally) tx.payerData; omit payerWallet.
 * EOA payer: pass payerWallet and omit tx.payerData; this function signs for the payer.
 */
export function signSponsoredTransaction(senderWallet, tx, payerWallet = null) {
  const sender = senderWallet.address;
  const payer = tx.payer || payerWallet.address;
  const filled = { ...tx, payer };

  let payerData;
  if (payerWallet && tx.payerData === undefined) {
    const a = sign(payerWallet, payerAuthDigest(filled, sender));
    payerData = ethers.concat([a.r, a.s, new Uint8Array([a.yParity])]); // fixed 65 bytes
  } else {
    payerData = ethers.getBytes(tx.payerData ?? '0x');                    // contract payer
  }

  const { r, s, yParity } = sign(senderWallet, senderDigest(filled, payerData));
  const raw = ethers.concat([new Uint8Array([TX_TYPE]), ethers.encodeRlp([
    rlpUint(filled.chainId), rlpUint(filled.nonce),
    rlpUint(filled.maxPriorityFeePerGas), rlpUint(filled.maxFeePerGas),
    rlpUint(filled.gasLimit), rlpAddr(filled.to), rlpUint(filled.value || 0),
    ethers.hexlify(filled.data || '0x'), rlpAccessList(filled.accessList),
    rlpAddr(payer), ethers.hexlify(payerData),
    rlpUint(yParity), rlpUint(r), rlpUint(s),                             // r, s stripped
  ])]);

  return { raw: ethers.hexlify(raw), hash: ethers.keccak256(raw), sender, payer };
}
```

## Contract payer (`willPay`)

The payer is a contract implementing `ISponsor.willPay`. There is no payer signature. **The node builds the `PaymentContext` from the signed transaction** and calls `willPay(ctx)` as the sender. `payerData` travels inside the context as opaque bytes. Most sponsors expect `0x`; some read a voucher from it.

```js
const provider = new ethers.JsonRpcProvider(RPC_URL);
const sender = new ethers.Wallet(SENDER_KEY, provider);
const gasPrice = BigInt(await provider.send('eth_gasPrice', []));

const tx = {
  chainId: 688689n,
  nonce: await provider.getTransactionCount(sender.address, 'pending'),
  maxPriorityFeePerGas: 0n,
  maxFeePerGas: gasPrice,
  gasLimit: 150000n,              // size from eth_estimateGas, see below
  to: TARGET, value: 0n, data: CALLDATA, accessList: [],
  payer: SPONSOR_ADDRESS,
  payerData: '0x',
};
const { raw, hash } = signSponsoredTransaction(sender, tx);
await provider.send('eth_sendRawTransaction', [raw]);
```

Practical notes:

- **Size `gasLimit` from an estimate.** Call `eth_estimateGas` with the `payer` and `payerData` fields so the estimate includes `willPay`, then add a buffer (for example ×1.2). Simple sponsored calls on Atlantic use roughly 35,000–80,000 gas, depending on the sponsor.
- **Pass `gas` when estimating against a sponsor that caps `gasLimit`.** Without it, the node estimates with a high default ceiling, the sponsor declines that context, and the estimate fails with `execution reverted`. Set `gas` to the sponsor's cap.
- **Don't inflate `gasLimit`.** Quota sponsors reserve `gasLimit × maxFeePerGas` upfront, so an oversized limit burns quota even though unused gas is refunded.
- **`willPay` runs on the transaction's gas,** within the chain's per-frame limit (at most 20,000,000). A `willPay` that runs out of gas looks like a decline on-chain; the sign is `gasUsed == gasLimit`, whereas a policy decline returns early and leaves gas unused.

## EOA payer

The payer is an ordinary account that signs once for this exact transaction.

```js
const payer = new ethers.Wallet(PAYER_KEY, provider);
const { raw, hash } = signSponsoredTransaction(sender, {
  ...tx, payer: payer.address, payerData: undefined,
}, payer);
```

**`gas_limit` is inside the payer's signed digest.** Estimate first, then have the payer sign. If the estimate changes, the payer must sign again. An old signature with a new gas limit fails with `TX_GAS_PAYER_AUTH_NULL`.

After inclusion, **the sender's balance drops only by `value`**, and the payer's locked balance drops by `gas_used × effective_gas_price`.

## Preview before sending

A decline still costs the sender a nonce and gas, so ask first.

**1. Will a contract payer approve?** Run `willPay` with `eth_call`, using the real sender as `from`, because `msg.sender` is the only identity `willPay` can trust. Build the context from the same fields you will sign:

```js
const WILLPAY = new ethers.Interface([
  'function willPay((uint256 chainId, address sender, uint64 nonce, uint64 gasLimit, ' +
  'uint256 maxFeePerGas, uint256 effectivePriorityFeePerGas, ' +
  '(address to, uint256 value, bytes data)[] calls, bytes payerData) ctx) returns (bool)',
]);
const ctx = {
  chainId: tx.chainId, sender: sender.address, nonce: tx.nonce, gasLimit: tx.gasLimit,
  maxFeePerGas: tx.maxFeePerGas, effectivePriorityFeePerGas: tx.maxPriorityFeePerGas,
  calls: [{ to: tx.to, value: tx.value, data: tx.data }], payerData: tx.payerData,
};
const ret = await provider.call({
  from: sender.address, to: SPONSOR_ADDRESS, data: WILLPAY.encodeFunctionData('willPay', [ctx]),
});
const willing = WILLPAY.decodeFunctionResult('willPay', ret)[0];   // must be true
```

A preview isn't binding. Only the decision at execution counts, and another transaction in the same block can use up a tight budget first.

If a third-party sponsor prices its allowance from `block.basefee` rather than `ctx.maxFeePerGas` (for example, the public `FaucetSponsor` reserves `ctx.gasLimit × min(ctx.maxFeePerGas, block.basefee + ctx.effectivePriorityFeePerGas)`), pass a non-zero `gasPrice` on `eth_call` (`baseFee + min(tip, maxFee - baseFee)`). Standard EVM RPC nodes set `BASEFEE = 0` on unpriced `eth_call` requests (`NoBaseFee`), which makes a `BASEFEE`-priced `willPay` look free when `tip == 0`. For a near-zero-balance sender, pass a balance state override (`{ [sender.address]: { balance: '0xde0b6b3a7640000' } }`) as the third `eth_call` parameter so the node doesn't reject the priced call before `willPay` runs.

**2. Will the transaction itself succeed?** The call objects for `eth_call`, `eth_estimateGas`, `eth_createAccessList` and `debug_traceCall` accept `payer` and `payerData`:

```json
{"from":"0x..","to":"0x..","gas":"0x30d40","data":"0x..",
 "payer":"0x..","payerData":"0x"}
```

Rules:

- `payerData` without `payer` is an error, not ignored.
- `payer` can't be combined with `authorizationList`.
- A zero-address payer returns `TX_GAS_PAYER_AUTH_NULL`.
- Pass `gas` explicitly when simulating an EOA-sponsored transaction, because it is part of the payer's signature.

**3. Can the payer pay?** Read SponsorRegistry:

```js
await registry.lockedBalanceOf(payer);   // locked balance
await registry.maxGasPriceOf(payer);     // payer's gas-price cap; your maxFeePerGas must not exceed it
await registry.withdrawalOf(payer);      // (amount, readyBlock); amount != 0 means it is exiting
```

## Running a payer

Set the cap first, then lock (`setMaxGasPrice`, then `lock`). Both are ordinary self-paid transactions.

```js
const registry = new ethers.Contract('0x6971878d08a820dcd2ac83a879752788ade4f6c5', [
  'function lock() payable',
  'function lockFor(address payer) payable',
  'function setMaxGasPrice(uint256)',
  'function withdraw(uint256)',
  'function claim()',
  'function lockedBalanceOf(address) view returns (uint256)',
  'function maxGasPriceOf(address) view returns (uint256)',
  'function withdrawalOf(address) view returns (uint256,uint256)',
  'function getWithdrawDelayBlocks() view returns (uint256)',
], payerWallet);

await (await registry.setMaxGasPrice(maxGasPrice)).wait();
await (await registry.lock({ value: amount })).wait();
```

**Water level** is the least intuitive rule:

```
water_level = max transactions per block × max gas limit per transaction × this payer's maxGasPrice
```

A payer must be able to cover a full block of sponsored transactions at its own cap before **any** of its transactions are admitted. This lets execution skip per-transaction balance checks and keeps sponsored transactions parallel. **Raising `maxGasPrice` also raises the water level** and can push a payer below it. On Atlantic the live gas price is 10 gwei; a 10 gwei cap needs about 200 PROS locked and a 20 gwei cap about 400 PROS. Ask the chain team for the exact block parameters.

Admission compares the transaction's `max_fee_per_gas` (the cap) against the payer's limit; execution charges the effective price. Because effective ≤ cap, **a transaction admitted on price is never reverted for price at execution.**

A contract payer usually wraps these calls in owner functions (fund and lock, set cap, pause). **Fund before enabling sponsorship**, or the node may admit transactions the payer can't settle.

Exit is **all or nothing**: `withdraw(amount)` requires the entire locked balance. After `getWithdrawDelayBlocks()` blocks (256 on Atlantic, about 6 minutes), call `claim()`. While an exit is pending (`withdrawalOf(payer).amount != 0`), the payer sponsors nothing new.

## Failures and diagnosis

**A. Rejected before inclusion** (the RPC returns an error; no nonce is used):

| Error | Code | Meaning |
| --- | --- | --- |
| `TX_TYPE_NOT_SUPPORT` | — | Sponsored transactions aren't enabled on this chain |
| `TX_GAS_PAYER_AUTH_NULL` | 104 | Zero-address payer, or the EOA signature doesn't recover the payer |
| `TX_SPONSOR_BELOW_WATER_LEVEL` | 159 | The payer's locked balance is below the water level |
| `TX_SPONSOR_GASPRICE_TOO_HIGH` | 160 | The transaction's `max_fee_per_gas` exceeds the payer's `maxGasPrice` |
| `TX_SPONSOR_WITHDRAW_PENDING` | 161 | The payer is exiting |
| `TX_DECODE_FAILED` | — | Non-canonical encoding, most often `r`/`s` with leading zeros |

ethers may replace the real reason with a placeholder such as "could not coalesce error". Read `err.error?.message` for the node's text.

**B. Included with `status = 0x0`** (the nonce is used):

When the sponsor declines, the sender pays the gas used. When the sponsor approved and the target reverted, the payer pays. Compare the sender's balance before and after to tell them apart; an approving quota sponsor's own event also remains in the receipt.

- The contract payer's `willPay` returned false, reverted, or returned something other than ABI `true`.
- `willPay` ran out of gas, so `gasUsed == gasLimit`.
- The target call itself reverted (unrelated to sponsorship).

A decision only counts at execution. The pool also runs `willPay` at admission, but only to infer read/write sets; it never rejects on that result. Check the sender's balance change on the receipt to see who paid.

## Risks of third-party sponsors

**`willPay` is a public function.** During sponsorship the node calls it as the real sender with a context built from the signed transaction. Anyone can also call it directly with any context they like. From that:

1. **Trust `msg.sender`, not the context alone.** A reliable sponsor requires `ctx.sender == msg.sender`, so a direct caller can describe only itself.
2. **`payerData` is chosen by the sender.** Treat it as untrusted input. If it carries a voucher, verify its signature.
3. **`willPay` must be deterministic** for a given context and contract state. If it reads `block.number`, `block.timestamp`, or `blockhash`, or makes external calls, nodes may disagree and users get unexpected failed receipts.
4. **During `willPay`, `msg.sender` is the sender, but the sender agreed only to gas sponsorship.** A sponsor that grants any other power based on `msg.sender` hands it to anyone who names it as payer, and is likely to be drained or broken.
5. **`willPay` writes persist only when it returns canonical `true`.** False, revert, out-of-gas, or a malformed return rolls the whole frame back. A sponsor can't "charge, then decline."
6. **Declines cost the user a nonce and gas.** A sponsor that declines unpredictably burns its users' nonces and balances.

## Choosing a sponsor

There is no on-chain certification or allowlist of payers. "Trusted" means reviewed off-chain.

**In order of preference**

1. A sponsor published or audited by the Pharos team.
2. A sponsor you deployed yourself. If your policy only reads state, declare `willPay` as `view` so the compiler guarantees it has no side effects.
3. A third-party sponsor whose public source passes the checklist below.
4. Otherwise, don't use it.

**Checklist before integrating a third-party sponsor**

- [ ] Source is public and matches the deployed bytecode (compare code hashes).
- [ ] `willPay` is `view`, or its writes are safe under the rollback rules.
- [ ] `willPay` doesn't read `block.number`, `block.timestamp` or `blockhash`, and makes no external calls.
- [ ] `willPay` identifies the sender by `msg.sender` and checks `ctx.sender == msg.sender`.
- [ ] No other function grants power based on `msg.sender`.
- [ ] `lockedBalanceOf(payer)` is comfortably above the water level.
- [ ] `maxGasPriceOf(payer)` covers the `max_fee_per_gas` you will sign.
- [ ] `withdrawalOf(payer).amount == 0` (not exiting).
- [ ] An `eth_call` of `willPay` from the real sender, with your real transaction fields, returns `true`.
- [ ] Its decline rules are clear: when it declines, and that each decline costs you a nonce and gas.

The first four items decide whether it will fail you at random, the fifth whether others can break it, and the rest whether it can pay right now.

## Writing `willPay`

### Interface

```solidity
// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

interface ISponsor {
    struct Call {
        address to;
        uint256 value;
        bytes data;
    }

    struct PaymentContext {
        uint256 chainId;
        address sender;
        uint64  nonce;
        uint64  gasLimit;
        uint256 maxFeePerGas;
        uint256 effectivePriorityFeePerGas;
        Call[]  calls;
        bytes   payerData;
    }

    function willPay(PaymentContext calldata ctx) external returns (bool);
}
```

- **The selector is fixed:** `willPay((uint256,address,uint64,uint64,uint256,uint256,(address,uint256,bytes)[],bytes))` → **`0x1e0cf379`**. Changing any field's order or type changes the selector, and the node will no longer call your contract. Don't modify the struct.
- **Return canonical 32-byte `true`** (31 zero bytes followed by `0x01`). Any other length or value counts as a decline. A normal Solidity `return true` is correct; don't hand-roll assembly returns.
- **`msg.sender` is the real sender** during sponsorship. `ctx.sender` must equal it.
- **`msg.value` is always 0.** The `willPay` frame never transfers value.
- **`willPay` gas comes from the transaction.** The heavier it is, the more gas the sender must allow.

Minimal skeleton:

```solidity
contract MySponsor is ISponsor {
    bool public sponsoring;

    function willPay(PaymentContext calldata ctx) external override returns (bool) {
        if (!sponsoring) return false;
        if (ctx.sender != msg.sender) return false;   // trust only msg.sender
        // ... policy checks ...
        return true;
    }
}
```

**Decline by returning `false`, not by reverting.** Both mean "no" to the node, but `false` lets callers running the same `eth_call` see a clean answer.

If your policy only reads state, **declare `willPay` as `view`** (narrowing the interface is allowed). "No side effects" then becomes a compiler guarantee and the first item on any reviewer's checklist.

### Quota accounting in `willPay`

`willPay` isn't `view`, so it can write state. The node checkpoints the frame:

- Returns canonical `true` → writes **kept**.
- `false`, revert, out-of-gas, or malformed return → **whole frame rolled back**.

"Charge, then decline" is impossible by construction, so you don't need to guard against it. Per-sender counts and budgets can be written directly:

```solidity
event Sponsored(address indexed sender, uint64 nonce, uint256 reservedWei);

mapping(address sender => uint64)  public usedCount;      // one slot per sender
mapping(address sender => uint256) public usedGasBudget;

uint64  public maxCountPerSender;
uint256 public maxGasBudgetPerSender;

function willPay(PaymentContext calldata ctx) external override returns (bool) {
    if (!sponsoring) return false;
    if (ctx.sender != msg.sender) return false;

    uint64 n = usedCount[msg.sender] + 1;
    if (maxCountPerSender != 0 && n > maxCountPerSender) return false;

    // Reserve the worst case. Settlement charges the actual gasUsed × effective price.
    uint256 worst = uint256(ctx.gasLimit) * ctx.maxFeePerGas;
    uint256 spent = usedGasBudget[msg.sender] + worst;
    if (maxGasBudgetPerSender != 0 && spent > maxGasBudgetPerSender) return false;

    usedCount[msg.sender] = n;               // kept only on the true path
    usedGasBudget[msg.sender] = spent;
    emit Sponsored(msg.sender, ctx.nonce, worst);
    return true;
}
```

Two behaviours to know:

1. **The admission-time run doesn't count.** The pool runs `willPay` when a transaction arrives, but only to infer read/write sets. Its writes are discarded and it can't see other transactions in the same block. Admission is optimistic; the binding decision happens once, at execution. A transaction that fit the budget at admission can still be declined if another transaction in the same block used the budget first. Tight-budget sponsors must accept this.
2. **You're metering "I agreed to pay for this transaction," not "this transaction succeeded."** See [Approved, then the target reverts](#approved-then-the-target-reverts).

### Don't serialise your payer

This is the easiest performance trap in contract sponsorship.

**Mechanism:** Pharos executes transactions in parallel and detects conflicts per contract address and storage slot. Every slot `willPay` touches joins **that transaction's** read/write set. Only the registry's balance slots and the payer account itself are special-cased out; **your contract's own storage is all included.** When several transactions write the **same slot**, the scheduler sees a conflict and runs them one after another. Every transaction sponsored by that payer is then serialised, and a popular payer becomes a throughput cliff.

**Don't do this:**

```solidity
uint256 public totalSponsored;        // every transaction writes the same slot
uint256 public remainingBudget;       // same
uint256 public lastSponsoredBlock;    // same, and nondeterministic

totalSponsored += 1;                  // one line removes all parallelism
remainingBudget -= worst;
```

**Do this, in order of preference:**

1. **Shard by sender:** `mapping(address => uint256)`. Different senders write different slots and never conflict. A single sender's transactions are already ordered by nonce, so this costs no extra parallelism. The skeleton above uses this pattern.
2. **Read-only checks, metering off-chain:** `willPay` only reads configuration and its own balances (reads don't conflict), and statistics are emitted as events and aggregated off-chain. **Events don't join the read/write set**, so this is free. Prefer it when eventual consistency is acceptable.
3. **If you need a global quantity, bucket it:** `buckets[uint256(uint160(msg.sender)) % N] += 1` spreads one hot slot over N, cutting conflict probability to about 1/N. Sum the buckets off-chain.
4. **Never store "last sponsored time/block/sender" style globals in `willPay`.** They have no business value and are the most common source of serialisation.

**Key trap:** a decline's rollback **doesn't** remove slots from the read/write set. When `willPay` declines and its writes roll back, those slots still count as writes (the conservative choice, applied identically on every node). "I only write on approval" doesn't save parallelism; choose the keys carefully.

**Self-test:** send one transaction each from **several different senders** at the same moment, all naming your sponsor as payer, so they land in the same block. If their accounting doesn't conflict, block time should be close to a single transaction's. If the sponsor writes a shared slot, the batch degrades into serial execution. Switch to per-sender slots and compare; the difference is the cost of the trap. The Pharos team can also read from node logs whether a payer's transactions were serialised.

### Approved, then the target reverts

The `willPay` frame runs and commits **before** the target call, so a target revert can't reach it:

| Outcome | `willPay` writes | `willPay` events | Target state | Who pays gas |
| --- | --- | --- | --- | --- |
| `willPay` declines | Rolled back | Dropped | Target not run | **Sender** (gas used up to the decline) |
| Approved, target succeeds | Kept | In receipt | Kept | Payer |
| Approved, **target reverts** | **Kept** | **In receipt** | Rolled back | Payer |

The third row is the important one: **when the target reverts, the receipt contains only `willPay`'s logs** (the target's own logs are dropped), the accounting change **still applies**, and the payer still pays `gas_used × effective_gas_price`. This is deliberate: the payer really did pay for this transaction, and erasing that change would hide it from anything reading the receipt.

For your business: **quota is consumed by a failed transaction.** If you need to charge only for successful transactions, you can't do it inside `willPay` (it runs before the target and can't see the result). Compensate off-chain by reading receipt `status`, which is another reason to prefer off-chain metering.

## SponsorRegistry ABI

| Function | Notes |
| --- | --- |
| `lock() payable` | Lock funds for yourself |
| `lockFor(address payer) payable` | Lock funds for another payer |
| `setMaxGasPrice(uint256)` | Set this payer's gas-price cap (**also raises the water level**) |
| `withdraw(uint256 amount)` | Request exit; amount **must equal** the whole locked balance |
| `claim()` | Collect after the delay |
| `lockedBalanceOf(address) view` | Locked balance |
| `maxGasPriceOf(address) view` | Gas-price cap |
| `withdrawalOf(address) view` | `(amount, readyBlock)`; `amount != 0` means exiting |
| `getWithdrawDelayBlocks() view` | Exit delay in blocks |

## `willPay` quick reference

| Item | Value |
| --- | --- |
| Selector | `0x1e0cf379` |
| Signature | `willPay((uint256,address,uint64,uint64,uint256,uint256,(address,uint256,bytes)[],bytes))` |
| Context | Built by the node from the signed transaction; `payerData` is passed through as the last field |
| Accept | Exactly 32 bytes, only the last byte `0x01` |
| Decline | `false` / revert / out-of-gas / malformed return |
| `msg.sender` | Real sender (trusted); must equal `ctx.sender` |
| `msg.value` | Always 0 |
| Gas | From the transaction, within the chain's per-frame limit (at most 20,000,000) |
