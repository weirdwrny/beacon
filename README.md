# Beacon — Preflight Guard & Forensic Toolkit for Pharos `0x53` Sponsored Transactions

**Stop 43.8× `QuotaReserved` revert burns before signing.**  
On Pharos Atlantic (`0x53`), if `ISponsor.willPay` (`0x1e0cf379`) approves a sponsored call and the target contract later reverts, the sponsor's upfront `QuotaReserved` is **still permanently deducted** and the payer still pays gas—up to **43.8×** the settled gas fee in live Atlantic runs (`0.0015 PROS` burned vs. `0.000034233 PROS` settled). **Beacon** simulates both sponsor policy and target execution before signing to block revert burns, then provides forensic receipt attribution and block-pinned pool diffs on-chain.

> **Track 2 Submission · Pharos Atlantic Testnet (Chain ID `688689`)**  
> **Live demo (paste a wallet, read-only):** https://beacon0x53.vercel.app  
> **Full on-chain proofs & attribution write-up:** [`SUBMISSION_PROOF.md`](./SUBMISSION_PROOF.md) · **Modules & CLI reference:** [`tracks/02-preflight-guard/README.md`](./tracks/02-preflight-guard/README.md) · **Raw challenge evidence:** [`evidence/`](./evidence/)

---

## What I Built vs. Starter Kit

| Scope | Files | What It Contains |
| :--- | :--- | :--- |
| **My Work — Beacon (Track 2 Modules & CLI)** | [`tracks/02-preflight-guard/beacon/`](./tracks/02-preflight-guard/beacon/), [`tracks/02-preflight-guard/preflight_guard.mjs`](./tracks/02-preflight-guard/preflight_guard.mjs), [`tracks/02-preflight-guard/test/beacon.test.mjs`](./tracks/02-preflight-guard/test/beacon.test.mjs), [`tracks/02-preflight-guard/proofs/`](./tracks/02-preflight-guard/proofs/), [`SUBMISSION_PROOF.md`](./SUBMISSION_PROOF.md), [`README.md`](./README.md), [`LICENSE`](./LICENSE) | Five-stage `BeaconPreflightGuard`, `DiagnosticReceiptParser`, block-pinned `SponsorPoolMonitor`, read-only retry RPC client, keyless read-only CLI (`npm run beacon:*`), 17 offline unit tests, and live Atlantic proof artifacts (plus a one-line `reasonCode` bug fix in [`tracks/03-gasless-agent/gasless_agent_loop.mjs`](./tracks/03-gasless-agent/gasless_agent_loop.mjs)). |
| **Starter Kit Foundation (Challenge Scaffold)** | [`lib/`](./lib/), [`challenges/`](./challenges/), [`contracts/`](./contracts/), [`test/contracts/`](./test/contracts/), [`scripts/`](./scripts/), [`abi/`](./abi/), [`docs/`](./docs/), [`skills/`](./skills/), [`config.atlantic.json`](./config.atlantic.json), [`AGENT.md`](./AGENT.md), [`tracks/01-policy-contract/`](./tracks/01-policy-contract/), [`tracks/03-gasless-agent/`](./tracks/03-gasless-agent/) | Provided `0x53` RLP encoder/decoder, gas sizer, base forensics helpers, `ChallengeSponsor.sol` / `ReferenceApp.sol`, and Challenge Kata 01–03 runners. |

---

## Quick Start & 60-Second Live Burn-Block Demo

No `.env` file or private keys are required to verify tests or run read-only preflight simulations against Pharos Atlantic.

```bash
git clone https://github.com/weirdwrny/beacon.git
cd beacon
npm ci

# 1. Offline verification (17 unit tests + 256 canonical 0x53 RLP roundtrips)
npm run beacon:test
npm run selfcheck

# 2. Keyless read-only live preflight against Pharos Atlantic (blocks a reverting call before signing)
npm run beacon:preflight -- --account A --input 0
```

Running `npm run beacon:preflight -- --account A --input 0` simulates `ReferenceApp.run(0)` against `ChallengeSponsor` on live Atlantic (`688689`), detects that `willPay` approves while the target reverts with `ZeroInput()`, and blocks signing (`savedQuotaBurn: true` in `--json` mode):

```text
=== Beacon Preflight Guard: REJECT ===
Stage:        TARGET_SIMULATION
Reason Code:  TARGET_EXECUTION_REVERTED
Verdict:      willPay (0x1e0cf379) approved, but target execution reverted with ZeroInput(). Blocked before signing to prevent burning 0.0015 PROS of quota and payer gas.
Protection:   SAVED QUOTA BURN (blocked target revert before signing)
Remediation:  Fix the target calldata/parameters before retrying; approved reverts still deduct sponsor quota and payer gas on Pharos.

--- Request ---
Sender:       Account A (0xCb296e9093Ad6C925b3b2ca53b54f262B5C01e40)
Payer:        0xfa219F1493D5ee63cEbC266327E40F0A299D431B
Target:       0x8C8bd92385A2945b1C9Dc3e6E33b4b24E09c0983
Calldata:     ReferenceApp.run(0) (0xa444f5e9)
Value:        0 PROS
Payer Data:   0x

--- Check Pipeline ---
1. Payer Contract:     [PASS]
2. Sender Activated:   [PASS]
3. Registry Admission: [PASS]
4. Gas Sizing (+20%):  [FAIL]
5. willPay 0x1e0cf379: [PASS]
6. Target eth_call:    [FAIL]

--- SponsorRegistry ---
Locked Balance: 409.98821649 PROS (watermark: 0.5 PROS)
Max Gas Price:  20.0 gwei
Pending Exit:   0 PROS

--- Gas & Upfront Reservation ---
Estimated Gas:  failed (fallback used for policy check)
Gas Limit:      150000 (sponsor cap: 300000)
Max Fee:        10.0 gwei (tip: 0.0 gwei)
Upfront Reserve: 0.0015 PROS

--- willPay (0x1e0cf379) ---
Approved:       YES (canonical true)
Call Mode:      priced
ChallengeCheck: Approved (reserve: 0.0015 PROS, remaining: 0.0185 PROS)

--- Target Revert Decoded ---
Error:          ZeroInput()
Selector:       0xaf458c07
```

---

## Core Modules & CLI

Beacon extends [`tracks/02-preflight-guard/`](./tracks/02-preflight-guard/) with three zero-extra-dependency modules and a strictly read-only CLI:

1. **Pre-Sign Preflight Guard ([`preflight_guard.mjs`](./tracks/02-preflight-guard/beacon/preflight_guard.mjs))** — Runs a 5-stage pipeline (`INPUT_AND_ACCOUNT` → `REGISTRY_ADMISSION` → `GAS_SIZING` → `WILLPAY_POLICY [0x1e0cf379]` → `TARGET_SIMULATION`) that separates malformed inputs, `SponsorRegistry` admission blocks, `ChallengeSponsor` policy declines (`WrongSelector`, `InsufficientBudget`, `NonZeroValue`), and target reverts (`ZeroInput()`) before a wallet signs.
2. **Diagnostic Receipt Parser ([`receipt_parser.mjs`](./tracks/02-preflight-guard/beacon/receipt_parser.mjs))** — Attributes exact gas payers (**Sender** vs. **Payer** via `SponsorRegistry`) using `0x53` receipt types, adjacent-block sender deltas (with same-block transaction caveats), decoded `QuotaReserved` logs, historical `checkPayment` replays, and revert decoding.
3. **Sponsor Pool Monitor ([`pool_monitor.mjs`](./tracks/02-preflight-guard/beacon/pool_monitor.mjs))** — Captures block-pinned `ChallengeSponsor.remainingBudgetWei` snapshots and diffs across exact block heights using historical block `baseFeePerGas`, isolating individual account spend from concurrent shared Vault traffic.

See [`tracks/02-preflight-guard/README.md`](./tracks/02-preflight-guard/README.md) for all CLI commands (`beacon:preflight`, `beacon:parse`, `beacon:monitor`, `beacon:diff`) and module usage examples.

---

## Verified Atlantic Testnet Results

Every claim below is backed by confirmed Pharos Atlantic (`688689`) receipts, independent `beacon:parse` reports, and a block-pinned budget diff (`#34884997` → `#34890245`):

| Verification / Boundary | Verified Outcome on Atlantic | Explorer & Proof |
| :--- | :--- | :--- |
| **Mandatory Clean Control** (Account B → `ReferenceApp.run(1)`, `0x53`) | **Succeeded (`0x1`)** — Account B balance changed by `0 PROS`; `ChallengeSponsor` settled `0.000034266 PROS` (`0.00053477 PROS` upfront quota reserved). | [Atlantic Explorer](https://atlantic.pharosscan.xyz/tx/0x3131ceb47edff52e32ce2ab3865ca0f9c8f1e73187d78714bdbe5e5bc71293a5) · [Receipt Parse](./tracks/02-preflight-guard/proofs/parse-b-control.json) |
| **Boundary 1 — Zero-Quota `payerData` Spoof** (Account C spoofing Account A, `0x53`) | **Policy declined (`InsufficientBudget`)** — Protocol bound sender to Account C; Account C paid `0.00002912 PROS`, Account A's quota stayed untouched. | [Atlantic Explorer](https://atlantic.pharosscan.xyz/tx/0x1c3858f953aa033bf68d03f456af14d4f02d4f0620dd21d9e3bd4c3066cb2ec2) · [Receipt Parse](./tracks/02-preflight-guard/proofs/parse-c-spoof-payerdata.json) |
| **Boundary 2 — Non-Zero Value Tampering** (Account A with `value = 1 wei`, `0x53`) | **Policy declined (`NonZeroValue`)** — Target did not execute; Account A paid `0.000027399 PROS` and retained its full `0.02 PROS` quota at that point. | [Atlantic Explorer](https://atlantic.pharosscan.xyz/tx/0xc6eaac2dce29b9e2bc49ab3ed7a240a9764e6501bf9c5ae00ce23eddbc22ab98) · [Receipt Parse](./tracks/02-preflight-guard/proofs/parse-a-tamper.json) |
| **Boundary 3 — Approved Target Revert Burn** (Account A → `ReferenceApp.run(0)`, `0x53`) | **`willPay` approved, target reverted (`ZeroInput()`)** — Account A paid `0 PROS`, `ChallengeSponsor` settled `0.000034233 PROS`, and **`0.0015 PROS` quota was permanently burned (43.8× settled gas)**. | [Atlantic Explorer](https://atlantic.pharosscan.xyz/tx/0x823bcb7ddf457fe47dd5fb3edd9360a131f71152d64a9d359c55bad02268a568) · [Receipt Parse](./tracks/02-preflight-guard/proofs/parse-a-approved-revert.json) |
| **Boundary 4 — Direct Non-`0x53` `willPay` Call** (Account A, standard EIP-1559 `0x2`) | **Self-paid by Account A (`0.00002995 PROS`)** — Outside `0x53`, native sponsorship did not trigger and Account A's sponsor budget stayed intact. | [Atlantic Explorer](https://atlantic.pharosscan.xyz/tx/0x639ae183dc91bdfcb3e86097f44a9c5546b756abb804f4e1091a35b492f575a5) · [Receipt Parse](./tracks/02-preflight-guard/proofs/parse-a-direct-willpay.json) |
| **Block-Pinned Account Budget Diff** (`#34884997` → `#34890245`) | Account A `-0.0015 PROS`, Account B `-0.00053477 PROS`, Account C `0 PROS` — isolating per-account spend from concurrent shared Vault noise (`-0.000136998 PROS` total vs. `-0.000068499 PROS` ours). | [Pool Diff Proof](./tracks/02-preflight-guard/proofs/pool-monitor-diff.json) · [Full Write-Up](./SUBMISSION_PROOF.md) |
| **Challenge Kata Verification** (Identity Isolation & Ledger Forensics) | Both Challenge 01 and Challenge 02 passed all on-chain assertions on Atlantic. | [Kata 01 Evidence](./evidence/challenge-01-isolation.json) · [Kata 02 Evidence](./evidence/challenge-02-ledger-forensics.json) |
| **Unit Tests & Canonical `0x53` Self-Check** | **17 / 17 passing** offline unit tests + **256 / 256** canonical `0x53` RLP roundtrips verified (`willPay` selector `0x1e0cf379`). | [`beacon.test.mjs`](./tracks/02-preflight-guard/test/beacon.test.mjs) |

---

## Scope & Limitations

- **Simulation vs. execution state drift**: Preflight evaluates live chain state at simulation time. On-chain conditions—such as a sender's remaining sponsor budget, network gas price or `baseFeePerGas`, sponsor pause/vault-exit status, or target contract storage—can change between simulation and inclusion in a later block. Beacon materially lowers quota-burn and failed-tx risk rather than eliminating race conditions completely.
- **Block-level sender balance deltas**: When attributing gas from `eth_getBalance(sender, block) - eth_getBalance(sender, block - 1)`, other transactions in the same block can also move the sender's native balance. `DiagnosticReceiptParser` inspects the block's transaction count and explicitly reports caveats whenever other transactions share the block or block context is unavailable.
- **Packaging**: Beacon is delivered as self-contained, zero-extra-dependency **Modules & CLI** inside this repository (using relative ES module imports) rather than a standalone published npm package.

---

## Repository Layout

* [`SUBMISSION_PROOF.md`](./SUBMISSION_PROOF.md) — Complete Atlantic Testnet submission proof, explorer links, initial/final snapshots, and fee-attribution analysis.
* [`tracks/02-preflight-guard/`](./tracks/02-preflight-guard/) — Beacon core modules (`beacon/`), CLI, unit tests (`test/`), and saved live proof JSONs (`proofs/`).
* [`evidence/`](./evidence/) — Raw Kata 01 & Kata 02 broadcast evidence files.
* [`challenges/`](./challenges/), [`contracts/`](./contracts/), [`lib/`](./lib/) — Pharos Atlantic Sponsored TX Challenge starter kit foundation.
* [`LICENSE`](./LICENSE) — MIT License.
