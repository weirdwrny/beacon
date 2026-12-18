# Beacon — Preflight Guard & Forensic Toolkit for Pharos `0x53` Sponsored Transactions

**Stop upfront `QuotaReserved` revert burns before signing (up to 43.8× settled gas in a live Atlantic run).**

On Pharos Atlantic (`0x53`), if `ISponsor.willPay` (`0x1e0cf379`) approves a sponsored call and the target contract later reverts, the sponsor's upfront `QuotaReserved` allowance is **still permanently deducted** and the payer still settles native gas. In our live Atlantic experiment ([`0x823bcb7d...`](https://atlantic.pharosscan.xyz/tx/0x823bcb7ddf457fe47dd5fb3edd9360a131f71152d64a9d359c55bad02268a568)), an approved revert deducted `0.0015 PROS` of sponsor quota accounting (`150,000 gasLimit × 10 gwei maxFee`) while actual native gas settled from `SponsorRegistry` was `0.000034233 PROS` (`34,233 gasUsed × 1 gwei effectiveGasPrice`)—an observed **43.8×** ratio for that specific transaction's gas limit and fee spread (not a universal multiplier, guaranteed saving, or protocol vulnerability). **Beacon** pins a single simulation block to evaluate transaction validity, registry admission, sponsor policy, and target execution before signing (`ALLOW` / `REJECT` / `INCONCLUSIVE`), then provides confidence-graded forensic receipt attribution and block-pinned pool diffs on-chain.

> **Track 2 Submission · Pharos Atlantic Testnet (Chain ID `688689`)**  
> **Full on-chain proofs & attribution write-up:** [`SUBMISSION_PROOF.md`](./SUBMISSION_PROOF.md) · **Modules & CLI reference:** [`tracks/02-preflight-guard/README.md`](./tracks/02-preflight-guard/README.md) · **Raw challenge evidence:** [`evidence/`](./evidence/)

---

## What I Built vs. Starter Kit

| Scope | Files | What It Contains |
| :--- | :--- | :--- |
| **My Work — Beacon (Track 2 Modules & CLI)** | [`tracks/02-preflight-guard/beacon/`](./tracks/02-preflight-guard/beacon/), [`tracks/02-preflight-guard/preflight_guard.mjs`](./tracks/02-preflight-guard/preflight_guard.mjs), [`tracks/02-preflight-guard/test/beacon.test.mjs`](./tracks/02-preflight-guard/test/beacon.test.mjs), [`tracks/02-preflight-guard/proofs/`](./tracks/02-preflight-guard/proofs/), [`SUBMISSION_PROOF.md`](./SUBMISSION_PROOF.md), [`README.md`](./README.md), [`LICENSE`](./LICENSE) | Block-pinned `BeaconPreflightGuard` (`ALLOW` / `REJECT` / `INCONCLUSIVE`), confidence-graded `DiagnosticReceiptParser` (`CONFIRMED` / `INFERRED` / `UNRESOLVED`), validated `SponsorPoolMonitor`, centralized gas-price-scaled water-level checks, read-only retry RPC client, keyless read-only CLI (`npm run beacon:*`), 25 offline unit tests, and reconciled Atlantic proof artifacts (plus a one-line `reasonCode` fix in [`tracks/03-gasless-agent/gasless_agent_loop.mjs`](./tracks/03-gasless-agent/gasless_agent_loop.mjs)). |
| **Starter Kit Foundation (Challenge Scaffold)** | [`lib/`](./lib/), [`challenges/`](./challenges/), [`contracts/`](./contracts/), [`test/contracts/`](./test/contracts/), [`scripts/`](./scripts/), [`abi/`](./abi/), [`docs/`](./docs/), [`skills/`](./skills/), [`config.atlantic.json`](./config.atlantic.json), [`AGENT.md`](./AGENT.md), [`tracks/01-policy-contract/`](./tracks/01-policy-contract/), [`tracks/03-gasless-agent/`](./tracks/03-gasless-agent/) | Provided `0x53` RLP encoder/decoder, gas sizer, base forensics helpers, `ChallengeSponsor.sol` / `ReferenceApp.sol`, and Challenge Kata 01–03 runners. |

---

## Quick Start & 60-Second Live Burn-Block Demo

No `.env` file or private keys are required to verify tests or run read-only preflight simulations against Pharos Atlantic.

```bash
git clone https://github.com/weirdwrny/beacon.git
cd beacon
npm ci

# 1. Offline verification (25 unit tests + 256 canonical 0x53 RLP roundtrips)
npm run beacon:test
npm run selfcheck

# 2. Keyless read-only live preflight against Pharos Atlantic (blocks a reverting call before signing)
npm run beacon:preflight -- --account A --input 0
```

Running `npm run beacon:preflight -- --account A --input 0` pins a single simulation block on live Atlantic (`688689`), evaluates `ReferenceApp.run(0)` against `ChallengeSponsor`, confirms `willPay` approves while the target reverts with `ZeroInput()`, and blocks signing (`savedQuotaBurn: true` in `--json` mode):

```text
=== Beacon Preflight Guard: REJECT ===
Stage:        TARGET_SIMULATION
Reason Code:  TARGET_EXECUTION_REVERTED
Verdict:      willPay (0x1e0cf379) approved, but target execution reverted with ZeroInput(). Blocked before signing to prevent burning 0.0015 PROS of quota and payer gas.
Sim Block:    #34988230 (0x215e0c6) [0x0e38d034a5...]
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
Locked Balance: 409.988079426 PROS (local floor: 0.5 PROS)
Water Level:    400 PROS (ESTIMATED_PROTOCOL, headroom: 9.988079426 PROS)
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

## Core Modules, Verdict Model & CLI

Beacon extends [`tracks/02-preflight-guard/`](./tracks/02-preflight-guard/) with three zero-extra-dependency modules, a hardened read-only RPC client, and a strictly read-only CLI:

1. **Pre-Sign Preflight Guard ([`preflight_guard.mjs`](./tracks/02-preflight-guard/beacon/preflight_guard.mjs))** — Pins a single simulation block and runs a 5-stage pipeline (`INPUT_AND_ACCOUNT` → `REGISTRY_ADMISSION` → `GAS_SIZING` → `WILLPAY_POLICY [0x1e0cf379]` → `TARGET_SIMULATION`) returning one of three explicit outcomes:
   - **`ALLOW`**: All pre-RPC validation, nonce/fee/access-list checks, registry admission, sponsor policy, and target execution succeeded at the pinned simulation block (`allowed: true`).
   - **`REJECT`**: Confirmed local validation failure, nonce conflict, insufficient registry water level / local safety floor, sponsor policy decline (`WrongSelector`, `InsufficientBudget`, `NonZeroValue`), or confirmed target revert (`ZeroInput()`). `savedQuotaBurn: true` is set **only** when sponsor approval, confirmed target execution revert, and per-sender quota deduction risk are all established.
   - **`INCONCLUSIVE`**: RPC timeout, network failure, rate limit, unsupported RPC method/override, missing historical state, malformed RPC response, contradictory `willPay` vs. `checkPayment` responses, missing protocol water-level parameters, or stale simulation state (`allowed: false`, `savedQuotaBurn: false`, signing blocked).
2. **Diagnostic Receipt Parser ([`receipt_parser.mjs`](./tracks/02-preflight-guard/beacon/receipt_parser.mjs))** — Attributes exact gas payers (**Sender**, **Payer** via `SponsorRegistry`, or **Unknown**) with explicit attribution confidence levels (**`CONFIRMED`**, **`INFERRED`**, **`UNRESOLVED`**), separating transaction-specific proof (`0x53` status, verified Payer/sender/nonce logs) and isolated single-tx block deltas from ambiguous shared-block net balance deltas and supplementary historical replays.
3. **Sponsor Pool Monitor ([`pool_monitor.mjs`](./tracks/02-preflight-guard/beacon/pool_monitor.mjs))** — Captures block-pinned `ChallengeSponsor.remainingBudgetWei` snapshots and validated diffs across exact block heights using historical block `baseFeePerGas`, shared gas-price-scaled water-level math (`evaluateSponsorWaterLevel`), duplicate-account deduplication, reversed/mismatched snapshot guards, and net-vs-gross accounting notes.

See [`tracks/02-preflight-guard/README.md`](./tracks/02-preflight-guard/README.md) for all CLI commands (`beacon:preflight`, `beacon:parse`, `beacon:monitor`, `beacon:diff`), error classifications, and module usage examples.

---

## Verified Atlantic Testnet Results

Every claim below is backed by confirmed Pharos Atlantic (`688689`) receipts, independent `beacon:parse` reports, and a block-pinned budget diff (`#34884997` → `#34890245`):

| Verification / Boundary | Verified Outcome on Atlantic | Explorer & Proof |
| :--- | :--- | :--- |
| **Mandatory Clean Control** (Account B → `ReferenceApp.run(1)`, `0x53`) | **Succeeded (`0x1`) · `PAYER` (`CONFIRMED`)** — Sole tx in `#34886277`; Account B balance changed by `0 PROS`; `ChallengeSponsor` settled `0.000034266 PROS` (`0.00053477 PROS` upfront quota reserved). | [Atlantic Explorer](https://atlantic.pharosscan.xyz/tx/0x3131ceb47edff52e32ce2ab3865ca0f9c8f1e73187d78714bdbe5e5bc71293a5) · [Receipt Parse](./tracks/02-preflight-guard/proofs/parse-b-control.json) |
| **Boundary 1 — Zero-Quota `payerData` Spoof** (Account C spoofing Account A, `0x53`) | **Policy declined (`InsufficientBudget`) · `SENDER` (`CONFIRMED`)** — Sole tx in `#34886004`; protocol bound sender to Account C; Account C paid `0.00002912 PROS`, Account A's quota stayed untouched. | [Atlantic Explorer](https://atlantic.pharosscan.xyz/tx/0x1c3858f953aa033bf68d03f456af14d4f02d4f0620dd21d9e3bd4c3066cb2ec2) · [Receipt Parse](./tracks/02-preflight-guard/proofs/parse-c-spoof-payerdata.json) |
| **Boundary 2 — Non-Zero Value Tampering** (Account A with `value = 1 wei`, `0x53`) | **Policy declined (`NonZeroValue`) · `SENDER` (`INFERRED`)** — Block `#34886093` had 1 other tx, so block delta (`-0.000027399 PROS`) + historical `NonZeroValue` replay yield `INFERRED` confidence (`verifiedByBalanceDelta: false`); Account A retained its full `0.02 PROS` quota at that point. | [Atlantic Explorer](https://atlantic.pharosscan.xyz/tx/0xc6eaac2dce29b9e2bc49ab3ed7a240a9764e6501bf9c5ae00ce23eddbc22ab98) · [Receipt Parse](./tracks/02-preflight-guard/proofs/parse-a-tamper.json) |
| **Boundary 3 — Approved Target Revert Burn** (Account A → `ReferenceApp.run(0)`, `0x53`) | **`willPay` approved, target reverted (`ZeroInput()`) · `PAYER` (`CONFIRMED`)** — Confirmed by transaction-specific `QuotaReserved` log despite 1 other tx in `#34888980`; `ChallengeSponsor` settled `0.000034233 PROS` native gas while **`0.0015 PROS` quota accounting was permanently deducted (~43.8× settled gas on this tx)**. | [Atlantic Explorer](https://atlantic.pharosscan.xyz/tx/0x823bcb7ddf457fe47dd5fb3edd9360a131f71152d64a9d359c55bad02268a568) · [Receipt Parse](./tracks/02-preflight-guard/proofs/parse-a-approved-revert.json) |
| **Boundary 4 — Direct Non-`0x53` `willPay` Call** (Account A, standard EIP-1559 `0x2`) | **Self-paid by Account A (`0.00002995 PROS`) · `SENDER` (`CONFIRMED`)** — Sole tx in `#34889006`; outside `0x53`, native sponsorship did not trigger and Account A's sponsor budget stayed intact. | [Atlantic Explorer](https://atlantic.pharosscan.xyz/tx/0x639ae183dc91bdfcb3e86097f44a9c5546b756abb804f4e1091a35b492f575a5) · [Receipt Parse](./tracks/02-preflight-guard/proofs/parse-a-direct-willpay.json) |
| **Block-Pinned Account Budget Diff** (`#34884997` → `#34890245`, `5,248` blocks) | Account A `-0.0015 PROS`, Account B `-0.00053477 PROS`, Account C `0 PROS` — isolating per-account net budget changes from concurrent shared Vault traffic (`-0.000136998 PROS` total vs. `-0.000068499 PROS` ours). | [Pool Diff Proof](./tracks/02-preflight-guard/proofs/pool-monitor-diff.json) · [Full Write-Up](./SUBMISSION_PROOF.md) |
| **Challenge Kata Verification** (Identity Isolation & Ledger Forensics) | Both Challenge 01 and Challenge 02 passed all on-chain assertions on Atlantic. | [Kata 01 Evidence](./evidence/challenge-01-isolation.json) · [Kata 02 Evidence](./evidence/challenge-02-ledger-forensics.json) |
| **Unit Tests & Canonical `0x53` Self-Check** | **25 / 25 passing** offline unit tests + **256 / 256** canonical `0x53` RLP roundtrips verified (`willPay` selector `0x1e0cf379`). | [`beacon.test.mjs`](./tracks/02-preflight-guard/test/beacon.test.mjs) |

---

## Security Assumptions, Scope & Limitations

- **Simulation state drift & concurrency**: Beacon pins a single simulation block and enforces a freshness policy before signing (`maxSimulationAgeMs` / `maxSimulationBlockDrift`), preventing stale or `INCONCLUSIVE` results from being signed. However, preflight simulation **cannot guarantee** future inclusion or execution: on-chain state (remaining sponsor budget, `baseFeePerGas`, sponsor pause/vault-exit status, pending nonce races, or target contract storage) can still change between signing and block inclusion. Beacon materially reduces revert-burn and failed-tx risk rather than eliminating TOCTOU race conditions.
- **Registry water-level estimation vs. confirmed parameters**: Pharos `SponsorRegistry` on Atlantic (`v0.19.0`) does not expose on-chain getters for `max_txs_per_block` or protocol `max_gas_limit_per_tx`. Beacon computes the gas-price-scaled water level (`gasCapacityFactor × payer.maxGasPrice`) and explicitly labels Atlantic's `20,000,000,000` gas-unit baseline as `ESTIMATED_PROTOCOL` unless confirmed protocol parameters are configured (`CONFIRMED_PROTOCOL`), returning `INCONCLUSIVE` on unknown chains with unavailable parameters.
- **Quota accounting vs. native token expenditure**: The **43.8×** ratio (`0.0015 PROS` quota deduction vs. `0.000034233 PROS` native settled gas) reflects `ChallengeSponsor`'s upfront `gasLimit × maxFeePerGas` accounting on one specific Atlantic transaction (`0x823bcb7d...`) where fallback `gasLimit = 150,000` and `maxFeePerGas = 10 gwei` exceeded the `34,233` gas settled at `1 gwei`. It is a measured single-tx observation—not a universal multiplier, guaranteed saving, or protocol bug.
- **Block-level sender balance deltas & historical replays**: Adjacent-block deltas (`eth_getBalance(sender, block) - eth_getBalance(sender, block - 1)`) capture net block-level changes. `DiagnosticReceiptParser` only sets `verifiedByBalanceDelta: true` on isolated single-tx blocks where `sender !== miner`, downgrades shared-block balance attribution to `INFERRED` or `UNRESOLVED` unless transaction-specific proof (such as `0x53` success or a verified `QuotaReserved` log) exists, and marks historical `eth_call` / `checkPayment` replays as supplementary diagnostics rather than execution trace proof.
- **Packaging**: Beacon is delivered as self-contained, zero-extra-dependency **Modules & CLI** inside this repository (relative ES module imports) rather than a published npm package. Solidity unit tests in [`test/contracts/`](./test/contracts/) require Foundry (`forge`) if you choose to run them locally.

---

## Repository Layout

* [`SUBMISSION_PROOF.md`](./SUBMISSION_PROOF.md) — Complete Atlantic Testnet submission proof, explorer links, initial/final snapshots, and fee-attribution analysis.
* [`tracks/02-preflight-guard/`](./tracks/02-preflight-guard/) — Beacon core modules (`beacon/`), CLI, unit tests (`test/`), and saved live proof JSONs (`proofs/`).
* [`evidence/`](./evidence/) — Raw Kata 01 & Kata 02 broadcast evidence files.
* [`challenges/`](./challenges/), [`contracts/`](./contracts/), [`lib/`](./lib/) — Pharos Atlantic Sponsored TX Challenge starter kit foundation.
* [`LICENSE`](./LICENSE) — MIT License.
