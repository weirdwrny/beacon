# Submission Boundary & Fee Attribution Proof — Beacon (Track 2)

- **Deliverable**: **Beacon** — Track 2 extension of [`tracks/02-preflight-guard/`](tracks/02-preflight-guard/)
- **Environment**: Pharos Atlantic Testnet (Chain ID `688689`, protocol `v0.19.0`, starter kit `v0.20.0+` / `main@1f17005f`)
- **Sponsor & Target Contracts**:
  - `ChallengeSponsor`: `0xfa219F1493D5ee63cEbC266327E40F0A299D431B` (`willPay` selector `0x1e0cf379`)
  - `ReferenceApp`: `0x8C8bd92385A2945b1C9Dc3e6E33b4b24E09c0983` (`run(uint256)` selector `0xa444f5e9`)
  - `FaucetSponsor`: `0x0873E89858D3B08da1B7Bd63a8846a12FfdB1356`
  - `SponsorRegistry`: `0x6971878D08a820dCd2ac83a879752788aDE4F6C5`
- **Attribution Rule**: Per-transaction `0x53` envelope, `receipt.gasUsed * effectiveGasPrice`, adjacent-block & pre/post sender balance deltas (adjusted for `tx.value`), decoded Payer `QuotaReserved` logs, and block-pinned `ChallengeSponsor.remainingBudgetWei` diffs — never shared Vault balance deltas alone.
- **Submission Status**: **COMPLETE** — `challenge:01 -- --broadcast` (`allPassed: true`), `challenge:02 -- --broadcast` (`allPassed: true`), Account B clean control confirmed, all 5 confirmed receipts parsed via `beacon:parse`, and block-pinned before/after budget diff verified (`#34884997` → `#34890245`).
- **Configured Participant Wallets**:
  - **Account A (Experiments)**: `0xCb296e9093Ad6C925b3b2ca53b54f262B5C01e40` — Granted `0.02 PROS` → `0.0185 PROS` remaining (`-0.0015 PROS`)
  - **Account B (Clean Control)**: `0x53669548183cBbAec90c1359eCd57fB656EBc80B` — Granted `0.01 PROS` → `0.00946523 PROS` remaining (`-0.00053477 PROS`)
  - **Account C (Zero-Quota Control)**: `0x08C99d15FcfE8DE28837522CEa4f45e28748d2c1` — Ungranted (`0 PROS` → `0 PROS`, expected)

---

## 1. Engineering Deliverable Summary (`tracks/02-preflight-guard/`)

| Module | File | Purpose |
| :--- | :--- | :--- |
| **Preflight Guard** | [`tracks/02-preflight-guard/beacon/preflight_guard.mjs`](tracks/02-preflight-guard/beacon/preflight_guard.mjs) | Block-pinned 5-stage read-only simulation (`INPUT_AND_ACCOUNT` → `REGISTRY_ADMISSION` → `GAS_SIZING` → `WILLPAY_POLICY [0x1e0cf379]` → `TARGET_SIMULATION`) returning `ALLOW`, `REJECT`, or `INCONCLUSIVE`. Enforces pre-RPC tx/nonce/fee/access-list validation, gas-price-scaled `SponsorRegistry` water-level checks, RPC-vs-revert error classification, contradiction detection, and simulation freshness gating before signing. |
| **Diagnostic Receipt Parser** | [`tracks/02-preflight-guard/beacon/receipt_parser.mjs`](tracks/02-preflight-guard/beacon/receipt_parser.mjs) | Decodes any Pharos tx hash (via RPC) or raw receipt (offline) into gas payer attribution with explicit confidence (`CONFIRMED`, `INFERRED`, `UNRESOLVED`), verified `QuotaReserved` vs. settled fee overhead, conflict detection, supplementary historical `checkPayment` / revert replays, limitations, and remediation guidance. |
| **Sponsor Pool Monitor** | [`tracks/02-preflight-guard/beacon/pool_monitor.mjs`](tracks/02-preflight-guard/beacon/pool_monitor.mjs) | Captures block-pinned `ChallengeSponsor.remainingBudgetWei` snapshots and validated before/after diffs across exact stated block heights using pinned block `baseFeePerGas`, shared gas-price-scaled water-level calculations, duplicate-account deduplication, and net-vs-gross accounting notes. |
| **Read-Only RPC Layer** | [`tracks/02-preflight-guard/beacon/rpc.mjs`](tracks/02-preflight-guard/beacon/rpc.mjs) | Validated timeout/retry/concurrency bounds, chain ID verification (`NETWORK_CHAIN_ID_MISMATCH`), error redaction in retry hooks, and exponential-backoff retries strictly allowlisted to read-only RPC methods (never retries reverts or broadcasts). |
| **Read-Only CLI & Tests** | [`tracks/02-preflight-guard/beacon/cli.mjs`](tracks/02-preflight-guard/beacon/cli.mjs), [`tracks/02-preflight-guard/test/beacon.test.mjs`](tracks/02-preflight-guard/test/beacon.test.mjs) | Human-readable CLI (`beacon:preflight`, `beacon:parse`, `beacon:monitor`, `beacon:diff`) with `--json` / `--out` export; `25/25` offline unit tests passing. |

---

## 2. Initial Snapshots & Reproducible Read-Only Preflight Proofs (Live on Atlantic)

All snapshots and preflight verdicts below were captured strictly read-only (`readOnly: true`, zero transactions broadcast) against Pharos Atlantic (`688689`).

### 2.1 Initial Block-Pinned `SponsorPoolMonitor` Snapshots

| Snapshot Stage | Block Height (`Hex`) | Vault Locked (`20.0 gwei` cap) | Headroom Above ~`400 PROS` Water Level | Account A (`0xCb29...e40`) | Account B (`0x5366...80B`) | Account C (`0x08C9...2c1`) | Artifact |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Pre-Grant Baseline** | `#34799146` (`0x212fe2a`) | `409.989141441 PROS` (`paused: false`, `pendingExit: 0`) | `9.989141441 PROS` (`VAULT_NEAR_ESTIMATED_WATER_LEVEL`) | `0 PROS` (`NOT_GRANTED`) | `0 PROS` (`NOT_GRANTED`) | `0 PROS` (`UNGRANTED_CONTROL`) | [`pool-monitor-snapshot.json`](tracks/02-preflight-guard/proofs/pool-monitor-snapshot.json) |
| **Post-Grant / Pre-Broadcast Baseline** | `#34884997` (`0x2144d85`) | `409.988421987 PROS` (`paused: false`, `pendingExit: 0`) | `9.988421987 PROS` (`VAULT_NEAR_ESTIMATED_WATER_LEVEL`) | `0.02 PROS` (`granted: true`, `HEALTHY`, ~13 calls) | `0.01 PROS` (`granted: true`, `HEALTHY`, ~6 calls) | `0 PROS` (`granted: false`, `UNGRANTED_CONTROL`) | [`pool-monitor-before.json`](tracks/02-preflight-guard/proofs/pool-monitor-before.json) |

### 2.2 Reproducible Read-Only Preflight Proofs (`BeaconPreflightGuard`)

| # | Boundary / Scenario | Sender & Payer | Call | Observed Decision & Reason | Proof Artifact |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1** | **Selector Policy Rejection** (`ChallengeSponsor.WrongSelector`) | Account A → `ChallengeSponsor` | `ReferenceApp.ping()` (`0x5c36b186`) | `REJECT` at `WILLPAY_POLICY` (`WILLPAY_DECLINED`): `willPay (0x1e0cf379)` returned canonical `false`; `checkPayment` returned `WrongSelector` (index `7`, expected `0xa444f5e9`). | [`preflight-wrong-selector.json`](tracks/02-preflight-guard/proofs/preflight-wrong-selector.json) |
| **2** | **Zero-Quota Rejection** (`ChallengeSponsor.InsufficientBudget`) | Account C → `ChallengeSponsor` | `ReferenceApp.run(1)` (`0xa444f5e9`) | `REJECT` at `WILLPAY_POLICY` (`WILLPAY_DECLINED`): `willPay (0x1e0cf379)` returned canonical `false`; `checkPayment` returned `InsufficientBudget` (index `9`, requires `0.0015 PROS`, remaining `0 PROS`). | [`preflight-insufficient-budget.json`](tracks/02-preflight-guard/proofs/preflight-insufficient-budget.json) |
| **3** | **Revert Caught Before Quota Burn** (`FaucetSponsor`, `ZeroInput()`) | Account A → `FaucetSponsor` | `ReferenceApp.run(0)` (`0xa444f5e9`) | `REJECT` at `TARGET_SIMULATION` (`TARGET_EXECUTION_REVERTED`): `willPay (0x1e0cf379)` **approved** (`0x...01`), then target `eth_call` reverted with **`ZeroInput()` (`0xaf458c07`)**. Blocked before signing (`savedQuotaBurn: true`, prevented `0.0015 PROS` quota burn). | [`preflight-faucet-target-revert.json`](tracks/02-preflight-guard/proofs/preflight-faucet-target-revert.json) |
| **4** | **Post-Grant Valid Call Approval** (`ChallengeSponsor`) | Account A → `ChallengeSponsor` | `ReferenceApp.run(1)` (`0xa444f5e9`) | `ALLOW` (`COMPLETE` / `ALLOWED`): `eth_estimateGas = 44,564` → `gasLimit = 53,477` (`+20%`), upfront reserve `0.00053477 PROS`; `willPay` returned canonical `true` (`checkPayment: Approved`) and target `eth_call` succeeded. | [`preflight-challenge-allow.json`](tracks/02-preflight-guard/proofs/preflight-challenge-allow.json) |
| **5** | **Post-Grant Revert Caught Before Quota Burn** (`ChallengeSponsor`, `ZeroInput()`) | Account A → `ChallengeSponsor` | `ReferenceApp.run(0)` (`0xa444f5e9`) | `REJECT` at `TARGET_SIMULATION` (`TARGET_EXECUTION_REVERTED`): `willPay (0x1e0cf379)` **approved** (`checkPayment: Approved`, reserve `0.0015 PROS` against `0.02 PROS` budget), then target `eth_call` reverted with **`ZeroInput()` (`0xaf458c07`)**. Blocked before signing (`savedQuotaBurn: true`). | [`preflight-challenge-target-revert.json`](tracks/02-preflight-guard/proofs/preflight-challenge-target-revert.json) |

---

## 3. Confirmed On-Chain Control & Boundary Evidence (Pharos Atlantic `688689`)

Both [`challenge:01 -- --broadcast`](evidence/challenge-01-isolation.json) (`verdict.allPassed: true`) and [`challenge:02 -- --broadcast`](evidence/challenge-02-ledger-forensics.json) (`verdict.allPassed: true`) completed on Atlantic, producing **5 unique confirmed transactions** (with Account B's clean control reused from [`evidence/b-control.json`](evidence/b-control.json)). Every transaction was independently parsed via `npm run beacon:parse`.

### 3.1 Mandatory Account B Clean Control

| Field | Verified On-Chain Value |
| :--- | :--- |
| **Wallet B Address** | `0x53669548183cBbAec90c1359eCd57fB656EBc80B` |
| **Control Call** | `0x53` → `ReferenceApp.run(1)` (`0xa444f5e9...0001`) via `ChallengeSponsor` (`nonce = 0`, `value = 0`) |
| **Tx Hash / Explorer** | [`0x3131ceb47edff52e32ce2ab3865ca0f9c8f1e73187d78714bdbe5e5bc71293a5`](https://atlantic.pharosscan.xyz/tx/0x3131ceb47edff52e32ce2ab3865ca0f9c8f1e73187d78714bdbe5e5bc71293a5) |
| **Block & Position** | Block `#34886277` (tx index `0`) |
| **Receipt Status & Type** | `0x53` / `SUCCESS (0x1)` |
| **Sender Balance Delta** | `0 PROS` (`10.0 PROS` → `10.0 PROS`, verified via both `adjacent_block_state` and `pre_post_snapshot`) |
| **Fee Bearer (`beacon:parse`)** | `PAYER` — `ChallengeSponsor (0xfa219F1493D5ee63cEbC266327E40F0A299D431B)` via `SponsorRegistry` |
| **Gas Used vs. Limit** | `34,266 / 53,477` (`64.07%`) at `1.0 gwei` effective (`10.0 gwei` maxFee) |
| **Quota Reserved vs. Settled Gas** | `0.00053477 PROS` reserved (`QuotaReserved` log; remaining `0.00946523 PROS`) vs. `0.000034266 PROS` settled gas (over-reserve delta `0.000500504 PROS`) |
| **Saved Evidence & Beacon Parse** | [`evidence/b-control.json`](evidence/b-control.json) · [`parse-b-control.json`](tracks/02-preflight-guard/proofs/parse-b-control.json) |

### 3.2 All Confirmed On-Chain Transactions (Chronological)

| # | Step / Boundary | Block | Type | Status | Sender | Gas Used / Limit (`@ 1.0 gwei`) | Settled Gas Fee | Sender Delta | Fee Bearer | Quota Reserved (`Log`) | Beacon Diagnosis | Explorer & Parsed Proof |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **1** | **Kata 01 — Account C `payerData` Spoof** (`c-spoof-payerdata`) | `#34886004` | `0x53` | `REVERTED (0x0)` | Account C (`0x08C9...2c1`) | `29,120 / 150,000` (`19.41%`) | `0.00002912 PROS` | `-0.00002912 PROS` | **SENDER** (`CONFIRMED`, sole tx) | `none` | `SPONSOR_DECLINED_POLICY` (`ChallengeSponsor.InsufficientBudget` replay at `#34886003`) | [Explorer](https://atlantic.pharosscan.xyz/tx/0x1c3858f953aa033bf68d03f456af14d4f02d4f0620dd21d9e3bd4c3066cb2ec2) · [`parse`](tracks/02-preflight-guard/proofs/parse-c-spoof-payerdata.json) |
| **2** | **Kata 01 — Account A Value Tamper** (`a-tamper`, `value = 1 wei`) | `#34886093` | `0x53` | `REVERTED (0x0)` | Account A (`0xCb29...e40`) | `27,399 / 150,000` (`18.26%`) | `0.000027399 PROS` | `-0.000027399 PROS` (1 other tx in block) | **SENDER** (`INFERRED`) | `none` | `SPONSOR_DECLINED_POLICY` (`ChallengeSponsor.NonZeroValue` replay at `#34886092`) | [Explorer](https://atlantic.pharosscan.xyz/tx/0xc6eaac2dce29b9e2bc49ab3ed7a240a9764e6501bf9c5ae00ce23eddbc22ab98) · [`parse`](tracks/02-preflight-guard/proofs/parse-a-tamper.json) |
| **3** | **Clean Control — Account B** (`b-control`, `ReferenceApp.run(1)`) | `#34886277` | `0x53` | `SUCCESS (0x1)` | Account B (`0x5366...80B`) | `34,266 / 53,477` (`64.07%`) | `0.000034266 PROS` | `0 PROS` | **PAYER** (`CONFIRMED`, sole tx) | `0.00053477 PROS` (`left: 0.00946523`) | `SPONSORED_EXECUTION_SUCCESS` | [Explorer](https://atlantic.pharosscan.xyz/tx/0x3131ceb47edff52e32ce2ab3865ca0f9c8f1e73187d78714bdbe5e5bc71293a5) · [`parse`](tracks/02-preflight-guard/proofs/parse-b-control.json) |
| **4** | **Kata 02 — Account A Approved Target Revert** (`a-approved-then-reverts`, `run(0)`) | `#34888980` | `0x53` | `REVERTED (0x0)` | Account A (`0xCb29...e40`) | `34,233 / 150,000` (`22.82%`) | `0.000034233 PROS` | `0 PROS` (1 other tx in block) | **PAYER** (`CONFIRMED` via `QuotaReserved` log) | `0.0015 PROS` (`left: 0.0185`, **burned**) | `APPROVED_TARGET_REVERTED` (`ZeroInput()` replay / `0xaf458c07`) | [Explorer](https://atlantic.pharosscan.xyz/tx/0x823bcb7ddf457fe47dd5fb3edd9360a131f71152d64a9d359c55bad02268a568) · [`parse`](tracks/02-preflight-guard/proofs/parse-a-approved-revert.json) |
| **5** | **Kata 02 — Account A Direct `willPay`** (`a-direct-willpay`, EIP-1559) | `#34889006` | `0x2` | `SUCCESS (0x1)` | Account A (`0xCb29...e40`) | `29,950 / 120,000` (`24.95%`) | `0.00002995 PROS` | `-0.00002995 PROS` | **SENDER** (`CONFIRMED`, sole tx) | `none` (budget untouched) | `SELF_PAID_STANDARD_TX` (non-`0x53` call) | [Explorer](https://atlantic.pharosscan.xyz/tx/0x639ae183dc91bdfcb3e86097f44a9c5546b756abb804f4e1091a35b492f575a5) · [`parse`](tracks/02-preflight-guard/proofs/parse-a-direct-willpay.json) |

**Full Confirmed Atlantic Explorer Links**:
1. `c-spoof-payerdata`: https://atlantic.pharosscan.xyz/tx/0x1c3858f953aa033bf68d03f456af14d4f02d4f0620dd21d9e3bd4c3066cb2ec2
2. `a-tamper`: https://atlantic.pharosscan.xyz/tx/0xc6eaac2dce29b9e2bc49ab3ed7a240a9764e6501bf9c5ae00ce23eddbc22ab98
3. `b-control`: https://atlantic.pharosscan.xyz/tx/0x3131ceb47edff52e32ce2ab3865ca0f9c8f1e73187d78714bdbe5e5bc71293a5
4. `a-approved-then-reverts`: https://atlantic.pharosscan.xyz/tx/0x823bcb7ddf457fe47dd5fb3edd9360a131f71152d64a9d359c55bad02268a568
5. `a-direct-willpay`: https://atlantic.pharosscan.xyz/tx/0x639ae183dc91bdfcb3e86097f44a9c5546b756abb804f4e1091a35b492f575a5

### 3.3 Stated-Height `ChallengeSponsor.remainingBudgetWei` Diff (`#34884997` → `#34890245`)

- **Before Block**: `#34884997` (`0x2144d85`) — pre-broadcast post-grant snapshot ([`pool-monitor-before.json`](tracks/02-preflight-guard/proofs/pool-monitor-before.json))
- **After Block**: `#34890245` (`0x2146205`) — post-broadcast state across all 5 confirmed transactions (`blockSpan: 5,248` blocks)
- **Command**: `npm run beacon:diff -- --before-block 34884997 --after-block 34890245 --out tracks/02-preflight-guard/proofs/pool-monitor-diff.json`
- **Saved Diff Proof**: [`tracks/02-preflight-guard/proofs/pool-monitor-diff.json`](tracks/02-preflight-guard/proofs/pool-monitor-diff.json)
- **Affordability Basis**: Uses pinned historical block `baseFeePerGas` (`1.0 gwei` at both `#34884997` and `#34890245`, i.e., `0.00015 PROS` per `150,000` gas call → `133 → 123` calls for A, `66 → 63` for B). At the kit's `10.0 gwei` `maxFeePerGas` cap (`0.0015 PROS` per fallback call), this corresponds to `13 → 12` calls for A and `6 → 6` calls for B.

| Slot / Pool | Address | Before (`#34884997`) | After (`#34890245`) | Exact Net Delta (`wei` / `PROS`) | Status & Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Account A** | `0xCb296e9093Ad6C925b3b2ca53b54f262B5C01e40` | `0.02 PROS` (`20000000000000000`) | `0.0185 PROS` (`18500000000000000`) | `-1500000000000000` (`-0.0015 PROS`) | `HEALTHY` (`133 → 123` calls @ pinned `1.0 gwei` baseFee; `13 → 12` @ `10.0 gwei` cap). Matches `a-approved-then-reverts` `QuotaReserved` exactly; `a-tamper` and `a-direct-willpay` deducted `0`. |
| **Account B** | `0x53669548183cBbAec90c1359eCd57fB656EBc80B` | `0.01 PROS` (`10000000000000000`) | `0.00946523 PROS` (`9465230000000000`) | `-534770000000000` (`-0.00053477 PROS`) | `HEALTHY` (`66 → 63` calls @ pinned `1.0 gwei` baseFee; `6 → 6` @ `10.0 gwei` cap). Matches `b-control` `QuotaReserved` exactly; isolated from A & C. |
| **Account C** | `0x08C99d15FcfE8DE28837522CEa4f45e28748d2c1` | `0 PROS` (`0`) | `0 PROS` (`0`) | `0` (`0 PROS`) | `UNGRANTED_CONTROL` (unchanged). |
| **Shared Vault** | `ChallengeSponsor` in `SponsorRegistry` | `409.988421987 PROS` | `409.988284989 PROS` | `-136998000000000` (`-0.000136998 PROS`) | `VAULT_NEAR_ESTIMATED_WATER_LEVEL` (`9.988284989 PROS` headroom above `400 PROS` `ESTIMATED_PROTOCOL` threshold at `20.0 gwei` cap; includes concurrent shared-pool traffic — see Section 4.1). |

---

## 4. Fee Attribution & Protocol Boundary Write-Up

### 4.1 Why Shared Vault Deltas Alone Are Invalid (Live Empirical Proof)

Across the 5,248-block window between `#34884997` and `#34890245`, our wallets executed **exactly two Payer-settled transactions**:
- `b-control` (`#34886277`): `34,266 gas * 1.0 gwei` = **`0.000034266 PROS`** (`34,266,000,000,000 wei`)
- `a-approved-then-reverts` (`#34888980`): `34,233 gas * 1.0 gwei` = **`0.000034233 PROS`** (`34,233,000,000,000 wei`)
- **Total settled gas attributable to our transactions**: **`0.000068499 PROS`** (`68,499,000,000,000 wei`)

Yet the shared `SponsorRegistry` Vault balance for `ChallengeSponsor` dropped by **`-0.000136998 PROS`** (`409.988421987` → `409.988284989 PROS`) over the same window — **exactly double** our settled gas, because concurrent third-party testnet activity drew `-0.000034266 PROS` between `#34884997` and `#34885997` and another `-0.000034233 PROS` between `#34886341` and `#34888976`. Relying on shared Vault deltas alone would misattribute third-party spend to our test run.

Beacon's `DiagnosticReceiptParser` and `SponsorPoolMonitor` avoid this pitfall using **confidence-graded, layered per-transaction attribution**:
1. **Transaction-Specific Envelope & Logs (`CONFIRMED`)**: `receipt.type` (`0x53` vs. `0x2`), `receipt.gasUsed * receipt.effectiveGasPrice`, and verified Payer logs (validating emitting `payer`, `sender`, and `nonce`, such as `ChallengeSponsor.QuotaReserved` on `a-approved-then-reverts` in block `#34888980`, which confirms `PAYER` settlement even though 1 other transaction shared that block).
2. **Isolated vs. Shared-Block Sender Balance Delta**: Exact `eth_getBalance(sender, block) - eth_getBalance(sender, block - 1)` adjusted for `tx.value` sets `verifiedByBalanceDelta: true` **only** when the transaction is the sole transaction in its block and `sender !== miner` (`b-control`, `c-spoof-payerdata`, `a-direct-willpay`). When other transactions share the block without transaction-specific logs (e.g., `a-tamper` in block `#34886093`, which contained 1 other tx), Beacon reports `confidence: "INFERRED"`, `verifiedByBalanceDelta: false`, and an explicit same-block caveat rather than overclaiming `CONFIRMED`.
3. **Block-Pinned Per-Sender Storage & Supplementary Replays**: Stated-height `remainingBudgetWei[sender]` readings (`#34884997` → `#34890245`) distinguish net balance changes from gross spend, and historical `eth_call` / `checkPayment` replays are surfaced separately under `replayDiagnostics` as supplementary evidence rather than original trace proof.

### 4.2 Three Distinct `0x53` / `0x2` Failure & Fee Regimes Proven On-Chain

1. **Sponsor Policy Decline (`0x53`, `status = 0x0`, Sender Pays, Quota Unchanged)**:
   - **`c-spoof-payerdata` (`#34886004`)**: Zero-quota Account C encoded Account A's address in `payerData` while calling `ReferenceApp.run(1)`. The Atlantic protocol populated `PaymentContext.sender` from the transaction's ECDSA signer (Account C), ignoring spoofed `payerData`. Historical `checkPayment` replay at `#34886003` confirms `ChallengeSponsor.InsufficientBudget` (`remaining: 0`, `reserve: 0.0015 PROS`). No `QuotaReserved` log was emitted, Account A's `0.02 PROS` quota was untouched, and **Account C paid `0.00002912 PROS`** (`29,120` gas @ `1.0 gwei`) and consumed nonce `1`.
   - **`a-tamper` (`#34886093`)**: Funded Account A attached `value = 1 wei` to `ReferenceApp.run(1)`. Historical `checkPayment` replay at `#34886092` confirms `ChallengeSponsor.NonZeroValue` (index `6`). `willPay` returned `false`, target execution never ran (the `1 wei` value was not transferred), Account A's `0.02 PROS` quota remained intact, and **Account A paid `0.000027399 PROS`** (`27,399` gas @ `1.0 gwei`) and consumed nonce `0`.

2. **Approved Target Revert (`0x53`, `status = 0x0`, Payer Pays, Quota Permanently Burned)**:
   - **`a-approved-then-reverts` (`#34888980`)**: Account A called `ReferenceApp.run(0)` with `gasLimit = 150,000` and `maxFeePerGas = 10.0 gwei`. Because `ISponsor.willPay(PaymentContext)` (`0x1e0cf379`) runs and commits *before* the target call, `ChallengeSponsor` approved sponsorship and emitted `QuotaReserved(sender=A, nonce=1, reservedWei=0.0015 PROS, remainingWei=0.0185 PROS)`. Target execution then reverted with `ZeroInput()` (`0xaf458c07`).
   - Despite `receipt.status = 0x0`, **Account A's native balance delta was `0 PROS`**, **`ChallengeSponsor` settled `0.000034233 PROS`** (`34,233` gas @ `1.0 gwei`) via `SponsorRegistry`, and **Account A's `0.0015 PROS` quota deduction survived the revert** (verified at block `#34890245`: `0.02 → 0.0185 PROS`).

3. **Direct Self-Paid `willPay` Call (`0x2`, `status = 0x1`, Sender Pays, Budget Untouched)**:
   - **`a-direct-willpay` (`#34889006`)**: Account A invoked `ChallengeSponsor.willPay(...)` directly via a standard EIP-1559 (`0x2`) transaction (`payer = null`). Outside a `0x53` envelope, the protocol never triggers `SponsorRegistry` settlement: **Account A paid `0.00002995 PROS`** (`29,950` gas @ `1.0 gwei`), `willPay` evaluated `calls[0].to == payer != allowedTarget` and returned `false` with zero logs, and Account A's `ChallengeSponsor` quota remained `0.0185 PROS`.

### 4.3 Upfront `gasLimit` Reservation vs. Settled Gas & How Beacon Prevents Quota Burn

Because `willPay` executes before `gasUsed` is known, `ChallengeSponsor` deducts `gasLimit * maxFeePerGas` upfront while `SponsorRegistry` settles actual `gasUsed * effectiveGasPrice` at block end:

| Approved `0x53` Tx | Upfront `QuotaReserved` (`gasLimit * maxFee`) | Settled Payer Gas (`gasUsed * effPrice`) | Over-Reservation Overhead | Multiplier (`Reserved / Settled`) |
| :--- | :--- | :--- | :--- | :--- |
| **`b-control`** (`run(1)`, `gasLimit = 53,477`) | `0.00053477 PROS` | `0.000034266 PROS` | `0.000500504 PROS` | `15.6×` (valid execution) |
| **`a-approved-then-reverts`** (`run(0)`, fallback `gasLimit = 150,000`) | `0.0015 PROS` | `0.000034233 PROS` | `0.001465767 PROS` | `43.8×` (**pure revert burn**) |

This measured `43.8×` ratio distinguishes **contract-level quota accounting** (`ChallengeSponsor` reserving `gasLimit × maxFeePerGas = 150,000 × 10 gwei = 0.0015 PROS`) from **actual native token expenditure** settled through `SponsorRegistry` (`34,233 × 1 gwei = 0.000034233 PROS`). It is a specific empirical observation from this Atlantic transaction's fallback gas limit and fee spread—not a universal multiplier, guaranteed saving, or protocol vulnerability.

This asymmetry is what **Beacon (`tracks/02-preflight-guard/`)** helps developers catch before signing:
- Before broadcasting Kata 02, [`preflight-challenge-target-revert.json`](tracks/02-preflight-guard/proofs/preflight-challenge-target-revert.json) evaluated the identical `Account A → ChallengeSponsor → ReferenceApp.run(0)` call read-only. `BeaconPreflightGuard` detected that `willPay (0x1e0cf379)` approved (`0x...01`, reserve `0.0015 PROS`) while `TARGET_SIMULATION` reverted with `ZeroInput()` (`0xaf458c07`), returning `REJECT` (`savedQuotaBurn: true`) before signing — preventing the exact `0.0015 PROS` quota burn and `0.000034233 PROS` payer gas waste observed on-chain in Kata 02. (On RPC timeouts, network errors, or contradictory signals, Beacon returns `INCONCLUSIVE` with `savedQuotaBurn: false` and still blocks signing.)
- Meanwhile, Account B's `ChallengeSponsor` budget (`0.01` → `0.00946523 PROS`, delta `-0.00053477 PROS`) moved solely from its own clean `b-control` transaction, confirming strict per-sender storage isolation across Accounts A, B, and C.
- **Limitations**: Preflight evaluates a pinned simulation block and enforces freshness checks before signing, but cannot eliminate state drift if budgets, gas fees, pause flags, or target storage mutate between simulation and inclusion. Similarly, `SponsorRegistry` water-level checks on Atlantic (`v0.19.0`) rely on documented `ESTIMATED_PROTOCOL` capacity assumptions (`20,000,000,000` gas units × `maxGasPrice`) unless confirmed parameters are provided.

---

## 5. Saved Proof Artifacts & Reproduction Commands (Windows PowerShell)

### 5.1 Proof Artifacts Index

- **Challenge Kata Evidence (`evidence/`)**:
  - [`evidence/b-control.json`](evidence/b-control.json)
  - [`evidence/challenge-01-isolation.json`](evidence/challenge-01-isolation.json)
  - [`evidence/challenge-02-ledger-forensics.json`](evidence/challenge-02-ledger-forensics.json)
- **Beacon Preflight, Parse & Pool Proofs (`tracks/02-preflight-guard/proofs/`)**:
  - Read-only preflight verdicts: [`preflight-wrong-selector.json`](tracks/02-preflight-guard/proofs/preflight-wrong-selector.json), [`preflight-insufficient-budget.json`](tracks/02-preflight-guard/proofs/preflight-insufficient-budget.json), [`preflight-faucet-target-revert.json`](tracks/02-preflight-guard/proofs/preflight-faucet-target-revert.json), [`preflight-challenge-allow.json`](tracks/02-preflight-guard/proofs/preflight-challenge-allow.json), [`preflight-challenge-target-revert.json`](tracks/02-preflight-guard/proofs/preflight-challenge-target-revert.json)
  - Block-pinned snapshots & diff: [`pool-monitor-snapshot.json`](tracks/02-preflight-guard/proofs/pool-monitor-snapshot.json) (`#34799146`), [`pool-monitor-before.json`](tracks/02-preflight-guard/proofs/pool-monitor-before.json) (`#34884997`), [`pool-monitor-diff.json`](tracks/02-preflight-guard/proofs/pool-monitor-diff.json) (`#34884997` → `#34890245`)
  - Confirmed receipt diagnoses: [`parse-b-control.json`](tracks/02-preflight-guard/proofs/parse-b-control.json), [`parse-c-spoof-payerdata.json`](tracks/02-preflight-guard/proofs/parse-c-spoof-payerdata.json), [`parse-a-tamper.json`](tracks/02-preflight-guard/proofs/parse-a-tamper.json), [`parse-a-approved-revert.json`](tracks/02-preflight-guard/proofs/parse-a-approved-revert.json), [`parse-a-direct-willpay.json`](tracks/02-preflight-guard/proofs/parse-a-direct-willpay.json)

### 5.2 Reproduction Commands

```powershell
# 1. Offline verification (no RPC, no private keys required)
npm.cmd run selfcheck
npm.cmd run beacon:test

# 2. Live read-only Beacon preflight & pool proofs (never broadcasts)
npm.cmd run beacon:preflight -- --account A --ping --out tracks/02-preflight-guard/proofs/preflight-wrong-selector.json
npm.cmd run beacon:preflight -- --account C --input 1 --out tracks/02-preflight-guard/proofs/preflight-insufficient-budget.json
npm.cmd run beacon:preflight -- --account A --payer faucet --input 0 --out tracks/02-preflight-guard/proofs/preflight-faucet-target-revert.json
npm.cmd run beacon:preflight -- --account A --input 1 --out tracks/02-preflight-guard/proofs/preflight-challenge-allow.json
npm.cmd run beacon:preflight -- --account A --input 0 --out tracks/02-preflight-guard/proofs/preflight-challenge-target-revert.json
npm.cmd run beacon:monitor -- --out tracks/02-preflight-guard/proofs/pool-monitor-before.json

# 3. Challenge broadcasts on Atlantic (688689)
npm.cmd run preflight
npm.cmd run challenge:01 -- --broadcast
npm.cmd run challenge:02 -- --broadcast

# 4. Post-broadcast receipt parsing & stated-height budget diff (read-only)
npm.cmd run beacon:parse -- 0x3131ceb47edff52e32ce2ab3865ca0f9c8f1e73187d78714bdbe5e5bc71293a5 --out tracks/02-preflight-guard/proofs/parse-b-control.json
npm.cmd run beacon:parse -- 0x1c3858f953aa033bf68d03f456af14d4f02d4f0620dd21d9e3bd4c3066cb2ec2 --out tracks/02-preflight-guard/proofs/parse-c-spoof-payerdata.json
npm.cmd run beacon:parse -- 0xc6eaac2dce29b9e2bc49ab3ed7a240a9764e6501bf9c5ae00ce23eddbc22ab98 --out tracks/02-preflight-guard/proofs/parse-a-tamper.json
npm.cmd run beacon:parse -- 0x823bcb7ddf457fe47dd5fb3edd9360a131f71152d64a9d359c55bad02268a568 --out tracks/02-preflight-guard/proofs/parse-a-approved-revert.json
npm.cmd run beacon:parse -- 0x639ae183dc91bdfcb3e86097f44a9c5546b756abb804f4e1091a35b492f575a5 --out tracks/02-preflight-guard/proofs/parse-a-direct-willpay.json
npm.cmd run beacon:diff -- --before-block 34884997 --after-block 34890245 --out tracks/02-preflight-guard/proofs/pool-monitor-diff.json
```
