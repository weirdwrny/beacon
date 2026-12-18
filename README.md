# Beacon — Preflight Guard & Forensic Toolkit for Pharos `0x53` Sponsored Transactions

**Track 2 Submission · Pharos Atlantic Testnet**

Beacon is a preflight guard, receipt parser, and pool monitor for Pharos native sponsored (`0x53`) transactions. It simulates sponsor policy checks (`willPay`) and target contract execution before signing—stopping sponsor quota burns before they ever hit the chain.

> **Full on-chain proofs & explorer links:** [`SUBMISSION_PROOF.md`](./SUBMISSION_PROOF.md)  
> **Beacon source code & CLI:** [`tracks/02-preflight-guard/`](./tracks/02-preflight-guard/)  
> **Verified challenge evidence:** [`evidence/`](./evidence/)

---

## Why Beacon?

In Pharos `0x53` sponsored execution, a transaction that passes sponsor policy checks (`willPay`) but reverts at the target contract still burns the sponsor's upfront `QuotaReserved`—up to **43.8×** the actual settled gas in our live Atlantic runs.

Beacon closes that gap in two stages:

1. **Pre-sign Preflight Guard (`tracks/02-preflight-guard/beacon/preflight_guard.mjs`)**  
   Simulates sponsor policy rules and target execution before signing to block:
   * Target reverts (e.g., `ZeroInput()`)
   * Insufficient sponsor budget
   * Wrong function selectors and value tampering

2. **Post-broadcast Forensics (`receipt_parser.mjs` & `pool_monitor.mjs`)**  
   * Parses `0x53` and `0x2` receipts to attribute exact fee bearers (**Sender** vs. **Payer**).
   * Runs block-pinned `remainingBudgetWei` diffs to isolate individual account budgets from concurrent shared Vault testnet noise.

---

## Verified Atlantic Testnet Results

| Check | Result | Proof |
| :--- | :--- | :--- |
| **Kata 01 — Identity & Call Isolation** | `allPassed: true` | [`evidence/challenge-01-isolation.json`](./evidence/challenge-01-isolation.json) |
| **Kata 02 — Revert & Ledger Forensics** | `allPassed: true` | [`evidence/challenge-02-ledger-forensics.json`](./evidence/challenge-02-ledger-forensics.json) |
| **Live On-Chain Transactions** | 5 / 5 confirmed | [`SUBMISSION_PROOF.md`](./SUBMISSION_PROOF.md) |
| **Unit & Integration Suite** | 11 / 11 passing | [`tracks/02-preflight-guard/test/beacon.test.mjs`](./tracks/02-preflight-guard/test/beacon.test.mjs) |

---

## Quick Start

```bash
git clone https://github.com/weirdwrny/beacon.git
cd beacon
npm install

# Run Beacon's 11-test suite & starter kit self-check (no private keys required)
npm run beacon:test
npm run selfcheck
```

For full Beacon CLI usage (`beacon:parse`, `beacon:diff`, `beacon:preflight`), see [`tracks/02-preflight-guard/README.md`](./tracks/02-preflight-guard/README.md).

---

## Repository Layout

* [`SUBMISSION_PROOF.md`](./SUBMISSION_PROOF.md) — Verified Atlantic Testnet tx hashes, explorer links, block-pinned budget diffs, and fee-attribution analysis.
* [`tracks/02-preflight-guard/`](./tracks/02-preflight-guard/) — Beacon core modules, CLI, tests, and saved proof JSONs.
* [`evidence/`](./evidence/) — Raw Kata 01 & Kata 02 broadcast evidence files.
* [`challenges/`](./challenges/), [`contracts/`](./contracts/), [`lib/`](./lib/) — Pharos Atlantic Sponsored TX Challenge starter kit foundation.
