# Pharos Atlantic Sponsored TX Challenge Starter Kit

Turnkey CLI, `0x53` RLP encoder, receipt forensics engine, and challenge katas for the **Pharos Atlantic Sponsored Transaction Quota Protection Challenge** (Chain ID `688689`).

> **Activate once, run gasless after.** On Atlantic v0.19.0 the sender account must exist on-chain. Receiving faucet funds creates the account, even at nonce zero. The challenge’s optional self-transfer records a confirmed sender nonce. Once activated, `0x53` preserves your original `msg.sender` with zero sender gas deduction when approved by a Sponsor contract.

## Pinned Protocol Rules (Read Before Broadcasting)

1. **Application reverts still burn quota & Payer gas**: `ISponsor.willPay(PaymentContext)` (`0x1e0cf379`) runs *before* the target call. If `willPay` returns `true` and your target call later reverts (`status: 0x0`), **your quota still decrements and the Payer still pays `gasUsed`**. A `false` return, revert, or out-of-gas inside `willPay` rolls back everything `willPay` wrote.
2. **Upfront `gasLimit` reservation vs. `gasUsed` settlement**: Inside `willPay`, `gasUsed` is unknown, so quota policies reserve/deduct `gasLimit * maxFeePerGas` upfront (and unused gas refunds do not offset that initial check), while `SponsorRegistry` settles actual `gasUsed * effectiveGasPrice` at block end. This kit defaults to `ceil(eth_estimateGas * 1.20)`.
3. **Fee attribution rule for submissions**: Shared `SponsorRegistry` / Vault balance deltas alone are **not** valid proof on a shared testnet pool. Use `./lab inspect <txHash>` to attribute fees from `receipt.type` (`0x53`), `gasUsed * effectiveGasPrice`, sender balance deltas, and decoded Payer logs.
   A sponsor decline normally appears as an included, failed receipt. A failed receipt alone cannot establish that an application reverted after approval. The kit reports who paid from the sender's balance change, and for ChallengeSponsor it separates a decline (no `QuotaReserved` log, budget unchanged) from an approved call whose target reverted (`QuotaReserved` log, budget reduced).

4. **Zero private keys in Git**: Never commit `.env`. Run `./lab proof-pack` before opening a PR—it checks for configured keys and recognizable private-key assignments. Review the files staged for submission as well.

## Network & Contract Proxies

| Item | Value |
| :--- | :--- |
| **Chain ID / Token** | `688689` / `PROS` |
| **Explorer** | [https://atlantic.pharosscan.xyz/](https://atlantic.pharosscan.xyz/) |
| **Public RPC** | `https://atlantic.dplabs-internal.com` (`500 req / 5 min`, max `64` pending/sender — **configure a free ZAN or Alchemy URL in `.env` first!**) |
| **`FaucetSponsor` (Step 1 Warmup)** | `0x0873E89858D3B08da1B7Bd63a8846a12FfdB1356` (Proxy) |
| **`ChallengeSponsor` (Step 2 quota exercises)** | `0xfa219F1493D5ee63cEbC266327E40F0A299D431B`. Source: [`contracts/ChallengeSponsor.sol`](contracts/ChallengeSponsor.sol). Preconfigured in `config.atlantic.json` |
| **`ReferenceApp` (Step 2 target)** | `0x8C8bd92385A2945b1C9Dc3e6E33b4b24E09c0983`. Source: [`contracts/ReferenceApp.sol`](contracts/ReferenceApp.sol). `run(n)` succeeds for `n > 0`; `run(0)` reverts with `ZeroInput()` |
| **`TargetedSponsor` (public example)** | `0x78e4F60a08118F57b63f063bAC296cC38a4adA66` (Proxy). Sponsors any sender calling an allowlisted contract. Not used for the A/B/C exercises |
| **`SponsorRegistry`** | `0x6971878d08a820dcd2ac83a879752788ade4f6c5` |

### Which sponsor does what

| Sponsor | Use it for | Who it sponsors |
| :--- | :--- | :--- |
| `FaucetSponsor` | Step 1 warmup with your own wallet | Any activated sender, within a small daily allowance |
| `ChallengeSponsor` | Step 2 quota exercises against `ReferenceApp` | Only senders granted a budget. A and B have independent budgets; C has none |
| `TargetedSponsor` | Sponsoring your own app after it is allowlisted (see [Sponsoring your own contracts](#sponsoring-your-own-contracts)) | Any sender calling an allowlisted contract. It has no per-sender quota |

## 5-Minute Quickstart (Step 1 Warmup)

```bash
npm ci
cp .env.example .env
# Edit .env: set PHAROS_RPC_URL (ZAN/Alchemy recommended) and PRIVATE_KEY_WARMUP

./lab selfcheck                                  # Offline 0x53 RLP + 0x1e0cf379 selector check
./lab preflight                                  # Live Atlantic RPC, pool balances & account check
./lab activate --account warmup --broadcast      # Optional for a funded EOA. Skips if nonce > 0
./lab warmup --account warmup --broadcast        # 1 valid 0x53 tx + 1 rejected tx w/ predictions
```

Every command defaults to **safe dry-run preview** until `--broadcast` is passed. Add `--ci` to skip interactive hypothesis prompts.

## Core Challenge Workflow (Step 2)

After registering and receiving your pre-activated **A / B / C** account trio, add `PRIVATE_KEY_A`, `PRIVATE_KEY_B`, and `PRIVATE_KEY_C` to `.env`. The roles below describe budgets on **ChallengeSponsor**; other public sponsors apply their own rules.
- **Account A**: Budget for experiments — use for tampering & revert probes (`./lab probe revert --account A`).
- **Account B**: Independent budget — **keep clean for your mandatory control transaction!** (`./lab` blocks accidental negative probes on `B`). The katas send B's control once and reuse it from `evidence/b-control.json`.
- **Account C**: Zero quota on ChallengeSponsor — use for `payerData` spoofing & unauthorized rejection checks (`./lab probe spoof --account C`). The same `run(1)` call that succeeds for B is declined for C.

Bring-your-own-wallet teams receive the same policy and budgets once their A and B addresses are registered. Any address that was never granted already behaves as C.

Run `./lab preflight` first. It shows each account's ChallengeSponsor budget, the sponsor's locked balance and gas-price cap, and how many `run(0)` calls each budget covers. The quota exercises refuse to run without `PHAROS_CHALLENGE_SPONSOR` and never fall back to TargetedSponsor, because TargetedSponsor would sponsor C as well. `ReferenceApp` is preconfigured; if you target a different interface, set `PHAROS_REFERENCE_SUCCESS_DATA` and `PHAROS_REFERENCE_REVERT_DATA`.

The optional race also requires `PHAROS_RACE_POOL_SPONSOR`. For a custom policy, set its registry gas-price cap with `setVaultMaxGasPrice` and fund its locked balance. The protocol water level depends on the payer cap and the chain’s transaction and gas limits.

### 1. Build 1 of 3 Reusable Engineering Deliverables (`tracks/`)

- **`tracks/01-policy-contract/`**: 8-field `ISponsor.sol` (`0x1e0cf379`) + `QuotaGuardSponsorTemplate.sol` starter. An unchanged copy of a reference sponsor is an example, not a submission.
- **`tracks/02-preflight-guard/`**: `SponsoredPreflightGuard` SDK catching target reverts and `gasLimit` bloat before signing.
- **`tracks/03-gasless-agent/`**: State-machine starter for the *"Activate once, run gasless after"* UX loop.

### 2. Run & Complete Your Boundary Verification Katas (`challenges/`)

Complete at least **2 boundaries** plus Account B’s clean control. **At least one boundary needs on-chain evidence**: a transaction receipt, or ChallengeSponsor `remainingBudgetWei` readings at stated block heights before and after. The other boundary can be a reproducible preflight decision (inputs, decision, and reason). B’s successful control does not count as a boundary. Choose boundaries relevant to what you built, against ChallengeSponsor or your own sponsor.

Each step reports one outcome:

| Outcome | Meaning |
| :--- | :--- |
| `INCLUDED` | A receipt exists. `forensics.classification` says whether the sponsor approved and whether the target succeeded. |
| `REJECTED_BEFORE_INCLUSION` | The RPC refused the transaction (for example the vault gas-price cap or water level). This is not a sponsor policy decision. |
| `INCONCLUSIVE_TIMEOUT` | No receipt before the deadline. It proves nothing; run `./lab inspect <hash>` before retrying. |

For ChallengeSponsor, each step also records `policyPreview`: the decision and reason from the sponsor's read-only `checkPayment` for the same transaction fields.

```bash
npm run challenge:01                  # Preview Identity & Call Isolation
npm run challenge:01 -- --broadcast   # Execute on Atlantic & write evidence/challenge-01-isolation.json

npm run challenge:02 -- --broadcast   # Execute Revert Burn & Mixed Call Attribution
npm run challenge:03 -- --broadcast   # Optional Bonus: Concurrent Last-1-Slot Race

./lab inspect <0x_tx_hash>            # Inspect any receipt's 3-layer fee attribution
./lab proof-pack                      # Run secret scan & generate SUBMISSION_PROOF.md
```

Add `--fresh-control` to a kata to send a new B control instead of reusing the saved one.

## Sponsoring your own contracts

- **Gasless apps (Track 3):** to have TargetedSponsor sponsor your own app contract, submit its address through the allowlist request in the Step 2 guide. **Verify the source on [pharosscan](https://atlantic.pharosscan.xyz/) first**; unverified contracts are not reviewed. Requests are reviewed for malicious or gas-burning code and added in batches about every 12 hours. TargetedSponsor sponsors every sender that calls your contract, so put your own limits in the app.
- **Your own sponsor policy (Track 1):** a self-deployed sponsor needs a locked registry balance above the water level, roughly 200 PROS at a 10 gwei cap. To request funding, apply to the organizer with your public source repository. The organizer and reviewers check the code before funding. Until then, test your policy locally and meet the on-chain requirement against ChallengeSponsor.

See [docs/SPONSOR_POLICY_NOTES.md](docs/SPONSOR_POLICY_NOTES.md) for the rules a `willPay` policy should follow on Atlantic.

## AI agent skill

[skills/pharos-sponsored-tx/SKILL.md](skills/pharos-sponsored-tx/SKILL.md) is a skill for AI coding agents covering sponsored transactions on Atlantic testnet v0.19.0: encoding `0x53`, previewing with `eth_call`, running a payer, and writing `willPay` policies. Copy the folder into your agent's skills directory (for example `.agents/skills/`).

## Responsible Testing & Security Scope

Do **not** test against official production payers, other participants' credentials, DoS/flood traffic, or chain admin permissions. If you suspect a genuine protocol or contract vulnerability (distinct from documented revert/quota charges), stop testing immediately and report it privately via the official security channel listed in the Challenge Guide.
