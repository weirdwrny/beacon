# Sponsor policy notes for Pharos Atlantic

These notes collect the rules a `willPay` policy should follow on Atlantic testnet v0.19.0 (chain ID `688689`). The full reference is the agent skill in [skills/pharos-sponsored-tx/SKILL.md](../skills/pharos-sponsored-tx/SKILL.md).

> [!IMPORTANT]
> Atlantic uses the 8-field `PaymentContext` with selector `0x1e0cf379`, defined in [ISponsor.sol](../tracks/01-policy-contract/contracts/ISponsor.sol). Clients send `payerData` as opaque bytes (usually `0x`), and the node builds the context from the signed transaction.

## Writing `willPay`

- **Trust `msg.sender`.** During sponsorship the node calls `willPay` as the recovered sender. Decline when `ctx.sender != msg.sender`, so a direct caller can describe only itself.
- **Decline by returning `false`.** A revert also declines, but `false` lets an `eth_call` preview show why.
- **Return canonical `true`.** Use a plain Solidity `return true`. A return value that isn't exactly 32 bytes ending in `0x01` counts as a decline.
- **Stay deterministic.** Don't read `block.timestamp`, `block.number`, or `blockhash`, and don't make external calls. Nodes must reach the same decision, or users get unexpected failed receipts.
- **Grant no other power based on `msg.sender`.** Anyone can name your contract as payer, so `willPay` runs with any sender as `msg.sender`.
- **Make `willPay` `view`** if your policy doesn't need to record anything. The compiler then guarantees it has no side effects.

## Writes and rollback

| Outcome | `willPay` writes | `willPay` events | Target state changes |
| :--- | :--- | :--- | :--- |
| `willPay` declines (false, revert, out of gas) | Rolled back | Dropped | Target not run |
| Approved, target succeeds | Kept | In receipt | Kept |
| Approved, **target reverts** | **Kept** | **In receipt** | Rolled back |

The last row is the boundary in kata 02. Quota is spent by a transaction that fails. `willPay` runs before the target, so it can't charge only for successful calls. If you need that, compensate off-chain from receipt status.

A preview that approves doesn't guarantee approval. Only the decision at execution counts, and another transaction in the same block can use up a tight budget first.

## Don't serialise your payer

Atlantic schedules transactions in parallel and detects conflicts by contract address and storage slot. Every slot `willPay` writes joins the transaction's write set. If every sponsored transaction writes the same slot, all transactions through that payer run one after another.

Avoid:

```solidity
uint256 public totalSponsored;     // one slot shared by every sender
uint256 public lastSponsoredBlock; // same problem, and nondeterministic
totalSponsored += 1;
```

Prefer, in order:

1. **Per-sender slots**: `mapping(address => uint256)`. A sender's own transactions are already ordered by nonce, so this costs no parallelism.
2. **Events for metering.** Events don't join the write set. Aggregate them off-chain.
3. **Buckets** if a global limit is unavoidable: `buckets[uint160(msg.sender) % N] += 1`.

A declined call still leaves its slots in the write set even though the writes roll back. Writing only on approval doesn't help; choose the keys carefully.

[ChallengeSponsor](../contracts/ChallengeSponsor.sol) follows these rules. Its `willPay` writes only the sender's `remainingBudgetWei` slot, and a unit test checks this.

## Upfront reservation vs. settlement

A quota policy can't know `gasUsed` inside `willPay`, so it reserves `gasLimit * maxFeePerGas`. The registry settles `gasUsed * effectiveGasPrice` afterwards. An inflated `gasLimit` burns quota even though the gas refund returns to the payer. Cap `ctx.gasLimit`, and size gas limits from estimates.

## Running a payer (SponsorRegistry)

| Function | Notes |
| :--- | :--- |
| `setMaxGasPrice(uint256)` | Call before locking. Raising the cap also raises the water level |
| `lock()` / `lockFor(address)` | Locks funds for the payer |
| `lockedBalanceOf(address)` | Locked balance |
| `maxGasPriceOf(address)` | Gas-price cap. A transaction whose `maxFeePerGas` exceeds it is rejected before inclusion |
| `withdraw(uint256)` | Full exit only. The amount must equal the whole locked balance, and sponsorship stops while the exit is pending |
| `claim()` | After `getWithdrawDelayBlocks()` blocks (256 on Atlantic, about 6 minutes) |
| `withdrawalOf(address)` | `(amount, readyBlock)`. A non-zero amount means the payer is exiting |

**Water level**: blocks' maximum transaction count × per-transaction gas limit × the payer's `maxGasPrice`. A payer below it can't sponsor anything. At a 10 gwei cap this is about 200 PROS; the public FaucetSponsor and TargetedSponsor use a 20 gwei cap.

Errors that reject a transaction before inclusion include `TX_SPONSOR_BELOW_WATER_LEVEL`, `TX_SPONSOR_GASPRICE_TOO_HIGH`, `TX_SPONSOR_WITHDRAW_PENDING`, `TX_GAS_PAYER_AUTH_NULL`, and `TX_DECODE_FAILED` (usually `r`/`s` not stripped of leading zeros). None of these is a policy decision.

## Before relying on someone else's sponsor

- [ ] Source is public and matches the deployed bytecode.
- [ ] `willPay` is deterministic and checks `ctx.sender == msg.sender`.
- [ ] No other function grants power based on `msg.sender`.
- [ ] `lockedBalanceOf` is comfortably above the water level, and `withdrawalOf(payer).amount == 0`.
- [ ] `maxGasPriceOf` covers the `maxFeePerGas` you will sign.
- [ ] An `eth_call` preview from the real sender approves your transaction.
