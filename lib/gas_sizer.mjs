import { ethers } from 'ethers';

/**
 * Pharos Atlantic Gas Sizing & Upfront Budget Calculator
 *
 * Why +20% matters on Pharos 0x53:
 * 1. During block admission and `ISponsor.willPay(PaymentContext)`, `gasUsed` does not exist yet.
 *    Both protocol admission checks and stateful quota contracts evaluate `gasLimit * maxFeePerGas` upfront,
 *    and post-execution gas refunds do NOT offset that initial admission / quota deduction check.
 * 2. Setting `gasLimit` too tight causes spurious out-of-gas reverts (which STILL burn quota!).
 * 3. Setting `gasLimit` arbitrarily huge silently burns extra user quota inside `willPay` even though
 *    `SponsorRegistry` only settles `gasUsed * effectiveGasPrice` at block end.
 */
export async function sizeSponsoredGas(rpc, txPreview, config, explicitGasLimit = null) {
  const [block, gasPriceHex] = await Promise.all([
    rpc.call('eth_getBlockByNumber', ['latest', false]),
    rpc.call('eth_gasPrice', []),
  ]);
  const networkGasPrice = BigInt(gasPriceHex);
  const baseFee = block?.baseFeePerGas ? BigInt(block.baseFeePerGas) : networkGasPrice;

  const configuredMaxFee = ethers.parseUnits(String(config.gas.defaultMaxFeeGwei), 'gwei');
  const tip = ethers.parseUnits(String(config.gas.defaultTipGwei), 'gwei');
  const floorFee = networkGasPrice > baseFee + tip ? networkGasPrice : baseFee + tip;
  const maxFeePerGas = configuredMaxFee >= floorFee ? configuredMaxFee : floorFee;

  let estimatedGas = null;
  let estimationError = null;
  try {
    const estHex = await rpc.call('eth_estimateGas', [
      {
        from: txPreview.from,
        to: txPreview.to,
        data: txPreview.data || '0x',
        value: ethers.toQuantity(txPreview.value ?? 0n),
        maxFeePerGas: ethers.toQuantity(maxFeePerGas),
        maxPriorityFeePerGas: ethers.toQuantity(tip),
        payer: txPreview.payer,
        payerData: txPreview.payerData || '0x',
        // Sponsors that cap gasLimit decline the node's default estimation ceiling. Pass the cap.
        ...(txPreview.estimateGasCeiling ? { gas: ethers.toQuantity(txPreview.estimateGasCeiling) } : {}),
      },
      'latest',
    ]);
    estimatedGas = BigInt(estHex);
  } catch (err) {
    estimationError = err;
  }

  const bufferBps = BigInt(config.gas.estimateBufferBps || 12000); // 12000 bps = 1.20x (+20%)
  const recommendedGasLimit = estimatedGas
    ? (estimatedGas * bufferBps + 9999n) / 10000n
    : BigInt(config.gas.fallbackGasLimit);

  const gasLimit = explicitGasLimit !== null ? BigInt(explicitGasLimit) : recommendedGasLimit;
  const upfrontReserveWei = gasLimit * maxFeePerGas;

  return {
    estimatedGas,
    estimationError,
    gasLimit,
    bufferPercent: Number(bufferBps - 10000n) / 100,
    maxFeePerGas,
    maxPriorityFeePerGas: tip,
    baseFeePerGas: baseFee,
    networkGasPrice,
    upfrontReserveWei,
    upfrontReservePros: ethers.formatEther(upfrontReserveWei),
  };
}
