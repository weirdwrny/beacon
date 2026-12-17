// SPDX-License-Identifier: Apache-2.0
// Pharos Type 0x53 Sponsored Transaction Encoder & Decoder
// - Nodes build ISponsor.willPay(PaymentContext) [selector 0x1e0cf379] directly from the 0x53 envelope.
// - Enforces canonical minimal RLP integer encoding (0 -> '0x', strips leading 0x00 bytes on r/s scalars).

import { ethers } from 'ethers';

export const TX_TYPE = 0x53;
export const WILLPAY_SIGNATURE =
  'willPay((uint256,address,uint64,uint64,uint256,uint256,(address,uint256,bytes)[],bytes))';
export const WILLPAY_SELECTOR = '0x1e0cf379';

export function rlpUint(value) {
  const n = BigInt(value);
  if (n < 0n) {
    throw new Error(`Negative value cannot be RLP-encoded: ${value}`);
  }
  if (n === 0n) {
    return '0x';
  }
  let hex = n.toString(16);
  if (hex.length % 2 !== 0) {
    hex = '0' + hex;
  }
  return '0x' + hex;
}

// Envelope r and s are RLP integers (not fixed 32-byte arrays). Roughly 1 in 128 ECDSA scalars
// starts with 0x00; leaving leading zero bytes triggers an intermittent node RLP decode rejection.
export function rlpSignatureScalar(hex32) {
  return rlpUint(BigInt(hex32));
}

function rlpAddress(address) {
  if (address === null || address === undefined || address === '') {
    return '0x';
  }
  return ethers.getAddress(address).toLowerCase();
}

function rlpAccessList(accessList) {
  return (accessList || []).map(({ address, storageKeys }) => [
    rlpAddress(address),
    (storageKeys || []).map((key) => ethers.hexlify(ethers.zeroPadValue(key, 32))),
  ]);
}

export function senderDigest(tx, payerDataBytes) {
  const payload = ethers.encodeRlp([
    rlpUint(tx.chainId),
    rlpUint(tx.nonce),
    rlpUint(tx.maxPriorityFeePerGas),
    rlpUint(tx.maxFeePerGas),
    rlpUint(tx.gasLimit),
    rlpAddress(tx.to),
    rlpUint(tx.value ?? 0n),
    ethers.hexlify(tx.data || '0x'),
    rlpAccessList(tx.accessList),
    rlpAddress(tx.payer),
    ethers.hexlify(payerDataBytes),
  ]);
  return ethers.keccak256(ethers.concat([new Uint8Array([TX_TYPE]), payload]));
}

function signDigest(wallet, digest) {
  const sig = ethers.Signature.from(wallet.signingKey.sign(digest));
  return { r: sig.r, s: sig.s, yParity: sig.yParity };
}

/**
 * Offline signs a Pharos type 0x53 sponsored transaction for a contract payer.
 * Only the sender signs the envelope; payer authorization runs on-chain via ISponsor.willPay.
 */
export function signSponsoredTransaction(senderWallet, tx) {
  if (!tx.payer) throw new Error('Contract payer address is required');
  const filled = {
    ...tx,
    value: tx.value ?? 0n,
    data: tx.data ?? '0x',
    accessList: tx.accessList ?? [],
    payerData: tx.payerData ?? '0x',
  };
  const payer = ethers.getAddress(filled.payer);
  if (payer === ethers.ZeroAddress) {
    throw new Error('payer must not be the zero address');
  }
  const payerData = ethers.getBytes(filled.payerData);
  const digest = senderDigest(filled, payerData);
  const { r, s, yParity } = signDigest(senderWallet, digest);

  const rawBytes = ethers.concat([
    new Uint8Array([TX_TYPE]),
    ethers.encodeRlp([
      rlpUint(filled.chainId),
      rlpUint(filled.nonce),
      rlpUint(filled.maxPriorityFeePerGas),
      rlpUint(filled.maxFeePerGas),
      rlpUint(filled.gasLimit),
      rlpAddress(filled.to),
      rlpUint(filled.value),
      ethers.hexlify(filled.data),
      rlpAccessList(filled.accessList),
      rlpAddress(payer),
      ethers.hexlify(payerData),
      rlpUint(yParity),
      rlpSignatureScalar(r),
      rlpSignatureScalar(s),
    ]),
  ]);

  return {
    raw: ethers.hexlify(rawBytes),
    hash: ethers.keccak256(rawBytes),
    sender: senderWallet.address,
    payer,
    payerData: ethers.hexlify(payerData),
  };
}

/**
 * Decodes a signed raw 0x53 hex envelope and recovers the cryptographic sender.
 */
export function decodeSponsoredTransaction(rawHex) {
  const bytes = ethers.getBytes(rawHex);
  if (bytes.length < 2 || bytes[0] !== TX_TYPE) {
    throw new Error(`Expected type 0x53 prefix, got 0x${bytes[0]?.toString(16) ?? 'empty'}`);
  }
  const fields = ethers.decodeRlp(ethers.hexlify(bytes.slice(1)));
  if (!Array.isArray(fields) || fields.length !== 14) {
    throw new Error(`Expected 14 RLP fields in 0x53 envelope, got ${fields?.length}`);
  }
  const toBig = (hex) => (hex === '0x' ? 0n : BigInt(hex));
  const preimage = ethers.keccak256(
    ethers.concat([new Uint8Array([TX_TYPE]), ethers.encodeRlp(fields.slice(0, 11))])
  );
  const yParity = Number(toBig(fields[11]));
  const r = ethers.zeroPadValue(fields[12] === '0x' ? '0x00' : fields[12], 32);
  const s = ethers.zeroPadValue(fields[13] === '0x' ? '0x00' : fields[13], 32);
  const sender = ethers.recoverAddress(preimage, { r, s, yParity });

  return {
    type: '0x53',
    hash: ethers.keccak256(bytes),
    chainId: toBig(fields[0]),
    nonce: toBig(fields[1]),
    maxPriorityFeePerGas: toBig(fields[2]),
    maxFeePerGas: toBig(fields[3]),
    gasLimit: toBig(fields[4]),
    to: fields[5] === '0x' ? null : ethers.getAddress(fields[5]),
    value: toBig(fields[6]),
    data: fields[7],
    accessList: fields[8],
    payer: ethers.getAddress(fields[9]),
    payerData: fields[10],
    sender,
    upfrontMaxCostWei: toBig(fields[4]) * toBig(fields[3]),
  };
}

export default {
  TX_TYPE,
  WILLPAY_SIGNATURE,
  WILLPAY_SELECTOR,
  rlpUint,
  rlpSignatureScalar,
  senderDigest,
  signSponsoredTransaction,
  decodeSponsoredTransaction,
};
