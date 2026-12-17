import { readFile } from 'node:fs/promises';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ethers } from 'ethers';

export const KIT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

/**
 * Minimal zero-dependency .env parser so builders need only `ethers` installed.
 * Existing shell environment variables take precedence over .env file entries.
 */
export function loadDotEnv(envPath = path.join(KIT_ROOT, '.env')) {
  if (!existsSync(envPath)) return;
  const lines = readFileSync(envPath, 'utf8').split(/\r?\n/);
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (process.env[key] === undefined) {
      process.env[key] = val;
    }
  }
}

export async function loadKitConfig() {
  loadDotEnv();
  const base = JSON.parse(await readFile(path.join(KIT_ROOT, 'config.atlantic.json'), 'utf8'));
  const rpcUrl = (process.env.PHAROS_RPC_URL || base.network.defaultRpcUrl).trim();
  const isDefaultPublicRpc = rpcUrl.includes('atlantic.dplabs-internal.com');

  const contracts = {
    ...base.contracts,
    challengeSponsor: (process.env.PHAROS_CHALLENGE_SPONSOR || base.contracts.challengeSponsor || '').trim(),
    referenceApp: (process.env.PHAROS_REFERENCE_APP || base.contracts.referenceApp || '').trim(),
    racePoolSponsor: (process.env.PHAROS_RACE_POOL_SPONSOR || base.contracts.racePoolSponsor || '').trim(),
  };

  return {
    ...base,
    rpcUrl,
    isDefaultPublicRpc,
    contracts,
  };
}

/**
 * Loads a named account slot (warmup | A | B | C) without storing private keys on the returned config.
 */
export function loadAccountWallet(slotName = 'warmup') {
  loadDotEnv();
  const normalized = String(slotName).toUpperCase();
  const envKeyName =
    normalized === 'WARMUP'
      ? 'PRIVATE_KEY_WARMUP'
      : ['A', 'B', 'C'].includes(normalized)
        ? `PRIVATE_KEY_${normalized}`
        : null;

  if (!envKeyName) {
    throw new Error(`Unknown account slot "${slotName}". Expected warmup, A, B, or C.`);
  }

  const raw = (process.env[envKeyName] || '').trim();
  if (!raw) {
    throw new Error(
      `${envKeyName} is empty. Copy .env.example to .env and populate ${envKeyName} (never commit .env).`
    );
  }
  if (!/^(0x)?[0-9a-fA-F]{64}$/.test(raw)) {
    throw new Error(`${envKeyName} must be a 32-byte hex private key.`);
  }
  const hexKey = raw.startsWith('0x') ? raw : `0x${raw}`;
  return {
    slot: normalized,
    envKeyName,
    wallet: new ethers.Wallet(hexKey),
  };
}

export function listConfiguredAccounts() {
  loadDotEnv();
  const out = [];
  for (const slot of ['WARMUP', 'A', 'B', 'C']) {
    const keyName = `PRIVATE_KEY_${slot}`;
    const raw = (process.env[keyName] || '').trim();
    if (/^(0x)?[0-9a-fA-F]{64}$/.test(raw)) {
      const w = new ethers.Wallet(raw.startsWith('0x') ? raw : `0x${raw}`);
      out.push({ slot, address: w.address });
    }
  }
  return out;
}

/**
 * Redacts any 64+ hex characters unless they match known safe public hashes passed in allowlist.
 */
export function redactError(err, allowedHashes = []) {
  const allow = new Set(allowedHashes.map((h) => h.toLowerCase()));
  const rawMsg = String(err?.error?.message || err?.shortMessage || err?.message || err);
  const scrubbed = rawMsg.replace(/(?:0x)?[0-9a-fA-F]{64,}/g, (match) => {
    const norm = match.startsWith('0x') ? match.toLowerCase() : `0x${match.toLowerCase()}`;
    return allow.has(norm) ? match : '[REDACTED_HEX]';
  });
  return {
    code: err?.error?.code ?? err?.code ?? 'RPC_OR_EXEC_ERROR',
    message: scrubbed.slice(0, 600),
  };
}

/**
 * Creates a rate-limit-aware JSON-RPC client for Pharos Atlantic (Chain ID 688689).
 */
export function createAtlanticRpc(config) {
  const req = new ethers.FetchRequest(config.rpcUrl);
  req.timeout = 12000;
  req.setHeader('User-Agent', 'Pharos-Sponsored-Tx-Starter-Kit/1.0');

  const chainId = config.network.chainId;
  const provider = new ethers.JsonRpcProvider(req, chainId, {
    staticNetwork: ethers.Network.from(chainId),
    batchMaxCount: 1,
  });

  let networkCheck;
  let callCount = 0;
  const call = async (method, params = []) => {
    callCount += 1;
    if (config.isDefaultPublicRpc && callCount === 400) {
      console.warn(
        '[RPC Warning] Approaching public RPC 500 req / 5 min limit. Set PHAROS_RPC_URL to a ZAN or Alchemy endpoint in .env.'
      );
    }
    networkCheck ??= provider.send('eth_chainId', []).then((actual) => {
      if (BigInt(actual) !== BigInt(chainId)) throw new Error('RPC chain ID does not match Atlantic.');
      return actual;
    });
    const verifiedChain = await networkCheck;
    return method === 'eth_chainId' ? verifiedChain : provider.send(method, params);
  };

  const checkPendingCap = async (address) => {
    const [latestHex, pendingHex] = await Promise.all([
      call('eth_getTransactionCount', [address, 'latest']),
      call('eth_getTransactionCount', [address, 'pending']),
    ]);
    const latest = BigInt(latestHex);
    const pending = BigInt(pendingHex);
    const inFlight = pending - latest;
    const cap = BigInt(config.network.publicRpcLimits.maxPendingTxPerAccount);
    return {
      latestNonce: latest,
      pendingNonce: pending,
      inFlightCount: inFlight,
      nearCap: inFlight >= cap - 4n,
      atCap: inFlight >= cap,
    };
  };

  return {
    provider,
    call,
    checkPendingCap,
    getCallCount: () => callCount,
    destroy: () => provider.destroy(),
  };
}
