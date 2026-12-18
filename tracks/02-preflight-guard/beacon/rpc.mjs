import { ethers } from 'ethers';
import { redactError } from '../../../lib/env_and_rpc.mjs';

const MIN_TIMEOUT_MS = 100;
const MAX_TIMEOUT_MS = 300_000;
const MAX_RETRIES_LIMIT = 10;
const MAX_DELAY_MS_LIMIT = 60_000;

function validatePositiveInt(value, name, min, max) {
  const num = Number(value);
  if (!Number.isFinite(num) || !Number.isInteger(num) || num < min || num > max) {
    throw new Error(`Invalid Beacon RPC config: ${name} must be an integer between ${min} and ${max} (got ${value}).`);
  }
  return num;
}

/**
 * Strict allowlist of read-only JSON-RPC methods eligible for transient retry.
 * State-mutating / broadcast methods (e.g., eth_sendRawTransaction, eth_sendTransaction)
 * are NEVER in this set and are NEVER retried.
 */
export const READ_ONLY_RPC_METHODS = Object.freeze(
  new Set([
    'eth_chainId',
    'eth_blockNumber',
    'eth_gasPrice',
    'eth_maxPriorityFeePerGas',
    'eth_feeHistory',
    'eth_getBlockByNumber',
    'eth_getBlockByHash',
    'eth_getBalance',
    'eth_getCode',
    'eth_getStorageAt',
    'eth_getTransactionCount',
    'eth_getTransactionByHash',
    'eth_getTransactionReceipt',
    'eth_getLogs',
    'eth_call',
    'eth_estimateGas',
    'eth_createAccessList',
    'debug_traceTransaction',
    'debug_traceCall',
  ])
);

const NON_TRANSIENT_MESSAGE_RE =
  /revert|invalid opcode|out of gas|execution failed|method not found|method not available|not supported|does not exist|chain id does not match|missing trie node|state.*pruned|invalid params|invalid argument/i;

const TRANSIENT_CODES = new Set([
  'TIMEOUT',
  'NETWORK_ERROR',
  'SERVER_ERROR',
  'ETIMEDOUT',
  'ECONNRESET',
  'ECONNREFUSED',
  'EAI_AGAIN',
  'ENOTFOUND',
  'EPIPE',
  'UND_ERR_CONNECT_TIMEOUT',
  'UND_ERR_HEADERS_TIMEOUT',
  'UND_ERR_BODY_TIMEOUT',
  'UND_ERR_SOCKET',
]);

const TRANSIENT_MESSAGE_RE =
  /request timeout|timed out|timeout|socket hang up|fetch failed|network error|too many requests|rate limit|temporarily unavailable|bad gateway|service unavailable|gateway timeout|\b(?:429|502|503|504)\b/i;

/**
 * Returns true only for transient transport/timeout/rate-limit/5xx errors.
 * EVM reverts, invalid params, pruned state, and unsupported methods always return false.
 */
export function isTransientRpcError(err) {
  if (!err) return false;
  if (err.code === 'CALL_EXCEPTION') return false;

  const rpcCode = err?.error?.code ?? err?.info?.error?.code;
  // Standard JSON-RPC client/EVM error codes should never be retried.
  if (rpcCode === 3 || rpcCode === -32000 || rpcCode === -32601 || rpcCode === -32602) {
    // Only retry -32000 if message explicitly indicates a timeout or rate limit.
    const rawMsg = String(err?.error?.message || err?.shortMessage || err?.message || '');
    if (rpcCode !== -32000 || !TRANSIENT_MESSAGE_RE.test(rawMsg)) {
      return false;
    }
  }

  const msg = String(err?.error?.message || err?.shortMessage || err?.message || err);
  if (NON_TRANSIENT_MESSAGE_RE.test(msg)) {
    return false;
  }

  const codes = [
    err.code,
    err.cause?.code,
    err.error?.code,
    err.info?.error?.code,
  ].filter(Boolean);

  for (const c of codes) {
    if (TRANSIENT_CODES.has(String(c))) {
      return true;
    }
  }

  const httpStatus = err.statusCode ?? err.status ?? err.info?.responseStatus;
  if (typeof httpStatus === 'number' && [408, 429, 502, 503, 504].includes(httpStatus)) {
    return true;
  }

  return TRANSIENT_MESSAGE_RE.test(msg);
}

function createConcurrencyLimiter(maxConcurrent) {
  if (!maxConcurrent || maxConcurrent <= 0 || !Number.isFinite(maxConcurrent)) {
    return async (fn) => fn();
  }
  let active = 0;
  const queue = [];

  const next = () => {
    if (active >= maxConcurrent || queue.length === 0) return;
    const item = queue.shift();
    active += 1;
    Promise.resolve()
      .then(item.fn)
      .then(item.resolve, item.reject)
      .finally(() => {
        active -= 1;
        next();
      });
  };

  return (fn) =>
    new Promise((resolve, reject) => {
      queue.push({ fn, resolve, reject });
      next();
    });
}

function defaultSleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Wraps any starter-kit RPC client ({ call, ... }) with read-only retry, short exponential backoff,
 * and optional concurrency throttling for transient network/timeout errors.
 *
 * Broadcast/write methods are NEVER retried.
 */
export function wrapRpcWithRetry(baseRpc, options = {}) {
  const maxRetries = validatePositiveInt(options.maxRetries ?? 3, 'maxRetries', 0, MAX_RETRIES_LIMIT);
  const baseDelayMs = validatePositiveInt(options.baseDelayMs ?? 400, 'baseDelayMs', 0, MAX_DELAY_MS_LIMIT);
  const maxDelayMs = validatePositiveInt(
    options.maxDelayMs ?? Math.max(baseDelayMs, 3000),
    'maxDelayMs',
    baseDelayMs,
    MAX_DELAY_MS_LIMIT
  );
  const maxConcurrent =
    options.maxConcurrent !== undefined && options.maxConcurrent !== null
      ? validatePositiveInt(options.maxConcurrent, 'maxConcurrent', 1, 100)
      : null;
  const sleep = options.sleep ?? defaultSleep;
  const jitter = options.jitter ?? true;
  const onRetry = typeof options.onRetry === 'function' ? options.onRetry : null;

  const limit = createConcurrencyLimiter(maxConcurrent);
  let retryCount = 0;

  const call = async (method, params = []) => {
    const canRetry = READ_ONLY_RPC_METHODS.has(method);
    const totalAttempts = canRetry ? maxRetries + 1 : 1;

    let lastErr;
    for (let attempt = 0; attempt < totalAttempts; attempt += 1) {
      try {
        return await limit(() => baseRpc.call(method, params));
      } catch (err) {
        lastErr = err;
        const isLastAttempt = attempt >= totalAttempts - 1;
        if (!canRetry || isLastAttempt || !isTransientRpcError(err)) {
          throw err;
        }

        retryCount += 1;
        const expDelay = Math.min(maxDelayMs, baseDelayMs * 2 ** attempt);
        const delayMs = jitter
          ? Math.round(expDelay * (0.8 + Math.random() * 0.4))
          : expDelay;

        if (onRetry) {
          onRetry({
            method,
            attempt: attempt + 1,
            maxRetries,
            delayMs,
            error: redactError(err),
          });
        }
        if (delayMs > 0) {
          await sleep(delayMs);
        }
      }
    }
    throw lastErr;
  };

  return {
    ...baseRpc,
    call,
    getRetryCount: () => retryCount,
  };
}

/**
 * Creates a Pharos Atlantic JSON-RPC client tuned for Beacon read-only workloads:
 *   - 30s request timeout by default (vs 12s in the starter kit, configurable via BEACON_RPC_TIMEOUT_MS)
 *   - Automatic retry (3 retries, short exponential backoff) on transient timeouts/5xx for read-only calls only
 *   - Gentle concurrency cap (4 in-flight) when targeting the shared public Atlantic RPC to prevent burst timeouts
 *   - Never retries eth_sendRawTransaction or any state-mutating RPC call
 */
export function createBeaconRpc(config, options = {}) {
  if (!config?.rpcUrl || typeof config.rpcUrl !== 'string') {
    throw new Error('Invalid Beacon RPC config: rpcUrl is required.');
  }
  const timeoutMs = validatePositiveInt(
    options.timeoutMs ?? process.env.BEACON_RPC_TIMEOUT_MS ?? 30_000,
    'timeoutMs',
    MIN_TIMEOUT_MS,
    MAX_TIMEOUT_MS
  );
  const maxRetries = validatePositiveInt(
    options.maxRetries ?? process.env.BEACON_RPC_MAX_RETRIES ?? 3,
    'maxRetries',
    0,
    MAX_RETRIES_LIMIT
  );
  const baseDelayMs = validatePositiveInt(options.baseDelayMs ?? 400, 'baseDelayMs', 0, MAX_DELAY_MS_LIMIT);
  const maxDelayMs = validatePositiveInt(
    options.maxDelayMs ?? Math.max(baseDelayMs, 3000),
    'maxDelayMs',
    baseDelayMs,
    MAX_DELAY_MS_LIMIT
  );
  const maxConcurrent = validatePositiveInt(
    options.maxConcurrent !== undefined
      ? options.maxConcurrent
      : config.isDefaultPublicRpc
        ? 4
        : 12,
    'maxConcurrent',
    1,
    100
  );

  const req = new ethers.FetchRequest(config.rpcUrl);
  req.timeout = timeoutMs;
  req.setHeader('User-Agent', 'Pharos-Beacon-Track2/1.0');

  const chainId = Number(config.network?.chainId);
  if (!Number.isSafeInteger(chainId) || chainId <= 0) {
    throw new Error(`Invalid Beacon RPC config: network.chainId must be a positive safe integer (got ${config.network?.chainId}).`);
  }
  const provider = new ethers.JsonRpcProvider(req, chainId, {
    staticNetwork: ethers.Network.from(chainId),
    batchMaxCount: 1,
  });

  let networkCheck = null;
  let callCount = 0;

  const rawCall = async (method, params = []) => {
    callCount += 1;
    if (config.isDefaultPublicRpc && callCount === 400) {
      console.warn(
        '[Beacon RPC Warning] Approaching public RPC 500 req / 5 min limit. Set PHAROS_RPC_URL to a ZAN or Alchemy endpoint in .env.'
      );
    }

    if (!networkCheck) {
      networkCheck = provider
        .send('eth_chainId', [])
        .then((actual) => {
          if (BigInt(actual) !== BigInt(chainId)) {
            const err = new Error(`RPC chain ID (${BigInt(actual)}) does not match configured chain ID (${chainId}).`);
            err.code = 'NETWORK_CHAIN_ID_MISMATCH';
            throw err;
          }
          return actual;
        })
        .catch((err) => {
          // Clear cached failed promise so transient chainId startup timeouts can recover on retry.
          networkCheck = null;
          throw err;
        });
    }

    const verifiedChain = await networkCheck;
    return method === 'eth_chainId' ? verifiedChain : provider.send(method, params);
  };

  const wrapped = wrapRpcWithRetry(
    {
      provider,
      call: rawCall,
      getCallCount: () => callCount,
      destroy: () => provider.destroy(),
    },
    {
      maxRetries,
      baseDelayMs,
      maxDelayMs,
      maxConcurrent,
      sleep: options.sleep,
      jitter: options.jitter,
      onRetry: options.onRetry,
    }
  );

  const checkPendingCap = async (address) => {
    const [latestHex, pendingHex] = await Promise.all([
      wrapped.call('eth_getTransactionCount', [address, 'latest']),
      wrapped.call('eth_getTransactionCount', [address, 'pending']),
    ]);
    const latest = BigInt(latestHex);
    const pending = BigInt(pendingHex);
    const inFlight = pending - latest;
    const cap = BigInt(config.network.publicRpcLimits?.maxPendingTxPerAccount ?? 64);
    return {
      latestNonce: latest,
      pendingNonce: pending,
      inFlightCount: inFlight,
      nearCap: inFlight >= cap - 4n,
      atCap: inFlight >= cap,
    };
  };

  return {
    ...wrapped,
    checkPendingCap,
    getStats: () => ({
      timeoutMs,
      maxRetries,
      maxConcurrent,
      callCount,
      retryCount: wrapped.getRetryCount(),
    }),
  };
}
