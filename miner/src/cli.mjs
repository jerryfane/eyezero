#!/usr/bin/env node
// Standalone eyezero (i0) Miner CLI (regtest / signet / testnet / testnet4 preview):
//   - Cold-syncs & selects best verified chain via syncBestTipFromOrd (with Genesis height check,
//     streamed byte/timeout bounds, dual-bound PoW, and full Taproot script-path + envelope +
//     active-chain confirmation verification when bitcoind RPC is provided).
//   - Pulls & canonicalizes pending #i0-tx orders under exact candidate miner/byte context.
//   - Grinds payload workHash + vanity 00000...i0 reveal_txid strictly offline.
//   - Persists exclusive fsynced recovery bundle in ~/.eyezero-miner/recovery BEFORE broadcasting.
//   - Rechecks anchor freshness on the broadcast node & preflights commit+reveal pair before broadcast.
//   - Announces #i0-blk ID hints only after Bitcoin/ord confirmation (--wait-confirm).

import { execFileSync } from 'node:child_process';
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  writeSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { brotliDecompressSync } from 'node:zlib';
import {
  V1_SIGNET_PARAMS,
  V1_TEST_PARAMS,
  applyBlock,
  assertStateConservation,
  buildCandidateBlock,
  bytesToHex,
  canonicalizeTx,
  compareChainTips,
  concatBytes,
  createGenesisState,
  hexToBytes,
  importCheckpoint,
  importCheckpointPages,
  isCanonicalPubkey,
  isValidBlockInscriptionId,
  isValidInscriptionId,
  nextTarget,
  parseGenesisDoc,
  previewPending,
  taggedHash,
  taprootTweakPubkey,
  verifyTxSignature,
} from '../../engine/src/index.js';
import { loadOrdInscribeDeps, mineVanityInscription } from './vanity.mjs';

const SUPPORTED_NETWORKS = ['regtest', 'signet', 'testnet', 'testnet4'];
const SUPPORTED_NETWORK_SET = new Set(SUPPORTED_NETWORKS);
export const DEFAULT_SIGNET_ESPLORA_URL = 'https://mempool.space/signet/api';
export const DEFAULT_SIGNET_GENESIS_ID = '418f9ffb45fa0eafad8a9d780adf2fa904b23d5404f7bdeae5a4aedcbab9da8bi0';
const MAX_SYNC_DEPTH = 500_000;
const MAX_ORD_BODY_BYTES = 512 * 1024;
const MAX_ESPLORA_TX_BYTES = 2 * 1024 * 1024;
const ORD_TIMEOUT_MS = 15_000;
const HEX64_RE = /^[0-9a-f]{64}$/;

const VALUE_OPTS = new Set([
  'network', 'genesis', 'tip', 'tip-hints', 'ord-url', 'rpc-url', 'rpc-auth',
  'esplora-url', 'key', 'key-file', 'miner-pubkey', 'entmoot-group', 'entmoot-bin',
  'entmoot-data', 'txs-file', 'recovery-dir', 'pow-bits', 'checkpoint-interval', 'fee-rate',
  'announce', 'treasury', 'trusted-checkpoint-id', 'trusted-checkpoint-root', 'trusted-checkpoint-pages',
  'interval-ms', 'max-blocks',
]);
const BOOL_OPTS = new Set(['help', 'h', 'sync-only', 'dry-run', 'wait-confirm', 'loop', 'allow-unchecked-funding']);

export function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (!token.startsWith('--')) throw new Error(`Unexpected positional argument: ${token}`);
    const key = token.slice(2);
    if (BOOL_OPTS.has(key)) {
      args[key] = true;
    } else if (VALUE_OPTS.has(key)) {
      const val = argv[i + 1];
      if (val === undefined || val.startsWith('--')) {
        throw new Error(`Option --${key} requires a value`);
      }
      args[key] = val;
      i++;
    } else {
      throw new Error(`Unknown option: --${key}`);
    }
  }
  return args;
}

function parsePositiveIntOption(raw, name, { min = 1, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (raw === undefined) return undefined;
  const s = String(raw).trim();
  if (!/^\d+$/.test(s)) throw new Error(`Option --${name} must be an integer, got: ${raw}`);
  const n = Number(s);
  if (!Number.isSafeInteger(n) || n < min || n > max) {
    throw new Error(`Option --${name} out of range [${min}, ${max}]: ${raw}`);
  }
  return n;
}

function usage() {
  console.log(`eyezero (i0) Miner CLI (${SUPPORTED_NETWORKS.join(' | ')} preview)

Options:
  --network <${SUPPORTED_NETWORKS.join('|')}>   Bitcoin network (default: regtest; mainnet disabled in v1 preview)
  --genesis <inscription_id>           Genesis inscription ID (defaults to live Signet genesis on --network signet)
  --tip <inscription_id>               Latest known block ID (defaults to --genesis)
  --tip-hints <id1,id2,...>            Optional comma-separated candidate tip IDs for fork-choice sync
  --ord-url <url>                      ord server base URL (optional when --esplora-url is used)
  --rpc-url <url>                      bitcoind JSON-RPC URL (enables active-chain & Taproot envelope verification)
  --rpc-auth <user:pass>               bitcoind RPC basic auth
  --esplora-url <url>                  Esplora API URL (zero-node sync & broadcast; defaults to mempool.space/signet/api on signet)
  --key <tprv|wif>                     Funding key (or --key-file <path>)
  --miner-pubkey <64-hex>              Miner BIP-340 x-only pubkey for block rewards & fees
  --entmoot-group <group_id>           Optional Entmoot group ID for #i0-tx mempool & #i0-blk hints
  --entmoot-bin <path>                 Path to entmootd binary (default: /root/.entmoot/bin/entmootd)
  --entmoot-data <path>                Optional entmootd -data directory
  --txs-file <path>                    Optional JSON file of signed pending txs
  --recovery-dir <path>                Private directory for exclusive fsynced recovery JSON (default: ~/.eyezero-miner/recovery)
  --pow-bits <n>                       Optional assertion matching Genesis consensus.powMinBits (1..255)
  --checkpoint-interval <n>            Optional assertion matching Genesis consensus.checkpointInterval (>= 1)
  --treasury <64-hex>                  Optional assertion matching Genesis protocolTreasuryPubkey
  --fee-rate <sat/vB>                  Bitcoin fee rate (default: 3)
  --wait-confirm                       Wait for Bitcoin/ord confirmation before publishing #i0-blk hint to Entmoot
  --loop                               Continuously mine blocks in a loop until stopped (SIGINT/SIGTERM)
  --interval-ms <ms>                   Poll interval in --loop mode (default: 15000, min: 1000)
  --max-blocks <n>                     Optional maximum blocks to mine in --loop mode before exiting
  --allow-unchecked-funding            Explicitly allow spending UTXOs without ord inscription/rune check (test networks only)
  --announce <block_id>                Verify an existing block is confirmed and publish #i0-blk to Entmoot
  --trusted-checkpoint-id <block_id>   Optional out-of-band pinned checkpoint block ID (requires --trusted-checkpoint-root)
  --trusted-checkpoint-root <64-hex>   Expected stateRoot of the pinned checkpoint block
  --trusted-checkpoint-pages <id,...>  Comma-separated companion page inscription IDs for a paged pinned checkpoint
  --sync-only                          Verify best chain and exit without mining
  --dry-run                            Grind & verify locally without broadcasting to Bitcoin`);
}

function makeAbortError(message = 'Operation aborted') {
  const err = new Error(message);
  err.name = 'AbortError';
  return err;
}

function combinedTimeoutSignal(timeoutMs, externalSignal = null) {
  const timeoutSig = AbortSignal.timeout(timeoutMs);
  if (!externalSignal) return timeoutSig;
  if (typeof AbortSignal.any === 'function') return AbortSignal.any([timeoutSig, externalSignal]);
  const ac = new AbortController();
  const forward = (src) => () => ac.abort(src.reason);
  if (externalSignal.aborted) { ac.abort(externalSignal.reason); return ac.signal; }
  timeoutSig.addEventListener('abort', forward(timeoutSig), { once: true });
  externalSignal.addEventListener('abort', forward(externalSignal), { once: true });
  return ac.signal;
}

function sleepWithSignal(ms, signal = null) {
  if (signal?.aborted) return Promise.resolve();
  return new Promise((resolve) => {
    let settled = false;
    const done = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', done);
      resolve();
    };
    const timer = setTimeout(done, ms);
    if (signal) signal.addEventListener('abort', done, { once: true });
  });
}

function parseRetryAfterMs(response, attempt) {
  const raw = response.headers?.get?.('retry-after');
  if (raw) {
    const secs = Number(raw);
    if (Number.isFinite(secs) && secs >= 0) return Math.min(30_000, Math.max(250, Math.round(secs * 1000)));
    const parsedDate = Date.parse(raw);
    if (Number.isFinite(parsedDate)) return Math.min(30_000, Math.max(250, parsedDate - Date.now()));
  }
  return Math.min(20_000, (attempt + 1) * 3000);
}

// Unified rate-limited, cancellation-aware HTTP request helper (drains/cancels 429 bodies and honors Retry-After).
async function fetchWithPolicy(url, { method = 'GET', headers = {}, body = undefined, retries429 = 0, signal = null, label = 'HTTP' } = {}) {
  for (let attempt = 0; attempt <= retries429; attempt++) {
    if (signal?.aborted) throw makeAbortError(`${label} aborted`);
    const r = await fetch(url, {
      method,
      headers,
      ...(body !== undefined ? { body } : {}),
      signal: combinedTimeoutSignal(ORD_TIMEOUT_MS, signal),
    });
    if (r.status === 429 && attempt < retries429) {
      await r.body?.cancel?.().catch(() => {});
      const waitMs = parseRetryAfterMs(r, attempt);
      await sleepWithSignal(waitMs, signal);
      if (signal?.aborted) throw makeAbortError(`${label} aborted during rate-limit backoff`);
      continue;
    }
    return r;
  }
  throw new Error(`${label} exhausted 429 retries`);
}

// Streamed byte-limited + timeout-bounded HTTP fetch (never buffers unbounded bodies in memory).
async function fetchBoundedBytes(url, { headers = {}, maxBytes = MAX_ORD_BODY_BYTES, retries429 = 0, signal = null, label = 'HTTP GET' } = {}) {
  const r = await fetchWithPolicy(url, { method: 'GET', headers, retries429, signal, label });
  if (!r.ok) {
    await r.body?.cancel?.().catch(() => {});
    const err = new Error(`${label} -> HTTP ${r.status}`);
    err.status = r.status;
    throw err;
  }
  if (!r.body) {
    const ab = await r.arrayBuffer();
    if (ab.byteLength > maxBytes) throw new Error(`${label} exceeded max byte limit (${maxBytes})`);
    return Buffer.from(ab);
  }
  const reader = r.body.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new Error(`${label} exceeded max byte limit (${maxBytes})`);
    }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks, total);
}

async function ordFetchBytes(ordUrl, path, maxBytes = MAX_ORD_BODY_BYTES, signal = null) {
  return fetchBoundedBytes(`${ordUrl.replace(/\/$/, '')}${path}`, {
    headers: { accept: 'application/json' },
    maxBytes,
    signal,
    label: `ord GET ${path}`,
  });
}

async function ordJson(ordUrl, path, maxBytes = MAX_ORD_BODY_BYTES, signal = null) {
  const raw = await ordFetchBytes(ordUrl, path, maxBytes, signal);
  return JSON.parse(raw.toString('utf8'));
}

async function esploraFetchBytes(esploraUrl, path, maxBytes = MAX_ESPLORA_TX_BYTES, signal = null) {
  return fetchBoundedBytes(`${esploraUrl.replace(/\/$/, '')}${path}`, {
    maxBytes,
    retries429: 4,
    signal,
    label: `Esplora GET ${path}`,
  });
}

async function esploraJson(esploraUrl, path, maxBytes = MAX_ESPLORA_TX_BYTES, signal = null) {
  const raw = await esploraFetchBytes(esploraUrl, path, maxBytes, signal);
  return JSON.parse(raw.toString('utf8'));
}

async function esploraText(esploraUrl, path, maxBytes = 16 * 1024, signal = null) {
  const raw = await esploraFetchBytes(esploraUrl, path, maxBytes, signal);
  return raw.toString('utf8').trim();
}

async function esploraBroadcastTx(esploraUrl, rawHex, signal = null) {
  const base = esploraUrl.replace(/\/$/, '');
  const r = await fetchWithPolicy(`${base}/tx`, {
    method: 'POST',
    headers: { 'content-type': 'text/plain' },
    body: rawHex,
    retries429: 4,
    signal,
    label: 'Esplora POST /tx',
  });
  const text = (await r.text()).trim();
  if (
    r.ok ||
    text.includes('Transaction already in block chain') ||
    text.includes('txn-already-in-mempool') ||
    text.includes('txn-already-known')
  ) {
    return text;
  }
  const err = new Error(`Esplora POST /tx -> HTTP ${r.status}: ${text}`);
  err.status = r.status;
  throw err;
}

async function waitForEsploraTxVisible(esploraUrl, txid, signal = null) {
  for (let attempt = 0; attempt < 5; attempt++) {
    if (signal?.aborted) throw makeAbortError('Commit visibility check aborted');
    try {
      await esploraJson(esploraUrl, `/tx/${txid}/status`, 16 * 1024, signal);
      return true;
    } catch (err) {
      if (err?.name === 'AbortError' || signal?.aborted) throw err;
      if (attempt < 4) await sleepWithSignal(500, signal);
    }
  }
  return false;
}

async function rpcCall(rpcUrl, rpcAuth, method, params = [], signal = null) {
  if (signal?.aborted) throw makeAbortError(`RPC ${method} aborted`);
  const headers = { 'content-type': 'application/json' };
  if (rpcAuth) {
    headers.authorization = `Basic ${Buffer.from(rpcAuth).toString('base64')}`;
  }
  const r = await fetch(rpcUrl, {
    method: 'POST',
    headers,
    body: JSON.stringify({ jsonrpc: '1.0', id: 1, method, params }),
    signal: combinedTimeoutSignal(ORD_TIMEOUT_MS, signal),
  });
  const text = await r.text();
  if (!r.ok) {
    let body = null;
    try { body = text ? JSON.parse(text) : null; } catch {}
    if (body?.error) {
      const err = new Error(`RPC ${method}: ${body.error.message || `code ${body.error.code}`}`);
      err.rpcCode = body.error.code;
      err.rpcMessage = body.error.message;
      err.httpStatus = r.status;
      throw err;
    }
    const err = new Error(`RPC ${method} HTTP ${r.status}${text ? `: ${text.slice(0, 160)}` : ''}`);
    err.httpStatus = r.status;
    throw err;
  }
  let body;
  try {
    body = JSON.parse(text);
  } catch (parseErr) {
    throw new Error(`RPC ${method} returned truncated or invalid JSON: ${parseErr.message}`);
  }
  if (!body || typeof body !== 'object') {
    throw new Error(`RPC ${method} returned non-object JSON payload`);
  }
  if (body.error) {
    const err = new Error(`RPC ${method}: ${body.error.message || `code ${body.error.code}`}`);
    err.rpcCode = body.error.code;
    err.rpcMessage = body.error.message;
    err.httpStatus = r.status;
    throw err;
  }
  if (!('result' in body) || body.result === undefined || body.result === null) {
    throw new Error(`RPC ${method} returned missing or null result`);
  }
  return body.result;
}

// --- Pure-JS Taproot Script-Path & Ordinals Envelope Verifier ---

function encodeVarIntBytes(n) {
  if (n < 0xfd) return new Uint8Array([n]);
  if (n <= 0xffff) {
    const b = new Uint8Array(3);
    b[0] = 0xfd;
    new DataView(b.buffer).setUint16(1, n, true);
    return b;
  }
  const b = new Uint8Array(5);
  b[0] = 0xfe;
  new DataView(b.buffer).setUint32(1, n >>> 0, true);
  return b;
}

function cmpBytesLex(a, b) {
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

// Decode Bitcoin script instructions matching rust-bitcoin Script::instructions() (enforce_minimal = false).
// Returns null if any push instruction is truncated so Ord's from_tapscript drops the whole input (0 envelopes).
function parseScriptInstructions(script) {
  const out = [];
  let i = 0;
  while (i < script.length) {
    const op = script[i++];
    if (op === 0x00) {
      out.push({ kind: 'push', data: Buffer.alloc(0) });
    } else if (op >= 0x01 && op <= 0x4b) {
      if (i + op > script.length) return null;
      out.push({ kind: 'push', data: Buffer.from(script.subarray(i, i + op)) });
      i += op;
    } else if (op === 0x4c) {
      if (i + 1 > script.length) return null;
      const len = script[i++];
      if (i + len > script.length) return null;
      out.push({ kind: 'push', data: Buffer.from(script.subarray(i, i + len)) });
      i += len;
    } else if (op === 0x4d) {
      if (i + 2 > script.length) return null;
      const len = script[i] | (script[i + 1] << 8);
      i += 2;
      if (i + len > script.length) return null;
      out.push({ kind: 'push', data: Buffer.from(script.subarray(i, i + len)) });
      i += len;
    } else if (op === 0x4e) {
      if (i + 4 > script.length) return null;
      const len = (script[i] | (script[i + 1] << 8) | (script[i + 2] << 16) | (script[i + 3] << 24)) >>> 0;
      i += 4;
      if (i + len > script.length) return null;
      out.push({ kind: 'push', data: Buffer.from(script.subarray(i, i + len)) });
      i += len;
    } else if (op === 0x4f) {
      out.push({ kind: 'op', op, pushNumByte: 0x81 });
    } else if (op >= 0x51 && op <= 0x60) {
      out.push({ kind: 'op', op, pushNumByte: op - 0x50 });
    } else {
      out.push({ kind: 'op', op, pushNumByte: null });
    }
  }
  return out;
}

// Parse ALL Ordinals inscription envelopes from a witness script matching Ord 0.29.1 envelope.rs:
//   - Drops the entire input (returns []) if any instruction fails to decode (ignore_unparsable_scripts).
//   - Starts on any empty push (OP_0 or non-minimal OP_PUSHDATA* 0) followed by OP_IF and push "ord".
//   - Accepts push bytes and pushnum opcodes (OP_1NEGATE, OP_1..OP_16) inside the envelope.
//   - Drops any envelope containing any other non-push opcode before OP_ENDIF (does NOT assign it an index).
//   - Counts bodyless valid envelopes ({ body: null }) so transaction-wide indexing matches Ord exactly.
export function parseOrdEnvelopes(scriptBytes) {
  const insts = parseScriptInstructions(scriptBytes);
  if (insts === null) return [];
  const ORD_TAG = Buffer.from('ord', 'ascii');
  const envelopes = [];
  let i = 0;
  while (i + 2 < insts.length) {
    if (
      insts[i].kind === 'push' &&
      insts[i].data.length === 0 &&
      insts[i + 1].kind === 'op' &&
      insts[i + 1].op === 0x63 &&
      insts[i + 2].kind === 'push' &&
      insts[i + 2].data.equals(ORD_TAG)
    ) {
      let j = i + 3;
      const payload = [];
      let valid = false;
      while (j < insts.length) {
        const cur = insts[j++];
        if (cur.kind === 'op' && cur.op === 0x68) {
          valid = true;
          break;
        }
        if (cur.kind === 'push') {
          payload.push(cur.data);
        } else if (cur.pushNumByte !== null) {
          payload.push(Buffer.from([cur.pushNumByte]));
        } else {
          // Non-push opcode inside envelope -> Ord drops this envelope without indexing it.
          valid = false;
          break;
        }
      }
      if (valid) {
        let body = null;
        let contentEncoding = null;
        for (let k = 0; k < payload.length; ) {
          if (payload[k].length === 0) {
            body = Buffer.concat(payload.slice(k + 1));
            break;
          }
          if (payload[k].length === 1 && payload[k][0] === 9 && k + 1 < payload.length && contentEncoding === null) {
            contentEncoding = payload[k + 1].toString('utf8');
          }
          k += 2;
        }
        envelopes.push(contentEncoding !== null ? { body, contentEncoding } : { body });
      }
      i = j;
    } else {
      i += 1;
    }
  }
  return envelopes;
}

// Extract the candidate tapscript item from a witness matching rust-bitcoin Witness::tapscript():
// second-to-last item (or third-to-last if the last item starts with annex byte 0x50),
// with no control-block or leaf-version pre-filtering so tx-wide Ord indexing matches Ord 0.29.1.
function extractWitnessTapscriptParts(vin) {
  const raw = Array.isArray(vin?.txinwitness)
    ? vin.txinwitness
    : (Array.isArray(vin?.witness) ? vin.witness : []);
  if (raw.length < 2) return null;
  let len = raw.length;
  const lastHex = raw[len - 1];
  if (typeof lastHex === 'string' && lastHex.length >= 2 && lastHex.slice(0, 2).toLowerCase() === '50') {
    len -= 1;
  }
  if (len < 2) return null;
  try {
    return {
      tapscript: hexToBytes(raw[len - 2]),
      controlBlock: hexToBytes(raw[len - 1]),
    };
  } catch {
    return null;
  }
}

function verifyTaprootControlBlock({ controlBlock, tapscript, prevOutputKeyHex, revealTxid, vinIdx }) {
  if (controlBlock.length < 33 || (controlBlock.length - 33) % 32 !== 0) {
    throw new Error(`Reveal tx ${revealTxid} vin[${vinIdx}] has invalid Taproot control block length (${controlBlock.length})`);
  }
  const leafVersion = controlBlock[0] & 0xfe;
  const expectedParity = controlBlock[0] & 1;
  const internalKey = controlBlock.subarray(1, 33);

  let curHash = taggedHash('TapLeaf', new Uint8Array([leafVersion]), encodeVarIntBytes(tapscript.length), tapscript);
  for (let off = 33; off < controlBlock.length; off += 32) {
    const sibling = controlBlock.subarray(off, off + 32);
    curHash = cmpBytesLex(curHash, sibling) <= 0
      ? taggedHash('TapBranch', curHash, sibling)
      : taggedHash('TapBranch', sibling, curHash);
  }
  const tweaked = taprootTweakPubkey(internalKey, curHash);
  if (bytesToHex(tweaked.xOnly) !== prevOutputKeyHex || tweaked.parity !== expectedParity) {
    throw new Error(`Reveal tx ${revealTxid} vin[${vinIdx}] Taproot script-path commitment does not match P2TR prevout ${prevOutputKeyHex}`);
  }
}

function decodeEnvelopeBodyBytes(envelope, revealTxid, envelopeIndex) {
  if (envelope.body === null) {
    throw new Error(`Reveal tx ${revealTxid} Ordinals envelope #${envelopeIndex} has no body`);
  }
  if (!envelope.contentEncoding) {
    if (envelope.body.length > MAX_ORD_BODY_BYTES) {
      throw new Error(`Reveal tx ${revealTxid} envelope #${envelopeIndex} exceeds max body size (${MAX_ORD_BODY_BYTES})`);
    }
    return envelope.body;
  }
  if (envelope.contentEncoding === 'br') {
    const out = brotliDecompressSync(envelope.body, { maxOutputLength: MAX_ORD_BODY_BYTES });
    if (out.length > MAX_ORD_BODY_BYTES) {
      throw new Error(`Reveal tx ${revealTxid} envelope #${envelopeIndex} decompressed body exceeds ${MAX_ORD_BODY_BYTES}`);
    }
    return out;
  }
  throw new Error(`Reveal tx ${revealTxid} envelope #${envelopeIndex} has unsupported content-encoding "${envelope.contentEncoding}"`);
}

function selectOrdEnvelopeAcrossVins(vins, envelopeIndex, revealTxid) {
  const list = Array.isArray(vins) ? vins : [];
  let txWideIdx = 0;
  for (let vinIdx = 0; vinIdx < list.length; vinIdx++) {
    const vin = list[vinIdx];
    const parts = extractWitnessTapscriptParts(vin);
    if (!parts) continue;
    const envelopes = parseOrdEnvelopes(parts.tapscript);
    if (txWideIdx + envelopes.length > envelopeIndex) {
      return {
        vin,
        vinIdx,
        controlBlock: parts.controlBlock,
        tapscript: parts.tapscript,
        envelope: envelopes[envelopeIndex - txWideIdx],
      };
    }
    txWideIdx += envelopes.length;
  }
  throw new Error(`Reveal tx ${revealTxid} contains no Ordinals inscription envelope at tx-wide index #${envelopeIndex}`);
}

// Zero-node Esplora inscription loader: fetches tx + active blockhash from Esplora, verifies active-chain
// confirmation and response txid consistency, locates the exact Ord 0.29.1 tx-wide Taproot envelope,
// checks the BIP-341 Taproot control-block commitment against vin.prevout.scriptpubkey (`5120<Q>`),
// and resolves in-block tx index via /block/<hash>/txids when available for deterministic fork choice.
export async function fetchInscriptionFromEsplora(esploraUrl, inscriptionId, { signal = null, blockTxidsCache = null } = {}) {
  if (!isValidInscriptionId(inscriptionId)) {
    throw new Error(`Invalid inscription ID: ${inscriptionId}`);
  }
  const revealTxid = inscriptionId.slice(0, 64).toLowerCase();
  const envelopeIndex = Number(inscriptionId.slice(65));
  const tx = await esploraJson(esploraUrl, `/tx/${revealTxid}`, MAX_ESPLORA_TX_BYTES, signal);
  if (typeof tx?.txid !== 'string' || tx.txid.toLowerCase() !== revealTxid) {
    throw new Error(`Esplora /tx/${revealTxid} returned missing or mismatched txid (${tx?.txid ?? 'missing'})`);
  }
  if (!tx?.status?.confirmed || !Number.isInteger(tx.status.block_height) || tx.status.block_height < 1) {
    throw new Error(`Inscription ${inscriptionId} is not yet confirmed on Esplora`);
  }
  const blockHeight = tx.status.block_height;
  const blockHash = String(tx.status.block_hash ?? '').toLowerCase();
  if (!HEX64_RE.test(blockHash)) {
    throw new Error(`Inscription ${inscriptionId} missing confirmed block hash on Esplora`);
  }
  const activeHash = (await esploraText(esploraUrl, `/block-height/${blockHeight}`, 16 * 1024, signal)).toLowerCase();
  if (!HEX64_RE.test(activeHash) || activeHash !== blockHash) {
    throw new Error(`Inscription ${inscriptionId} block ${blockHash} is not on active chain at #${blockHeight} (${activeHash})`);
  }

  const match = selectOrdEnvelopeAcrossVins(tx.vin, envelopeIndex, revealTxid);
  const spkHex = String(match.vin?.prevout?.scriptpubkey ?? '').toLowerCase();
  if (!/^5120[0-9a-f]{64}$/.test(spkHex)) {
    throw new Error(`Reveal tx ${revealTxid} vin[${match.vinIdx}] prevout is not P2TR witness_v1_taproot`);
  }
  verifyTaprootControlBlock({
    controlBlock: match.controlBlock,
    tapscript: match.tapscript,
    prevOutputKeyHex: spkHex.slice(4),
    revealTxid,
    vinIdx: match.vinIdx,
  });
  const rawBodyBytes = decodeEnvelopeBodyBytes(match.envelope, revealTxid, envelopeIndex);

  // Resolve deterministic in-block tx ordering (monotonic with ord inscription_number within the same block).
  let txIndex = null;
  try {
    let txids = blockTxidsCache?.get(activeHash) ?? null;
    if (!txids) {
      const fetchedTxids = await esploraJson(esploraUrl, `/block/${activeHash}/txids`, MAX_ESPLORA_TX_BYTES, signal);
      if (Array.isArray(fetchedTxids)) {
        txids = fetchedTxids.map((id) => String(id).toLowerCase());
        blockTxidsCache?.set(activeHash, txids);
      }
    }
    if (Array.isArray(txids)) {
      const idx = txids.indexOf(revealTxid);
      if (idx >= 0) txIndex = idx;
    }
  } catch (err) {
    if (err?.name === 'AbortError' || signal?.aborted) throw err;
  }

  return {
    rawBodyBytes,
    meta: { height: blockHeight, number: txIndex ?? 0, blockhash: activeHash, numberResolved: txIndex !== null },
  };
}

// Full cryptographic verification on bitcoind:
//   1. Active-chain confirmation of revealTx at expectedBtcHeight (+ optional active-chain btcRef hash match).
//   2. Transaction-wide Ord 0.29.1 envelope index resolution across ALL inputs (via Witness::tapscript()
//      and parseOrdEnvelopes, matching Ord's exact handling of bodyless envelopes, non-push drops, and pushnums).
//   3. Real P2TR prevout (`5120<Q>`) on the selected input spent via BIP-341 Taproot script-path witness
//      whose control block and tapscript cryptographically tweak to Q with matching parity.
//   4. Selected envelope carries a body matching expectedBodyBytes bit-for-bit!
export async function verifyRevealOnBitcoind(
  rpcUrl,
  rpcAuth,
  { revealTxid, envelopeIndex = 0, expectedBodyBytes, expectedBtcHeight, expectedRefH, expectedRefHash },
  signal = null,
) {
  if (signal?.aborted) throw makeAbortError('bitcoind reveal verification aborted');
  if (!HEX64_RE.test(revealTxid)) throw new Error(`Invalid reveal txid: ${revealTxid}`);
  if (!Number.isInteger(envelopeIndex) || envelopeIndex < 0) {
    throw new Error(`Invalid inscription envelope index: ${envelopeIndex}`);
  }

  const rpcQueries = [
    rpcCall(rpcUrl, rpcAuth, 'getrawtransaction', [revealTxid, true], signal),
    rpcCall(rpcUrl, rpcAuth, 'getblockhash', [expectedBtcHeight], signal),
  ];
  const checkRef = expectedRefH !== undefined;
  if (checkRef) rpcQueries.push(rpcCall(rpcUrl, rpcAuth, 'getblockhash', [expectedRefH], signal));
  const [revealTx, activeBlockHash, activeRefHash] = await Promise.all(rpcQueries);

  if (!revealTx?.confirmations || revealTx.confirmations < 1) {
    throw new Error(`Reveal tx ${revealTxid} is not confirmed on active bitcoind chain`);
  }
  if (revealTx.blockhash !== activeBlockHash) {
    throw new Error(
      `Reveal tx ${revealTxid} blockhash (${revealTx.blockhash}) does not match active chain block #${expectedBtcHeight} (${activeBlockHash})`,
    );
  }
  if (checkRef && String(activeRefHash).toLowerCase() !== expectedRefHash.toLowerCase()) {
    throw new Error(`Active chain blockhash at #${expectedRefH} (${activeRefHash}) mismatches btcRef (${expectedRefHash})`);
  }

  const match = selectOrdEnvelopeAcrossVins(revealTx.vin, envelopeIndex, revealTxid);
  const { vin: targetVin, vinIdx, controlBlock, tapscript, envelope } = match;
  if (!targetVin?.txid || !Number.isInteger(targetVin.vout)) {
    throw new Error(`Reveal tx ${revealTxid} vin[${vinIdx}] missing outpoint`);
  }
  if (controlBlock.length < 33 || (controlBlock.length - 33) % 32 !== 0) {
    throw new Error(`Reveal tx ${revealTxid} vin[${vinIdx}] has invalid Taproot control block length (${controlBlock.length})`);
  }
  const prevTx = await rpcCall(rpcUrl, rpcAuth, 'getrawtransaction', [targetVin.txid, true], signal);
  const prevOut = prevTx?.vout?.[targetVin.vout];
  const spkHex = prevOut?.scriptPubKey?.hex?.toLowerCase();
  if (!prevOut || prevOut.scriptPubKey?.type !== 'witness_v1_taproot' || !spkHex || !/^5120[0-9a-f]{64}$/.test(spkHex)) {
    throw new Error(
      `Reveal tx ${revealTxid} vin[${vinIdx}] prevout is ${prevOut?.scriptPubKey?.type ?? 'unknown'}, expected witness_v1_taproot`,
    );
  }
  const prevOutputKeyHex = spkHex.slice(4);
  verifyTaprootControlBlock({ controlBlock, tapscript, prevOutputKeyHex, revealTxid, vinIdx });

  const decodedBody = decodeEnvelopeBodyBytes(envelope, revealTxid, envelopeIndex);
  if (!decodedBody.equals(expectedBodyBytes)) {
    throw new Error(`Reveal tx ${revealTxid} committed Taproot envelope bytes do not match ord /content payload`);
  }
  return true;
}

function validateTrustedCheckpointPin(pin) {
  if (!pin || typeof pin !== 'object') {
    throw new Error('trustedCheckpoint must be an object with blockId and 64-hex stateRoot');
  }
  const blockId = typeof pin.blockId === 'string' ? pin.blockId.trim() : '';
  const stateRoot = typeof pin.stateRoot === 'string' ? pin.stateRoot.trim().toLowerCase() : '';
  if (!isValidBlockInscriptionId(blockId) || !HEX64_RE.test(stateRoot)) {
    throw new Error('trustedCheckpoint requires valid blockId and 64-hex stateRoot');
  }
  let pageIds;
  if (pin.pageIds !== undefined) {
    if (!Array.isArray(pin.pageIds) || pin.pageIds.length === 0 || pin.pageIds.some((pid) => !isValidInscriptionId(pid))) {
      throw new Error('trustedCheckpoint.pageIds must be a non-empty array of valid inscription IDs');
    }
    pageIds = pin.pageIds.slice();
  }
  return { blockId, stateRoot, ...(pageIds ? { pageIds } : {}) };
}

const AUTH_GENESIS_BRAND = Symbol('authenticatedGenesis');

// Load, authenticate (against active Bitcoin P2TR envelope via bitcoind RPC or Esplora), and parse Genesis ONCE per sync.
async function loadAuthenticatedGenesis({
  ordUrl = null,
  esploraUrl = null,
  genesisId,
  expectedNetwork,
  baseParams,
  rpcUrl = null,
  rpcAuth = null,
  signal = null,
  blockTxidsCache = null,
}) {
  if (!isValidInscriptionId(genesisId)) {
    throw new Error(`Invalid --genesis inscription ID: ${genesisId}`);
  }
  if (!ordUrl && !esploraUrl) {
    throw new Error('Chain sync requires --ord-url or --esplora-url');
  }
  let rawGenesis;
  let genesisMeta;
  let rpcVerified = false;
  if (ordUrl) {
    try {
      rawGenesis = await ordFetchBytes(ordUrl, `/content/${genesisId}`, MAX_ORD_BODY_BYTES, signal);
    } catch (err) {
      if (err?.name === 'AbortError' || signal?.aborted) throw err;
      throw new Error(`Cannot load pinned Genesis inscription /content/${genesisId}: ${err.message}`);
    }
    genesisMeta = await ordJson(ordUrl, `/r/inscription/${genesisId}`, MAX_ORD_BODY_BYTES, signal);
    if (!Number.isInteger(genesisMeta?.height) || genesisMeta.height < 1) {
      throw new Error(`Genesis inscription ${genesisId} is unconfirmed or missing Bitcoin height`);
    }
    rpcVerified = Boolean(rpcUrl);
    if (rpcVerified) {
      await verifyRevealOnBitcoind(rpcUrl, rpcAuth, {
        revealTxid: genesisId.slice(0, 64),
        envelopeIndex: Number(genesisId.slice(65)),
        expectedBodyBytes: rawGenesis,
        expectedBtcHeight: genesisMeta.height,
      }, signal);
    }
  } else {
    const res = await fetchInscriptionFromEsplora(esploraUrl, genesisId, { signal, blockTxidsCache });
    rawGenesis = res.rawBodyBytes;
    genesisMeta = res.meta;
    rpcVerified = Boolean(rpcUrl);
    if (rpcVerified) {
      await verifyRevealOnBitcoind(rpcUrl, rpcAuth, {
        revealTxid: genesisId.slice(0, 64),
        envelopeIndex: Number(genesisId.slice(65)),
        expectedBodyBytes: rawGenesis,
        expectedBtcHeight: genesisMeta.height,
      }, signal);
    }
  }
  let rawGenesisDoc;
  try {
    rawGenesisDoc = JSON.parse(rawGenesis.toString('utf8'));
  } catch (err) {
    throw new Error(`Invalid JSON in pinned Genesis inscription ${genesisId}: ${err.message}`);
  }
  const { doc, params } = parseGenesisDoc(rawGenesisDoc, { expectedNetwork, baseParams });
  return Object.freeze({
    [AUTH_GENESIS_BRAND]: true,
    genesisId,
    genesisBtcHeight: genesisMeta.height,
    rpcVerified,
    doc,
    params,
  });
}

export async function syncChainFromOrd({
  ordUrl = null,
  esploraUrl = null,
  genesisId,
  tipId,
  params,
  rpcUrl = null,
  rpcAuth = null,
  maxDepth = MAX_SYNC_DEPTH,
  // Optional out-of-band pinned trust anchor: { blockId, stateRoot, pageIds?: string[] }.
  // Unpinned candidate checkpoints are NEVER trusted to certify their own ledger or cumulative work!
  trustedCheckpoint = null,
  sharedBlockCache = null,
  blockTxidsCache = null,
  verifiedGenesis = null,
  deadlineMs = 0,
  signal = null,
}) {
  if (signal?.aborted) throw makeAbortError('Chain sync aborted');
  if (!ordUrl && !esploraUrl) {
    throw new Error('syncChainFromOrd requires ordUrl or esploraUrl');
  }
  if (!isValidInscriptionId(genesisId)) {
    throw new Error(`Invalid genesis inscription ID: ${genesisId}`);
  }
  if (!isValidInscriptionId(tipId)) {
    throw new Error(`Invalid tip inscription ID: ${tipId}`);
  }
  if (trustedCheckpoint) {
    trustedCheckpoint = validateTrustedCheckpointPin(trustedCheckpoint);
  }

  const hasTrustedGenesis = Boolean(
    verifiedGenesis &&
    verifiedGenesis[AUTH_GENESIS_BRAND] === true &&
    verifiedGenesis.genesisId === genesisId &&
    (!rpcUrl || verifiedGenesis.rpcVerified === true),
  );
  let genesisBtcHeight;
  let replayParams = params;
  if (hasTrustedGenesis) {
    genesisBtcHeight = verifiedGenesis.genesisBtcHeight;
    replayParams = verifiedGenesis.params;
  } else if (ordUrl) {
    const genesisMeta = await ordJson(ordUrl, `/r/inscription/${genesisId}`, MAX_ORD_BODY_BYTES, signal);
    if (!Number.isInteger(genesisMeta?.height) || genesisMeta.height < 1) {
      throw new Error(`Genesis inscription ${genesisId} is unconfirmed or missing Bitcoin height`);
    }
    if (rpcUrl) {
      const genesisBodyBytes = await ordFetchBytes(ordUrl, `/content/${genesisId}`, MAX_ORD_BODY_BYTES, signal);
      await verifyRevealOnBitcoind(rpcUrl, rpcAuth, {
        revealTxid: genesisId.slice(0, 64),
        envelopeIndex: Number(genesisId.slice(65)),
        expectedBodyBytes: genesisBodyBytes,
        expectedBtcHeight: genesisMeta.height,
      }, signal);
    }
    genesisBtcHeight = genesisMeta.height;
  } else {
    const genRes = await fetchInscriptionFromEsplora(esploraUrl, genesisId, { signal, blockTxidsCache });
    if (rpcUrl) {
      await verifyRevealOnBitcoind(rpcUrl, rpcAuth, {
        revealTxid: genesisId.slice(0, 64),
        envelopeIndex: Number(genesisId.slice(65)),
        expectedBodyBytes: genRes.rawBodyBytes,
        expectedBtcHeight: genRes.meta.height,
      }, signal);
    }
    genesisBtcHeight = genRes.meta.height;
  }

  const fetched = [];
  const hashCache = new Map();
  const visited = new Set([genesisId]);
  let cursor = tipId;
  let checkpointBoot = null;
  let checkpointMeta = null;

  while (cursor && cursor !== genesisId) {
    if (signal?.aborted) throw makeAbortError('Chain sync aborted');
    if (deadlineMs > 0 && Date.now() > deadlineMs) {
      throw new Error('Sync deadline exceeded');
    }
    if (!isValidBlockInscriptionId(cursor)) {
      throw new Error(`Invalid block inscription ID in ancestry: ${cursor}`);
    }
    if (visited.has(cursor)) {
      throw new Error(`Cyclic block ancestry detected at ${cursor}`);
    }
    if (fetched.length >= maxDepth) {
      throw new Error(`Ancestry traversal exceeded maxDepth (${maxDepth})`);
    }
    visited.add(cursor);

    let cached = sharedBlockCache?.get(cursor) ?? null;
    if (!cached) {
      if (ordUrl) {
        const [rawBodyBytes, meta] = await Promise.all([
          ordFetchBytes(ordUrl, `/content/${cursor}`, MAX_ORD_BODY_BYTES, signal),
          ordJson(ordUrl, `/r/inscription/${cursor}`, MAX_ORD_BODY_BYTES, signal),
        ]);
        const content = JSON.parse(rawBodyBytes.toString('utf8'));
        cached = { rawBodyBytes, content, meta };
      } else {
        const { rawBodyBytes, meta } = await fetchInscriptionFromEsplora(esploraUrl, cursor, { signal, blockTxidsCache });
        const content = JSON.parse(rawBodyBytes.toString('utf8'));
        cached = { rawBodyBytes, content, meta };
      }
    }
    const { rawBodyBytes, content, meta } = cached;

    if (!Number.isInteger(content?.btcRef?.h) || content.btcRef.h < 0) {
      throw new Error(`Block ${cursor} has invalid btcRef.h`);
    }
    if (typeof content?.prev !== 'string' || !isValidInscriptionId(content.prev)) {
      throw new Error(`Block ${cursor} has invalid prev inscription ID`);
    }
    if (!hashCache.has(content.btcRef.h)) {
      const refHash = rpcUrl
        ? String(await rpcCall(rpcUrl, rpcAuth, 'getblockhash', [content.btcRef.h], signal)).toLowerCase()
        : ordUrl
          ? String(await ordJson(ordUrl, `/r/blockhash/${content.btcRef.h}`, MAX_ORD_BODY_BYTES, signal)).toLowerCase()
          : (await esploraText(esploraUrl, `/block-height/${content.btcRef.h}`, 16 * 1024, signal)).toLowerCase();
      if (!HEX64_RE.test(refHash)) {
        throw new Error(`Invalid blockhash at height ${content.btcRef.h}`);
      }
      hashCache.set(content.btcRef.h, refHash);
    }
    if (Array.isArray(content.txs)) {
      for (const tx of content.txs) {
        if (tx?.type === 'ORDER_SPV_CLAIM' && Number.isInteger(tx.btcBlockHeight) && tx.btcBlockHeight >= 1 && !hashCache.has(tx.btcBlockHeight)) {
          const spvHash = rpcUrl
            ? String(await rpcCall(rpcUrl, rpcAuth, 'getblockhash', [tx.btcBlockHeight], signal)).toLowerCase()
            : ordUrl
              ? String(await ordJson(ordUrl, `/r/blockhash/${tx.btcBlockHeight}`, MAX_ORD_BODY_BYTES, signal)).toLowerCase()
              : (await esploraText(esploraUrl, `/block-height/${tx.btcBlockHeight}`, 16 * 1024, signal)).toLowerCase();
          if (HEX64_RE.test(spvHash)) hashCache.set(tx.btcBlockHeight, spvHash);
        }
      }
    }
    if (rpcUrl) {
      await verifyRevealOnBitcoind(rpcUrl, rpcAuth, {
        revealTxid: cursor.slice(0, 64),
        expectedBodyBytes: rawBodyBytes,
        expectedBtcHeight: meta.height,
        expectedRefH: content.btcRef.h,
        expectedRefHash: hashCache.get(content.btcRef.h),
      }, signal);
    }
    if (sharedBlockCache) sharedBlockCache.set(cursor, cached);

    const blockWithId = { ...content, id: cursor };
    // ONLY boot from a checkpoint whose (blockId, stateRoot) was EXPLICITLY pinned out-of-band!
    // Supports BOTH inline checkpoints AND multi-page checkpoints (fetching & Merkle-verifying all companion pages).
    if (trustedCheckpoint && cursor === trustedCheckpoint.blockId) {
      if (blockWithId.stateRoot !== trustedCheckpoint.stateRoot.toLowerCase()) {
        throw new Error(
          `Pinned checkpoint block ${cursor} stateRoot mismatch: got ${blockWithId.stateRoot}, expected ${trustedCheckpoint.stateRoot}`,
        );
      }
      const cp = blockWithId.checkpoint;
      if (!cp || cp.v !== 1 || !cp.page0 || cp.page0.genesisId !== genesisId) {
        throw new Error(`Pinned checkpoint block ${cursor} lacks valid checkpoint payload`);
      }
      const bootHeader = {
        tipId: blockWithId.id,
        tipBtcHeight: meta.height,
        tipInscriptionNumber: meta.number,
        expectedStateRoot: trustedCheckpoint.stateRoot.toLowerCase(),
      };
      let restored;
      if (cp.mode === 'inline') {
        restored = importCheckpoint(cp, bootHeader);
      } else if (cp.mode === 'paged') {
        const companionIds = trustedCheckpoint.pageIds ?? [];
        if (!Array.isArray(companionIds) || companionIds.length !== cp.totalPages - 1) {
          throw new Error(
            `Pinned paged checkpoint ${cursor} requires ${cp.totalPages - 1} companion pageIds (got ${companionIds?.length ?? 0})`,
          );
        }
        const pages = [cp.page0];
        for (const pid of companionIds) {
          if (!isValidInscriptionId(pid)) throw new Error(`Invalid companion checkpoint page ID: ${pid}`);
          const pageObj = ordUrl
            ? await ordJson(ordUrl, `/content/${pid}`, MAX_ORD_BODY_BYTES, signal)
            : JSON.parse((await fetchInscriptionFromEsplora(esploraUrl, pid, { signal, blockTxidsCache })).rawBodyBytes.toString('utf8'));
          pages.push(pageObj);
        }
        restored = importCheckpointPages(pages, bootHeader);
      } else {
        throw new Error(`Unsupported checkpoint mode: ${cp.mode}`);
      }
      assertStateConservation(restored, replayParams);
      checkpointBoot = restored;
      checkpointMeta = meta;
      break;
    }

    fetched.push({ block: blockWithId, meta });
    cursor = content.prev;
  }

  if (!checkpointBoot && cursor !== genesisId) {
    throw new Error(`Ancestry did not terminate at pinned genesis ${genesisId}`);
  }

  fetched.reverse();

  let state = checkpointBoot ?? createGenesisState(genesisId, replayParams, genesisBtcHeight);
  let lastMeta = checkpointMeta;
  for (const { block, meta } of fetched) {
    state = applyBlock(
      state,
      block,
      { btcHeight: meta.height, inscriptionNumber: meta.number, getBlockHash: (h) => hashCache.get(h) ?? null },
      replayParams,
    );
    lastMeta = meta;
  }
  const tipNumberResolved = lastMeta
    ? (ordUrl ? (Number.isSafeInteger(lastMeta.number) && lastMeta.number >= 0) : Boolean(lastMeta.numberResolved))
    : true;
  return {
    state,
    blockCount: state.height,
    replayedBlocks: fetched.length,
    bootedFromCheckpoint: Boolean(checkpointBoot),
    genesisBtcHeight,
    tipNumberResolved,
    tipBlockHash: lastMeta?.blockhash ?? null,
    trustModel: rpcUrl
      ? 'bitcoind-rpc-verified-p2tr-envelope'
      : ordUrl
        ? 'ord-trusted-dual-pow'
        : 'esplora-trusted-p2tr-commitment',
  };
}

export async function syncBestTipFromOrd({
  ordUrl = null,
  esploraUrl = null,
  genesisId,
  candidateTipIds,
  params,
  rpcUrl = null,
  rpcAuth = null,
  trustedCheckpoint = null,
  verifiedGenesis = null,
  totalBudgetMs = 60_000,
  signal = null,
  blockTxidsCache = null,
}) {
  const uniqueTips = [...new Set(candidateTipIds.filter((id) => isValidInscriptionId(id)))];
  const sharedBlockCache = new Map();
  const txidsCache = blockTxidsCache ?? new Map();
  const deadlineMs = Date.now() + totalBudgetMs;
  const byTipId = new Map();
  let lastErr = null;
  for (const tipId of uniqueTips) {
    if (signal?.aborted) throw makeAbortError('Fork-choice sync aborted');
    if (Date.now() > deadlineMs) break;
    try {
      const res = await syncChainFromOrd({
        ordUrl,
        esploraUrl,
        genesisId,
        tipId,
        params,
        rpcUrl,
        rpcAuth,
        trustedCheckpoint,
        sharedBlockCache,
        blockTxidsCache: txidsCache,
        verifiedGenesis,
        deadlineMs,
        signal,
      });
      if (!byTipId.has(res.state.tipId)) {
        byTipId.set(res.state.tipId, res);
      }
    } catch (err) {
      if (err?.name === 'AbortError' || signal?.aborted) throw err;
      lastErr = err;
    }
  }
  if (byTipId.size === 0) {
    throw new Error(`No valid confirmed chain found among candidate tips${lastErr ? `: ${lastErr.message}` : ''}`);
  }
  const candidates = [...byTipId.values()];
  // Pick highest-work earliest-Bitcoin-block contenders using consensus compareChainTips (ignoring unresolved order first).
  let leader = candidates[0];
  for (let i = 1; i < candidates.length; i++) {
    const c = candidates[i];
    if (
      compareChainTips(
        { ...c.state, tipInscriptionNumber: 0 },
        { ...leader.state, tipInscriptionNumber: 0 },
      ) > 0
    ) {
      leader = c;
    }
  }
  const sameBlockTop = candidates.filter(
    (c) => compareChainTips({ ...c.state, tipInscriptionNumber: 0 }, { ...leader.state, tipInscriptionNumber: 0 }) === 0,
  );
  if (sameBlockTop.length === 1) return sameBlockTop[0];

  // Equal-work same-block tie: NEVER let an unresolved 0 sentinel win!
  // Reconcile all contenders from the same /block/<hash>/txids list when using Esplora.
  if (!ordUrl && esploraUrl && sameBlockTop.some((c) => !c.tipNumberResolved)) {
    const sharedHash = sameBlockTop.find((c) => c.tipBlockHash)?.tipBlockHash ?? null;
    if (sharedHash) {
      let txids = txidsCache.get(sharedHash) ?? null;
      if (!txids) {
        try {
          const fetched = await esploraJson(esploraUrl, `/block/${sharedHash}/txids`, MAX_ESPLORA_TX_BYTES, signal);
          if (Array.isArray(fetched)) {
            txids = fetched.map((id) => String(id).toLowerCase());
            txidsCache.set(sharedHash, txids);
          }
        } catch (err) {
          if (err?.name === 'AbortError' || signal?.aborted) throw err;
        }
      }
      if (Array.isArray(txids)) {
        for (const c of sameBlockTop) {
          if (c.tipBlockHash !== sharedHash) continue;
          const idx = txids.indexOf(c.state.tipId.slice(0, 64).toLowerCase());
          if (idx >= 0) {
            c.state.tipInscriptionNumber = idx;
            c.tipNumberResolved = true;
          }
        }
      }
    }
  }
  if (sameBlockTop.some((c) => !c.tipNumberResolved)) {
    throw new Error(
      `Unresolved equal-work same-block fork tie between ${sameBlockTop.map((c) => c.state.tipId).join(', ')}: ` +
      'could not resolve deterministic in-block ordinal order for every contending tip',
    );
  }
  sameBlockTop.sort((a, b) => -compareChainTips(a.state, b.state));
  if (compareChainTips(sameBlockTop[0].state, sameBlockTop[1].state) === 0) {
    throw new Error(
      `Unresolved equal-work same-block fork tie between ${sameBlockTop.map((c) => c.state.tipId).join(', ')}: ` +
      'contending tips report identical ordinal order',
    );
  }
  return sameBlockTop[0];
}

function readEntmootTopic({ entmootBin, entmootData, groupId, topic, limit = 500 }) {
  const baseFlags = entmootData ? ['-data', entmootData] : [];
  const raw = execFileSync(
    entmootBin,
    [...baseFlags, 'query', '-group', groupId, '-topic', topic, '-limit', String(limit)],
    { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 },
  );
  const items = [];
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const msg = JSON.parse(trimmed);
      const text = msg.text ?? (msg.content ? Buffer.from(msg.content, 'base64').toString('utf8') : '');
      items.push(JSON.parse(text));
    } catch {}
  }
  return items;
}

function publishEntmootBlock({ entmootBin, entmootData, groupId, announcement }) {
  const baseFlags = entmootData ? ['-data', entmootData] : [];
  execFileSync(
    entmootBin,
    [...baseFlags, 'publish', '-group', groupId, '-topic', 'i0-blk', '-content', JSON.stringify(announcement)],
    { stdio: 'pipe' },
  );
}

// Create a private, owner-only recovery directory and write an exclusive, fsynced JSON bundle.
function persistRecoveryBundle(recoveryDirOpt, revealTxid, payload) {
  const dir = recoveryDirOpt ?? join(homedir(), '.eyezero-miner', 'recovery');
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const st = lstatSync(dir);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`Recovery directory must be a real non-symlink directory: ${dir}`);
  }
  if (typeof process.getuid === 'function' && st.uid !== process.getuid()) {
    throw new Error(`Recovery directory ${dir} is not owned by current user`);
  }
  chmodSync(dir, 0o700);

  const fileName = `recovery-${revealTxid.slice(0, 16)}-${Date.now()}.json`;
  const recoveryPath = join(dir, fileName);
  const fd = openSync(
    recoveryPath,
    fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL,
    0o600,
  );
  try {
    writeSync(fd, JSON.stringify(payload, null, 2), undefined, 'utf8');
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  // Fsync the parent directory entry so the newly created recovery file survives crash before commit broadcast.
  const dirFd = openSync(dir, fsConstants.O_RDONLY);
  try {
    fsyncSync(dirFd);
  } finally {
    closeSync(dirFd);
  }
  return recoveryPath;
}

export function resolveMinerOptions(rawOpts) {
  const opts = { ...rawOpts };
  const network = opts.network ?? 'regtest';
  if (network === 'signet') {
    if (!opts['ord-url'] && !opts['esplora-url']) {
      opts['esplora-url'] = DEFAULT_SIGNET_ESPLORA_URL;
    }
    if (!opts.genesis) {
      opts.genesis = DEFAULT_SIGNET_GENESIS_ID;
    }
  }
  return opts;
}

function parseTrustedCheckpointFromOpts(opts) {
  const hasCpFlag =
    'trusted-checkpoint-id' in opts ||
    'trusted-checkpoint-root' in opts ||
    'trusted-checkpoint-pages' in opts;
  if (!hasCpFlag) return null;
  const cpId = typeof opts['trusted-checkpoint-id'] === 'string' ? opts['trusted-checkpoint-id'].trim() : '';
  const cpRoot = typeof opts['trusted-checkpoint-root'] === 'string' ? opts['trusted-checkpoint-root'].trim().toLowerCase() : '';
  if (!cpId || !cpRoot) {
    throw new Error(
      'Partial trusted checkpoint options: --trusted-checkpoint-id and --trusted-checkpoint-root must both be non-empty',
    );
  }
  let pageIds;
  if ('trusted-checkpoint-pages' in opts) {
    const rawPages = String(opts['trusted-checkpoint-pages'] ?? '').trim();
    if (!rawPages) throw new Error('--trusted-checkpoint-pages cannot be empty');
    pageIds = rawPages.split(',').map((s) => s.trim()).filter(Boolean);
  }
  return validateTrustedCheckpointPin({
    blockId: cpId,
    stateRoot: cpRoot,
    ...(pageIds !== undefined ? { pageIds } : {}),
  });
}

// Single unified confirmation + Entmoot publication helper shared by runMinerOnce and runMinerLoop.
async function checkAndAnnounceConfirmation({
  ordUrl = null,
  esploraBase = null,
  rpcUrl = null,
  rpcAuth = null,
  inscriptionId,
  revealTxid,
  announcement,
  opts,
  signal = null,
}) {
  let confirmedHeight = null;
  let missingStatus = false;
  if (ordUrl) {
    try {
      const meta = await ordJson(ordUrl, `/r/inscription/${inscriptionId}`, MAX_ORD_BODY_BYTES, signal);
      if (Number.isInteger(meta?.height) && meta.height >= 1) confirmedHeight = meta.height;
    } catch (err) {
      if (err?.name === 'AbortError' || signal?.aborted) throw err;
      if (err?.status === 404) {
        // An ord 404 may simply mean ord has not indexed the tx yet; verify with the SELECTED broadcaster (bitcoind RPC first if configured, else Esplora)!
        if (rpcUrl) {
          try {
            await rpcCall(rpcUrl, rpcAuth, 'getrawtransaction', [revealTxid, false], signal);
            missingStatus = false;
          } catch (rpcErr) {
            if (rpcErr?.name === 'AbortError' || signal?.aborted) throw rpcErr;
            if (rpcErr?.rpcCode === -5 || /No such mempool or blockchain transaction/i.test(rpcErr?.message || '')) {
              missingStatus = true;
            } else {
              throw rpcErr;
            }
          }
        } else if (esploraBase) {
          try {
            const st = await esploraJson(esploraBase, `/tx/${revealTxid}/status`, 16 * 1024, signal);
            missingStatus = !(st && typeof st.confirmed === 'boolean');
          } catch (espErr) {
            if (espErr?.name === 'AbortError' || signal?.aborted) throw espErr;
            if (espErr?.status === 404) missingStatus = true;
            else throw espErr;
          }
        } else {
          missingStatus = true;
        }
      } else {
        throw err;
      }
    }
  } else if (rpcUrl) {
    try {
      const tx = await rpcCall(rpcUrl, rpcAuth, 'getrawtransaction', [revealTxid, true], signal);
      if (tx?.confirmations >= 1 && typeof tx.blockhash === 'string') {
        const hdr = await rpcCall(rpcUrl, rpcAuth, 'getblockheader', [tx.blockhash], signal);
        if (Number.isInteger(hdr?.height) && hdr.height >= 1) confirmedHeight = hdr.height;
      }
    } catch (rpcErr) {
      if (rpcErr?.name === 'AbortError' || signal?.aborted) throw rpcErr;
      if (rpcErr?.rpcCode === -5 || /No such mempool or blockchain transaction/i.test(rpcErr?.message || '')) {
        missingStatus = true;
      } else {
        throw rpcErr;
      }
    }
  } else if (esploraBase) {
    try {
      const st = await esploraJson(esploraBase, `/tx/${revealTxid}/status`, 16 * 1024, signal);
      if (st?.confirmed && Number.isInteger(st.block_height) && st.block_height >= 1) {
        confirmedHeight = st.block_height;
      }
    } catch (err) {
      if (err?.name === 'AbortError' || signal?.aborted) throw err;
      if (err?.status === 404) missingStatus = true;
      else throw err;
    }
  }
  if (confirmedHeight === null) {
    return { confirmed: false, missingStatus, confirmedBtcHeight: null, announced: false, announceError: null };
  }
  let announced = false;
  let announceError = null;
  if (opts['entmoot-group']) {
    try {
      publishEntmootBlock({
        entmootBin: opts['entmoot-bin'] ?? '/root/.entmoot/bin/entmootd',
        entmootData: opts['entmoot-data'],
        groupId: opts['entmoot-group'],
        announcement,
      });
      announced = true;
    } catch (err) {
      announceError = `Failed to publish #i0-blk after confirmation: ${err?.message || err}`;
    }
  }
  return { confirmed: true, missingStatus: false, confirmedBtcHeight: confirmedHeight, announced, announceError };
}

export async function runMinerOnce(rawOpts, { signal = null } = {}) {
  const opts = resolveMinerOptions(rawOpts);
  const network = opts.network ?? 'regtest';
  if (!SUPPORTED_NETWORK_SET.has(network)) {
    throw new Error(
      `Unsupported network "${network}". Supported in v1 preview: ${SUPPORTED_NETWORKS.join(', ')}`,
    );
  }
  if (signal?.aborted) throw makeAbortError('Miner run aborted');
  const powBits = parsePositiveIntOption(opts['pow-bits'], 'pow-bits', { min: 1, max: 255 });
  const cpInterval = parsePositiveIntOption(opts['checkpoint-interval'], 'checkpoint-interval', { min: 1 });
  let treasuryPubkey;
  if (opts.treasury !== undefined) {
    const t = String(opts.treasury).trim().toLowerCase();
    if (!isCanonicalPubkey(t)) throw new Error(`Invalid --treasury x-only pubkey: ${opts.treasury}`);
    treasuryPubkey = t;
  }
  const baseParams = network === 'signet' ? V1_SIGNET_PARAMS : V1_TEST_PARAMS;

  const trustedCheckpoint = parseTrustedCheckpointFromOpts(opts);

  const ordUrl = opts['ord-url'] || null;
  const esploraBase = opts['esplora-url'] ? opts['esplora-url'].replace(/\/$/, '') : null;
  const genesisId = opts.genesis;
  const blockTxidsCache = new Map();
  const verifiedGenesis = await loadAuthenticatedGenesis({
    ordUrl,
    esploraUrl: esploraBase,
    genesisId,
    expectedNetwork: network,
    baseParams,
    rpcUrl: opts['rpc-url'] ?? null,
    rpcAuth: opts['rpc-auth'] ?? null,
    signal,
    blockTxidsCache,
  });
  const { params } = verifiedGenesis;
  if (treasuryPubkey !== undefined && treasuryPubkey !== params.protocolTreasuryPubkey) {
    throw new Error(
      `--treasury (${treasuryPubkey}) conflicts with Genesis inscription protocolTreasuryPubkey (${params.protocolTreasuryPubkey ?? 'none'})`,
    );
  }
  if (powBits !== undefined && powBits !== params.powMinBits) {
    throw new Error(
      `--pow-bits (${powBits}) conflicts with Genesis inscription consensus.powMinBits (${params.powMinBits})`,
    );
  }
  if (cpInterval !== undefined && cpInterval !== params.checkpointInterval) {
    throw new Error(
      `--checkpoint-interval (${cpInterval}) conflicts with Genesis inscription consensus.checkpointInterval (${params.checkpointInterval})`,
    );
  }
  const candidateTips = [];
  if (opts.tip) candidateTips.push(opts.tip);
  if (typeof opts['tip-hints'] === 'string') {
    for (const t of opts['tip-hints'].split(',')) {
      if (t.trim()) candidateTips.push(t.trim());
    }
  }
  if (opts['entmoot-group']) {
    const entBin = opts['entmoot-bin'] ?? '/root/.entmoot/bin/entmootd';
    try {
      const blkHints = readEntmootTopic({
        entmootBin: entBin,
        entmootData: opts['entmoot-data'],
        groupId: opts['entmoot-group'],
        topic: 'i0-blk',
        limit: 50,
      });
      for (const h of blkHints) {
        if (h && typeof h.id === 'string' && isValidBlockInscriptionId(h.id)) {
          candidateTips.push(h.id);
        }
      }
    } catch {}
  }
  if (candidateTips.length === 0) candidateTips.push(genesisId);

  // 1. Cold-sync best verified canonical chain using fork-choice comparator!
  const { state, blockCount, genesisBtcHeight, trustModel } = await syncBestTipFromOrd({
    ordUrl,
    esploraUrl: esploraBase,
    genesisId,
    candidateTipIds: candidateTips,
    params,
    rpcUrl: opts['rpc-url'] ?? null,
    rpcAuth: opts['rpc-auth'] ?? null,
    trustedCheckpoint,
    verifiedGenesis,
    signal,
    blockTxidsCache,
  });

  if (opts['sync-only']) {
    return {
      syncedBlocks: blockCount,
      genesisBtcHeight,
      height: state.height,
      tipId: state.tipId,
      tipBtcHeight: state.tipBtcHeight,
      cumulativeWork: state.cumulativeWork.toString(),
      trustModel,
    };
  }

  const minerPubkey = opts['miner-pubkey'];
  const feeRate = Number(opts['fee-rate'] ?? 3);
  if (!Number.isFinite(feeRate) || feeRate <= 0) throw new Error(`Invalid fee-rate: ${feeRate}`);

  // Explicit post-confirmation announcement command: verifies confirmation before publishing #i0-blk.
  if (opts.announce) {
    if (!opts['entmoot-group']) throw new Error('--announce requires --entmoot-group');
    if (!isValidBlockInscriptionId(opts.announce)) throw new Error(`Invalid block ID for --announce: ${opts.announce}`);
    let blk;
    let meta;
    if (ordUrl) {
      [blk, meta] = await Promise.all([
        ordJson(ordUrl, `/content/${opts.announce}`, MAX_ORD_BODY_BYTES, signal),
        ordJson(ordUrl, `/r/inscription/${opts.announce}`, MAX_ORD_BODY_BYTES, signal),
      ]);
    } else {
      const res = await fetchInscriptionFromEsplora(esploraBase, opts.announce, { signal, blockTxidsCache });
      blk = JSON.parse(res.rawBodyBytes.toString('utf8'));
      meta = res.meta;
    }
    if (!Number.isInteger(meta?.height) || meta.height < 1) {
      throw new Error(`Block ${opts.announce} is not yet confirmed`);
    }
    const ann = { id: opts.announce, h: blk.h, prev: blk.prev };
    publishEntmootBlock({
      entmootBin: opts['entmoot-bin'] ?? '/root/.entmoot/bin/entmootd',
      entmootData: opts['entmoot-data'],
      groupId: opts['entmoot-group'],
      announcement: ann,
    });
    return { announced: true, announcement: ann, btcHeight: meta.height };
  }

  // Use the broadcast node's fresh tip (bitcoind RPC or Esplora API) so a lagging ord index
  // can NEVER supply a stale anchor that expires before confirmation!
  if (!opts['dry-run'] && !opts['rpc-url'] && !esploraBase) {
    throw new Error('Live broadcast requires --rpc-url (bitcoind) or --esplora-url');
  }

  const fetchEsploraText = async (path) => esploraText(esploraBase, path, 16 * 1024, signal);

  const fetchFreshBitcoinTip = async () => {
    if (opts['rpc-url']) {
      const h = Number(await rpcCall(opts['rpc-url'], opts['rpc-auth'], 'getblockcount', [], signal));
      const hash = String(await rpcCall(opts['rpc-url'], opts['rpc-auth'], 'getblockhash', [h], signal)).toLowerCase();
      return { h, hash };
    }
    if (esploraBase) {
      const h = Number(await fetchEsploraText('/blocks/tip/height'));
      if (!Number.isInteger(h) || h < 1) throw new Error(`Invalid Esplora tip height: ${h}`);
      const hash = (await fetchEsploraText(`/block-height/${h}`)).toLowerCase();
      if (!HEX64_RE.test(hash)) throw new Error(`Invalid Esplora block hash at #${h}`);
      return { h, hash };
    }
    const h = Number(await ordJson(ordUrl, '/r/blockheight', MAX_ORD_BODY_BYTES, signal));
    const hash = String(await ordJson(ordUrl, `/r/blockhash/${h}`, MAX_ORD_BODY_BYTES, signal)).toLowerCase();
    return { h, hash };
  };

  const fetchFreshBlockHash = async (height) => {
    if (opts['rpc-url']) {
      return String(await rpcCall(opts['rpc-url'], opts['rpc-auth'], 'getblockhash', [height], signal)).toLowerCase();
    }
    if (esploraBase) {
      const hash = (await fetchEsploraText(`/block-height/${height}`)).toLowerCase();
      if (!HEX64_RE.test(hash)) throw new Error(`Invalid Esplora block hash at #${height}`);
      return hash;
    }
    return String(await ordJson(ordUrl, `/r/blockhash/${height}`, MAX_ORD_BODY_BYTES, signal)).toLowerCase();
  };

  const { h: btcHeight, hash: refHash } = await fetchFreshBitcoinTip();
  if (btcHeight < state.tipBtcHeight) {
    throw new Error(`Fresh Bitcoin tip #${btcHeight} is behind synced eyezero parent #${state.tipBtcHeight}`);
  }
  const btcRef = { h: btcHeight, hash: refHash };

  // 2. Gather & canonicalize pending txs from Entmoot and/or local file
  const pending = [];
  if (opts['entmoot-group']) {
    const entBin = opts['entmoot-bin'] ?? '/root/.entmoot/bin/entmootd';
    const rawTxs = readEntmootTopic({
      entmootBin: entBin,
      entmootData: opts['entmoot-data'],
      groupId: opts['entmoot-group'],
      topic: 'i0-tx',
      limit: 500,
    });
    for (const rawTx of rawTxs) {
      try {
        const tx = canonicalizeTx(rawTx);
        if (verifyTxSignature(state.chainId, tx)) pending.push(tx);
      } catch {}
    }
  }
  if (opts['txs-file']) {
    const fileTxs = JSON.parse(readFileSync(opts['txs-file'], 'utf8'));
    for (const rawTx of fileTxs) {
      try {
        const tx = canonicalizeTx(rawTx);
        if (verifyTxSignature(state.chainId, tx)) pending.push(tx);
      } catch {}
    }
  }

  // Pre-fetch verified Bitcoin block hashes for any pending ORDER_SPV_CLAIM txs
  const spvHashes = new Map([[btcRef.h, btcRef.hash]]);
  for (const tx of pending) {
    if (tx?.type === 'ORDER_SPV_CLAIM' && Number.isInteger(tx.btcBlockHeight) && tx.btcBlockHeight >= 1 && !spvHashes.has(tx.btcBlockHeight)) {
      try {
        const hHex = await fetchFreshBlockHash(tx.btcBlockHeight);
        if (HEX64_RE.test(hHex)) spvHashes.set(tx.btcBlockHeight, hHex);
      } catch (err) {
        console.warn(`[spv] Failed to prefetch Bitcoin blockhash #${tx.btcBlockHeight}: ${err?.message || err}`);
      }
    }
  }
  const candidateGetBlockHash = (h) => spvHashes.get(h) ?? null;

  // Select jointly-valid canonical txs under the EXACT real miner + reward + accepted-block byte budget!
  const { accepted } = previewPending(state, pending, btcHeight, params, {
    minerPubkey,
    btcRef,
    getBlockHash: candidateGetBlockHash,
  });

  // 3. Build candidate block payload + grind payload-bound workHash BEFORE grinding reveal_txid
  const { block: candidate } = buildCandidateBlock(
    state,
    { miner: minerPubkey, btcRef, txs: accepted, grindWork: true, getBlockHash: candidateGetBlockHash },
    null,
    params,
  );
  const bodyBytes = Buffer.from(JSON.stringify(candidate), 'utf8');
  const target = nextTarget(state, params);

  // 4. Lazy-load ord-inscribe only at the signing/broadcast boundary
  const { ordInscribe } = await loadOrdInscribeDeps();
  const { BitcoindProvider, EsploraProvider, KeySigner, OrdClient, fundingUtxos } = ordInscribe;

  const keySecret = opts['key-file'] ? readFileSync(opts['key-file'], 'utf8').trim() : opts.key;
  if (!keySecret) throw new Error('Funding key required (--key or --key-file)');
  const signer = KeySigner.fromSecret(keySecret, network);
  const addrs = await signer.getAddresses();
  const ordClient = ordUrl ? new OrdClient(ordUrl) : null;
  const provider = opts['rpc-url']
    ? new BitcoindProvider({ url: opts['rpc-url'], auth: opts['rpc-auth'], ...(ordClient ? { ord: ordClient } : {}) })
    : new EsploraProvider(esploraBase, ordClient ? { ord: ordClient } : {});

  let funding;
  const allowUncheckedFunding = Boolean(opts['allow-unchecked-funding']) && network !== 'mainnet';
  if (ordClient || opts['rpc-url']) {
    funding = await fundingUtxos(provider, addrs.payment);
  } else {
    if (!allowUncheckedFunding) {
      throw new Error(
        `Zero-node Esplora funding at ${addrs.payment.address} cannot verify UTXOs are free of inscriptions/runes without --ord-url. ` +
        'Provide --ord-url for asset-aware coin selection, or pass --allow-unchecked-funding on test networks for a dedicated cardinal funding key.',
      );
    }
    const rawUtxos = await esploraJson(esploraBase, `/address/${addrs.payment.address}/utxo`, MAX_ESPLORA_TX_BYTES, signal);
    funding = (Array.isArray(rawUtxos) ? rawUtxos : [])
      .filter((u) => Number.isSafeInteger(u?.value) && u.value >= 1000)
      .sort((a, b) => b.value - a.value)
      .map((u) => ({
        txid: u.txid,
        vout: u.vout,
        value: Number(u.value),
        address: addrs.payment.address,
        ...(addrs.payment.publicKey ? { publicKey: addrs.payment.publicKey } : {}),
      }));
  }
  if (!funding || funding.length === 0) {
    throw new Error(`No spendable funding UTXOs found at ${addrs.payment.address}`);
  }

  // 5. Grind vanity reveal_txid offline
  const mined = await mineVanityInscription({
    bodyBytes,
    contentType: 'application/json',
    target,
    currentBtcHeight: btcHeight,
    funding,
    fundingSigner: signer,
    receiveAddress: addrs.ordinals.address,
    changeAddress: addrs.payment.address,
    ownAddresses: addrs.known,
    feeRate,
    network,
    allowUncheckedFunding,
  });

  // 6. Exclusively persist & fsync recovery bundle in private dir BEFORE broadcasting commit!
  const recoveryPath = persistRecoveryBundle(opts['recovery-dir'], mined.revealTxid, {
    createdAt: new Date().toISOString(),
    network,
    genesisId,
    commitTxid: mined.commitTxid,
    revealTxid: mined.revealTxid,
    inscriptionId: mined.inscriptionId,
    commitHex: mined.commitHex,
    revealHex: mined.revealHex,
    recovery: mined.recovery,
    candidate,
  });

  const announcement = {
    id: mined.inscriptionId,
    h: candidate.h,
    prev: candidate.prev,
  };

  const result = {
    syncedBlocks: blockCount,
    height: candidate.h,
    inscriptionId: mined.inscriptionId,
    commitTxid: mined.commitTxid,
    revealTxid: mined.revealTxid,
    recoveryPath,
    txCount: accepted.length,
    hashes: mined.hashes,
    elapsedMs: mined.elapsedMs,
    hashrate: mined.hashrate,
    stateRoot: candidate.stateRoot,
    hasCheckpoint: Boolean(candidate.checkpoint),
    broadcast: false,
    announced: false,
    announcement,
  };

  if (!opts['dry-run']) {
    // 7. Recheck anchor validity & remaining confirmation window against the fresh broadcast node!
    const liveTip = await fetchFreshBitcoinTip();
    const liveRefHash = await fetchFreshBlockHash(candidate.btcRef.h);
    if (liveRefHash !== candidate.btcRef.hash) {
      throw new Error(`Anchor block #${candidate.btcRef.h} reorged before broadcast; aborting without spending fees`);
    }
    const earliestConfirmHeight = liveTip.h + 1;
    if (earliestConfirmHeight - candidate.btcRef.h > params.btcRefMaxLag) {
      throw new Error(
        `Anchor #${candidate.btcRef.h} expired for earliest confirmation #${earliestConfirmHeight}; aborting before broadcast`,
      );
    }

    // Dry-run consensus applyBlock against the projected next Bitcoin block before paying fees!
    const liveSpvHashes = new Map([[candidate.btcRef.h, liveRefHash]]);
    for (const tx of candidate.txs) {
      if (tx?.type === 'ORDER_SPV_CLAIM' && Number.isInteger(tx.btcBlockHeight) && !liveSpvHashes.has(tx.btcBlockHeight)) {
        liveSpvHashes.set(tx.btcBlockHeight, await fetchFreshBlockHash(tx.btcBlockHeight));
      }
    }
    applyBlock(
      state,
      { ...candidate, id: mined.inscriptionId },
      { btcHeight: earliestConfirmHeight, inscriptionNumber: 0, getBlockHash: (h) => liveSpvHashes.get(h) ?? null },
      params,
    );

    // Preflight commit+reveal pair on bitcoind and assert BOTH exact txids are allowed!
    if (opts['rpc-url']) {
      const preflight = await rpcCall(opts['rpc-url'], opts['rpc-auth'], 'testmempoolaccept', [
        [mined.commitHex, mined.revealHex],
      ], signal);
      if (
        !Array.isArray(preflight) ||
        preflight.length !== 2 ||
        preflight[0]?.txid !== mined.commitTxid ||
        preflight[1]?.txid !== mined.revealTxid ||
        !preflight[0]?.allowed ||
        !preflight[1]?.allowed
      ) {
        throw new Error(`Commit+reveal package rejected by testmempoolaccept: ${JSON.stringify(preflight)}`);
      }
    }

    if (signal?.aborted) {
      throw makeAbortError('Miner cancelled before commit broadcast; no transaction sent');
    }

    const broadcastPairTx = async (hex, expectedTxid, txSignal = null) => {
      if (opts['rpc-url']) {
        const resTxid = await rpcCall(opts['rpc-url'], opts['rpc-auth'], 'sendrawtransaction', [hex], txSignal);
        if (typeof resTxid !== 'string' || resTxid.trim().toLowerCase() !== expectedTxid.toLowerCase()) {
          throw new Error(`RPC sendrawtransaction returned unexpected txid (${String(resTxid)}) for expected ${expectedTxid}`);
        }
        return resTxid.trim().toLowerCase();
      }
      return esploraBroadcastTx(esploraBase, hex, txSignal);
    };

    // Single internal pending-pair record constructed BEFORE dispatching commit so ANY ambiguous commit/visibility/reveal failure or abort retains recovery!
    const pairRecord = {
      commitTxid: mined.commitTxid,
      revealTxid: mined.revealTxid,
      commitHex: mined.commitHex,
      revealHex: mined.revealHex,
      inscriptionId: mined.inscriptionId,
      announcement,
      recoveryPath,
      commitBroadcasted: false,
      revealBroadcasted: false,
    };

    try {
      await broadcastPairTx(mined.commitHex, mined.commitTxid, signal);
      pairRecord.commitBroadcasted = true;
    } catch (commitErr) {
      const err = new Error(
        `Commit ${mined.commitTxid} broadcast returned ambiguous/error result (${commitErr.message}). ` +
        `Recovery bundle durably saved at: ${recoveryPath}`,
      );
      if (commitErr?.name === 'AbortError' || signal?.aborted) err.name = 'AbortError';
      err.partialSubmission = { ...pairRecord };
      throw err;
    }

    if (!opts['rpc-url']) {
      let visible = false;
      try {
        visible = await waitForEsploraTxVisible(esploraBase, mined.commitTxid, signal);
      } catch (visErr) {
        const err = new Error(
          `Commit ${mined.commitTxid} submitted, but visibility check failed (${visErr.message}). ` +
          `Recovery bundle durably saved at: ${recoveryPath}`,
        );
        if (visErr?.name === 'AbortError' || signal?.aborted) err.name = 'AbortError';
        err.partialSubmission = { ...pairRecord };
        throw err;
      }
      if (!visible) {
        const err = new Error(
          `Commit ${mined.commitTxid} did not become visible on Esplora after retries; deferring reveal to recovery path. ` +
          `Recovery bundle durably saved at: ${recoveryPath}`,
        );
        err.partialSubmission = { ...pairRecord };
        throw err;
      }
    }

    try {
      await broadcastPairTx(mined.revealHex, mined.revealTxid, signal);
      pairRecord.revealBroadcasted = true;
    } catch (revealErr) {
      const err = new Error(
        `Commit ${mined.commitTxid} broadcast succeeded, but reveal ${mined.revealTxid} failed (${revealErr.message}). ` +
        `Recovery bundle durably saved at: ${recoveryPath}`,
      );
      if (revealErr?.name === 'AbortError' || signal?.aborted) err.name = 'AbortError';
      err.partialSubmission = { ...pairRecord };
      throw err;
    }
    result.broadcast = true;

    // Wait for Bitcoin/ord confirmation when --wait-confirm is set (and announce #i0-blk if --entmoot-group is configured).
    if (opts['wait-confirm']) {
      let lastPollErr = null;
      let missingPolls = 0;
      const MAX_MISSING_STATUS_POLLS = 5;
      for (let i = 0; i < 120; i++) {
        if (signal?.aborted) break;
        try {
          const chk = await checkAndAnnounceConfirmation({
            ordUrl,
            esploraBase,
            rpcUrl: opts['rpc-url'] ?? null,
            rpcAuth: opts['rpc-auth'] ?? null,
            inscriptionId: mined.inscriptionId,
            revealTxid: mined.revealTxid,
            announcement,
            opts,
            signal,
          });
          lastPollErr = null;
          if (chk.confirmed) {
            result.confirmedBtcHeight = chk.confirmedBtcHeight;
            result.announced = chk.announced;
            if (chk.announceError) result.announceError = chk.announceError;
            break;
          }
          if (chk.missingStatus) {
            missingPolls += 1;
            if (missingPolls >= MAX_MISSING_STATUS_POLLS) {
              result.revealMissing = true;
              break;
            }
          } else {
            missingPolls = 0;
          }
        } catch (err) {
          if (err?.name === 'AbortError' || signal?.aborted) break;
          lastPollErr = err?.message || String(err);
        }
        await sleepWithSignal(5000, signal);
      }
      if (opts['entmoot-group'] && !result.announced && !result.announceError) {
        result.announceError =
          result.revealMissing
            ? `Reveal tx ${mined.revealTxid} not found after broadcast; check recovery bundle at ${recoveryPath}`
            : lastPollErr
              ? `Timed out waiting for confirmation (last poll error: ${lastPollErr})`
              : 'Timed out waiting for confirmation before announcing #i0-blk';
      }
    }
    if (!result.confirmedBtcHeight) {
      Object.defineProperty(result, '_pendingPair', { value: pairRecord, enumerable: false });
    }
  }

  return result;
}

export async function runMinerLoop(rawOpts, { onEvent = (ev) => console.log(JSON.stringify(ev)), signal = null } = {}) {
  const opts = resolveMinerOptions(rawOpts);
  if (opts['sync-only']) {
    throw new Error('--loop cannot be combined with --sync-only');
  }
  if (opts.announce) {
    throw new Error('--loop cannot be combined with --announce');
  }
  const intervalMs = parsePositiveIntOption(opts['interval-ms'], 'interval-ms', { min: 1000 }) ?? 15_000;
  const maxBlocks = parsePositiveIntOption(opts['max-blocks'], 'max-blocks', { min: 1 }) ?? 0;

  // Keep caller-supplied explicit hints intact (never silently capped) and cap only learned frontier tips.
  const explicitTips = [];
  const addExplicitTip = (tipId) => {
    if (!isValidInscriptionId(tipId)) return;
    if (!explicitTips.includes(tipId)) explicitTips.push(tipId);
  };
  if (opts.tip) addExplicitTip(opts.tip);
  if (typeof opts['tip-hints'] === 'string') {
    for (const t of opts['tip-hints'].split(',')) {
      if (t.trim()) addExplicitTip(t.trim());
    }
  }

  const learnedFrontierTips = [];
  let lastVerifiedFallback = explicitTips[0] ?? opts.genesis ?? null;
  const promoteLearnedTip = (tipId, supersededPrevId = null) => {
    if (!isValidInscriptionId(tipId)) return;
    if (supersededPrevId && isValidInscriptionId(supersededPrevId)) {
      const pIdx = learnedFrontierTips.indexOf(supersededPrevId);
      if (pIdx >= 0) learnedFrontierTips.splice(pIdx, 1);
    }
    const existing = learnedFrontierTips.indexOf(tipId);
    if (existing >= 0) learnedFrontierTips.splice(existing, 1);
    learnedFrontierTips.unshift(tipId);
    if (learnedFrontierTips.length > 16) learnedFrontierTips.length = 16;
  };
  const buildCandidateTipList = () => {
    const out = [];
    const seen = new Set();
    for (const id of [...learnedFrontierTips, ...explicitTips, lastVerifiedFallback, opts.genesis]) {
      if (id && isValidInscriptionId(id) && !seen.has(id)) {
        seen.add(id);
        out.push(id);
      }
    }
    return out;
  };

  // Validate all options BEFORE installing SIGINT/SIGTERM/abort listeners so validation errors never leak handlers!
  const ordUrl = opts['ord-url'] || null;
  const esploraBase = opts['esplora-url'] ? opts['esplora-url'].replace(/\/$/, '') : null;
  const rpcUrl = opts['rpc-url'] || null;
  const rpcAuth = opts['rpc-auth'] || null;
  const network = opts.network ?? 'regtest';
  const baseParams = network === 'signet' ? V1_SIGNET_PARAMS : V1_TEST_PARAMS;
  const trustedCheckpoint = parseTrustedCheckpointFromOpts(opts);

  const loopController = new AbortController();
  const loopSignal = loopController.signal;
  const abortLoop = () => {
    if (!loopController.signal.aborted) loopController.abort();
  };
  if (signal) {
    if (signal.aborted) abortLoop();
    else signal.addEventListener('abort', abortLoop, { once: true });
  }
  process.on('SIGINT', abortLoop);
  process.on('SIGTERM', abortLoop);

  let minedCount = 0;
  let pendingMined = null;
  let unresolvedSubmission = null;

  const rememberVerifiedParent = (parentId) => {
    if (parentId && isValidInscriptionId(parentId)) {
      lastVerifiedFallback = parentId;
    }
  };

  const verifyAndPromoteConfirmedTip = async (tipId, supersededPrevId) => {
    if (!isValidBlockInscriptionId(tipId)) return false;
    try {
      const verifiedGenesis = await loadAuthenticatedGenesis({
        ordUrl,
        esploraUrl: esploraBase,
        genesisId: opts.genesis,
        expectedNetwork: network,
        baseParams,
        rpcUrl,
        rpcAuth,
        signal: loopSignal,
      });
      await syncBestTipFromOrd({
        ordUrl,
        esploraUrl: esploraBase,
        genesisId: opts.genesis,
        candidateTipIds: [tipId],
        params: verifiedGenesis.params,
        rpcUrl,
        rpcAuth,
        trustedCheckpoint,
        verifiedGenesis,
        signal: loopSignal,
      });
      promoteLearnedTip(tipId, supersededPrevId);
      return true;
    } catch (err) {
      if (err?.name === 'AbortError' || loopSignal.aborted) throw err;
      onEvent({
        event: 'promotion_skipped',
        inscriptionId: tipId,
        reason: err?.message || String(err),
      });
      return false;
    }
  };

  const broadcastLoopTx = async (hex, expectedTxid = null) => {
    if (rpcUrl) {
      try {
        const resTxid = await rpcCall(rpcUrl, rpcAuth, 'sendrawtransaction', [hex], loopSignal);
        if (expectedTxid && (typeof resTxid !== 'string' || resTxid.trim().toLowerCase() !== expectedTxid.toLowerCase())) {
          throw new Error(`RPC sendrawtransaction returned unexpected txid (${String(resTxid)}) for expected ${expectedTxid}`);
        }
        return typeof resTxid === 'string' ? resTxid.trim().toLowerCase() : resTxid;
      } catch (err) {
        if (err?.name === 'AbortError' || loopSignal.aborted) throw err;
        const alreadyKnown = err?.rpcCode === -27 || /already in block chain|txn-already-in-mempool|txn-already-known/i.test(err?.rpcMessage || err?.message || '');
        if (alreadyKnown && expectedTxid) {
          // Confirm the expected txid actually exists on bitcoind (verbose lookup validating txid!) before advancing.
          const txObj = await rpcCall(rpcUrl, rpcAuth, 'getrawtransaction', [expectedTxid, true], loopSignal);
          if (!txObj || typeof txObj.txid !== 'string' || txObj.txid.toLowerCase() !== expectedTxid.toLowerCase()) {
            throw new Error(`RPC getrawtransaction did not confirm expected txid ${expectedTxid}`);
          }
          return expectedTxid.toLowerCase();
        }
        throw err;
      }
    }
    if (esploraBase) return esploraBroadcastTx(esploraBase, hex, loopSignal);
    throw new Error('No broadcast backend configured for recovery');
  };

  try {
    // Gate only creation of NEW pairs on maxBlocks; ALWAYS finish reconciling an in-flight pending pair!
    while (!loopSignal.aborted && (pendingMined !== null || maxBlocks === 0 || minedCount < maxBlocks)) {
      if (pendingMined && !opts['dry-run']) {
        // Reconcile or recover any already-committed (or ambiguous-commit) pair before ever building a new commit!
        if (!pendingMined.commitBroadcasted || !pendingMined.revealBroadcasted) {
          if (pendingMined.revealRetries >= 3) {
            unresolvedSubmission = pendingMined;
            onEvent({
              event: 'recovery_required',
              reason: 'Commit/reveal recovery failed repeatedly; stopping to prevent duplicate spend',
              commitTxid: pendingMined.commitTxid,
              revealTxid: pendingMined.revealTxid,
              recoveryPath: pendingMined.recoveryPath,
            });
            break;
          }
          try {
            if (!pendingMined.commitBroadcasted) {
              if (!pendingMined.commitHex) throw new Error('Missing commitHex for ambiguous commit recovery');
              await broadcastLoopTx(pendingMined.commitHex, pendingMined.commitTxid);
              pendingMined.commitBroadcasted = true;
            }
            if (!rpcUrl && esploraBase) {
              const visible = await waitForEsploraTxVisible(esploraBase, pendingMined.commitTxid, loopSignal);
              if (!visible) throw new Error(`Commit ${pendingMined.commitTxid} still not visible on Esplora`);
            }
            if (!pendingMined.revealHex) throw new Error('Missing revealHex for reveal recovery');
            await broadcastLoopTx(pendingMined.revealHex, pendingMined.revealTxid);
            pendingMined.revealBroadcasted = true;
            pendingMined.missingPolls = 0;
            onEvent({ event: 'reveal_recovered', inscriptionId: pendingMined.inscriptionId, recoveryPath: pendingMined.recoveryPath });
          } catch (err) {
            if (err?.name === 'AbortError' || loopSignal.aborted) break;
            pendingMined.revealRetries += 1;
            onEvent({
              event: 'reveal_retry_failed',
              attempt: pendingMined.revealRetries,
              reason: err?.message || String(err),
              recoveryPath: pendingMined.recoveryPath,
              retryInMs: intervalMs,
            });
            await sleepWithSignal(intervalMs, loopSignal);
            continue;
          }
        }

        try {
          const chk = await checkAndAnnounceConfirmation({
            ordUrl,
            esploraBase,
            rpcUrl,
            rpcAuth,
            inscriptionId: pendingMined.inscriptionId,
            revealTxid: pendingMined.revealTxid,
            announcement: pendingMined.announcement,
            opts,
            signal: loopSignal,
          });
          if (chk.confirmed) {
            const promoted = await verifyAndPromoteConfirmedTip(
              pendingMined.inscriptionId,
              pendingMined.announcement?.prev ?? null,
            );
            minedCount += 1;
            onEvent({
              event: 'confirmed',
              iteration: minedCount,
              inscriptionId: pendingMined.inscriptionId,
              confirmedBtcHeight: chk.confirmedBtcHeight,
              announced: chk.announced,
              promoted,
              ...(chk.announceError ? { announceError: chk.announceError } : {}),
            });
            pendingMined = null;
            if (maxBlocks > 0 && minedCount >= maxBlocks) break;
          } else if (chk.missingStatus) {
            pendingMined.missingPolls = (pendingMined.missingPolls || 0) + 1;
            if (pendingMined.missingPolls >= 5) {
              if (pendingMined.revealHex && pendingMined.revealRetries < 3) {
                pendingMined.revealBroadcasted = false;
                pendingMined.revealRetries += 1;
                onEvent({
                  event: 'reveal_dropped_retrying',
                  inscriptionId: pendingMined.inscriptionId,
                  recoveryPath: pendingMined.recoveryPath,
                  retryInMs: intervalMs,
                });
                await sleepWithSignal(intervalMs, loopSignal);
                continue;
              }
              unresolvedSubmission = pendingMined;
              onEvent({
                event: 'recovery_required',
                reason: 'Reveal transaction missing from mempool/chain; stopping to prevent duplicate spend',
                commitTxid: pendingMined.commitTxid,
                revealTxid: pendingMined.revealTxid,
                recoveryPath: pendingMined.recoveryPath,
              });
              break;
            }
            onEvent({ event: 'waiting_confirm', inscriptionId: pendingMined.inscriptionId, missingPolls: pendingMined.missingPolls, retryInMs: intervalMs });
            await sleepWithSignal(intervalMs, loopSignal);
            continue;
          } else {
            pendingMined.missingPolls = 0;
            onEvent({ event: 'waiting_confirm', inscriptionId: pendingMined.inscriptionId, retryInMs: intervalMs });
            await sleepWithSignal(intervalMs, loopSignal);
            continue;
          }
        } catch (err) {
          if (err?.name === 'AbortError' || loopSignal.aborted) break;
          onEvent({ event: 'waiting_confirm', inscriptionId: pendingMined.inscriptionId, reason: err?.message || String(err), retryInMs: intervalMs });
          await sleepWithSignal(intervalMs, loopSignal);
          continue;
        }
      }

      if (loopSignal.aborted || (maxBlocks > 0 && minedCount >= maxBlocks)) break;
      const allTips = buildCandidateTipList();
      const iterationOpts = {
        ...opts,
        tip: allTips[0] ?? opts.tip,
        ...(allTips.length > 1 ? { 'tip-hints': allTips.slice(1).join(',') } : {}),
        'wait-confirm': opts['dry-run'] ? false : true,
      };
      try {
        const res = await runMinerOnce(iterationOpts, { signal: loopSignal });
        rememberVerifiedParent(res.announcement?.prev ?? null);
        if (opts['dry-run']) {
          minedCount += 1;
          onEvent({ event: 'mined', iteration: minedCount, ...res });
        } else if (res.broadcast && !res.confirmedBtcHeight) {
          if (!res._pendingPair) {
            throw new Error(`Invariant violation: unconfirmed broadcast ${res.inscriptionId} missing internal _pendingPair`);
          }
          pendingMined = {
            ...res._pendingPair,
            revealRetries: 0,
            missingPolls: res.revealMissing ? 5 : 0,
          };
          onEvent({ event: 'submitted_pending_confirm', ...res });
        } else {
          const promoted = res.inscriptionId
            ? await verifyAndPromoteConfirmedTip(res.inscriptionId, res.announcement?.prev ?? null)
            : false;
          minedCount += 1;
          onEvent({ event: 'mined', iteration: minedCount, promoted, ...res });
        }
      } catch (err) {
        if (err?.partialSubmission) {
          rememberVerifiedParent(err.partialSubmission.announcement?.prev ?? null);
          pendingMined = {
            ...err.partialSubmission,
            revealRetries: 0,
            missingPolls: 0,
          };
          if (err?.name === 'AbortError' || loopSignal.aborted) {
            unresolvedSubmission = pendingMined;
            onEvent({
              event: 'recovery_required',
              reason: err.message,
              commitTxid: pendingMined.commitTxid,
              revealTxid: pendingMined.revealTxid,
              recoveryPath: pendingMined.recoveryPath,
            });
            break;
          }
          onEvent({
            event: 'partial_submission',
            reason: err.message,
            commitTxid: pendingMined.commitTxid,
            revealTxid: pendingMined.revealTxid,
            recoveryPath: pendingMined.recoveryPath,
            retryInMs: intervalMs,
          });
        } else if (err?.name === 'AbortError' || loopSignal.aborted) {
          break;
        } else {
          onEvent({ event: 'waiting', reason: err?.message || String(err), retryInMs: intervalMs });
        }
      }
      if (!loopSignal.aborted && (pendingMined !== null || maxBlocks === 0 || minedCount < maxBlocks)) {
        await sleepWithSignal(intervalMs, loopSignal);
      }
    }
    if (!unresolvedSubmission && pendingMined) {
      unresolvedSubmission = pendingMined;
      onEvent({
        event: 'recovery_required',
        reason: 'Miner loop stopped while a committed pair is still pending confirmation/recovery',
        commitTxid: pendingMined.commitTxid,
        revealTxid: pendingMined.revealTxid,
        recoveryPath: pendingMined.recoveryPath,
      });
    }
    return {
      minedBlocks: minedCount,
      knownTips: buildCandidateTipList(),
      stopped: loopSignal.aborted || Boolean(unresolvedSubmission),
      ...(unresolvedSubmission ? { unresolvedSubmission } : {}),
    };
  } finally {
    process.off('SIGINT', abortLoop);
    process.off('SIGTERM', abortLoop);
    if (signal) signal.removeEventListener('abort', abortLoop);
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  let args;
  try {
    args = resolveMinerOptions(parseArgs(process.argv.slice(2)));
  } catch (err) {
    console.error(`Argument error: ${err.message}`);
    usage();
    process.exit(1);
  }
  if (
    args.help ||
    args.h ||
    !args.genesis ||
    (!args['ord-url'] && !args['esplora-url']) ||
    (!args['sync-only'] && !args.announce && !args['miner-pubkey']) ||
    (args.loop && (args['sync-only'] || args.announce))
  ) {
    usage();
    process.exit(args.help || args.h ? 0 : 1);
  }
  if (args.loop) {
    const summary = await runMinerLoop(args);
    console.log(JSON.stringify({ event: 'stopped', ...summary }));
  } else {
    const out = await runMinerOnce(args);
    console.log(JSON.stringify(out, null, 2));
  }
}
