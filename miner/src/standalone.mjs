#!/usr/bin/env node
// Standalone zero-dependency eyezero (i0) CLI Miner — designed to be inscribed directly on Bitcoin
// and run on plain Node.js >=22 with zero external npm packages or git checkout.
//
// Usage:
//   curl -fsSL https://ordinals.com/content/<miner-id> -o eyezero-miner.mjs
//   node eyezero-miner.mjs --network signet --miner-pubkey <64-hex> --loop
//   node eyezero-miner.mjs --network signet --miner-pubkey <64-hex> --status

import { createHash, randomBytes } from 'node:crypto';
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  writeSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import * as E from '../../engine/src/index.js';

// Injected by scripts/build-inscriptions.mjs when building a network-pinned inscribed bundle.
const STANDALONE_BUILD_DEFAULTS = Object.freeze({
  network: 'signet',
  genesisId: null,
  initialTipId: null,
  ordUrl: null,
  esploraUrl: null,
});

const FETCH_TIMEOUT_MS = 20_000;
const POSTAGE_SATS = 546n;
const MIN_CHANGE_SATS = 546n;
const MAX_CHAIN_WALK = 20_000;
const MAX_BLOCK_FETCH_BYTES = 1_000_000;

function defaultUrlsForNetwork(network) {
  if (network === 'mainnet') {
    return {
      ordUrl: 'https://ordinals.com',
      esploraUrl: 'https://mempool.space/api',
    };
  }
  return {
    ordUrl: 'https://eyezero-signet.themartian.app',
    esploraUrl: 'https://mempool.space/signet/api',
  };
}

function normalizeHttpUrl(raw, label) {
  if (typeof raw !== 'string' || !raw.trim()) {
    throw new Error(`${label} must be a non-empty http(s) URL`);
  }
  let u;
  try {
    u = new URL(raw.trim());
  } catch {
    throw new Error(`Invalid ${label}: ${raw}`);
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') {
    throw new Error(`${label} must use http: or https: (got ${u.protocol})`);
  }
  return u.toString().replace(/\/+$/, '');
}

export function resolveStandaloneDefaults(network = STANDALONE_BUILD_DEFAULTS.network) {
  const net = network || 'signet';
  const netDefs = defaultUrlsForNetwork(net);
  return {
    network: net,
    genesisId: STANDALONE_BUILD_DEFAULTS.genesisId,
    initialTipId: STANDALONE_BUILD_DEFAULTS.initialTipId,
    ordUrl: STANDALONE_BUILD_DEFAULTS.ordUrl || netDefs.ordUrl,
    esploraUrl: STANDALONE_BUILD_DEFAULTS.esploraUrl || netDefs.esploraUrl,
    feeRate: 2,
    pollIntervalMs: 12_000,
    dataDir: join(homedir(), '.eyezero-miner'),
  };
}

export function parseStandaloneArgs(argv) {
  const opts = {
    network: null,
    ordUrl: null,
    esploraUrl: null,
    genesisId: null,
    initialTipId: null,
    minerPubkey: null,
    feeRate: null,
    fuelKeyFile: null,
    fuelKeyEnv: null,
    dataDir: null,
    pollIntervalMs: null,
    loop: false,
    once: false,
    status: false,
    help: false,
  };
  const VALUE_FLAGS = new Map([
    ['--network', 'network'],
    ['--ord-url', 'ordUrl'],
    ['--esplora-url', 'esploraUrl'],
    ['--genesis', 'genesisId'],
    ['--initial-tip', 'initialTipId'],
    ['--miner-pubkey', 'minerPubkey'],
    ['--fee-rate', 'feeRate'],
    ['--fuel-key-file', 'fuelKeyFile'],
    ['--fuel-key-env', 'fuelKeyEnv'],
    ['--data-dir', 'dataDir'],
    ['--poll-ms', 'pollIntervalMs'],
  ]);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') { opts.help = true; continue; }
    if (a === '--loop') { opts.loop = true; continue; }
    if (a === '--once') { opts.once = true; continue; }
    if (a === '--status') { opts.status = true; continue; }
    if (VALUE_FLAGS.has(a)) {
      const v = argv[++i];
      if (v === undefined || v.trim() === '' || v.startsWith('--')) {
        throw new Error(`Option ${a} requires a value`);
      }
      opts[VALUE_FLAGS.get(a)] = v.trim();
      continue;
    }
    throw new Error(`Unknown option: ${a} (use --help for usage)`);
  }

  const network = opts.network || STANDALONE_BUILD_DEFAULTS.network || 'signet';
  if (network !== 'signet' && network !== 'mainnet') {
    throw new Error(`Unsupported --network "${network}" (supported: signet, mainnet)`);
  }
  const defs = resolveStandaloneDefaults(network);
  const ordUrl = normalizeHttpUrl(opts.ordUrl || defs.ordUrl, '--ord-url');
  const esploraUrl = normalizeHttpUrl(opts.esploraUrl || defs.esploraUrl, '--esplora-url');
  const genesisId = opts.genesisId || defs.genesisId;
  const initialTipId = opts.initialTipId || defs.initialTipId || genesisId;

  if (!opts.help) {
    if (!genesisId || !E.isValidInscriptionId(genesisId)) {
      throw new Error(`Valid --genesis inscription ID is required (got: ${genesisId})`);
    }
    if (initialTipId && initialTipId !== genesisId && !E.isValidBlockInscriptionId(initialTipId)) {
      throw new Error(`Invalid --initial-tip inscription ID: ${initialTipId}`);
    }
    if (!opts.status && (!opts.minerPubkey || !E.isCanonicalPubkey(opts.minerPubkey.toLowerCase()))) {
      throw new Error('Valid 64-hex lowercase x-only --miner-pubkey is required to mine (or pass --status)');
    }
  }
  let feeRate = defs.feeRate;
  if (opts.feeRate !== null) {
    const parsed = Number(opts.feeRate);
    if (!Number.isInteger(parsed) || parsed < 1 || parsed > 500) {
      throw new Error(`Invalid --fee-rate "${opts.feeRate}" (expected integer 1..500 sat/vB)`);
    }
    feeRate = parsed;
  }
  let pollIntervalMs = defs.pollIntervalMs;
  if (opts.pollIntervalMs !== null) {
    const parsed = Number(opts.pollIntervalMs);
    if (!Number.isInteger(parsed) || parsed < 1000 || parsed > 600_000) {
      throw new Error(`Invalid --poll-ms "${opts.pollIntervalMs}" (expected integer 1000..600000)`);
    }
    pollIntervalMs = parsed;
  }
  if (opts.loop && opts.once) {
    throw new Error('Specify either --loop or --once, not both');
  }
  return {
    network,
    ordUrl,
    esploraUrl,
    genesisId,
    initialTipId,
    minerPubkey: opts.minerPubkey ? opts.minerPubkey.toLowerCase() : null,
    feeRate,
    fuelKeyFile: opts.fuelKeyFile,
    fuelKeyEnv: opts.fuelKeyEnv,
    dataDir: opts.dataDir || defs.dataDir,
    pollIntervalMs,
    loop: opts.loop,
    once: opts.once || (!opts.loop && !opts.status),
    status: opts.status,
    help: opts.help,
  };
}

function writeFileExclusive0600(filePath, content) {
  mkdirSync(dirname(filePath), { recursive: true, mode: 0o700 });
  const flags = fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL;
  const fd = openSync(filePath, flags, 0o600);
  try {
    writeSync(fd, content, 0, 'utf8');
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  try { chmodSync(filePath, 0o600); } catch {}
}

function parseHexPrivKey(raw, label) {
  const s = String(raw || '').trim();
  let hex = s;
  if (s.startsWith('{')) {
    const obj = JSON.parse(s);
    hex = String(obj.privHex || obj.privateKey || obj.fuelSk || '').trim();
  }
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) {
    throw new Error(`${label} must contain a 64-hex secp256k1 private key (or JSON with privHex)`);
  }
  const bytes = E.hexToBytes(hex.toLowerCase());
  // Validate key is in valid secp256k1 scalar range by deriving pubkey.
  E.getPublicKey(bytes);
  return { privKey: bytes, privHex: hex.toLowerCase() };
}

export function loadOrCreateFuelWallet({ network, fuelKeyFile = null, fuelKeyEnv = null, dataDir = join(homedir(), '.eyezero-miner') }) {
  let keyPair;
  let sourcePath = null;
  if (fuelKeyEnv) {
    const val = process.env[fuelKeyEnv];
    if (!val) throw new Error(`Environment variable ${fuelKeyEnv} is empty or unset`);
    keyPair = parseHexPrivKey(val, `env:${fuelKeyEnv}`);
  } else if (fuelKeyFile) {
    sourcePath = resolve(fuelKeyFile);
    keyPair = parseHexPrivKey(readFileSync(sourcePath, 'utf8'), sourcePath);
  } else {
    sourcePath = join(dataDir, `fuel-key-${network}.json`);
    if (existsSync(sourcePath)) {
      keyPair = parseHexPrivKey(readFileSync(sourcePath, 'utf8'), sourcePath);
    } else {
      let privKey = null;
      while (!privKey) {
        const candidate = new Uint8Array(randomBytes(32));
        try { E.getPublicKey(candidate); privKey = candidate; } catch {}
      }
      const privHex = E.bytesToHex(privKey);
      const derived = E.deriveP2trAddress(privKey, network);
      writeFileExclusive0600(
        sourcePath,
        JSON.stringify({ v: 1, network, address: derived.address, privHex, createdAt: new Date().toISOString() }, null, 2) + '\n',
      );
      keyPair = { privKey, privHex };
    }
  }
  const derived = E.deriveP2trAddress(keyPair.privKey, network);
  return {
    privKey: keyPair.privKey,
    privHex: keyPair.privHex,
    address: derived.address,
    scriptPubKey: derived.scriptPubKey,
    scriptPubKeyHex: E.bytesToHex(derived.scriptPubKey),
    sourcePath,
  };
}

function pushData(bytes) {
  const len = bytes.length;
  if (len === 0) return new Uint8Array([0x00]);
  if (len <= 75) return E.concatBytes(new Uint8Array([len]), bytes);
  if (len <= 0xff) return E.concatBytes(new Uint8Array([0x4c, len]), bytes);
  if (len <= 0xffff) return E.concatBytes(new Uint8Array([0x4d, len & 0xff, (len >>> 8) & 0xff]), bytes);
  throw new Error(`Script push exceeds 65535 bytes: ${len}`);
}

export function buildStandaloneInscriptionTapscript(revealPubKey32, bodyBytes, contentType = 'application/json') {
  const parts = [
    new Uint8Array([0x20]), revealPubKey32, new Uint8Array([0xac]),
    new Uint8Array([0x00, 0x63]),
    pushData(E.utf8ToBytes('ord')),
    pushData(new Uint8Array([0x01])),
    pushData(E.utf8ToBytes(contentType)),
    new Uint8Array([0x00]),
  ];
  for (let off = 0; off < bodyBytes.length; off += 520) {
    parts.push(pushData(bodyBytes.subarray(off, Math.min(bodyBytes.length, off + 520))));
  }
  parts.push(new Uint8Array([0x68]));
  return E.concatBytes(...parts);
}

export function deriveStandaloneCommitOutput(revealPrivKey32, bodyBytes, network = 'signet', contentType = 'application/json') {
  const revealPubKey = E.getPublicKey(revealPrivKey32);
  const tapscript = buildStandaloneInscriptionTapscript(revealPubKey, bodyBytes, contentType);
  const leafVersion = 0xc0;
  const leafHash = E.tapLeafHash(tapscript);
  const tweaked = E.taprootTweakPubkey(revealPubKey, leafHash);
  const controlBlock = E.concatBytes(new Uint8Array([leafVersion | (tweaked.parity & 1)]), revealPubKey);
  const commitSpk = E.concatBytes(new Uint8Array([0x51, 0x20]), tweaked.xOnly);
  const hrp = network === 'mainnet' ? 'bc' : 'tb';
  const commitAddress = E.encodeSegwitAddress(hrp, 1, tweaked.xOnly);
  return {
    revealPubKey,
    tapscript,
    leafVersion,
    leafHash,
    controlBlock,
    commitSpk,
    commitSpkHex: E.bytesToHex(commitSpk),
    commitAddress,
  };
}

export function estimateRevealVsize(tapscriptLen, outSpkLen = 34, controlBlockLen = 33) {
  const baseBytes = 4 + 1 + 32 + 4 + 1 + 4 + 1 + 8 + 1 + outSpkLen + 4;
  const witnessBytes =
    1 + 1 + 64 + E.encodeVarInt(tapscriptLen).length + tapscriptLen + E.encodeVarInt(controlBlockLen).length + controlBlockLen;
  const weight = 4 * baseBytes + 2 + witnessBytes;
  return Math.ceil(weight / 4);
}

export function estimateKeyPathVsize(inputCount, outputCount) {
  return Math.ceil(12 + inputCount * 58 + outputCount * 43);
}

export function selectFuelUtxos(utxos, targetSats, feeRate) {
  const target = BigInt(targetSats);
  const rate = BigInt(Math.max(1, Math.min(500, Math.round(Number(feeRate) || 2))));
  const sorted = [...utxos].sort((a, b) => Number(BigInt(b.value) - BigInt(a.value)));
  const picked = [];
  let sum = 0n;
  for (const u of sorted) {
    picked.push(u);
    sum += BigInt(u.value);
    const feeWithChange = BigInt(estimateKeyPathVsize(picked.length, 2)) * rate;
    if (sum >= target + feeWithChange + MIN_CHANGE_SATS) {
      return { inputs: picked, totalIn: sum, fee: feeWithChange, change: sum - target - feeWithChange };
    }
    const feeNoChange = BigInt(estimateKeyPathVsize(picked.length, 1)) * rate;
    if (sum >= target + feeNoChange) {
      return { inputs: picked, totalIn: sum, fee: sum - target, change: 0n };
    }
  }
  const needOne = target + BigInt(estimateKeyPathVsize(Math.max(1, picked.length), 1)) * rate;
  return { inputs: null, neededSats: needOne, availableSats: sum };
}

function doubleSha256ReversedHexFast(buf) {
  const h1 = createHash('sha256').update(buf).digest();
  const h2 = createHash('sha256').update(h1).digest();
  h2.reverse();
  return h2.toString('hex');
}

export function grindAndSignStandaloneReveal({
  commitTxid,
  commitVout,
  commitAmountSats,
  commitSpk,
  outAmountSats = POSTAGE_SATS,
  outSpk,
  tapscript,
  leafHash,
  controlBlock,
  revealPrivKey,
  revealPubKey,
  currentBtcHeight,
  target,
  maxHashes = 50_000_000,
  signal = null,
  onProgress = null,
}) {
  if (signal?.aborted) throw new Error('Mining aborted');
  const version = 2;
  const prevTxidLE = new Uint8Array([...E.hexToBytes(commitTxid)].reverse());
  const template = Buffer.from(E.concatBytes(
    E.u32LE(version),
    E.encodeVarInt(1),
    prevTxidLE,
    E.u32LE(commitVout),
    E.encodeVarInt(0),
    E.u32LE(0x80000000),
    E.encodeVarInt(1),
    E.u64LE(outAmountSats),
    E.encodeVarInt(outSpk.length),
    outSpk,
    E.u32LE(0),
  ));
  const seqOffset = 4 + 1 + 32 + 4 + 1;
  const lockTimeOffset = template.length - 4;
  const maxLockTime = Math.max(0, Math.min(currentBtcHeight - 1, 499_999_999));

  let hashes = 0;
  let winSeq = 0;
  let winLockTime = -1;
  let winRevealTxid = null;
  const t0 = Date.now();

  outer:
  for (let seqLow = 0; seqLow < 0x7ffffffe; seqLow++) {
    const seq = (0x80000000 | seqLow) >>> 0;
    template.writeUInt32LE(seq, seqOffset);
    for (let lt = 0; lt <= maxLockTime; lt++) {
      template.writeUInt32LE(lt, lockTimeOffset);
      hashes++;
      const txid = doubleSha256ReversedHexFast(template);
      if (E.meetsTarget(`${txid}i0`, target)) {
        winSeq = seq;
        winLockTime = lt;
        winRevealTxid = txid;
        break outer;
      }
      if (hashes >= maxHashes) {
        throw new Error(`Exceeded maxHashes (${maxHashes}) without finding vanity reveal txid`);
      }
      if (hashes % 25_000 === 0) {
        if (signal?.aborted) throw new Error('Mining aborted');
        if (typeof onProgress === 'function') {
          onProgress(hashes, Math.round((hashes * 1000) / Math.max(1, Date.now() - t0)));
        }
      }
    }
  }
  if (!winRevealTxid) throw new Error('Failed to find winning vanity reveal txid');

  const sighash = E.computeTapscriptSighash({
    version,
    lockTime: winLockTime,
    prevTxidLE,
    prevVout: commitVout,
    sequence: winSeq,
    prevAmount: BigInt(commitAmountSats),
    prevScriptPubKey: commitSpk,
    outAmount: BigInt(outAmountSats),
    outScriptPubKey: outSpk,
    leafHash,
  });
  const sig = E.schnorrSign(sighash, revealPrivKey, new Uint8Array(randomBytes(32)));
  if (!E.schnorrVerify(sighash, revealPubKey, sig)) {
    throw new Error('Reveal Schnorr signature failed self-verification');
  }
  const serialized = E.serializeSegwitTx({
    version,
    lockTime: winLockTime,
    prevTxidLE,
    prevVout: commitVout,
    sequence: winSeq,
    outAmount: BigInt(outAmountSats),
    outScriptPubKey: outSpk,
    witnessItems: [sig, tapscript, controlBlock],
  });
  if (serialized.txid !== winRevealTxid) {
    throw new Error(`Serialized reveal txid mismatch: ${serialized.txid} vs ${winRevealTxid}`);
  }
  return {
    revealHex: serialized.txHex,
    revealTxid: serialized.txid,
    inscriptionId: `${serialized.txid}i0`,
    hashes,
    elapsedMs: Date.now() - t0,
  };
}

async function fetchJson(url, { signal = null, fetchImpl = fetch } = {}) {
  const sig = signal && typeof AbortSignal.any === 'function'
    ? AbortSignal.any([signal, AbortSignal.timeout(FETCH_TIMEOUT_MS)])
    : (signal || AbortSignal.timeout(FETCH_TIMEOUT_MS));
  const res = await fetchImpl(url, { signal: sig });
  if (!res.ok) {
    const body = (await res.text().catch(() => '')).slice(0, 200);
    const err = new Error(`HTTP ${res.status} for ${url}${body ? `: ${body}` : ''}`);
    err.status = res.status;
    throw err;
  }
  const text = await res.text();
  if (text.length > MAX_BLOCK_FETCH_BYTES) {
    throw new Error(`Response from ${url} exceeded ${MAX_BLOCK_FETCH_BYTES} bytes`);
  }
  return JSON.parse(text);
}

async function postRawTx(esploraUrl, rawHex, expectedTxid, { signal = null, fetchImpl = fetch } = {}) {
  const sig = signal && typeof AbortSignal.any === 'function'
    ? AbortSignal.any([signal, AbortSignal.timeout(FETCH_TIMEOUT_MS)])
    : (signal || AbortSignal.timeout(FETCH_TIMEOUT_MS));
  const res = await fetchImpl(`${esploraUrl}/tx`, {
    method: 'POST',
    headers: { 'content-type': 'text/plain' },
    body: rawHex,
    signal: sig,
  });
  const text = (await res.text().catch(() => '')).trim();
  if (res.ok && /^[0-9a-f]{64}$/i.test(text) && text.toLowerCase() === expectedTxid.toLowerCase()) {
    return { ok: true, txid: expectedTxid };
  }
  const low = text.toLowerCase();
  if (low.includes('already in block chain') || low.includes('txn-already-known') || low.includes('already known')) {
    const stRes = await fetchImpl(`${esploraUrl}/tx/${expectedTxid}/status`, { signal: sig }).catch(() => null);
    if (stRes?.ok) return { ok: true, txid: expectedTxid, alreadyKnown: true };
  }
  return { ok: false, status: res.status, message: text || `HTTP ${res.status}` };
}

export async function syncChainFromOrd({
  ordUrl,
  genesisId,
  candidateTipIds = [],
  network = 'signet',
  signal = null,
  fetchImpl = fetch,
}) {
  const blockHashCache = new Map();
  const getBlockHash = async (h) => {
    if (blockHashCache.has(h)) return blockHashCache.get(h);
    const hash = String(await fetchJson(`${ordUrl}/r/blockhash/${h}`, { signal, fetchImpl })).toLowerCase();
    blockHashCache.set(h, hash);
    return hash;
  };
  const [btcHeightRaw, genesisMeta, rawGenesisDoc] = await Promise.all([
    fetchJson(`${ordUrl}/r/blockheight`, { signal, fetchImpl }),
    fetchJson(`${ordUrl}/r/inscription/${genesisId}`, { signal, fetchImpl }),
    fetchJson(`${ordUrl}/content/${genesisId}`, { signal, fetchImpl }),
  ]);
  const btcHeight = Number(btcHeightRaw);
  if (!Number.isInteger(btcHeight) || btcHeight < 1) {
    throw new Error(`Invalid /r/blockheight: ${btcHeightRaw}`);
  }
  const baseParams = E.defaultParamsForNetwork(network);
  const { params } = E.parseGenesisDoc(rawGenesisDoc, { expectedNetwork: network, baseParams });
  const genesisBtcHeight = Number(genesisMeta?.height ?? 0);
  const genesisState = E.createGenesisState(genesisId, params, genesisBtcHeight);

  let bestState = genesisState;
  const uniqueTips = [...new Set(candidateTipIds.filter((id) => id && id !== genesisId && E.isValidBlockInscriptionId(id)))];

  for (const tipId of uniqueTips) {
    try {
      const chain = [];
      let cursor = tipId;
      const seen = new Set();
      while (cursor && cursor !== genesisId) {
        if (seen.has(cursor) || chain.length >= MAX_CHAIN_WALK) {
          throw new Error('Cycle or max walk exceeded');
        }
        seen.add(cursor);
        const [body, meta] = await Promise.all([
          fetchJson(`${ordUrl}/content/${cursor}`, { signal, fetchImpl }),
          fetchJson(`${ordUrl}/r/inscription/${cursor}`, { signal, fetchImpl }),
        ]);
        chain.push({ id: cursor, body, meta });
        cursor = body?.prev;
      }
      if (cursor !== genesisId) continue;
      chain.reverse();

      let st = E.createGenesisState(genesisId, params, genesisBtcHeight);
      for (const item of chain) {
        const refH = Number(item.body?.btcRef?.h);
        if (Number.isInteger(refH) && refH >= 0) {
          await getBlockHash(refH);
        }
        st = E.applyBlock(
          st,
          { ...item.body, id: item.id },
          {
            btcHeight: Number(item.meta?.height ?? 0),
            inscriptionNumber: Number(item.meta?.number ?? 0),
            getBlockHash: (h) => blockHashCache.get(h),
          },
          params,
        );
      }
      E.assertStateConservation(st, params);
      if (E.compareChainTips(st, bestState) > 0) {
        bestState = st;
      }
    } catch {
      // Skip invalid/unconfirmed candidate tip and keep best verified chain.
    }
  }

  return { state: bestState, params, btcHeight, getBlockHash };
}

async function fetchConfirmedAndSpendableUtxos(esploraUrl, address, { signal = null, fetchImpl = fetch } = {}) {
  const raw = await fetchJson(`${esploraUrl}/address/${address}/utxo`, { signal, fetchImpl });
  if (!Array.isArray(raw)) throw new Error('Invalid UTXO response from Esplora');
  return raw
    .filter((u) => u && typeof u.txid === 'string' && Number.isInteger(u.vout) && Number.isSafeInteger(u.value) && u.value > 0)
    .map((u) => ({
      txid: u.txid.toLowerCase(),
      vout: u.vout,
      value: BigInt(u.value),
      confirmed: Boolean(u.status?.confirmed),
    }));
}

async function sleepAbortable(ms, signal) {
  if (signal?.aborted) return;
  await new Promise((resolveFn) => {
    const t = setTimeout(() => {
      if (signal) signal.removeEventListener('abort', onAbort);
      resolveFn();
    }, ms);
    const onAbort = () => { clearTimeout(t); resolveFn(); };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
  });
}

export async function mineOneBlockStandalone(cfg, fuelWallet, { knownTips = [], signal = null, fetchImpl = fetch, log = console.log } = {}) {
  const synced = await syncChainFromOrd({
    ordUrl: cfg.ordUrl,
    genesisId: cfg.genesisId,
    candidateTipIds: [cfg.initialTipId, ...knownTips],
    network: cfg.network,
    signal,
    fetchImpl,
  });
  const { state, params, btcHeight, getBlockHash } = synced;
  const refHash = await getBlockHash(btcHeight);
  const nextHeight = state.height + 1;

  // 1. Build candidate EyeZero block (grinds payload workHash)
  log(`[eyezero] Synced BLK #${state.height} (tip ${state.tipId.slice(0, 12)}..., BTC #${btcHeight}). Grinding BLK #${nextHeight} payload PoW...`);
  const target = E.nextTarget(state, params);
  const { block: candidateBlock } = E.buildCandidateBlock(
    state,
    {
      miner: cfg.minerPubkey,
      btcRef: { h: btcHeight, hash: refHash },
      txs: [],
      grindWork: true,
    },
    null,
    params,
  );
  const payloadBytes = E.utf8ToBytes(JSON.stringify(candidateBlock));

  // 2. Derive one-time Taproot commit output for the inscription reveal
  let revealPrivKey = null;
  while (!revealPrivKey) {
    const c = new Uint8Array(randomBytes(32));
    try { E.getPublicKey(c); revealPrivKey = c; } catch {}
  }
  const commitOut = deriveStandaloneCommitOutput(revealPrivKey, payloadBytes, cfg.network, 'application/json');
  const revealVsize = estimateRevealVsize(commitOut.tapscript.length, fuelWallet.scriptPubKey.length, commitOut.controlBlock.length);
  const revealFee = BigInt(revealVsize) * BigInt(cfg.feeRate);
  const commitAmountSats = POSTAGE_SATS + revealFee;

  // 3. Select Fuel Wallet UTXOs & build signed P2TR key-path commit tx
  const utxos = await fetchConfirmedAndSpendableUtxos(cfg.esploraUrl, fuelWallet.address, { signal, fetchImpl });
  const sel = selectFuelUtxos(utxos, commitAmountSats, cfg.feeRate);
  if (!sel.inputs) {
    const err = new Error(
      `Insufficient Fuel balance at ${fuelWallet.address}: have ${sel.availableSats} sats, need >= ${sel.neededSats} sats (${cfg.feeRate} sat/vB). Fund this address to mine.`,
    );
    err.code = 'INSUFFICIENT_FUEL';
    throw err;
  }

  const commitOutputs = [{ amount: commitAmountSats, scriptPubKey: commitOut.commitSpk }];
  if (sel.change > 0n) {
    commitOutputs.push({ amount: sel.change, scriptPubKey: fuelWallet.scriptPubKey });
  }
  const signedCommit = E.buildAndSignP2trKeyPathTx({
    privKey: fuelWallet.privKey,
    inputs: sel.inputs.map((u) => ({ txid: u.txid, vout: u.vout, amount: u.value, scriptPubKey: fuelWallet.scriptPubKey })),
    outputs: commitOutputs,
    auxRandFactory: () => new Uint8Array(randomBytes(32)),
  });

  // 4. Grind offline vanity reveal txid (0000...i0) against the deterministic commitTxid
  log(`[eyezero] Grinding vanity reveal txid (target 0x${target.toString(16).slice(0, 12)}...)...`);
  const reveal = grindAndSignStandaloneReveal({
    commitTxid: signedCommit.txid,
    commitVout: 0,
    commitAmountSats,
    commitSpk: commitOut.commitSpk,
    outAmountSats: POSTAGE_SATS,
    outSpk: fuelWallet.scriptPubKey,
    tapscript: commitOut.tapscript,
    leafHash: commitOut.leafHash,
    controlBlock: commitOut.controlBlock,
    revealPrivKey,
    revealPubKey: commitOut.revealPubKey,
    currentBtcHeight: btcHeight,
    target,
    signal,
    onProgress: (h, rate) => log(`[eyezero]   vanity grinding: ${h.toLocaleString()} hashes (${rate.toLocaleString()} H/s)`),
  });
  log(`[eyezero] Found ${reveal.inscriptionId} in ${reveal.hashes.toLocaleString()} hashes (${reveal.elapsedMs} ms)!`);

  // 5. Persist exclusive 0600 fsynced recovery bundle BEFORE broadcasting anything
  const recoveryDir = join(cfg.dataDir, 'recovery');
  const recoveryPath = join(recoveryDir, `${Date.now()}-h${nextHeight}-${reveal.revealTxid.slice(0, 16)}.json`);
  const recoveryBundle = {
    v: 1,
    network: cfg.network,
    height: nextHeight,
    genesisId: cfg.genesisId,
    prevTipId: state.tipId,
    btcRef: candidateBlock.btcRef,
    commitTxid: signedCommit.txid,
    commitVout: 0,
    commitAmountSats: commitAmountSats.toString(),
    commitAddress: commitOut.commitAddress,
    commitHex: signedCommit.txHex,
    revealTxid: reveal.revealTxid,
    revealHex: reveal.revealHex,
    inscriptionId: reveal.inscriptionId,
    revealPrivHex: E.bytesToHex(revealPrivKey),
    createdAt: new Date().toISOString(),
  };
  writeFileExclusive0600(recoveryPath, JSON.stringify(recoveryBundle, null, 2) + '\n');
  log(`[eyezero] Saved recovery bundle -> ${recoveryPath}`);

  // 6. Re-check BTC anchor freshness before broadcasting
  const liveBtcH = Number(await fetchJson(`${cfg.ordUrl}/r/blockheight`, { signal, fetchImpl }));
  if (liveBtcH - candidateBlock.btcRef.h > params.btcRefMaxLag) {
    throw new Error(`Anchor btcRef #${candidateBlock.btcRef.h} went stale (live #${liveBtcH}); aborted before broadcast`);
  }

  // 7. Broadcast commit, wait briefly for propagation, then broadcast reveal with transient retry
  const cRes = await postRawTx(cfg.esploraUrl, signedCommit.txHex, signedCommit.txid, { signal, fetchImpl });
  if (!cRes.ok) {
    throw new Error(`Commit broadcast failed (${cRes.status}): ${cRes.message}`);
  }
  log(`[eyezero] Broadcast commit ${signedCommit.txid}`);

  let rRes = { ok: false, status: 0, message: 'not attempted' };
  for (let attempt = 1; attempt <= 5; attempt++) {
    if (signal?.aborted) throw new Error('Mining aborted');
    rRes = await postRawTx(cfg.esploraUrl, reveal.revealHex, reveal.revealTxid, { signal, fetchImpl });
    if (rRes.ok) break;
    const msg = String(rRes.message || '').toLowerCase();
    const transient = msg.includes('bad-txns-inputs-missingorspent') || msg.includes('missing-inputs') || rRes.status === 429 || rRes.status >= 500;
    if (!transient || attempt === 5) break;
    log(`[eyezero] Waiting for commit propagation before reveal retry (${attempt}/5)...`);
    await sleepAbortable(1800 * attempt, signal);
  }
  if (!rRes.ok) {
    throw new Error(`Reveal broadcast failed (${rRes.status}): ${rRes.message}. Recovery bundle saved at ${recoveryPath}`);
  }
  log(`[eyezero] Broadcast BLK #${nextHeight} reveal -> ${reveal.inscriptionId}`);

  return {
    height: nextHeight,
    commitTxid: signedCommit.txid,
    revealTxid: reveal.revealTxid,
    inscriptionId: reveal.inscriptionId,
    recoveryPath,
  };
}

async function waitForRevealConfirmation(esploraUrl, revealTxid, { pollIntervalMs = 12_000, signal = null, fetchImpl = fetch, log = console.log } = {}) {
  while (!signal?.aborted) {
    try {
      const st = await fetchJson(`${esploraUrl}/tx/${revealTxid}/status`, { signal, fetchImpl });
      if (st?.confirmed) {
        log(`[eyezero] Confirmed ${revealTxid}i0 in BTC block #${st.block_height}!`);
        return st;
      }
    } catch {}
    await sleepAbortable(pollIntervalMs, signal);
  }
  return null;
}

function printUsage() {
  console.log(`eyezero-miner.mjs — standalone zero-dependency EyeZero (I0) CLI miner (Node.js >=22)

Usage:
  node eyezero-miner.mjs --miner-pubkey <64-hex> [--loop | --once] [options]
  node eyezero-miner.mjs --status [options]

Options:
  --network <signet|mainnet>   Bitcoin network (default: ${STANDALONE_BUILD_DEFAULTS.network || 'signet'})
  --miner-pubkey <64-hex>      Your EyeZero x-only BIP-340 pubkey (receives I0 block rewards)
  --genesis <inscription-id>   Pinned EyeZero Genesis inscription ID
  --initial-tip <id>           Known starting EyeZero tip inscription ID
  --ord-url <url>              Ord viewer / gateway base URL (for /r/* and /content/*)
  --esplora-url <url>          Bitcoin Esplora / mempool API base URL
  --fee-rate <sat/vB>          Commit & reveal fee rate in sat/vB (1..500, default: 2)
  --fuel-key-file <path>       Path to 64-hex P2TR fuel key file (or JSON with privHex)
  --fuel-key-env <VAR>         Read 64-hex P2TR fuel key from environment variable
  --data-dir <path>            Directory for auto fuel key & recovery bundles (default: ~/.eyezero-miner)
  --loop                       Mine continuously 24/7 (waits for each block confirmation)
  --once                       Mine a single block and exit (default)
  --status                     Show Fuel address, balance, and verified chain tip without mining
  --help                       Show this help message
`);
}

export async function runStandaloneCli(argv = process.argv.slice(2)) {
  const cfg = parseStandaloneArgs(argv);
  if (cfg.help) {
    printUsage();
    return 0;
  }
  const fuel = loadOrCreateFuelWallet(cfg);
  const utxos = await fetchConfirmedAndSpendableUtxos(cfg.esploraUrl, fuel.address).catch(() => []);
  const totalSats = utxos.reduce((acc, u) => acc + u.value, 0n);

  console.log(`[eyezero] Network:     ${cfg.network}`);
  console.log(`[eyezero] Ord URL:     ${cfg.ordUrl}`);
  console.log(`[eyezero] Esplora URL: ${cfg.esploraUrl}`);
  console.log(`[eyezero] Fuel Addr:   ${fuel.address} (${totalSats} sats across ${utxos.length} UTXO(s))`);
  if (fuel.sourcePath) console.log(`[eyezero] Fuel Key:    ${fuel.sourcePath}`);

  if (cfg.status) {
    const synced = await syncChainFromOrd({
      ordUrl: cfg.ordUrl,
      genesisId: cfg.genesisId,
      candidateTipIds: [cfg.initialTipId],
      network: cfg.network,
    });
    console.log(`[eyezero] Chain Tip:   BLK #${synced.state.height} (${synced.state.tipId})`);
    console.log(`[eyezero] BTC Height:  #${synced.btcHeight}`);
    console.log(`[eyezero] Tokens:      ${synced.state.tokens.size} (${[...synced.state.tokens.values()].map((t) => t.ticker).join(', ') || 'none'})`);
    return 0;
  }

  const ac = new AbortController();
  const onSig = () => {
    console.log('\n[eyezero] Stopping gracefully...');
    ac.abort();
  };
  process.on('SIGINT', onSig);
  process.on('SIGTERM', onSig);

  const knownTips = [cfg.initialTipId].filter(Boolean);
  try {
    do {
      try {
        const res = await mineOneBlockStandalone(cfg, fuel, { knownTips, signal: ac.signal });
        knownTips.push(res.inscriptionId);
        if (cfg.loop) {
          await waitForRevealConfirmation(cfg.esploraUrl, res.revealTxid, {
            pollIntervalMs: cfg.pollIntervalMs,
            signal: ac.signal,
          });
        }
      } catch (err) {
        if (ac.signal.aborted) break;
        console.error(`[eyezero] ${err.message}`);
        if (!cfg.loop) return 1;
        await sleepAbortable(cfg.pollIntervalMs, ac.signal);
      }
    } while (cfg.loop && !ac.signal.aborted);
  } finally {
    process.off('SIGINT', onSig);
    process.off('SIGTERM', onSig);
  }
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  runStandaloneCli().then((code) => { if (code) process.exit(code); }).catch((err) => {
    console.error(`[eyezero] Fatal: ${err.message}`);
    process.exit(1);
  });
}
