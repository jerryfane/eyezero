// Core deterministic transaction canonicalization, BIP-340 signing, mempool cancel/replace,
// joint-validated batch selection/preview, uniform zero-MEV batch clearing, and applyBlock().

import { I0_TOKEN_ID, UNIT, V1_MAINNET_PARAMS, blockRewardForHeight } from './constants.js';
import { decodeSegwitAddress } from './btc-htlc.js';
import {
  bytesToHex,
  hexToBytes,
  schnorrSign,
  schnorrVerify,
  sha256,
  sha256Hex,
} from './crypto.js';
import { isCanonicalPubkey, resolveCanonicalTreasuryPubkey, validateLaunchMetadata } from './genesis.js';
import {
  grindBlockWorkNonce,
  isValidInscriptionId,
  meetsTarget,
  meetsWorkTarget,
  nextTarget,
  targetToWork,
  validateBtcAnchor,
} from './pow.js';
import {
  computeReservationId,
  computeReservePowHash,
  computeSellOrderId,
  computeSpvReserveBondI0,
  meetsLeadingZeroBits,
  splitSpvReserveBond,
  verifyBitcoinSpvPayment,
} from './spv.js';
import {
  addBalance,
  assertStateConservation,
  cloneState,
  compareTokenIds,
  computeStateDiff,
  encodeStateCommitment,
  getBalance,
  getOrCreateAccount,
  subBalance,
} from './state.js';

const HEX32_RE = /^[0-9a-f]{32}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const HEX128_RE = /^[0-9a-f]{128}$/;
// Full 256-bit launch-bound immutable token ID: "t_<64 lowercase hex>"
const TOKEN_ID_RE = /^t_[0-9a-f]{64}$/;
const PLACEHOLDER_BLOCK_ID = '0'.repeat(64) + 'i0';

function parseAmount(val, field, allowZero = false) {
  let n;
  if (typeof val === 'bigint') {
    n = val;
  } else if (typeof val === 'string' && /^\d+$/.test(val)) {
    n = BigInt(val);
  } else {
    throw new Error(`Invalid amount for ${field}`);
  }
  if (allowZero ? n < 0n : n <= 0n) {
    throw new Error(`Out-of-range amount for ${field}: ${n}`);
  }
  return n;
}

function assertPubkey(pk, label = 'pubkey') {
  if (!isCanonicalPubkey(pk)) {
    throw new Error(`Invalid secp256k1 x-only ${label}`);
  }
}

export function isValidTokenId(tokenId) {
  return tokenId === I0_TOKEN_ID || (typeof tokenId === 'string' && TOKEN_ID_RE.test(tokenId));
}

// Full 256-bit launch-bound immutable token ID: binds every signed LAUNCH parameter
// (chainId, from, nonce, ticker, name, artId, initialBuy, plus optional desc/web/x) so competing launches on
// forks can never alias the same tokenId while remaining 100% identical for launches without extra metadata.
export function computeTokenId(chainId, launch) {
  if (!launch || typeof launch !== 'object') {
    throw new Error('computeTokenId requires a launch object');
  }
  const payload = {
    chainId,
    from: launch.from,
    nonce: launch.nonce,
    ticker: launch.ticker,
    name: launch.name ?? '',
    artId: launch.artId ?? '',
    initialBuy: parseAmount(launch.initialBuy ?? '0', 'initialBuy', true).toString(),
  };
  if (launch.desc) payload.desc = launch.desc;
  if (launch.web) payload.web = launch.web;
  if (launch.x) payload.x = launch.x;
  return 't_' + sha256Hex(`eyezero:v1:token:${JSON.stringify(payload)}`);
}

export function computeSwapId(chainId, sender, nonce) {
  return sha256Hex(`eyezero:v1:htlc:${chainId}:${sender}:${nonce}`);
}

// Measure exact UTF-8 byte length of the full accepted block representation (including id, diff, checkpoint, txs).
export function measureAcceptedBlockBytes(block) {
  const withId = block.id ? block : { ...block, id: PLACEHOLDER_BLOCK_ID };
  const s = JSON.stringify(withId);
  return typeof Buffer !== 'undefined' ? Buffer.byteLength(s, 'utf8') : new TextEncoder().encode(s).length;
}

export function hasReserveTermBinding(tx) {
  return Boolean(
    tx && (
      tx.expectedAmountI0 !== undefined
      || tx.expectedBtcSats !== undefined
      || tx.expectedBtcAddress !== undefined
    ),
  );
}

// Strip all unsigned/extraneous fields so unauthenticated bytes can never inflate block inscriptions.
export function canonicalizeTx(tx) {
  if (!tx || typeof tx !== 'object') throw new Error('Transaction must be an object');
  const out = {
    type: tx.type,
    from: tx.from,
    nonce: tx.nonce,
    fee: String(tx.fee ?? '0'),
  };
  switch (tx.type) {
    case 'TRANSFER':
      out.to = tx.to;
      out.tokenId = tx.tokenId;
      out.amount = String(tx.amount);
      break;
    case 'LAUNCH':
      out.ticker = tx.ticker;
      out.name = tx.name;
      out.artId = tx.artId ?? '';
      if (tx.desc) out.desc = tx.desc;
      if (tx.web) out.web = tx.web;
      if (tx.x) out.x = tx.x;
      out.initialBuy = String(tx.initialBuy ?? '0');
      if (tx.referrer !== undefined || tx.refFeeBps !== undefined) {
        out.referrer = tx.referrer;
        out.refFeeBps = tx.refFeeBps;
      }
      break;
    case 'BUY':
      out.tokenId = tx.tokenId;
      out.i0In = String(tx.i0In);
      out.minTokOut = String(tx.minTokOut ?? '0');
      if (tx.referrer !== undefined || tx.refFeeBps !== undefined) {
        out.referrer = tx.referrer;
        out.refFeeBps = tx.refFeeBps;
      }
      break;
    case 'SELL':
      out.tokenId = tx.tokenId;
      out.tokIn = String(tx.tokIn);
      out.minI0Out = String(tx.minI0Out ?? '0');
      if (tx.referrer !== undefined || tx.refFeeBps !== undefined) {
        out.referrer = tx.referrer;
        out.refFeeBps = tx.refFeeBps;
      }
      break;
    case 'HTLC_LOCK':
      out.recipient = tx.recipient;
      out.amount = String(tx.amount);
      out.hashlock = tx.hashlock;
      out.timeoutBtcHeight = tx.timeoutBtcHeight;
      break;
    case 'HTLC_CLAIM':
      out.swapId = tx.swapId;
      out.preimage = tx.preimage;
      break;
    case 'HTLC_REFUND':
      out.swapId = tx.swapId;
      break;
    case 'ORDER_SELL_I0':
      out.amountI0 = String(tx.amountI0);
      out.btcSats = String(tx.btcSats);
      out.btcAddress = tx.btcAddress;
      break;
    case 'ORDER_CANCEL':
      out.orderId = tx.orderId;
      break;
    case 'ORDER_RESERVE':
      out.orderId = tx.orderId;
      out.powNonce = tx.powNonce;
      if (hasReserveTermBinding(tx)) {
        out.expectedAmountI0 = String(tx.expectedAmountI0);
        out.expectedBtcSats = String(tx.expectedBtcSats);
        out.expectedBtcAddress = tx.expectedBtcAddress;
      }
      break;
    case 'ORDER_UNRESERVE':
      out.orderId = tx.orderId;
      out.reservationId = tx.reservationId;
      break;
    case 'ORDER_SPV_CLAIM':
      out.orderId = tx.orderId;
      out.btcBlockHeight = tx.btcBlockHeight;
      out.rawHeaderHex = tx.rawHeaderHex;
      out.rawTxHex = tx.rawTxHex;
      out.txIndex = tx.txIndex;
      out.siblings = Array.isArray(tx.siblings) ? tx.siblings.slice() : tx.siblings;
      out.coinbaseRawTxHex = tx.coinbaseRawTxHex;
      out.coinbaseSiblings = Array.isArray(tx.coinbaseSiblings) ? tx.coinbaseSiblings.slice() : tx.coinbaseSiblings;
      out.payVout = tx.payVout;
      break;
    case 'CANCEL':
      break;
    default:
      throw new Error(`Unknown tx type: ${tx.type}`);
  }
  if (typeof tx.sig === 'string') out.sig = tx.sig;
  return out;
}

function assertCanonicalTxShape(tx) {
  const canon = canonicalizeTx(tx);
  const actualKeys = Object.keys(tx);
  const canonKeys = Object.keys(canon);
  if (actualKeys.length !== canonKeys.length) {
    throw new Error(`Transaction contains extra unsigned fields (${tx.type})`);
  }
  for (const k of canonKeys) {
    if (!Object.prototype.hasOwnProperty.call(tx, k)) {
      throw new Error(`Transaction missing canonical field ${k}`);
    }
  }
}

export function txDigest(chainId, tx) {
  const canon = canonicalizeTx(tx);
  delete canon.sig;
  return sha256(`eyezero:v1:tx:${JSON.stringify({ chainId, ...canon })}`);
}

export function signTx(chainId, tx, privKeyBytes, auxRandBytes) {
  const canon = canonicalizeTx(tx);
  delete canon.sig;
  const digest = txDigest(chainId, canon);
  const sig = bytesToHex(schnorrSign(digest, privKeyBytes, auxRandBytes));
  return { ...canon, sig };
}

export function verifyTxSignature(chainId, tx) {
  if (!tx || typeof tx.sig !== 'string' || !HEX128_RE.test(tx.sig)) return false;
  if (typeof tx.from !== 'string' || !HEX64_RE.test(tx.from)) return false;
  try {
    const digest = txDigest(chainId, tx);
    return schnorrVerify(digest, tx.from, tx.sig);
  } catch {
    return false;
  }
}

// Off-chain signed BIP-340 P2P swap quotes for Entmoot #i0-swap Market/Limit orderbook.
export function canonicalizeSwapQuote(q) {
  if (!q || typeof q !== 'object') throw new Error('Swap quote must be an object');
  if (q.side !== 'BUY_I0' && q.side !== 'SELL_I0') throw new Error('Swap quote side must be BUY_I0 or SELL_I0');
  if (q.network !== 'signet' && q.network !== 'regtest' && q.network !== 'mainnet') {
    throw new Error('Invalid swap quote network');
  }
  assertPubkey(q.maker, 'quote.maker');
  const rate = parseAmount(q.rateSatsPerI0, 'rateSatsPerI0');
  const minI0 = parseAmount(q.minI0, 'minI0');
  const maxI0 = parseAmount(q.maxI0, 'maxI0');
  if (maxI0 < minI0) throw new Error('Swap quote maxI0 < minI0');
  if (!Number.isInteger(q.expiresAt) || q.expiresAt < 1) throw new Error('Invalid quote expiresAt');
  const out = {
    v: 1,
    id: typeof q.id === 'string' && /^[A-Za-z0-9_-]{4,48}$/.test(q.id) ? q.id : null,
    maker: q.maker,
    side: q.side,
    rateSatsPerI0: rate.toString(),
    minI0: minI0.toString(),
    maxI0: maxI0.toString(),
    network: q.network,
    expiresAt: q.expiresAt,
  };
  if (!out.id) throw new Error('Invalid quote id');
  if (q.sig !== undefined) out.sig = q.sig;
  return out;
}

export function swapQuoteDigest(chainId, q) {
  const canon = canonicalizeSwapQuote(q);
  delete canon.sig;
  return sha256(`eyezero:v1:swap-quote:${JSON.stringify({ chainId, ...canon })}`);
}

export function signSwapQuote(chainId, q, privKeyBytes, auxRandBytes) {
  const canon = canonicalizeSwapQuote(q);
  delete canon.sig;
  const sig = bytesToHex(schnorrSign(swapQuoteDigest(chainId, canon), privKeyBytes, auxRandBytes));
  return { ...canon, sig };
}

export function verifySwapQuote(chainId, q) {
  if (!q || typeof q.sig !== 'string' || !HEX128_RE.test(q.sig)) return false;
  try {
    const canon = canonicalizeSwapQuote(q);
    return schnorrVerify(swapQuoteDigest(chainId, canon), canon.maker, canon.sig);
  } catch {
    return false;
  }
}

// Off-chain signed BIP-340 P2P swap fill binding a taker's agreed BTC satoshis, quoteId, quoteSig,
// network, and (when I0 is locked by taker) on-chain swapId + hashlock on Entmoot #i0-swap.
export function canonicalizeSwapFill(f) {
  if (!f || typeof f !== 'object') throw new Error('Swap fill must be an object');
  if (f.kind !== undefined && f.kind !== 'SWAP_FILL') throw new Error('Swap fill kind must be SWAP_FILL');
  if (f.side !== 'BUY_I0' && f.side !== 'SELL_I0') throw new Error('Swap fill side must be BUY_I0 or SELL_I0');
  if (f.network !== 'signet' && f.network !== 'regtest' && f.network !== 'mainnet') {
    throw new Error('Invalid swap fill network');
  }
  const signedBy = f.signedBy ?? 'taker';
  if (signedBy !== 'taker' && signedBy !== 'maker') throw new Error('Swap fill signedBy must be taker or maker');
  assertPubkey(f.maker, 'fill.maker');
  assertPubkey(f.taker, 'fill.taker');
  if (f.maker === f.taker) throw new Error('Swap fill maker and taker must differ');
  if (typeof f.id !== 'string' || !/^[A-Za-z0-9_-]{4,48}$/.test(f.id)) throw new Error('Invalid fill id');
  if (typeof f.quoteId !== 'string' || !/^[A-Za-z0-9_-]{4,48}$/.test(f.quoteId)) throw new Error('Invalid fill quoteId');
  if (typeof f.quoteSig !== 'string' || !HEX128_RE.test(f.quoteSig)) throw new Error('Invalid fill quoteSig');
  const rate = parseAmount(f.rateSatsPerI0, 'rateSatsPerI0');
  const i0Amount = parseAmount(f.i0Amount, 'i0Amount');
  const btcSats = parseAmount(f.btcSats, 'btcSats');
  const floorSats = (i0Amount * rate) / UNIT;
  const ceilSats = (i0Amount * rate + UNIT - 1n) / UNIT;
  if (btcSats < floorSats || btcSats > ceilSats) {
    throw new Error('Swap fill btcSats does not match i0Amount * rateSatsPerI0');
  }
  if (!Number.isInteger(f.expiresAt) || f.expiresAt < 1) throw new Error('Invalid fill expiresAt');
  const hasSwapId = f.swapId !== undefined && f.swapId !== null && f.swapId !== '';
  const hasHashlock = f.hashlock !== undefined && f.hashlock !== null && f.hashlock !== '';
  if (hasSwapId !== hasHashlock) throw new Error('Swap fill swapId and hashlock must be set together');
  if (hasSwapId && (typeof f.swapId !== 'string' || !HEX64_RE.test(f.swapId))) throw new Error('Invalid fill swapId');
  if (hasHashlock && (typeof f.hashlock !== 'string' || !HEX64_RE.test(f.hashlock))) throw new Error('Invalid fill hashlock');
  if (signedBy === 'maker') {
    if (f.side !== 'BUY_I0') throw new Error('Maker-bound swap fill must be for BUY_I0');
    if (!hasSwapId || !hasHashlock) throw new Error('Maker-bound swap fill requires swapId and hashlock');
    if (typeof f.takerFillId !== 'string' || !/^[A-Za-z0-9_-]{4,48}$/.test(f.takerFillId)) throw new Error('Invalid takerFillId');
    if (typeof f.takerFillSig !== 'string' || !HEX128_RE.test(f.takerFillSig)) throw new Error('Invalid takerFillSig');
  }
  const out = {
    v: 1,
    kind: 'SWAP_FILL',
    ...(signedBy === 'maker' ? { signedBy: 'maker' } : {}),
    id: f.id,
    quoteId: f.quoteId,
    quoteSig: f.quoteSig,
    ...(signedBy === 'maker' ? { takerFillId: f.takerFillId, takerFillSig: f.takerFillSig } : {}),
    maker: f.maker,
    taker: f.taker,
    side: f.side,
    rateSatsPerI0: rate.toString(),
    i0Amount: i0Amount.toString(),
    btcSats: btcSats.toString(),
    network: f.network,
    expiresAt: f.expiresAt,
  };
  if (hasSwapId) {
    out.swapId = f.swapId;
    out.hashlock = f.hashlock;
  }
  if (f.sig !== undefined) out.sig = f.sig;
  return out;
}

export function swapFillDigest(chainId, f) {
  const canon = canonicalizeSwapFill(f);
  delete canon.sig;
  return sha256(`eyezero:v1:swap-fill:${JSON.stringify({ chainId, ...canon })}`);
}

export function signSwapFill(chainId, f, privKeyBytes, auxRandBytes) {
  const canon = canonicalizeSwapFill(f);
  delete canon.sig;
  const sig = bytesToHex(schnorrSign(swapFillDigest(chainId, canon), privKeyBytes, auxRandBytes));
  return { ...canon, sig };
}

export function verifySwapFill(chainId, f) {
  if (!f || typeof f.sig !== 'string' || !HEX128_RE.test(f.sig)) return false;
  try {
    const canon = canonicalizeSwapFill(f);
    const signer = canon.signedBy === 'maker' ? canon.maker : canon.taker;
    return schnorrVerify(swapFillDigest(chainId, canon), signer, canon.sig);
  } catch {
    return false;
  }
}

// Cancel / replace-by-nonce selection for pending Entmoot orders.
// Verifies each signature at most once (optionally caching verified sigs in `verifiedSigs`),
// Compute the effective (confirmed + winning pending, minus cancelled) SPV sell-order terms map
// so both mempool admission and resolvePendingMempool deterministically replace stale/mismatched
// 0-fee ORDER_RESERVE txs (e.g. after a seller RBF-reprices or cancels a pending sell order) without requiring I0.
export function collectEffectivePendingOrders(state, rawTxs, bestBySlot = null) {
  const orders = new Map();
  if (state?.sellOrders) {
    for (const [id, o] of state.sellOrders.entries()) {
      orders.set(id, { amountI0: o.amountI0, btcSats: o.btcSats, btcAddress: o.btcAddress, seller: o.seller });
    }
  }
  let winners = bestBySlot;
  if (!winners) {
    winners = new Map();
    for (const raw of rawTxs || []) {
      if (!raw || typeof raw !== 'object' || raw.type === 'ORDER_RESERVE') continue;
      if (typeof raw.from !== 'string' || !Number.isInteger(raw.nonce) || raw.nonce < 1) continue;
      let fee;
      try { fee = parseAmount(raw.fee ?? '0', 'fee', true); } catch { continue; }
      const key = `${raw.from}:${raw.nonce}`;
      const prev = winners.get(key);
      if (!prev || fee > prev.fee || (fee === prev.fee && raw.sig < prev.tx.sig)) {
        winners.set(key, { tx: raw, fee });
      }
    }
  }
  const bySender = new Map();
  for (const { tx } of winners.values()) {
    if (!bySender.has(tx.from)) bySender.set(tx.from, []);
    bySender.get(tx.from).push(tx);
  }
  for (const [sender, list] of bySender.entries()) {
    list.sort((a, b) => a.nonce - b.nonce);
    let expected = (state?.accounts?.get(sender)?.nonce ?? 0) + 1;
    for (const tx of list) {
      if (tx.nonce !== expected) break;
      expected++;
      if (tx.type === 'ORDER_SELL_I0') {
        try {
          const amountI0 = parseAmount(tx.amountI0, 'amountI0');
          const btcSats = parseAmount(tx.btcSats, 'btcSats');
          if (typeof tx.btcAddress === 'string') {
            const oid = computeSellOrderId(state.chainId, tx.from, tx.nonce);
            orders.set(oid, { amountI0, btcSats, btcAddress: tx.btcAddress, seller: tx.from });
          }
        } catch {
          // Malformed sell order cannot create an effective order
        }
      } else if (tx.type === 'ORDER_CANCEL') {
        const cur = orders.get(tx.orderId);
        if (cur && cur.seller === tx.from) orders.delete(tx.orderId);
      }
    }
  }
  return orders;
}

export function isOrderReserveCompatibleWithOrders(tx, effectiveOrders) {
  if (!tx || tx.type !== 'ORDER_RESERVE') return false;
  const order = effectiveOrders?.get(tx.orderId);
  if (!order) return false;
  if (!hasReserveTermBinding(tx)) return true;
  try {
    return (
      parseAmount(tx.expectedAmountI0, 'expectedAmountI0') === order.amountI0
      && parseAmount(tx.expectedBtcSats, 'expectedBtcSats') === order.btcSats
      && tx.expectedBtcAddress === order.btcAddress
    );
  } catch {
    return false;
  }
}

export function canZeroFeeReserveReplaceSlot(existingEntry, newTx, newFee, effectiveOrders) {
  if (!existingEntry || newFee !== 0n || existingEntry.fee !== 0n) return false;
  if (existingEntry.tx?.type !== 'ORDER_RESERVE' || newTx?.type !== 'ORDER_RESERVE') return false;
  return (
    !isOrderReserveCompatibleWithOrders(existingEntry.tx, effectiveOrders)
    && isOrderReserveCompatibleWithOrders(newTx, effectiveOrders)
  );
}

// Single shared slot-replacement policy used by both resolvePendingMempool and UI mempool admission.
export function shouldReplaceMempoolSlot(existingEntry, newTx, newFee, effectiveOrders = null) {
  if (!existingEntry) return true;
  const replaceDeadZeroFee = Boolean(
    effectiveOrders && canZeroFeeReserveReplaceSlot(existingEntry, newTx, newFee, effectiveOrders),
  );
  if (replaceDeadZeroFee) return true;
  const blockedByLiveZeroFee = Boolean(
    effectiveOrders && canZeroFeeReserveReplaceSlot({ tx: newTx, fee: newFee }, existingEntry.tx, existingEntry.fee, effectiveOrders),
  );
  if (blockedByLiveZeroFee) return false;
  return newFee > existingEntry.fee || (newFee === existingEntry.fee && newTx.sig < existingEntry.tx.sig);
}

// strips unsigned extra fields, and filters syntactically invalid tokenIds.
export function resolvePendingMempool(state, pendingTxs, { verifiedSigs = null, params = V1_MAINNET_PARAMS } = {}) {
  const bestBySenderNonce = new Map();
  const verifiedReserves = [];
  for (const rawTx of pendingTxs) {
    let tx;
    try {
      tx = canonicalizeTx(rawTx);
    } catch {
      continue;
    }
    if (!Number.isInteger(tx.nonce) || tx.nonce < 1) continue;
    if ((tx.type === 'BUY' || tx.type === 'SELL') && (typeof tx.tokenId !== 'string' || !TOKEN_ID_RE.test(tx.tokenId))) {
      continue;
    }
    if (tx.type === 'TRANSFER' && !isValidTokenId(tx.tokenId)) {
      continue;
    }
    if (tx.type === 'LAUNCH') {
      try {
        parseAmount(tx.initialBuy ?? '0', 'initialBuy', true);
      } catch {
        continue;
      }
    }
    if (tx.type === 'LAUNCH' || tx.type === 'BUY' || tx.type === 'SELL') {
      try {
        parseReferrerFields(tx, params);
      } catch {
        continue;
      }
    }
    let fee;
    try {
      fee = parseAmount(tx.fee ?? '0', 'fee', true);
    } catch {
      continue;
    }
    const acc = state.accounts.get(tx.from);
    const curNonce = acc ? acc.nonce : 0;
    if (tx.nonce <= curNonce) continue;

    // Key verification cache by BOTH canonical tx digest AND signature so a forged copy
    // reusing a valid tx's sig with modified body/fee can NEVER bypass BIP-340 verification!
    let digestHex;
    try {
      digestHex = bytesToHex(txDigest(state.chainId, tx));
    } catch {
      continue;
    }
    const cacheKey = `${digestHex}:${tx.sig}`;
    const sigOk = verifiedSigs && verifiedSigs.has(cacheKey)
      ? true
      : verifyTxSignature(state.chainId, tx);
    if (!sigOk) continue;
    if (verifiedSigs) verifiedSigs.add(cacheKey);

    if (tx.type === 'ORDER_RESERVE') {
      verifiedReserves.push({ tx, fee });
      continue;
    }
    const key = `${tx.from}:${tx.nonce}`;
    const prev = bestBySenderNonce.get(key);
    if (!prev || fee > prev.fee || (fee === prev.fee && tx.sig < prev.tx.sig)) {
      bestBySenderNonce.set(key, { tx, fee });
    }
  }
  if (verifiedReserves.length > 0) {
    const effectiveOrders = collectEffectivePendingOrders(state, null, bestBySenderNonce);
    for (const { tx, fee } of verifiedReserves) {
      const key = `${tx.from}:${tx.nonce}`;
      const prev = bestBySenderNonce.get(key);
      if (shouldReplaceMempoolSlot(prev, tx, fee, effectiveOrders)) {
        bestBySenderNonce.set(key, { tx, fee });
      }
    }
  }

  const bySender = new Map();
  for (const { tx } of bestBySenderNonce.values()) {
    if (!bySender.has(tx.from)) bySender.set(tx.from, []);
    bySender.get(tx.from).push(tx);
  }
  // Build each sender's contiguous nonce queue (preserving strict per-sender nonce order).
  const queues = [];
  for (const [sender, list] of [...bySender.entries()].sort(([a], [b]) => (a < b ? -1 : 1))) {
    list.sort((a, b) => a.nonce - b.nonce);
    let expected = (state.accounts.get(sender)?.nonce ?? 0) + 1;
    const contig = [];
    for (const tx of list) {
      if (tx.nonce !== expected) break;
      contig.push(tx);
      expected++;
    }
    if (contig.length > 0) queues.push({ sender, list: contig, idx: 0 });
  }
  // Pre-index same-block token (LAUNCH), HTLC (HTLC_LOCK), and SPV sell order (ORDER_SELL_I0) creators.
  const knownTokens = new Set(state.tokens.keys());
  const knownHtlcs = new Set(state.htlcs.keys());
  const knownOrders = new Set(state.sellOrders ? state.sellOrders.keys() : []);
  const pendingTokenCreators = new Set();
  const pendingHtlcCreators = new Set();
  const pendingOrderCreators = new Set();
  for (const q of queues) {
    for (const tx of q.list) {
      if (tx.type === 'LAUNCH') {
        const tid = computeTokenId(state.chainId, tx);
        if (!knownTokens.has(tid)) pendingTokenCreators.add(tid);
      } else if (tx.type === 'HTLC_LOCK') {
        const sid = computeSwapId(state.chainId, tx.from, tx.nonce);
        if (!knownHtlcs.has(sid)) pendingHtlcCreators.add(sid);
      } else if (tx.type === 'ORDER_SELL_I0') {
        const oid = computeSellOrderId(state.chainId, tx.from, tx.nonce);
        if (!knownOrders.has(oid)) pendingOrderCreators.add(oid);
      }
    }
  }
  const isTxReady = (tx) => {
    if (
      (tx.type === 'BUY' || tx.type === 'SELL' || (tx.type === 'TRANSFER' && tx.tokenId !== I0_TOKEN_ID))
      && !knownTokens.has(tx.tokenId)
      && pendingTokenCreators.has(tx.tokenId)
    ) {
      return false;
    }
    if (
      (tx.type === 'HTLC_CLAIM' || tx.type === 'HTLC_REFUND')
      && !knownHtlcs.has(tx.swapId)
      && pendingHtlcCreators.has(tx.swapId)
    ) {
      return false;
    }
    if (
      (tx.type === 'ORDER_CANCEL' || tx.type === 'ORDER_RESERVE' || tx.type === 'ORDER_UNRESERVE' || tx.type === 'ORDER_SPV_CLAIM')
      && !knownOrders.has(tx.orderId)
      && pendingOrderCreators.has(tx.orderId)
    ) {
      return false;
    }
    return true;
  };
  // Deterministic dependency-aware drain (ties broken by sender pubkey, never violating per-sender nonce order):
  //   - Never emit a BUY/SELL/token-TRANSFER before a queued LAUNCH that creates its tokenId,
  //     an HTLC_CLAIM/REFUND before a queued HTLC_LOCK, or ORDER_CANCEL/RESERVE/UNRESERVE/SPV_CLAIM before ORDER_SELL_I0.
  //   - Among ready heads:
  //     phase 0: ORDER_SPV_CLAIM / HTLC_CLAIM (valid settlement claims ALWAYS beat competing cancels/refunds!)
  //     phase 1: ORDER_UNRESERVE (buyer releases hold before seller cancels or new buyers reserve!)
  //     phase 2: TRANSFER / CANCEL / HTLC_REFUND / ORDER_CANCEL
  //     phase 3: LAUNCH
  //     phase 4: BUY / SELL / HTLC_LOCK / ORDER_SELL_I0 / ORDER_RESERVE
  const readyPhase = (type) => {
    if (type === 'ORDER_SPV_CLAIM' || type === 'HTLC_CLAIM') return 0;
    if (type === 'ORDER_UNRESERVE') return 1;
    if (type === 'LAUNCH') return 3;
    if (type === 'BUY' || type === 'SELL' || type === 'HTLC_LOCK' || type === 'ORDER_SELL_I0' || type === 'ORDER_RESERVE') return 4;
    return 2;
  };
  const selected = [];
  while (true) {
    let bestQ = null;
    let bestPhase = 5;
    let fallbackQ = null;
    for (const q of queues) {
      if (q.idx >= q.list.length) continue;
      if (!fallbackQ) fallbackQ = q;
      const head = q.list[q.idx];
      if (!isTxReady(head)) continue;
      const p = readyPhase(head.type);
      if (p < bestPhase) {
        bestPhase = p;
        bestQ = q;
        if (bestPhase === 0) break;
      }
    }
    const chosen = bestQ ?? fallbackQ;
    if (!chosen) break;
    const tx = chosen.list[chosen.idx++];
    selected.push(tx);
    if (tx.type === 'LAUNCH') {
      knownTokens.add(computeTokenId(state.chainId, tx));
    } else if (tx.type === 'HTLC_LOCK') {
      knownHtlcs.add(computeSwapId(state.chainId, tx.from, tx.nonce));
    } else if (tx.type === 'ORDER_SELL_I0') {
      knownOrders.add(computeSellOrderId(state.chainId, tx.from, tx.nonce));
    }
  }
  return selected;
}

export function sellOrderLockUntilBtcHeight(order, params = V1_MAINNET_PARAMS) {
  if (!order || !order.reservedBy || !Number.isInteger(order.reserveExpiryBtcHeight)) return 0;
  return order.reserveExpiryBtcHeight + params.spvConfirmations + params.spvClaimGraceBtcBlocks;
}

export function isSellOrderLockedByReservation(order, curBtcHeight, params = V1_MAINNET_PARAMS) {
  if (!order || !order.reservedBy) return false;
  return curBtcHeight < sellOrderLockUntilBtcHeight(order, params);
}

// Single shared tier policy for SPV reservations (used identically by consensus and UI):
//   - Pre-activation: 0 deposit, spvMaxActiveReservationsPerBuyer (1).
//   - Post-activation: funded buyers (balance >= requiredBondI0) post requiredBondI0 and unlock
//     spvFundedMaxActiveReservationsPerBuyer (5); newcomers (balance < requiredBondI0) stay free at 1.
export function resolveSpvReserveTier(state, buyerPk, orderAmountI0, btcHeight, params = V1_MAINNET_PARAMS) {
  const bondActive = btcHeight >= params.spvReserveBondActivationBtcHeight;
  if (!bondActive) {
    return {
      bondActive: false,
      funded: false,
      requiredBondI0: 0n,
      bondI0: 0n,
      maxActive: params.spvMaxActiveReservationsPerBuyer,
    };
  }
  const requiredBondI0 = computeSpvReserveBondI0(orderAmountI0, params);
  const funded = getBalance(state, buyerPk, I0_TOKEN_ID) >= requiredBondI0;
  return {
    bondActive: true,
    funded,
    requiredBondI0,
    bondI0: funded ? requiredBondI0 : 0n,
    maxActive: funded ? params.spvFundedMaxActiveReservationsPerBuyer : params.spvMaxActiveReservationsPerBuyer,
  };
}

// Execute deterministic state transition for a list of transactions inside a block.
// `skipSigVerify` is strictly internal for pre-verified batches inside previewPending/selectCandidateTxs;
// consensus applyBlock() ALWAYS passes skipSigVerify=false.
function executeBlockTxs(next, miner, txs, btcHeight, params, { skipSigVerify = false, getBlockHash = null } = {}) {
  if (txs.length > params.maxTxsPerBlock) {
    throw new Error(`Block exceeds maxTxsPerBlock (${txs.length} > ${params.maxTxsPerBlock})`);
  }

  const expectedNonce = new Map();
  let zeroFeeCancels = 0;
  let zeroFeeReserves = 0;
  for (const tx of txs) {
    assertCanonicalTxShape(tx);
    assertPubkey(tx.from, 'tx.from');
    if (!Number.isInteger(tx.nonce) || tx.nonce < 1) {
      throw new Error(`Invalid nonce ${tx.nonce}`);
    }
    if (!skipSigVerify && !verifyTxSignature(next.chainId, tx)) {
      throw new Error(`Invalid BIP-340 signature for ${tx.from} nonce ${tx.nonce}`);
    }
    const cur = expectedNonce.has(tx.from)
      ? expectedNonce.get(tx.from)
      : (next.accounts.get(tx.from)?.nonce ?? 0) + 1;
    if (tx.nonce !== cur) {
      throw new Error(`Nonce gap/duplicate for ${tx.from}: got ${tx.nonce}, expected ${cur}`);
    }
    expectedNonce.set(tx.from, cur + 1);
  }

  const maxZeroFeeReserves = params.spvMaxZeroFeeReservesPerBlock;
  const bondActivationH = params.spvReserveBondActivationBtcHeight;
  const bondActive = btcHeight >= bondActivationH;
  const parsedFees = new Array(txs.length);
  for (let i = 0; i < txs.length; i++) {
    const tx = txs[i];
    const fee = parseAmount(tx.fee ?? '0', 'fee', true);
    parsedFees[i] = fee;
    if (tx.type === 'CANCEL' && fee === 0n) {
      if (!next.accounts.has(tx.from)) {
        throw new Error('Zero-fee CANCEL rejected for unfunded/unknown account');
      }
      zeroFeeCancels++;
      if (zeroFeeCancels > params.maxZeroFeeCancelsPerBlock) {
        throw new Error(`Block exceeds maxZeroFeeCancelsPerBlock (${params.maxZeroFeeCancelsPerBlock})`);
      }
    }
    if (tx.type === 'ORDER_UNRESERVE' && fee === 0n) {
      zeroFeeCancels++;
      if (zeroFeeCancels > params.maxZeroFeeCancelsPerBlock) {
        throw new Error(`Block exceeds maxZeroFeeCancelsPerBlock (${params.maxZeroFeeCancelsPerBlock})`);
      }
    }
    if (fee > 0n) {
      subBalance(next, tx.from, I0_TOKEN_ID, fee);
      addBalance(next, miner, I0_TOKEN_ID, fee);
    }
    getOrCreateAccount(next, tx.from).nonce = tx.nonce;
  }

  function settleExpiredOrderBond(order) {
    const bond = order.reserveBondI0 ?? 0n;
    if (bond > 0n) {
      addBalance(next, order.seller, I0_TOKEN_ID, bond);
      order.reserveBondI0 = 0n;
    }
  }

  const confirmedSellOrderIds = new Set(next.sellOrders ? next.sellOrders.keys() : []);
  const batches = new Map();
  function getBatch(tokenId) {
    let b = batches.get(tokenId);
    if (!b) {
      b = { buys: [], sells: [], accruedLpI0: 0n };
      batches.set(tokenId, b);
    }
    return b;
  }

  for (let txIdx = 0; txIdx < txs.length; txIdx++) {
    const tx = txs[txIdx];
    const txFee = parsedFees[txIdx];
    switch (tx.type) {
      case 'CANCEL':
        break;

      case 'TRANSFER': {
        assertPubkey(tx.to, 'tx.to');
        if (!isValidTokenId(tx.tokenId)) {
          throw new Error(`Invalid tokenId ${tx.tokenId}`);
        }
        if (tx.tokenId !== I0_TOKEN_ID && !next.tokens.has(tx.tokenId)) {
          throw new Error(`Unknown tokenId ${tx.tokenId}`);
        }
        const amount = parseAmount(tx.amount, 'amount');
        subBalance(next, tx.from, tx.tokenId, amount);
        addBalance(next, tx.to, tx.tokenId, amount);
        break;
      }

      case 'LAUNCH': {
        const meta = validateLaunchMetadata(
          {
            ticker: tx.ticker,
            name: tx.name,
            artId: tx.artId ?? '',
            desc: tx.desc ?? '',
            web: tx.web ?? '',
            x: tx.x ?? '',
          },
          params,
        );
        const ref = parseReferrerFields(tx, params);
        const lFee = splitLaunchFee(params);
        subBalance(next, tx.from, I0_TOKEN_ID, lFee.totalFee);
        if (lFee.protocolFee > 0n) addBalance(next, lFee.treasuryPubkey, I0_TOKEN_ID, lFee.protocolFee);
        addBalance(next, miner, I0_TOKEN_ID, lFee.minerFee);

        const initialBuy = parseAmount(tx.initialBuy ?? '0', 'initialBuy', true);
        const tokenId = computeTokenId(next.chainId, {
          from: tx.from,
          nonce: tx.nonce,
          ticker: meta.ticker,
          name: meta.name,
          artId: meta.artId,
          ...(meta.desc ? { desc: meta.desc } : {}),
          ...(meta.web ? { web: meta.web } : {}),
          ...(meta.x ? { x: meta.x } : {}),
          initialBuy: initialBuy.toString(),
        });
        if (next.tokens.has(tokenId)) {
          throw new Error(`Duplicate tokenId ${tokenId}`);
        }
        next.tokens.set(tokenId, {
          id: tokenId,
          ticker: meta.ticker,
          name: meta.name,
          artId: meta.artId,
          desc: meta.desc,
          web: meta.web,
          x: meta.x,
          creator: tx.from,
          virtualI0: params.virtualI0,
          realI0: 0n,
          realTok: params.initialTokSupply,
        });

        if (initialBuy > 0n) {
          subBalance(next, tx.from, I0_TOKEN_ID, initialBuy);
          const { protocolFee, creatorFee, lpFee, minerFee, referrerFee, netI0: netB, treasuryPubkey } = splitTradeFee(initialBuy, params, ref.refFeeBps);
          if (protocolFee > 0n) addBalance(next, treasuryPubkey, I0_TOKEN_ID, protocolFee);
          if (creatorFee > 0n) addBalance(next, tx.from, I0_TOKEN_ID, creatorFee);
          addBalance(next, miner, I0_TOKEN_ID, minerFee);
          if (referrerFee > 0n) addBalance(next, ref.referrer, I0_TOKEN_ID, referrerFee);
          if (netB <= 0n) throw new Error('initialBuy too small after fee');
          const batch = getBatch(tokenId);
          if (lpFee > 0n) batch.accruedLpI0 += lpFee;
          batch.buys.push({ from: tx.from, grossI0: initialBuy, netB, minTokOut: 0n });
        }
        break;
      }

      case 'HTLC_LOCK': {
        assertPubkey(tx.recipient, 'tx.recipient');
        if (typeof tx.hashlock !== 'string' || !HEX64_RE.test(tx.hashlock)) {
          throw new Error('Invalid HTLC hashlock');
        }
        if (!Number.isInteger(tx.timeoutBtcHeight) || tx.timeoutBtcHeight <= btcHeight) {
          throw new Error('HTLC timeoutBtcHeight must be strictly in the future');
        }
        const amount = parseAmount(tx.amount, 'amount');
        subBalance(next, tx.from, I0_TOKEN_ID, amount);
        const swapId = computeSwapId(next.chainId, tx.from, tx.nonce);
        if (next.htlcs.has(swapId)) throw new Error(`Duplicate swapId ${swapId}`);
        next.htlcs.set(swapId, {
          id: swapId,
          sender: tx.from,
          recipient: tx.recipient,
          amount,
          hashlock: tx.hashlock,
          timeoutBtcHeight: tx.timeoutBtcHeight,
        });
        break;
      }

      case 'HTLC_CLAIM': {
        const htlc = next.htlcs.get(tx.swapId);
        if (!htlc) throw new Error(`Unknown or closed HTLC ${tx.swapId}`);
        if (tx.from !== htlc.recipient) throw new Error('Only HTLC recipient may claim');
        if (btcHeight >= htlc.timeoutBtcHeight) throw new Error('HTLC has timed out');
        if (typeof tx.preimage !== 'string' || !HEX64_RE.test(tx.preimage)) {
          throw new Error('HTLC preimage must be 32 lowercase hex bytes');
        }
        const digest = sha256Hex(hexToBytes(tx.preimage));
        if (digest !== htlc.hashlock) throw new Error('HTLC preimage hash mismatch');
        next.htlcs.delete(tx.swapId);
        addBalance(next, htlc.recipient, I0_TOKEN_ID, htlc.amount);
        break;
      }

      case 'HTLC_REFUND': {
        const htlc = next.htlcs.get(tx.swapId);
        if (!htlc) throw new Error(`Unknown or closed HTLC ${tx.swapId}`);
        if (tx.from !== htlc.sender) throw new Error('Only HTLC sender may refund');
        if (btcHeight < htlc.timeoutBtcHeight) throw new Error('HTLC timeout not yet reached');
        next.htlcs.delete(tx.swapId);
        addBalance(next, htlc.sender, I0_TOKEN_ID, htlc.amount);
        break;
      }

      case 'ORDER_SELL_I0': {
        const spvNetwork = params.spvNetwork;
        const minSats = params.spvMinSats;
        const maxOpen = params.spvMaxOpenOrdersPerSeller;
        const amountI0 = parseAmount(tx.amountI0, 'amountI0');
        const btcSats = parseAmount(tx.btcSats, 'btcSats');
        if (btcSats < minSats || btcSats > 2_100_000_000_000_000n) {
          throw new Error(`ORDER_SELL_I0 btcSats (${btcSats}) must be between ${minSats} and 21M BTC`);
        }
        if (typeof tx.btcAddress !== 'string' || tx.btcAddress !== tx.btcAddress.toLowerCase()) {
          throw new Error('ORDER_SELL_I0 btcAddress must be a canonical lowercase Bech32/Bech32m address');
        }
        decodeSegwitAddress(tx.btcAddress, spvNetwork);
        let sellerOpen = 0;
        for (const o of next.sellOrders.values()) {
          if (o.seller === tx.from) sellerOpen++;
        }
        if (sellerOpen >= maxOpen) {
          throw new Error(`Seller exceeds max open SPV sell orders (${maxOpen})`);
        }
        const orderId = computeSellOrderId(next.chainId, tx.from, tx.nonce);
        if (next.sellOrders.has(orderId)) throw new Error(`Duplicate sell orderId ${orderId}`);
        subBalance(next, tx.from, I0_TOKEN_ID, amountI0);
        next.sellOrders.set(orderId, {
          id: orderId,
          seller: tx.from,
          amountI0,
          btcSats,
          btcAddress: tx.btcAddress,
          createdBtcHeight: btcHeight,
          reservedBy: null,
          reservationId: null,
          reservedBtcHeight: 0,
          reserveExpiryBtcHeight: 0,
          reserveBondI0: 0n,
        });
        break;
      }

      case 'ORDER_CANCEL': {
        if (typeof tx.orderId !== 'string' || !HEX64_RE.test(tx.orderId)) {
          throw new Error('Invalid ORDER_CANCEL orderId');
        }
        const order = next.sellOrders.get(tx.orderId);
        if (!order) throw new Error(`Unknown or closed sell order ${tx.orderId}`);
        if (tx.from !== order.seller) throw new Error('Only sell order seller may cancel');
        if (isSellOrderLockedByReservation(order, btcHeight, params)) {
          throw new Error(`Sell order ${tx.orderId} is actively reserved until Bitcoin block #${sellOrderLockUntilBtcHeight(order, params)}`);
        }
        settleExpiredOrderBond(order);
        next.sellOrders.delete(tx.orderId);
        addBalance(next, order.seller, I0_TOKEN_ID, order.amountI0);
        break;
      }

      case 'ORDER_UNRESERVE': {
        if (!bondActive) {
          throw new Error(`ORDER_UNRESERVE is not active before Bitcoin block #${bondActivationH}`);
        }
        if (typeof tx.orderId !== 'string' || !HEX64_RE.test(tx.orderId)) {
          throw new Error('Invalid ORDER_UNRESERVE orderId');
        }
        if (typeof tx.reservationId !== 'string' || !HEX32_RE.test(tx.reservationId)) {
          throw new Error('Invalid ORDER_UNRESERVE reservationId');
        }
        const order = next.sellOrders.get(tx.orderId);
        if (!order) throw new Error(`Unknown or closed sell order ${tx.orderId}`);
        if (!order.reservedBy || !order.reservationId) {
          throw new Error(`Sell order ${tx.orderId} is not reserved`);
        }
        if (tx.from !== order.reservedBy) {
          throw new Error('Only the active reservation holder may submit ORDER_UNRESERVE');
        }
        if (tx.reservationId !== order.reservationId) {
          throw new Error(`ORDER_UNRESERVE reservationId mismatch for sell order ${tx.orderId}`);
        }
        if (btcHeight > order.reserveExpiryBtcHeight) {
          throw new Error(`Reservation ${tx.reservationId} payment window has closed at Bitcoin block #${order.reserveExpiryBtcHeight}; ORDER_UNRESERVE is no longer permitted`);
        }
        const bond = order.reserveBondI0 ?? 0n;
        if (bond > 0n) {
          const { sellerI0, buyerRefundI0 } = splitSpvReserveBond(bond, params.spvReserveCancelSellerBps, params);
          if (sellerI0 > 0n) addBalance(next, order.seller, I0_TOKEN_ID, sellerI0);
          if (buyerRefundI0 > 0n) addBalance(next, order.reservedBy, I0_TOKEN_ID, buyerRefundI0);
        }
        order.reservedBy = null;
        order.reservationId = null;
        order.reservedBtcHeight = 0;
        order.reserveExpiryBtcHeight = 0;
        order.reserveBondI0 = 0n;
        break;
      }

      case 'ORDER_RESERVE': {
        if (typeof tx.orderId !== 'string' || !HEX64_RE.test(tx.orderId)) {
          throw new Error('Invalid ORDER_RESERVE orderId');
        }
        const order = next.sellOrders.get(tx.orderId);
        if (!order) throw new Error(`Unknown or closed sell order ${tx.orderId}`);
        const activationH = params.spvTermBoundReserveBtcHeight;
        const termBoundActive = btcHeight >= activationH;
        const hasTermBinding = hasReserveTermBinding(tx);
        const isSameBlockOrder = !confirmedSellOrderIds.has(tx.orderId);
        if (!termBoundActive) {
          if (hasTermBinding) {
            throw new Error(`Term-bound ORDER_RESERVE is not active before Bitcoin block #${activationH}`);
          }
        } else {
          if (isSameBlockOrder && !hasTermBinding) {
            throw new Error(`Same-block ORDER_RESERVE for ${tx.orderId} requires expectedAmountI0, expectedBtcSats, and expectedBtcAddress`);
          }
          if (hasTermBinding) {
            const expectedAmountI0 = parseAmount(tx.expectedAmountI0, 'expectedAmountI0');
            const expectedBtcSats = parseAmount(tx.expectedBtcSats, 'expectedBtcSats');
            if (typeof tx.expectedBtcAddress !== 'string' || tx.expectedBtcAddress !== tx.expectedBtcAddress.toLowerCase()) {
              throw new Error('ORDER_RESERVE expectedBtcAddress must be a canonical lowercase Bech32/Bech32m address');
            }
            if (
              order.amountI0 !== expectedAmountI0
              || order.btcSats !== expectedBtcSats
              || order.btcAddress !== tx.expectedBtcAddress
            ) {
              throw new Error(`ORDER_RESERVE terms mismatch for sell order ${tx.orderId}`);
            }
          }
        }
        if (tx.from === order.seller) throw new Error('Seller cannot reserve their own sell order');
        if (isSellOrderLockedByReservation(order, btcHeight, params)) {
          throw new Error(`Sell order ${tx.orderId} is already reserved`);
        }
        if (!Number.isSafeInteger(tx.powNonce) || tx.powNonce < 0) {
          throw new Error('ORDER_RESERVE powNonce must be a non-negative safe integer');
        }
        const powBits = params.spvReservePowBits;
        const powHash = computeReservePowHash(next.chainId, tx.from, tx.nonce, order.id, tx.powNonce);
        if (!meetsLeadingZeroBits(powHash, powBits)) {
          throw new Error(`ORDER_RESERVE PoW failed (${powBits} leading zero bits required)`);
        }
        let buyerActive = 0;
        for (const o of next.sellOrders.values()) {
          if (o.reservedBy === tx.from && isSellOrderLockedByReservation(o, btcHeight, params)) buyerActive++;
        }
        const tier = resolveSpvReserveTier(next, tx.from, order.amountI0, btcHeight, params);
        const exemptFromZeroFeeCap = tier.bondActive && tier.funded;
        if (txFee === 0n && !exemptFromZeroFeeCap) {
          zeroFeeReserves++;
          if (zeroFeeReserves > maxZeroFeeReserves) {
            throw new Error(`Block exceeds spvMaxZeroFeeReservesPerBlock (${maxZeroFeeReserves})`);
          }
        }
        if (buyerActive >= tier.maxActive) {
          throw new Error(
            tier.bondActive && !tier.funded
              ? `Buyer already holds max active SPV reservations (${tier.maxActive}); fund at least ${tier.requiredBondI0} base units I0 deposit to hold up to ${params.spvFundedMaxActiveReservationsPerBuyer}`
              : `Buyer already holds max active SPV reservations (${tier.maxActive})`,
          );
        }
        if (tier.bondI0 > 0n) {
          subBalance(next, tx.from, I0_TOKEN_ID, tier.bondI0);
        }
        settleExpiredOrderBond(order);
        order.reservedBy = tx.from;
        order.reservationId = computeReservationId(next.chainId, order.id, tx.from, tx.nonce);
        order.reservedBtcHeight = btcHeight;
        order.reserveExpiryBtcHeight = btcHeight + params.spvReserveBtcBlocks;
        order.reserveBondI0 = tier.bondI0;
        break;
      }

      case 'ORDER_SPV_CLAIM': {
        if (typeof tx.orderId !== 'string' || !HEX64_RE.test(tx.orderId)) {
          throw new Error('Invalid ORDER_SPV_CLAIM orderId');
        }
        const order = next.sellOrders.get(tx.orderId);
        if (!order) throw new Error(`Unknown or closed sell order ${tx.orderId}`);
        if (!order.reservedBy || !order.reservationId) {
          throw new Error(`Sell order ${tx.orderId} is not reserved`);
        }
        if (tx.from !== order.reservedBy) {
          throw new Error('Only the active reservation holder may submit ORDER_SPV_CLAIM');
        }
        if (!Number.isInteger(tx.btcBlockHeight) || tx.btcBlockHeight < 1) {
          throw new Error(`Invalid ORDER_SPV_CLAIM btcBlockHeight: ${tx.btcBlockHeight}`);
        }
        if (tx.btcBlockHeight <= order.reservedBtcHeight) {
          throw new Error(`BTC payment block #${tx.btcBlockHeight} must be strictly after reservation block #${order.reservedBtcHeight}`);
        }
        if (tx.btcBlockHeight > order.reserveExpiryBtcHeight) {
          throw new Error(`BTC payment block #${tx.btcBlockHeight} is after reservation deadline #${order.reserveExpiryBtcHeight}`);
        }
        const requiredConfs = params.spvConfirmations;
        if (tx.btcBlockHeight > btcHeight || (btcHeight - tx.btcBlockHeight + 1) < requiredConfs) {
          throw new Error(`BTC payment at #${tx.btcBlockHeight} needs ${requiredConfs} confirmation(s) at btcRef #${btcHeight}`);
        }
        if (typeof getBlockHash !== 'function') {
          throw new Error('btcContext.getBlockHash is required to verify ORDER_SPV_CLAIM');
        }
        const expectedBlockHash = getBlockHash(tx.btcBlockHeight);
        if (typeof expectedBlockHash !== 'string' || !HEX64_RE.test(expectedBlockHash.toLowerCase())) {
          throw new Error(`Missing verified Bitcoin block hash at height ${tx.btcBlockHeight} for ORDER_SPV_CLAIM`);
        }
        verifyBitcoinSpvPayment({
          rawHeaderHex: tx.rawHeaderHex,
          rawTxHex: tx.rawTxHex,
          txIndex: tx.txIndex,
          siblings: tx.siblings,
          coinbaseRawTxHex: tx.coinbaseRawTxHex,
          coinbaseSiblings: tx.coinbaseSiblings,
          payVout: tx.payVout,
          expectedBlockHash,
          expectedBtcAddress: order.btcAddress,
          expectedNetwork: params.spvNetwork,
          minSats: order.btcSats,
          expectedReservationId: order.reservationId,
          maxTxBytes: params.spvMaxClaimTxBytes,
          maxProofBranches: params.spvMaxProofBranches,
        });
        const bond = order.reserveBondI0 ?? 0n;
        if (bond > 0n) {
          const { sellerI0, buyerRefundI0 } = splitSpvReserveBond(bond, params.spvReserveCompleteSellerBps, params);
          if (sellerI0 > 0n) addBalance(next, order.seller, I0_TOKEN_ID, sellerI0);
          if (buyerRefundI0 > 0n) addBalance(next, order.reservedBy, I0_TOKEN_ID, buyerRefundI0);
        }
        next.sellOrders.delete(tx.orderId);
        addBalance(next, order.reservedBy, I0_TOKEN_ID, order.amountI0);
        break;
      }

      case 'BUY': {
        if (typeof tx.tokenId !== 'string' || !next.tokens.has(tx.tokenId)) {
          throw new Error(`Unknown tokenId ${tx.tokenId} in BUY`);
        }
        const i0In = parseAmount(tx.i0In, 'i0In');
        const minTokOut = parseAmount(tx.minTokOut ?? '0', 'minTokOut', true);
        const ref = parseReferrerFields(tx, params);
        const tok = next.tokens.get(tx.tokenId);
        subBalance(next, tx.from, I0_TOKEN_ID, i0In);
        const { protocolFee, creatorFee, lpFee, minerFee, referrerFee, netI0: netB, treasuryPubkey } = splitTradeFee(
          i0In,
          params,
          ref.refFeeBps,
          { creatorIsNull: tok.creator === null },
        );
        if (protocolFee > 0n) addBalance(next, treasuryPubkey, I0_TOKEN_ID, protocolFee);
        if (creatorFee > 0n) addBalance(next, tok.creator, I0_TOKEN_ID, creatorFee);
        addBalance(next, miner, I0_TOKEN_ID, minerFee);
        if (referrerFee > 0n) addBalance(next, ref.referrer, I0_TOKEN_ID, referrerFee);
        if (netB <= 0n) throw new Error('BUY amount too small after fee');
        const batch = getBatch(tx.tokenId);
        if (lpFee > 0n) batch.accruedLpI0 += lpFee;
        batch.buys.push({ from: tx.from, grossI0: i0In, netB, minTokOut });
        break;
      }

      case 'SELL': {
        if (typeof tx.tokenId !== 'string' || !next.tokens.has(tx.tokenId)) {
          throw new Error(`Unknown tokenId ${tx.tokenId} in SELL`);
        }
        const tokIn = parseAmount(tx.tokIn, 'tokIn');
        const minI0Out = parseAmount(tx.minI0Out ?? '0', 'minI0Out', true);
        const ref = parseReferrerFields(tx, params);
        subBalance(next, tx.from, tx.tokenId, tokIn);
        getBatch(tx.tokenId).sells.push({ from: tx.from, tokIn, minI0Out, referrer: ref.referrer, refFeeBps: ref.refFeeBps });
        break;
      }

      default:
        throw new Error(`Unsupported tx type: ${tx.type}`);
    }
  }

  const tokenIds = [...batches.keys()].sort(compareTokenIds);
  for (const tokenId of tokenIds) {
    const tok = next.tokens.get(tokenId);
    const batch = batches.get(tokenId);
    const { buys, sells } = batch;

    let B = 0n;
    for (const o of buys) B += o.netB;
    const X = tok.virtualI0 + tok.realI0;
    const Y = tok.realTok;
    const kBefore = X * Y;
    const clear = computeUniformBatchClear(X, Y, B, sells.map((o) => o.tokIn));
    if (B === 0n && clear.S === 0n) continue;

    let actualPaidTok = 0n;
    for (const o of buys) {
      const tokOut = (o.netB * clear.outTokTotal) / B;
      if (tokOut < o.minTokOut) {
        throw new Error(`BUY slippage exceeded on token ${tokenId}: got ${tokOut} < min ${o.minTokOut}`);
      }
      addBalance(next, o.from, tokenId, tokOut);
      actualPaidTok += tokOut;
    }

    let sellLpI0 = 0n;
    for (let i = 0; i < sells.length; i++) {
      const o = sells[i];
      const grossI0 = clear.sellGrossI0s[i];
      const { protocolFee, creatorFee, lpFee, minerFee, referrerFee, netI0, treasuryPubkey } = splitTradeFee(
        grossI0,
        params,
        o.refFeeBps ?? 0n,
        { creatorIsNull: tok.creator === null },
      );
      if (netI0 < o.minI0Out) {
        throw new Error(`SELL slippage exceeded on token ${tokenId}: got ${netI0} < min ${o.minI0Out}`);
      }
      addBalance(next, o.from, I0_TOKEN_ID, netI0);
      if (protocolFee > 0n) addBalance(next, treasuryPubkey, I0_TOKEN_ID, protocolFee);
      if (creatorFee > 0n) addBalance(next, tok.creator, I0_TOKEN_ID, creatorFee);
      if (lpFee > 0n) sellLpI0 += lpFee;
      addBalance(next, miner, I0_TOKEN_ID, minerFee);
      if (referrerFee > 0n) addBalance(next, o.referrer, I0_TOKEN_ID, referrerFee);
    }

    const baseRealI0 = tok.realI0 + B - clear.actualPaidI0;
    const newRealI0 = baseRealI0 + batch.accruedLpI0 + sellLpI0;
    const newRealTok = tok.realTok + clear.S - actualPaidTok;
    if (baseRealI0 < 0n || newRealI0 < 0n || newRealTok < 0n) {
      throw new Error(`Solvency violation on token ${tokenId}: realI0=${newRealI0}, realTok=${newRealTok}`);
    }
    const kAfter = (tok.virtualI0 + newRealI0) * newRealTok;
    if (kAfter < kBefore) {
      throw new Error(`Invariant violation on token ${tokenId}: kAfter (${kAfter}) < kBefore (${kBefore})`);
    }
    tok.realI0 = newRealI0;
    tok.realTok = newRealTok;
  }
}

export function parseReferrerFields(tx, params = V1_MAINNET_PARAMS) {
  const hasRef = Object.prototype.hasOwnProperty.call(tx, 'referrer') && tx.referrer !== undefined;
  const hasBps = Object.prototype.hasOwnProperty.call(tx, 'refFeeBps') && tx.refFeeBps !== undefined;
  if (!hasRef && !hasBps) return { referrer: null, refFeeBps: 0n };
  if (!hasRef || !hasBps || tx.referrer === null || tx.refFeeBps === null) {
    throw new Error('tx.referrer and tx.refFeeBps must both be non-null valid values when present');
  }
  assertPubkey(tx.referrer, 'tx.referrer');
  const maxRef = Number(getBaseFeeSchedule(params).maxReferrerFeeBps);
  if (!Number.isInteger(tx.refFeeBps) || tx.refFeeBps < 1 || tx.refFeeBps > maxRef) {
    throw new Error(`Invalid tx.refFeeBps: ${tx.refFeeBps} (must be integer 1..${maxRef})`);
  }
  return { referrer: tx.referrer, refFeeBps: BigInt(tx.refFeeBps) };
}

const baseFeeScheduleCache = new WeakMap();
const FEE_SCHEDULE_KEYS = Object.freeze([
  'protocolTreasuryPubkey',
  'lpFeeBps',
  'protocolFeeBps',
  'creatorFeeBps',
  'tradeFeeBps',
  'launchProtocolFeeBps',
  'bpsDenom',
  'maxReferrerFeeBps',
  'launchFee',
]);

function isImmutableDataParams(params) {
  if (!params || typeof params !== 'object' || !Object.isFrozen(params)) return false;
  for (const key of FEE_SCHEDULE_KEYS) {
    const desc = Object.getOwnPropertyDescriptor(params, key);
    if (!desc || !Object.prototype.hasOwnProperty.call(desc, 'value')) return false;
  }
  return true;
}

function getBaseFeeSchedule(params = V1_MAINNET_PARAMS) {
  const isImmutable = isImmutableDataParams(params);
  if (isImmutable) {
    const cached = baseFeeScheduleCache.get(params);
    if (cached) return cached;
  }
  const treasuryPubkey = resolveCanonicalTreasuryPubkey(params.protocolTreasuryPubkey, 'protocolTreasuryPubkey');
  const hasTreasury = treasuryPubkey !== null;
  const lpBps = params.lpFeeBps ?? 0n;
  const protocolBps = hasTreasury ? (params.protocolFeeBps ?? 0n) : 0n;
  const creatorBps = params.creatorFeeBps ?? V1_MAINNET_PARAMS.creatorFeeBps;
  const minerBps = params.tradeFeeBps - lpBps - protocolBps - creatorBps;
  if (lpBps < 0n || protocolBps < 0n || creatorBps < 0n || minerBps < 0n) {
    throw new Error('Fee split exceeds tradeFeeBps');
  }
  const launchProtocolBps = hasTreasury ? (params.launchProtocolFeeBps ?? 5_000n) : 0n;
  const launchMinerBps = params.bpsDenom - launchProtocolBps;
  if (launchMinerBps < 0n) {
    throw new Error('Launch fee split exceeds bpsDenom');
  }
  const base = Object.freeze({
    hasTreasury,
    treasuryPubkey,
    bpsDenom: params.bpsDenom,
    baseTradeBps: params.tradeFeeBps,
    lpBps,
    protocolBps,
    creatorBps,
    minerBps,
    maxReferrerFeeBps: params.maxReferrerFeeBps ?? 50n,
    launchFee: params.launchFee,
    launchProtocolBps,
    launchMinerBps,
  });
  if (isImmutable) baseFeeScheduleCache.set(params, base);
  return base;
}

// Single validated source of truth for the Hybrid fee schedule (shared by settlement, quotes, and UI display).
export function getFeeSchedule(params = V1_MAINNET_PARAMS, refFeeBps = 0n) {
  const base = getBaseFeeSchedule(params);
  const refBps = BigInt(refFeeBps ?? 0n);
  if (refBps < 0n || refBps > base.maxReferrerFeeBps) {
    throw new Error(`Invalid refFeeBps ${refBps} (must be 0..${base.maxReferrerFeeBps})`);
  }
  return {
    ...base,
    referrerBps: refBps,
    totalTradeBps: base.baseTradeBps + refBps,
  };
}

// Hybrid launch fee split: 50% protocol treasury / 50% block miner (100% miner if protocolTreasuryPubkey is unset).
export function splitLaunchFee(params = V1_MAINNET_PARAMS) {
  const base = getBaseFeeSchedule(params);
  const protocolFee = base.launchProtocolBps > 0n
    ? (base.launchFee * base.launchProtocolBps) / base.bpsDenom
    : 0n;
  const minerFee = base.launchFee - protocolFee;
  return { totalFee: base.launchFee, protocolFee, minerFee, treasuryPubkey: base.treasuryPubkey };
}

// Shared hybrid fee split & uniform batch clearing arithmetic (single source of truth for settlement, UI quotes, and OHLC stats).
export function splitTradeFee(grossI0, params = V1_MAINNET_PARAMS, refFeeBps = 0n, { creatorIsNull = false } = {}) {
  const base = getBaseFeeSchedule(params);
  const refBps = BigInt(refFeeBps ?? 0n);
  if (refBps < 0n || refBps > base.maxReferrerFeeBps) {
    throw new Error(`Invalid refFeeBps ${refBps} (must be 0..${base.maxReferrerFeeBps})`);
  }
  const totalBaseFee = (grossI0 * base.baseTradeBps) / base.bpsDenom;
  const baseLpFee = base.lpBps > 0n ? (grossI0 * base.lpBps) / base.bpsDenom : 0n;
  const protocolFee = base.protocolBps > 0n ? (grossI0 * base.protocolBps) / base.bpsDenom : 0n;
  const rawCreatorFee = base.creatorBps > 0n ? (grossI0 * base.creatorBps) / base.bpsDenom : 0n;
  const minerFee = totalBaseFee - baseLpFee - protocolFee - rawCreatorFee;
  const creatorFee = creatorIsNull ? 0n : rawCreatorFee;
  const lpFee = creatorIsNull ? baseLpFee + rawCreatorFee : baseLpFee;
  const referrerFee = refBps > 0n ? (grossI0 * refBps) / base.bpsDenom : 0n;
  const totalFee = totalBaseFee + referrerFee;
  return { totalFee, totalBaseFee, lpFee, protocolFee, creatorFee, minerFee, referrerFee, netI0: grossI0 - totalFee, treasuryPubkey: base.treasuryPubkey };
}

function computeUniformBatchClear(X, Y, B, sellTokAmounts) {
  let S = 0n;
  for (const tokIn of sellTokAmounts) S += tokIn;
  const outTokTotal = B > 0n ? (B * (Y + S)) / (X + B) : 0n;
  const outI0Total = S > 0n ? (S * (X + B)) / (Y + S) : 0n;
  const sellGrossI0s = [];
  let actualPaidI0 = 0n;
  for (const tokIn of sellTokAmounts) {
    const grossI0 = (tokIn * outI0Total) / S;
    sellGrossI0s.push(grossI0);
    actualPaidI0 += grossI0;
  }
  return { S, outTokTotal, outI0Total, sellGrossI0s, actualPaidI0, clearPrice: Number(X + B) / Number(Y + S) };
}

// Compute exact settled gross turnover and uniform clearing price using the exact same shared
// splitTradeFee() and computeUniformBatchClear() helpers as executeBlockTxs().
export function computeBlockTradeStats(prevState, txs, params = V1_MAINNET_PARAMS) {
  const preTokens = new Map();
  for (const [tid, tok] of prevState.tokens.entries()) {
    preTokens.set(tid, { virtualI0: tok.virtualI0, realI0: tok.realI0, realTok: tok.realTok, creator: tok.creator ?? null });
  }
  const batches = new Map();
  const getBatch = (tid) => {
    let b = batches.get(tid);
    if (!b) {
      b = { grossBuyI0: 0n, netBuyI0: 0n, buyLpFeeI0: 0n, sells: [] };
      batches.set(tid, b);
    }
    return b;
  };
  for (const tx of txs || []) {
    if (tx.type === 'LAUNCH') {
      const ref = parseReferrerFields(tx, params);
      const tid = computeTokenId(prevState.chainId, tx);
      if (!preTokens.has(tid)) {
        preTokens.set(tid, { virtualI0: params.virtualI0, realI0: 0n, realTok: params.initialTokSupply, creator: tx.from });
      }
      const initialBuy = BigInt(tx.initialBuy || '0');
      if (initialBuy > 0n) {
        const { netI0: netB, lpFee } = splitTradeFee(initialBuy, params, ref.refFeeBps);
        const b = getBatch(tid);
        b.grossBuyI0 += initialBuy;
        b.netBuyI0 += netB;
        b.buyLpFeeI0 += lpFee;
      }
    } else if (tx.type === 'BUY' && preTokens.has(tx.tokenId)) {
      const ref = parseReferrerFields(tx, params);
      const i0In = BigInt(tx.i0In || '0');
      if (i0In > 0n) {
        const tok = preTokens.get(tx.tokenId);
        const { netI0: netB, lpFee } = splitTradeFee(i0In, params, ref.refFeeBps, { creatorIsNull: tok.creator === null });
        const b = getBatch(tx.tokenId);
        b.grossBuyI0 += i0In;
        b.netBuyI0 += netB;
        b.buyLpFeeI0 += lpFee;
      }
    } else if (tx.type === 'SELL' && preTokens.has(tx.tokenId)) {
      const ref = parseReferrerFields(tx, params);
      const tokIn = BigInt(tx.tokIn || '0');
      if (tokIn > 0n) getBatch(tx.tokenId).sells.push({ tokIn, refFeeBps: ref.refFeeBps });
    }
  }
  const stats = new Map();
  for (const [tid, b] of batches.entries()) {
    const tok = preTokens.get(tid);
    if (!tok) continue;
    const X = tok.virtualI0 + tok.realI0;
    const Y = tok.realTok;
    const clear = computeUniformBatchClear(X, Y, b.netBuyI0, b.sells.map((s) => s.tokIn));
    if (b.netBuyI0 === 0n && clear.S === 0n) continue;
    let sellLpFeeI0 = 0n;
    for (let i = 0; i < b.sells.length; i++) {
      const { lpFee } = splitTradeFee(clear.sellGrossI0s[i], params, b.sells[i].refFeeBps, { creatorIsNull: tok.creator === null });
      sellLpFeeI0 += lpFee;
    }
    stats.set(tid, {
      grossBuyI0: b.grossBuyI0,
      netBuyI0: b.netBuyI0,
      sellTok: clear.S,
      settledSellGrossI0: clear.actualPaidI0,
      lpFeeI0: b.buyLpFeeI0 + sellLpFeeI0,
      grossVolI0: b.grossBuyI0 + clear.actualPaidI0,
      openPrice: Number(X) / Number(Y),
      clearPrice: clear.clearPrice,
    });
  }
  return stats;
}

// Helper for miners / tests: construct a complete candidate block payload with exact stateRoot,
// diff, bounded checkpoint, exact accepted-representation size check (BEFORE grinding), and payload-bound PoW.
export function buildCandidateBlock(
  state,
  { id = null, miner, btcRef, txs = [], nonce = 0, grindWork = true, getBlockHash = null },
  btcContext = null,
  params = V1_MAINNET_PARAMS,
) {
  assertPubkey(miner, 'miner');
  const canonicalTxs = txs.map(canonicalizeTx);
  const next = cloneState(state);
  const target = nextTarget(state, params);
  const h = state.height + 1;

  next.height = h;
  if (id) next.tipId = id;
  // epochStartBtcHeight depends only on the already-confirmed parent state.tipBtcHeight,
  // so set it unconditionally (even when btcContext is null before Bitcoin confirmation!).
  if (h > 1 && (h - 1) % params.retargetInterval === 0) {
    next.epochStartBtcHeight = state.tipBtcHeight;
  }
  if (btcContext) {
    next.tipBtcHeight = btcContext.btcHeight;
    next.tipInscriptionNumber = btcContext.inscriptionNumber;
  }
  next.target = target;
  next.cumulativeWork = state.cumulativeWork + targetToWork(target);

  const reward = blockRewardForHeight(h, params);
  next.totalI0Minted += reward;
  addBalance(next, miner, I0_TOKEN_ID, reward);

  executeBlockTxs(next, miner, canonicalTxs, btcRef.h, params, { getBlockHash: getBlockHash ?? btcContext?.getBlockHash ?? null });

  const { stateRoot, checkpoint: encodedCp } = encodeStateCommitment(next, params);
  const diff = computeStateDiff(state, next);
  const checkpoint = h % params.checkpointInterval === 0 ? encodedCp : null;

  let block = {
    v: params.version,
    ...(id ? { id } : {}),
    h,
    prev: state.tipId,
    btcRef,
    miner,
    nonce,
    stateRoot,
    diff,
    checkpoint,
    txs: canonicalTxs,
  };

  // Budget the EXACT accepted representation (including placeholder id + diff + checkpoint + txs + max nonce digits)
  // BEFORE spending CPU grinding payload workHash or reveal_txid!
  const acceptedBytes = measureAcceptedBlockBytes({ ...block, nonce: 9_999_999_999 });
  if (acceptedBytes > params.maxBlockBytes) {
    throw new Error(`Candidate block exceeds maxBlockBytes (${acceptedBytes} > ${params.maxBlockBytes})`);
  }

  if (grindWork) {
    block = grindBlockWorkNonce(block, target);
  }

  return {
    block,
    nextState: next,
  };
}

// Canonical consensus verification & state transition: returns new immutable state or throws.
export function applyBlock(state, block, btcContext, params = V1_MAINNET_PARAMS) {
  if (!block || block.v !== params.version) {
    throw new Error(`Unsupported block version: ${block?.v}`);
  }
  const serializedLen = measureAcceptedBlockBytes(block);
  if (serializedLen > params.maxBlockBytes) {
    throw new Error(`Block exceeds maxBlockBytes (${serializedLen} > ${params.maxBlockBytes})`);
  }
  const expectedHeight = state.height + 1;
  if (block.h !== expectedHeight) {
    throw new Error(`Invalid block height: got ${block.h}, expected ${expectedHeight}`);
  }
  if (block.prev !== state.tipId) {
    throw new Error(`Parent mismatch: got ${block.prev}, expected ${state.tipId}`);
  }
  assertPubkey(block.miner, 'block.miner');
  if (!Array.isArray(block.txs)) {
    throw new Error('block.txs must be an array');
  }
  if (!Number.isInteger(block.nonce) || block.nonce < 0) {
    throw new Error('block.nonce must be a non-negative integer');
  }

  validateBtcAnchor(state, block, btcContext, params);

  const target = nextTarget(state, params);
  if (!meetsWorkTarget(block, target)) {
    throw new Error(`Block payload workHash fails PoW target ${target.toString(16)}`);
  }
  if (!meetsTarget(block.id, target)) {
    throw new Error(`Block ID ${block.id} fails PoW target ${target.toString(16)}`);
  }

  const next = cloneState(state);
  next.height = expectedHeight;
  next.tipId = block.id;
  next.tipBtcHeight = btcContext.btcHeight;
  next.tipInscriptionNumber = btcContext.inscriptionNumber;
  if (expectedHeight > 1 && (expectedHeight - 1) % params.retargetInterval === 0) {
    next.epochStartBtcHeight = state.tipBtcHeight;
  }
  next.target = target;
  next.cumulativeWork = state.cumulativeWork + targetToWork(target);

  const reward = blockRewardForHeight(expectedHeight, params);
  next.totalI0Minted += reward;
  addBalance(next, block.miner, I0_TOKEN_ID, reward);

  // Consensus path ALWAYS verifies every BIP-340 signature (skipSigVerify=false).
  executeBlockTxs(next, block.miner, block.txs, block.btcRef.h, params, {
    skipSigVerify: false,
    getBlockHash: btcContext.getBlockHash,
  });

  assertStateConservation(next, params);

  const { stateRoot: expectedRoot, checkpoint: expectedCp } = encodeStateCommitment(next, params);
  if (block.stateRoot !== expectedRoot) {
    throw new Error(`stateRoot mismatch: got ${block.stateRoot}, expected ${expectedRoot}`);
  }

  const expectedDiff = computeStateDiff(state, next);
  if (JSON.stringify(block.diff) !== JSON.stringify(expectedDiff)) {
    throw new Error('stateDiff mismatch');
  }

  const isCheckpointHeight = expectedHeight % params.checkpointInterval === 0;
  if (isCheckpointHeight) {
    if (!block.checkpoint) {
      throw new Error(`Mandatory checkpoint missing at height ${expectedHeight}`);
    }
    if (JSON.stringify(block.checkpoint) !== JSON.stringify(expectedCp)) {
      throw new Error(`Checkpoint content does not match canonical checkpoint at height ${expectedHeight}`);
    }
  } else if (block.checkpoint !== null && block.checkpoint !== undefined) {
    throw new Error(`Unexpected checkpoint at non-checkpoint height ${expectedHeight}`);
  }

  return next;
}

// Joint-validated candidate selection & UI projection with O(n) signature verification
// (verifies each signature ONCE in resolvePendingMempool, then reuses verification for prefix trials).
// When `minerPubkey` and `btcRef` are supplied (e.g. by the miner CLI), executes under the EXACT
// candidate block context (real miner + block reward + full accepted block byte budget including diff & checkpoint!).
export function previewPending(
  state,
  pendingTxs,
  previewBtcHeight,
  params = V1_MAINNET_PARAMS,
  { minerPubkey = null, btcRef = null, verifiedSigs = null, getBlockHash = null } = {},
) {
  const sigCache = verifiedSigs ?? new Set();
  const selected = resolvePendingMempool(state, pendingTxs, { verifiedSigs: sigCache, params });
  const miner = minerPubkey ?? '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
  const nextHeight = state.height + 1;
  const includeBlockReward = Boolean(minerPubkey);

  const baseTrialState = () => {
    const t = cloneState(state);
    if (includeBlockReward) {
      const reward = blockRewardForHeight(nextHeight, params);
      t.totalI0Minted += reward;
      addBalance(t, miner, I0_TOKEN_ID, reward);
    }
    return t;
  };

  let committedState = baseTrialState();
  const accepted = [];
  const dropped = [];
  const brokenSenders = new Set();

  for (const tx of selected) {
    if (brokenSenders.has(tx.from)) {
      dropped.push({ tx, reason: 'Prior nonce from sender was dropped' });
      continue;
    }
    if (accepted.length >= params.maxTxsPerBlock) {
      brokenSenders.add(tx.from);
      dropped.push({ tx, reason: 'maxTxsPerBlock reached' });
      continue;
    }
    try {
      const candidateList = [...accepted, tx];
      const trial = baseTrialState();
      executeBlockTxs(trial, miner, candidateList, previewBtcHeight, params, { skipSigVerify: true, getBlockHash });

      // When building a real miner candidate, enforce the EXACT full accepted block byte budget
      // (including id placeholder, diff, checkpoint, and txs) BEFORE admitting the tx!
      if (btcRef) {
        trial.height = nextHeight;
        const { stateRoot, checkpoint: encodedCp } = encodeStateCommitment(trial, params);
        const diff = computeStateDiff(state, trial);
        const checkpoint = nextHeight % params.checkpointInterval === 0 ? encodedCp : null;
        const estBytes = measureAcceptedBlockBytes({
          v: params.version,
          id: PLACEHOLDER_BLOCK_ID,
          h: nextHeight,
          prev: state.tipId,
          btcRef,
          miner,
          nonce: 9_999_999_999,
          stateRoot,
          diff,
          checkpoint,
          txs: candidateList,
        });
        if (estBytes > params.maxBlockBytes) {
          throw new Error(`Candidate block byte budget exceeded (${estBytes} > ${params.maxBlockBytes})`);
        }
      }

      committedState = trial;
      accepted.push(tx);
    } catch (err) {
      brokenSenders.add(tx.from);
      dropped.push({ tx, reason: err.message });
    }
  }

  return { projectedState: committedState, accepted, dropped };
}
