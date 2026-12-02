// Zero-dependency pure-JS Bitcoin SPV transaction parser, Merkle inclusion verifier,
// OP_RETURN reservation commitment validator, and anti-spam PoW helpers for eyezero (i0).
// Runs identically inside ord's iframe sandbox (G_rules) and Node.js.

import { addressToScriptPubKey } from './btc-htlc.js';
import { bytesToHex, concatBytes, hexToBytes, sha256, sha256Hex } from './crypto.js';

const SPV_HEX64_RE = /^[0-9a-f]{64}$/;
const SPV_HEX32_RE = /^[0-9a-f]{32}$/;
const SPV_EVEN_HEX_RE = /^(?:[0-9a-fA-F]{2})+$/;
const SPV_MAX_BTC_SATS = 2_100_000_000_000_000n;

// Canonical EyeZero SPV payment tag: OP_RETURN (0x6a) + PUSH18 (0x12) + "I0" (0x49 0x30) + 16-byte reservationId.
export const SPV_OP_RETURN_PREFIX_HEX = '6a124930';

function spvRev32(bytes) {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = bytes[31 - i];
  return out;
}

function spvSha256d(bytes) {
  return sha256(sha256(bytes));
}

function spvBytesEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export function encodeSpvOpReturnScript(reservationId) {
  if (typeof reservationId !== 'string' || !SPV_HEX32_RE.test(reservationId)) {
    throw new Error('reservationId must be 32 lowercase hex chars (16 bytes)');
  }
  return hexToBytes(`${SPV_OP_RETURN_PREFIX_HEX}${reservationId}`);
}

export function computeSellOrderId(chainId, sellerPubkey, nonce) {
  return sha256Hex(`eyezero:v1:sell-order:${chainId}:${sellerPubkey}:${nonce}`);
}

export function computeReservationId(chainId, orderId, buyerPubkey, nonce) {
  return sha256Hex(`eyezero:v1:spv-reserve:${chainId}:${orderId}:${buyerPubkey}:${nonce}`).slice(0, 32);
}

export function computeReservePowHash(chainId, buyerPubkey, nonce, orderId, powNonce) {
  return sha256Hex(`eyezero:v1:spv-reserve-pow:${chainId}:${buyerPubkey}:${nonce}:${orderId}:${powNonce}`);
}

export function computeSpvReserveBondI0(orderAmountI0, params = null) {
  const amt = typeof orderAmountI0 === 'bigint' ? orderAmountI0 : BigInt(orderAmountI0);
  if (amt <= 0n) return 0n;
  const bondBps = params?.spvReserveBondBps ?? 100n;
  const denom = params?.bpsDenom ?? 10_000n;
  const floor = params?.spvReserveBondMinI0 ?? 10_000_000n;
  const pct = (amt * bondBps) / denom;
  return pct > floor ? pct : floor;
}

export function splitSpvReserveBond(bondI0, sellerShareBps, params = null) {
  const bond = typeof bondI0 === 'bigint' ? bondI0 : BigInt(bondI0 ?? 0n);
  if (bond <= 0n) return { sellerI0: 0n, buyerRefundI0: 0n };
  const denom = params?.bpsDenom ?? 10_000n;
  const clampedBps = sellerShareBps < 0n ? 0n : (sellerShareBps > denom ? denom : sellerShareBps);
  const sellerI0 = (bond * clampedBps) / denom;
  return { sellerI0, buyerRefundI0: bond - sellerI0 };
}

export function meetsLeadingZeroBits(hex64, bits) {
  if (typeof hex64 !== 'string' || !SPV_HEX64_RE.test(hex64)) return false;
  if (!Number.isInteger(bits) || bits < 0 || bits > 256) return false;
  if (bits === 0) return true;
  const fullHexDigits = Math.floor(bits / 4);
  for (let i = 0; i < fullHexDigits; i++) {
    if (hex64[i] !== '0') return false;
  }
  const remBits = bits % 4;
  if (remBits === 0) return true;
  const nibble = parseInt(hex64[fullHexDigits], 16);
  return nibble < (1 << (4 - remBits));
}

export function grindReservePowNonce(chainId, buyerPubkey, nonce, orderId, bits = 12, maxTries = 2_000_000) {
  if (!Number.isInteger(bits) || bits < 0 || bits > 24) {
    throw new Error(`Invalid reserve PoW bits: ${bits}`);
  }
  for (let powNonce = 0; powNonce < maxTries; powNonce++) {
    const h = computeReservePowHash(chainId, buyerPubkey, nonce, orderId, powNonce);
    if (meetsLeadingZeroBits(h, bits)) return powNonce;
  }
  throw new Error(`Exceeded maxTries (${maxTries}) grinding SPV reservation PoW (${bits} bits)`);
}

function readStrictVarInt(bytes, state) {
  if (state.pos >= bytes.length) throw new Error('Unexpected EOF reading Bitcoin varint');
  const first = bytes[state.pos++];
  if (first < 0xfd) return first;
  if (first === 0xfd) {
    if (state.pos + 2 > bytes.length) throw new Error('Unexpected EOF reading uint16 varint');
    const v = bytes[state.pos] | (bytes[state.pos + 1] << 8);
    state.pos += 2;
    if (v < 0xfd) throw new Error('Non-minimal Bitcoin uint16 varint');
    return v;
  }
  if (first === 0xfe) {
    if (state.pos + 4 > bytes.length) throw new Error('Unexpected EOF reading uint32 varint');
    const v = (
      bytes[state.pos] |
      (bytes[state.pos + 1] << 8) |
      (bytes[state.pos + 2] << 16) |
      (bytes[state.pos + 3] << 24)
    ) >>> 0;
    state.pos += 4;
    if (v <= 0xffff) throw new Error('Non-minimal Bitcoin uint32 varint');
    return v;
  }
  if (state.pos + 8 > bytes.length) throw new Error('Unexpected EOF reading uint64 varint');
  let v = 0n;
  for (let i = 0; i < 8; i++) v |= BigInt(bytes[state.pos + i]) << BigInt(8 * i);
  state.pos += 8;
  if (v <= 0xffffffffn) throw new Error('Non-minimal Bitcoin uint64 varint');
  if (v > BigInt(bytes.length - state.pos)) throw new Error('Bitcoin varint exceeds remaining bytes');
  return Number(v);
}

function parseBitcoinTxAt(bytes, st, { collectOutputs = true, maxVinVout = 1000 } = {}) {
  const txStart = st.pos;
  if (st.pos + 4 > bytes.length) throw new Error('Unexpected EOF reading tx version');
  const versionEnd = (st.pos += 4);

  let segwit = false;
  if (st.pos + 2 <= bytes.length && bytes[st.pos] === 0x00) {
    if (bytes[st.pos + 1] !== 0x01) {
      throw new Error(`Invalid BIP-144 SegWit flag byte: 0x${bytes[st.pos + 1].toString(16)}`);
    }
    segwit = true;
    st.pos += 2;
  }

  const bodyStart = st.pos;
  const vinCount = readStrictVarInt(bytes, st);
  if (vinCount < 1 || vinCount > maxVinVout) throw new Error(`Invalid Bitcoin tx vinCount: ${vinCount}`);
  let isCoinbase = vinCount === 1;
  for (let i = 0; i < vinCount; i++) {
    if (st.pos + 36 > bytes.length) throw new Error('Unexpected EOF reading tx input outpoint');
    if (i === 0 && isCoinbase) {
      for (let b = 0; b < 32; b++) {
        if (bytes[st.pos + b] !== 0x00) { isCoinbase = false; break; }
      }
      if (
        isCoinbase && (
          bytes[st.pos + 32] !== 0xff ||
          bytes[st.pos + 33] !== 0xff ||
          bytes[st.pos + 34] !== 0xff ||
          bytes[st.pos + 35] !== 0xff
        )
      ) {
        isCoinbase = false;
      }
    }
    st.pos += 36;
    const scriptLen = readStrictVarInt(bytes, st);
    if (st.pos + scriptLen + 4 > bytes.length) throw new Error('Unexpected EOF reading tx input scriptSig/sequence');
    st.pos += scriptLen + 4;
  }

  const voutCount = readStrictVarInt(bytes, st);
  if (voutCount < 1 || voutCount > maxVinVout) throw new Error(`Invalid Bitcoin tx voutCount: ${voutCount}`);
  const outputs = collectOutputs ? [] : null;
  for (let vout = 0; vout < voutCount; vout++) {
    if (st.pos + 8 > bytes.length) throw new Error('Unexpected EOF reading tx output value');
    let valueSats = 0n;
    if (collectOutputs) {
      for (let b = 0; b < 8; b++) valueSats |= BigInt(bytes[st.pos + b]) << BigInt(8 * b);
      if (valueSats > SPV_MAX_BTC_SATS) throw new Error(`Output[${vout}] value exceeds 21M BTC`);
    }
    st.pos += 8;
    const pkLen = readStrictVarInt(bytes, st);
    if (st.pos + pkLen > bytes.length) throw new Error('Unexpected EOF reading tx output scriptPubKey');
    if (collectOutputs) {
      const scriptPubKey = bytes.slice(st.pos, st.pos + pkLen);
      outputs.push({
        vout,
        valueSats,
        scriptPubKey,
        scriptPubKeyHex: bytesToHex(scriptPubKey),
      });
    }
    st.pos += pkLen;
  }
  const bodyEnd = st.pos;

  if (segwit) {
    let anyNonEmptyWitness = false;
    for (let i = 0; i < vinCount; i++) {
      const itemCount = readStrictVarInt(bytes, st);
      if (itemCount > maxVinVout) throw new Error(`Excessive witness stack items: ${itemCount}`);
      if (itemCount > 0) anyNonEmptyWitness = true;
      for (let k = 0; k < itemCount; k++) {
        const itemLen = readStrictVarInt(bytes, st);
        if (st.pos + itemLen > bytes.length) throw new Error('Unexpected EOF reading witness item');
        st.pos += itemLen;
      }
    }
    if (!anyNonEmptyWitness) {
      throw new Error('BIP-144 SegWit transaction has zero witness items');
    }
  }

  if (st.pos + 4 > bytes.length) throw new Error('Unexpected EOF reading tx locktime');
  const lockStart = st.pos;
  st.pos += 4;
  const txEnd = st.pos;

  const txForId = segwit
    ? concatBytes(
        bytes.subarray(txStart, versionEnd),
        bytes.subarray(bodyStart, bodyEnd),
        bytes.subarray(lockStart, txEnd),
      )
    : bytes.subarray(txStart, txEnd);
  const txHashInternal = spvSha256d(txForId);
  const txid = bytesToHex(spvRev32(txHashInternal));
  return {
    txid,
    txHashInternal,
    outputs,
    isCoinbase,
    start: txStart,
    end: txEnd,
    byteLen: txEnd - txStart,
  };
}

// Strict parser for a single raw Bitcoin transaction (legacy or BIP-144 SegWit/Taproot).
// Computes canonical non-witness txid and extracts all outputs with exact BigInt satoshi values.
export function parseBitcoinTx(rawTxHex, { maxBytes = 4096 } = {}) {
  if (typeof rawTxHex !== 'string' || rawTxHex.length < 120 || rawTxHex.length % 2 !== 0) {
    throw new Error('Malformed raw Bitcoin transaction hex');
  }
  if (rawTxHex.length > maxBytes * 2) {
    throw new Error(`Raw Bitcoin transaction exceeds max size (${rawTxHex.length / 2} > ${maxBytes} B)`);
  }
  if (!SPV_EVEN_HEX_RE.test(rawTxHex)) {
    throw new Error('Raw Bitcoin transaction must be valid hex');
  }
  const bytes = hexToBytes(rawTxHex);
  const st = { pos: 0 };
  const parsed = parseBitcoinTxAt(bytes, st, { collectOutputs: true, maxVinVout: 1000 });
  if (st.pos !== bytes.length) {
    throw new Error(`Bitcoin tx has unexpected trailing bytes (${bytes.length - st.pos} unparsed)`);
  }
  return parsed;
}

// Verify a Bitcoin Merkle inclusion proof from display-order txid up to the 32-byte internal-order header Merkle root.
// Enforces CVE-2012-2459 guard (never allows identical sibling on a right-hand step).
export function verifyBitcoinMerkleProof({
  txid,
  txIndex,
  siblings,
  expectedMerkleRootInternal,
  maxProofBranches = 24,
}) {
  if (typeof txid !== 'string' || !SPV_HEX64_RE.test(txid)) {
    throw new Error('Invalid txid in Merkle proof');
  }
  if (!Number.isInteger(txIndex) || txIndex < 0) {
    throw new Error(`Invalid txIndex in Merkle proof: ${txIndex}`);
  }
  if (!Array.isArray(siblings) || siblings.length > maxProofBranches) {
    throw new Error(`Invalid Merkle proof branch count (max ${maxProofBranches})`);
  }
  if (siblings.length === 0) {
    if (txIndex !== 0) throw new Error('Empty Merkle proof requires txIndex === 0');
  } else if (txIndex >= (1 << siblings.length)) {
    throw new Error(`txIndex (${txIndex}) out of range for ${siblings.length}-level Merkle proof`);
  }
  if (!(expectedMerkleRootInternal instanceof Uint8Array) || expectedMerkleRootInternal.length !== 32) {
    throw new Error('expectedMerkleRootInternal must be 32 bytes');
  }

  let cur = spvRev32(hexToBytes(txid));
  for (let level = 0; level < siblings.length; level++) {
    const sibHex = siblings[level];
    if (typeof sibHex !== 'string' || !SPV_HEX64_RE.test(sibHex)) {
      throw new Error(`Invalid Merkle proof sibling at level ${level}`);
    }
    const sibInternal = spvRev32(hexToBytes(sibHex));
    const isRight = ((txIndex >> level) & 1) === 1;
    if (isRight && spvBytesEqual(cur, sibInternal)) {
      throw new Error(`Merkle proof rejected (duplicate right-hand sibling at level ${level})`);
    }
    cur = isRight
      ? spvSha256d(concatBytes(sibInternal, cur))
      : spvSha256d(concatBytes(cur, sibInternal));
  }

  if (!spvBytesEqual(cur, expectedMerkleRootInternal)) {
    throw new Error('Bitcoin Merkle inclusion proof does not match block header Merkle root');
  }
  return true;
}

// End-to-end cryptographic verification of a Bitcoin SPV direct payment for an EyeZero reserved sell order:
//   1. Verifies 80-byte rawHeaderHex hashes to verified active-chain expectedBlockHash.
//   2. Verifies coinbase tx (txIndex=0, isCoinbase, byteLen!=64) at the exact same Merkle depth to bind tree depth
//      against the 64-byte leaf-as-internal-node SPV weakness.
//   3. Strictly parses rawTxHex (non-coinbase, txIndex>=1, byteLen!=64) and verifies its Merkle proof into the header.
//   4. Verifies outputs[payVout] pays >= minSats to expectedBtcAddress (network-checked).
//   5. Verifies strictly ONE EyeZero OP_RETURN tag output (0-sat, prefix 6a124930) matching expectedReservationId,
//      making multi-order replay impossible without unbounded state.
export function verifyBitcoinSpvPayment({
  rawHeaderHex,
  rawTxHex,
  txIndex,
  siblings,
  coinbaseRawTxHex,
  coinbaseSiblings,
  payVout,
  expectedBlockHash,
  expectedBtcAddress,
  expectedNetwork,
  minSats,
  expectedReservationId,
  maxTxBytes = 4096,
  maxProofBranches = 24,
}) {
  if (typeof rawHeaderHex !== 'string' || rawHeaderHex.length !== 160 || !SPV_EVEN_HEX_RE.test(rawHeaderHex)) {
    throw new Error('rawHeaderHex must be exact 80-byte (160-hex) Bitcoin block header');
  }
  const wantHash = typeof expectedBlockHash === 'string' ? expectedBlockHash.toLowerCase() : '';
  if (!SPV_HEX64_RE.test(wantHash)) {
    throw new Error('Missing or invalid expectedBlockHash for SPV verification');
  }
  const headerBytes = hexToBytes(rawHeaderHex);
  const computedBlockHash = bytesToHex(spvRev32(spvSha256d(headerBytes)));
  if (computedBlockHash !== wantHash) {
    throw new Error(`SPV block header hash (${computedBlockHash}) does not match active Bitcoin block (${wantHash})`);
  }
  const expectedMerkleRootInternal = headerBytes.subarray(36, 68);

  if (!Number.isInteger(txIndex) || txIndex < 1) {
    throw new Error(`SPV payment txIndex must be >= 1 (cannot be coinbase), got ${txIndex}`);
  }
  if (!Array.isArray(siblings) || siblings.length < 1) {
    throw new Error('SPV payment Merkle proof requires depth >= 1');
  }
  if (!Array.isArray(coinbaseSiblings) || coinbaseSiblings.length !== siblings.length) {
    throw new Error('SPV coinbase Merkle proof depth must match payment tx Merkle proof depth');
  }

  const coinbase = parseBitcoinTx(coinbaseRawTxHex, { maxBytes: maxTxBytes });
  if (!coinbase.isCoinbase) {
    throw new Error('SPV coinbaseRawTxHex is not a valid Bitcoin coinbase transaction');
  }
  if (coinbase.byteLen === 64) {
    throw new Error('SPV rejects 64-byte coinbase transactions');
  }
  verifyBitcoinMerkleProof({
    txid: coinbase.txid,
    txIndex: 0,
    siblings: coinbaseSiblings,
    expectedMerkleRootInternal,
    maxProofBranches,
  });

  const parsed = parseBitcoinTx(rawTxHex, { maxBytes: maxTxBytes });
  if (parsed.isCoinbase) {
    throw new Error('SPV payment tx cannot be a coinbase transaction');
  }
  if (parsed.byteLen === 64) {
    throw new Error('SPV rejects 64-byte payment transactions');
  }
  verifyBitcoinMerkleProof({
    txid: parsed.txid,
    txIndex,
    siblings,
    expectedMerkleRootInternal,
    maxProofBranches,
  });

  if (!Number.isInteger(payVout) || payVout < 0 || payVout >= parsed.outputs.length) {
    throw new Error(`Invalid payVout index: ${payVout}`);
  }
  const wantScriptHex = bytesToHex(addressToScriptPubKey(expectedBtcAddress, expectedNetwork));
  const payOut = parsed.outputs[payVout];
  if (payOut.scriptPubKeyHex !== wantScriptHex) {
    throw new Error(`Payment output[${payVout}] scriptPubKey does not match seller BTC address ${expectedBtcAddress}`);
  }
  const requiredSats = BigInt(minSats);
  if (payOut.valueSats < requiredSats) {
    throw new Error(`Payment output[${payVout}] value (${payOut.valueSats} sats) is below required ${requiredSats} sats`);
  }

  const wantOpReturnHex = bytesToHex(encodeSpvOpReturnScript(expectedReservationId));
  const eyeZeroTagOutputs = parsed.outputs.filter((o) => o.scriptPubKeyHex.startsWith(SPV_OP_RETURN_PREFIX_HEX));
  if (
    eyeZeroTagOutputs.length !== 1 ||
    eyeZeroTagOutputs[0].scriptPubKeyHex !== wantOpReturnHex ||
    eyeZeroTagOutputs[0].valueSats !== 0n
  ) {
    throw new Error(`Bitcoin payment tx ${parsed.txid} must contain strictly one 0-sat OP_RETURN commitment for reservation ${expectedReservationId}`);
  }

  return {
    blockHash: computedBlockHash,
    txid: parsed.txid,
    payVout,
    paidSats: payOut.valueSats,
  };
}

function buildMerkleBranch(merkleLeaves, targetIdx) {
  const siblings = [];
  let level = merkleLeaves;
  let idx = targetIdx;
  while (level.length > 1) {
    const sibIdx = idx % 2 === 0 ? Math.min(idx + 1, level.length - 1) : idx - 1;
    siblings.push(bytesToHex(spvRev32(level[sibIdx])));
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : left;
      next.push(spvSha256d(concatBytes(left, right)));
    }
    level = next;
    idx >>= 1;
  }
  return siblings;
}

// Extract a verified SPV proof ({ blockHash, rawHeaderHex, rawTxHex, txIndex, siblings, coinbaseRawTxHex, coinbaseSiblings, txid })
// directly from a raw Bitcoin block hex (as served by /r/block/<hash> on stock ord and signet-gateway).
export function buildBitcoinMerkleProofFromRawBlock(rawBlockHex, targetTxid) {
  if (typeof rawBlockHex !== 'string' || rawBlockHex.length < 162 || rawBlockHex.length % 2 !== 0) {
    throw new Error('Malformed raw Bitcoin block hex');
  }
  const wantTxid = String(targetTxid || '').trim().toLowerCase();
  if (!SPV_HEX64_RE.test(wantTxid)) {
    throw new Error(`Invalid targetTxid: ${targetTxid}`);
  }
  const bytes = hexToBytes(rawBlockHex);
  const headerBytes = bytes.subarray(0, 80);
  const blockHash = bytesToHex(spvRev32(spvSha256d(headerBytes)));
  const rawHeaderHex = bytesToHex(headerBytes);

  const st = { pos: 80 };
  const txCount = readStrictVarInt(bytes, st);
  if (txCount < 1 || txCount > 100_000) throw new Error(`Invalid Bitcoin block txCount: ${txCount}`);

  const merkleLeaves = [];
  let foundIdx = -1;
  let foundRawTxHex = null;
  let coinbaseRawTxHex = null;

  for (let t = 0; t < txCount; t++) {
    const parsed = parseBitcoinTxAt(bytes, st, { collectOutputs: false, maxVinVout: 100_000 });
    merkleLeaves.push(parsed.txHashInternal);
    if (t === 0) {
      coinbaseRawTxHex = bytesToHex(bytes.subarray(parsed.start, parsed.end));
    }
    if (foundIdx < 0 && parsed.txid === wantTxid) {
      foundIdx = t;
      foundRawTxHex = bytesToHex(bytes.subarray(parsed.start, parsed.end));
    }
  }

  if (st.pos !== bytes.length) {
    throw new Error(`Raw Bitcoin block has ${bytes.length - st.pos} trailing unparsed bytes`);
  }
  if (foundIdx < 0 || !foundRawTxHex) {
    throw new Error(`Transaction ${wantTxid} not found in Bitcoin block ${blockHash}`);
  }

  const siblings = buildMerkleBranch(merkleLeaves, foundIdx);
  const coinbaseSiblings = buildMerkleBranch(merkleLeaves, 0);
  const expectedMerkleRootInternal = headerBytes.subarray(36, 68);

  verifyBitcoinMerkleProof({
    txid: wantTxid,
    txIndex: foundIdx,
    siblings,
    expectedMerkleRootInternal,
  });
  verifyBitcoinMerkleProof({
    txid: bytesToHex(spvRev32(merkleLeaves[0])),
    txIndex: 0,
    siblings: coinbaseSiblings,
    expectedMerkleRootInternal,
  });

  return {
    blockHash,
    rawHeaderHex,
    rawTxHex: foundRawTxHex,
    txIndex: foundIdx,
    siblings,
    coinbaseRawTxHex,
    coinbaseSiblings,
    txid: wantTxid,
  };
}
