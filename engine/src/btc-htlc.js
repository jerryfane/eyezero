// Zero-dependency pure-JS Bitcoin L1 Taproot (BIP-341) HTLC derivation & transaction signer.
// Runs identically inside ord's iframe sandbox (G_rules) and Node.js.
//
// Script-path leaves under standard BIP-341 NUMS unspendable internal key:
//   Leaf 1 (Claim by Alice with secret S):
//     OP_SHA256 <32B H> OP_EQUALVERIFY <32B alicePubkey> OP_CHECKSIG
//   Leaf 2 (Refund to Bob after timeoutBtcHeight):
//     <timeoutBtcHeight> OP_CHECKLOCKTIMEVERIFY OP_DROP <32B bobPubkey> OP_CHECKSIG

import {
  bytesToHex,
  concatBytes,
  getPublicKey,
  getPublicKeyHex,
  hexToBytes,
  isValidXOnlyPubkey,
  schnorrSign,
  schnorrVerify,
  sha256,
  sha256Hex,
  taggedHash,
  taprootTweakPrivkey,
  taprootTweakPubkey,
} from './crypto.js';

// Private copy of standard BIP-341 provably unspendable NUMS internal key (lift_x(SHA256(G_uncompressed))).
// Never expose a mutable Uint8Array reference directly to callers.
const BIP341_NUMS_HEX = '50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0';

export function getBip341NumsXOnly() {
  return hexToBytes(BIP341_NUMS_HEX);
}

const LEAF_VERSION_TAPSCRIPT = 0xc0;
const OP_SHA256 = 0xa8;
const OP_EQUALVERIFY = 0x88;
const OP_CHECKSIG = 0xac;
const OP_CHECKLOCKTIMEVERIFY = 0xb1;
const OP_DROP = 0x75;
const MAX_BTC_SATS = 2_100_000_000_000_000n;
const HTLC_HEX64_RE = /^[0-9a-f]{64}$/i;

const HRP_BY_NETWORK = Object.freeze({
  mainnet: 'bc',
  testnet: 'tb',
  testnet4: 'tb',
  signet: 'tb',
  regtest: 'bcrt',
});

// --- Strict Bech32 / Bech32m (BIP-173 / BIP-350) ---

const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const BECH32_CONST = 1;
const BECH32M_CONST = 0x2bc830a3;

function polymod(values) {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    if (top & 1) chk ^= 0x3b6a57b2;
    if (top & 2) chk ^= 0x26508e6d;
    if (top & 4) chk ^= 0x1ea119fa;
    if (top & 8) chk ^= 0x3d4233dd;
    if (top & 16) chk ^= 0x2a1462b3;
  }
  return chk;
}

function hrpExpand(hrp) {
  const out = [];
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) >> 5);
  out.push(0);
  for (let i = 0; i < hrp.length; i++) out.push(hrp.charCodeAt(i) & 31);
  return out;
}

function convertBits(data, fromBits, toBits, pad) {
  let acc = 0;
  let bits = 0;
  const out = [];
  const maxv = (1 << toBits) - 1;
  for (const value of data) {
    if (value < 0 || value >> fromBits !== 0) throw new Error('Invalid bit value');
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      out.push((acc >> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) out.push((acc << (toBits - bits)) & maxv);
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) {
    throw new Error('Invalid bech32 padding');
  }
  return out;
}

export function encodeSegwitAddress(hrp, witnessVersion, programBytes) {
  if (!Number.isInteger(witnessVersion) || witnessVersion < 0 || witnessVersion > 16) {
    throw new Error(`Invalid witness version: ${witnessVersion}`);
  }
  if (programBytes.length < 2 || programBytes.length > 40) {
    throw new Error(`Invalid witness program length: ${programBytes.length}`);
  }
  if (witnessVersion === 0 && programBytes.length !== 20 && programBytes.length !== 32) {
    throw new Error('Witness v0 program must be 20 or 32 bytes');
  }
  if (witnessVersion === 1 && programBytes.length !== 32) {
    throw new Error('Witness v1 (Taproot) program must be 32 bytes');
  }
  const words = [witnessVersion, ...convertBits(programBytes, 8, 5, true)];
  const specConst = witnessVersion === 0 ? BECH32_CONST : BECH32M_CONST;
  const pm = polymod([...hrpExpand(hrp), ...words, 0, 0, 0, 0, 0, 0]) ^ specConst;
  const checksum = [];
  for (let i = 0; i < 6; i++) checksum.push((pm >> (5 * (5 - i))) & 31);
  return `${hrp}1${[...words, ...checksum].map((w) => BECH32_CHARSET[w]).join('')}`;
}

export function decodeSegwitAddress(addr, expectedNetwork = null) {
  if (typeof addr !== 'string' || addr.length < 8 || addr.length > 90) {
    throw new Error(`Invalid segwit address length: ${addr}`);
  }
  // BIP-173 / BIP-350 forbid mixed-case strings.
  const hasLower = /[a-z]/.test(addr);
  const hasUpper = /[A-Z]/.test(addr);
  if (hasLower && hasUpper) {
    throw new Error(`Mixed-case segwit address forbidden: ${addr}`);
  }
  for (let i = 0; i < addr.length; i++) {
    const code = addr.charCodeAt(i);
    if (code < 33 || code > 126) throw new Error(`Invalid ASCII char in address: ${addr}`);
  }

  const lower = addr.toLowerCase();
  const pos = lower.lastIndexOf('1');
  if (pos < 1 || pos + 7 > lower.length) throw new Error(`Invalid segwit address: ${addr}`);
  const hrp = lower.slice(0, pos);
  if (expectedNetwork) {
    const expectedHrp = HRP_BY_NETWORK[expectedNetwork];
    if (!expectedHrp) throw new Error(`Unsupported network: ${expectedNetwork}`);
    if (hrp !== expectedHrp) {
      throw new Error(`Address network mismatch: got HRP "${hrp}", expected "${expectedHrp}" (${expectedNetwork})`);
    }
  } else if (hrp !== 'bc' && hrp !== 'tb' && hrp !== 'bcrt') {
    throw new Error(`Unknown Bitcoin segwit HRP: ${hrp}`);
  }

  const data = [];
  for (let i = pos + 1; i < lower.length; i++) {
    const idx = BECH32_CHARSET.indexOf(lower[i]);
    if (idx < 0) throw new Error(`Invalid bech32 char in ${addr}`);
    data.push(idx);
  }
  if (data.length < 7) throw new Error(`Truncated bech32 payload in ${addr}`);

  const witnessVersion = data[0];
  if (witnessVersion < 0 || witnessVersion > 16) {
    throw new Error(`Invalid witness version ${witnessVersion} in ${addr}`);
  }
  const check = polymod([...hrpExpand(hrp), ...data]);
  const want = witnessVersion === 0 ? BECH32_CONST : BECH32M_CONST;
  if (check !== want) throw new Error(`Invalid bech32/bech32m checksum for ${addr}`);

  const program = new Uint8Array(convertBits(data.slice(1, -6), 5, 8, false));
  if (program.length < 2 || program.length > 40) {
    throw new Error(`Invalid witness program length ${program.length} in ${addr}`);
  }
  if (witnessVersion === 0 && program.length !== 20 && program.length !== 32) {
    throw new Error(`Invalid v0 witness program length ${program.length} in ${addr}`);
  }
  if (witnessVersion === 1 && program.length !== 32) {
    throw new Error(`Invalid v1 Taproot program length ${program.length} in ${addr}`);
  }
  return { hrp, witnessVersion, program };
}

export function addressToScriptPubKey(address, expectedNetwork = null) {
  const { witnessVersion, program } = decodeSegwitAddress(address, expectedNetwork);
  const opVer = witnessVersion === 0 ? 0x00 : 0x50 + witnessVersion;
  return concatBytes(new Uint8Array([opVer, program.length]), program);
}

// --- Bitcoin Script & Serialization Helpers ---

export function u32LE(n) {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) {
    throw new Error(`u32LE out of range: ${n}`);
  }
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, true);
  return b;
}

export function u64LE(n) {
  const bi = BigInt(n);
  if (bi < 0n || bi > 0xffffffffffffffffn) {
    throw new Error(`u64LE out of range: ${bi}`);
  }
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, bi, true);
  return b;
}

export function encodeVarInt(n) {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) throw new Error(`Invalid varint: ${n}`);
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

function encodeScriptNum(n) {
  if (!Number.isInteger(n) || n < 0) throw new Error(`Invalid script num: ${n}`);
  if (n === 0) return new Uint8Array([]);
  const out = [];
  let v = n;
  while (v > 0) {
    out.push(v & 0xff);
    v = Math.floor(v / 256);
  }
  if (out[out.length - 1] & 0x80) out.push(0x00);
  return new Uint8Array(out);
}

function pushData(bytes) {
  if (bytes.length === 0) return new Uint8Array([0x00]);
  if (bytes.length === 1 && bytes[0] >= 1 && bytes[0] <= 16) {
    return new Uint8Array([0x50 + bytes[0]]);
  }
  if (bytes.length < 0x4c) return concatBytes(new Uint8Array([bytes.length]), bytes);
  if (bytes.length <= 0xff) return concatBytes(new Uint8Array([0x4c, bytes.length]), bytes);
  throw new Error('Data push too large for HTLC script');
}

export function tapLeafHash(scriptBytes) {
  return taggedHash(
    'TapLeaf',
    new Uint8Array([LEAF_VERSION_TAPSCRIPT]),
    encodeVarInt(scriptBytes.length),
    scriptBytes,
  );
}

function compareBytes(a, b) {
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

function tapBranchHash(a, b) {
  return compareBytes(a, b) <= 0
    ? taggedHash('TapBranch', a, b)
    : taggedHash('TapBranch', b, a);
}

// --- Public Taproot HTLC API ---

/**
 * Derive a standard Bitcoin Taproot (bc1p/tb1p/bcrt1p) HTLC address with:
 *   - Claim path (Alice + 32-byte secret S matching hashlock)
 *   - Refund path (Bob after timeoutBtcHeight via CLTV)
 */
export function deriveTaprootHtlc({
  alicePubkey,
  bobPubkey,
  hashlock,
  timeoutBtcHeight,
  network = 'signet',
}) {
  const alicePk = typeof alicePubkey === 'string' ? hexToBytes(alicePubkey) : alicePubkey;
  const bobPk = typeof bobPubkey === 'string' ? hexToBytes(bobPubkey) : bobPubkey;
  const hashBytes = typeof hashlock === 'string' ? hexToBytes(hashlock) : hashlock;
  if (alicePk.length !== 32 || bobPk.length !== 32 || hashBytes.length !== 32) {
    throw new Error('alicePubkey, bobPubkey, and hashlock must each be 32 bytes');
  }
  if (!isValidXOnlyPubkey(alicePk)) {
    throw new Error('alicePubkey is not a valid secp256k1 x-only public key');
  }
  if (!isValidXOnlyPubkey(bobPk)) {
    throw new Error('bobPubkey is not a valid secp256k1 x-only public key');
  }
  if (!Number.isInteger(timeoutBtcHeight) || timeoutBtcHeight < 1 || timeoutBtcHeight >= 500_000_000) {
    throw new Error('timeoutBtcHeight must be a valid Bitcoin block height (< 500,000,000)');
  }
  const hrp = HRP_BY_NETWORK[network];
  if (!hrp) throw new Error(`Unsupported network: ${network}`);

  const numsKey = getBip341NumsXOnly();

  // Leaf 1 (Claim): OP_SHA256 <32B H> OP_EQUALVERIFY <32B alicePk> OP_CHECKSIG
  const claimScript = concatBytes(
    new Uint8Array([OP_SHA256]),
    pushData(hashBytes),
    new Uint8Array([OP_EQUALVERIFY]),
    pushData(alicePk),
    new Uint8Array([OP_CHECKSIG]),
  );

  // Leaf 2 (Refund): <timeoutBtcHeight> OP_CLTV OP_DROP <32B bobPk> OP_CHECKSIG
  const refundScript = concatBytes(
    pushData(encodeScriptNum(timeoutBtcHeight)),
    new Uint8Array([OP_CHECKLOCKTIMEVERIFY, OP_DROP]),
    pushData(bobPk),
    new Uint8Array([OP_CHECKSIG]),
  );

  const claimLeafHash = tapLeafHash(claimScript);
  const refundLeafHash = tapLeafHash(refundScript);
  const merkleRoot = tapBranchHash(claimLeafHash, refundLeafHash);
  const { xOnly: outputKey, parity } = taprootTweakPubkey(numsKey, merkleRoot);

  const controlHeader = new Uint8Array([LEAF_VERSION_TAPSCRIPT | (parity & 1)]);
  const controlBlockClaim = concatBytes(controlHeader, numsKey, refundLeafHash);
  const controlBlockRefund = concatBytes(controlHeader, numsKey, claimLeafHash);

  const outputScript = concatBytes(new Uint8Array([0x51, 0x20]), outputKey);
  const address = encodeSegwitAddress(hrp, 1, outputKey);

  return {
    network,
    address,
    alicePubkeyHex: bytesToHex(alicePk),
    bobPubkeyHex: bytesToHex(bobPk),
    hashlockHex: bytesToHex(hashBytes),
    outputScript,
    outputScriptHex: bytesToHex(outputScript),
    outputKeyHex: bytesToHex(outputKey),
    merkleRootHex: bytesToHex(merkleRoot),
    timeoutBtcHeight,
    claimScript,
    refundScript,
    claimLeafHash,
    refundLeafHash,
    controlBlockClaim,
    controlBlockRefund,
  };
}

function validateSpendInputs({ utxo, htlc, feeSats }) {
  if (!utxo || typeof utxo.txid !== 'string' || !HTLC_HEX64_RE.test(utxo.txid)) {
    throw new Error('Invalid UTXO txid (must be 64 hex chars)');
  }
  if (!Number.isInteger(utxo.vout) || utxo.vout < 0 || utxo.vout > 0xffffffff) {
    throw new Error(`Invalid UTXO vout: ${utxo?.vout}`);
  }
  if (typeof utxo.value !== 'bigint' && (!Number.isSafeInteger(utxo.value) || utxo.value <= 0)) {
    throw new Error(`Invalid UTXO value: ${utxo?.value}`);
  }
  const prevAmount = BigInt(utxo.value);
  if (prevAmount <= 0n || prevAmount > MAX_BTC_SATS) {
    throw new Error(`UTXO value out of valid Bitcoin range: ${prevAmount}`);
  }
  if (typeof feeSats !== 'bigint' && (!Number.isSafeInteger(feeSats) || feeSats <= 0)) {
    throw new Error(`Invalid feeSats: ${feeSats}`);
  }
  const fee = BigInt(feeSats);
  if (fee <= 0n || fee >= prevAmount) {
    throw new Error(`Invalid fee ${fee} for UTXO value ${prevAmount}`);
  }
  const outAmount = prevAmount - fee;
  if (outAmount < 330n) throw new Error(`Spend output below Taproot dust (330 sats): ${outAmount}`);

  if (!htlc || !htlc.alicePubkeyHex || !htlc.bobPubkeyHex || !htlc.hashlockHex) {
    throw new Error('Malformed HTLC descriptor: missing canonical contract parameters');
  }
  // Rederive the Taproot contract to prevent signing against tampered scripts or outputKeys.
  const verifiedHtlc = deriveTaprootHtlc({
    alicePubkey: htlc.alicePubkeyHex,
    bobPubkey: htlc.bobPubkeyHex,
    hashlock: htlc.hashlockHex,
    timeoutBtcHeight: htlc.timeoutBtcHeight,
    network: htlc.network,
  });
  if (verifiedHtlc.outputScriptHex !== htlc.outputScriptHex || verifiedHtlc.address !== htlc.address) {
    throw new Error('HTLC descriptor failed deterministic contract rederivation');
  }
  // Require independently verified scriptPubKeyHex AND confirmed status (>= 1 confirmation)
  // before signing any spend (prevents leaking preimage S on an unconfirmed or fake funding output).
  if (typeof utxo.scriptPubKeyHex !== 'string' || utxo.scriptPubKeyHex.toLowerCase() !== verifiedHtlc.outputScriptHex) {
    throw new Error('Confirmed UTXO scriptPubKeyHex is required and must match Taproot HTLC outputScript');
  }
  if (!Number.isInteger(utxo.confirmations) || utxo.confirmations < 1) {
    throw new Error(`HTLC funding UTXO must include confirmations >= 1 before signing spend (got ${utxo.confirmations})`);
  }

  return { prevAmount, fee, outAmount, verifiedHtlc };
}

// Compute BIP-341 Tapscript sighash (SIGHASH_DEFAULT = 0x00) for a 1-input, 1-output spend.
export function computeTapscriptSighash({
  version,
  lockTime,
  prevTxidLE,
  prevVout,
  sequence,
  prevAmount,
  prevScriptPubKey,
  outAmount,
  outScriptPubKey,
  leafHash,
}) {
  const shaPrevouts = sha256(concatBytes(prevTxidLE, u32LE(prevVout)));
  const shaAmounts = sha256(u64LE(prevAmount));
  const shaScriptPubKeys = sha256(
    concatBytes(encodeVarInt(prevScriptPubKey.length), prevScriptPubKey),
  );
  const shaSequences = sha256(u32LE(sequence));
  const shaOutputs = sha256(
    concatBytes(u64LE(outAmount), encodeVarInt(outScriptPubKey.length), outScriptPubKey),
  );

  const sigMsg = concatBytes(
    new Uint8Array([0x00]), // epoch 0
    new Uint8Array([0x00]), // SIGHASH_DEFAULT
    u32LE(version),
    u32LE(lockTime),
    shaPrevouts,
    shaAmounts,
    shaScriptPubKeys,
    shaSequences,
    shaOutputs,
    new Uint8Array([0x02]), // spend_type: ext_flag=1 (tapscript), no annex
    u32LE(0),               // input_index = 0
    leafHash,               // 32B tapleaf_hash
    new Uint8Array([0x00]), // key_version = 0
    u32LE(0xffffffff),      // codesep_pos = 0xffffffff
  );
  return taggedHash('TapSighash', sigMsg);
}

export function serializeSegwitTx({
  version,
  lockTime,
  prevTxidLE,
  prevVout,
  sequence,
  outAmount,
  outScriptPubKey,
  witnessItems,
}) {
  const legacyBody = concatBytes(
    u32LE(version),
    encodeVarInt(1),
    prevTxidLE,
    u32LE(prevVout),
    encodeVarInt(0), // empty scriptSig
    u32LE(sequence),
    encodeVarInt(1),
    u64LE(outAmount),
    encodeVarInt(outScriptPubKey.length),
    outScriptPubKey,
    u32LE(lockTime),
  );
  const txidBytes = sha256(sha256(legacyBody));
  const txid = bytesToHex(new Uint8Array([...txidBytes].reverse()));

  const witnessParts = [encodeVarInt(witnessItems.length)];
  for (const item of witnessItems) {
    witnessParts.push(encodeVarInt(item.length), item);
  }

  const fullTx = concatBytes(
    u32LE(version),
    new Uint8Array([0x00, 0x01]), // segwit marker & flag
    encodeVarInt(1),
    prevTxidLE,
    u32LE(prevVout),
    encodeVarInt(0),
    u32LE(sequence),
    encodeVarInt(1),
    u64LE(outAmount),
    encodeVarInt(outScriptPubKey.length),
    outScriptPubKey,
    ...witnessParts,
    u32LE(lockTime),
  );

  return { txHex: bytesToHex(fullTx), txid };
}

/**
 * Build and sign Alice's Taproot HTLC claim transaction (reveals secret S on Bitcoin L1).
 * utxo: { txid: 64-hex, vout: number, value: bigint | number, scriptPubKeyHex?: string }
 */
export function buildAndSignHtlcClaimTx({
  utxo,
  htlc,
  secretHex,
  alicePrivKey,
  destinationAddress,
  feeSats = 500n,
}) {
  const { prevAmount, outAmount, verifiedHtlc } = validateSpendInputs({ utxo, htlc, feeSats });

  const secretBytes = typeof secretHex === 'string' ? hexToBytes(secretHex) : secretHex;
  if (secretBytes.length !== 32) throw new Error('HTLC secret must be 32 bytes');
  if (sha256Hex(secretBytes) !== verifiedHtlc.hashlockHex) {
    throw new Error('HTLC secret does not match contract hashlock (refusing to sign)');
  }
  if (getPublicKeyHex(alicePrivKey) !== verifiedHtlc.alicePubkeyHex) {
    throw new Error('alicePrivKey does not match HTLC claim pubkey (refusing to disclose secret)');
  }

  const prevTxidLE = new Uint8Array([...hexToBytes(utxo.txid)].reverse());
  const outScriptPubKey = addressToScriptPubKey(destinationAddress, verifiedHtlc.network);
  const version = 2;
  const lockTime = 0;
  const sequence = 0xfffffffd;

  const sighash = computeTapscriptSighash({
    version,
    lockTime,
    prevTxidLE,
    prevVout: utxo.vout,
    sequence,
    prevAmount,
    prevScriptPubKey: verifiedHtlc.outputScript,
    outAmount,
    outScriptPubKey,
    leafHash: verifiedHtlc.claimLeafHash,
  });
  const sig = schnorrSign(sighash, alicePrivKey);

  // Stack for OP_SHA256 <H> OP_EQUALVERIFY <alicePk> OP_CHECKSIG:
  // Bottom: <sig>, Top: <secret> (consumed first by OP_SHA256)
  return serializeSegwitTx({
    version,
    lockTime,
    prevTxidLE,
    prevVout: utxo.vout,
    sequence,
    outAmount,
    outScriptPubKey,
    witnessItems: [sig, secretBytes, verifiedHtlc.claimScript, verifiedHtlc.controlBlockClaim],
  });
}

/**
 * Build and sign Bob's Taproot HTLC timeout refund transaction.
 * With nLockTime = H (timeoutBtcHeight) and non-final nSequence = 0xfffffffe,
 * the transaction becomes mempool-eligible once Bitcoin tip reaches H and can first confirm in block H + 1.
 */
export function buildAndSignHtlcRefundTx({
  utxo,
  htlc,
  bobPrivKey,
  destinationAddress,
  feeSats = 500n,
}) {
  const { prevAmount, outAmount, verifiedHtlc } = validateSpendInputs({ utxo, htlc, feeSats });

  if (getPublicKeyHex(bobPrivKey) !== verifiedHtlc.bobPubkeyHex) {
    throw new Error('bobPrivKey does not match HTLC refund pubkey');
  }

  const prevTxidLE = new Uint8Array([...hexToBytes(utxo.txid)].reverse());
  const outScriptPubKey = addressToScriptPubKey(destinationAddress, verifiedHtlc.network);
  const version = 2;
  const lockTime = verifiedHtlc.timeoutBtcHeight;
  const sequence = 0xfffffffe; // non-final so CLTV checks nLockTime; BIP-68 bit 31 set

  const sighash = computeTapscriptSighash({
    version,
    lockTime,
    prevTxidLE,
    prevVout: utxo.vout,
    sequence,
    prevAmount,
    prevScriptPubKey: verifiedHtlc.outputScript,
    outAmount,
    outScriptPubKey,
    leafHash: verifiedHtlc.refundLeafHash,
  });
  const sig = schnorrSign(sighash, bobPrivKey);

  return serializeSegwitTx({
    version,
    lockTime,
    prevTxidLE,
    prevVout: utxo.vout,
    sequence,
    outAmount,
    outScriptPubKey,
    witnessItems: [sig, verifiedHtlc.refundScript, verifiedHtlc.controlBlockRefund],
  });
}

/**
 * Derive a standard BIP-341 key-path-only P2TR (Taproot) address from a 32-byte private key.
 */
export function deriveP2trAddress(privKeyBytes, network = 'signet') {
  const hrp = HRP_BY_NETWORK[network];
  if (!hrp) throw new Error(`Unsupported network: ${network}`);
  const internalPubKey = getPublicKey(privKeyBytes);
  const { xOnly: outputKey, parity } = taprootTweakPubkey(internalPubKey, null);
  const scriptPubKey = concatBytes(new Uint8Array([0x51, 0x20]), outputKey);
  const address = encodeSegwitAddress(hrp, 1, outputKey);
  return {
    network,
    internalPubKey,
    outputKey,
    parity,
    scriptPubKey,
    scriptPubKeyHex: bytesToHex(scriptPubKey),
    address,
  };
}

function prepareTaprootKeyPathSighashCache({ version = 2, lockTime = 0, inputs, outputs }) {
  if (!Array.isArray(inputs) || inputs.length === 0) throw new Error('At least one input is required');
  if (!Array.isArray(outputs) || outputs.length === 0) throw new Error('At least one output is required');
  const shaPrevouts = sha256(
    concatBytes(...inputs.map((inp) => concatBytes(inp.prevTxidLE, u32LE(inp.vout)))),
  );
  const shaAmounts = sha256(concatBytes(...inputs.map((inp) => u64LE(inp.amount))));
  const shaScriptPubKeys = sha256(
    concatBytes(...inputs.map((inp) => concatBytes(encodeVarInt(inp.scriptPubKey.length), inp.scriptPubKey))),
  );
  const shaSequences = sha256(concatBytes(...inputs.map((inp) => u32LE(inp.sequence))));
  const shaOutputs = sha256(
    concatBytes(...outputs.map((out) => concatBytes(u64LE(out.amount), encodeVarInt(out.scriptPubKey.length), out.scriptPubKey))),
  );
  return {
    prefix: concatBytes(
      new Uint8Array([0x00]), // epoch 0
      new Uint8Array([0x00]), // SIGHASH_DEFAULT
      u32LE(version),
      u32LE(lockTime),
      shaPrevouts,
      shaAmounts,
      shaScriptPubKeys,
      shaSequences,
      shaOutputs,
      new Uint8Array([0x00]), // spend_type: ext_flag=0 (key-path), no annex
    ),
    inputCount: inputs.length,
  };
}

function finalizeTaprootKeyPathSighash(cache, inputIndex) {
  if (!Number.isInteger(inputIndex) || inputIndex < 0 || inputIndex >= cache.inputCount) {
    throw new Error(`Invalid inputIndex: ${inputIndex}`);
  }
  return taggedHash('TapSighash', concatBytes(cache.prefix, u32LE(inputIndex)));
}

/**
 * Compute BIP-341 Taproot key-path sighash (SIGHASH_DEFAULT = 0x00, spend_type = 0x00)
 * for a multi-input, multi-output transaction.
 */
export function computeTaprootKeyPathSighash({ version = 2, lockTime = 0, inputs, outputs, inputIndex }) {
  const cache = prepareTaprootKeyPathSighashCache({ version, lockTime, inputs, outputs });
  return finalizeTaprootKeyPathSighash(cache, inputIndex);
}

/**
 * Build and sign a standard BIP-341 Taproot key-path transaction spending 1..N P2TR UTXOs
 * controlled by `privKey` to 1..M outputs.
 */
export function buildAndSignP2trKeyPathTx({
  privKey,
  inputs,
  outputs,
  version = 2,
  lockTime = 0,
  sequence = 0xfffffffd,
  auxRandFactory = null,
}) {
  if (!Array.isArray(inputs) || inputs.length === 0) throw new Error('P2TR tx requires at least one input');
  if (!Array.isArray(outputs) || outputs.length === 0) throw new Error('P2TR tx requires at least one output');

  const { privKey: tweakedPriv, outputKey } = taprootTweakPrivkey(privKey, null);
  const ownSpk = concatBytes(new Uint8Array([0x51, 0x20]), outputKey);

  const seenOutpoints = new Set();
  let totalIn = 0n;
  const normInputs = inputs.map((inp, idx) => {
    const txid = typeof inp?.txid === 'string' ? inp.txid.trim().toLowerCase() : '';
    if (!HTLC_HEX64_RE.test(txid)) throw new Error(`Invalid input[${idx}] txid`);
    if (!Number.isInteger(inp?.vout) || inp.vout < 0 || inp.vout > 0xffffffff) {
      throw new Error(`Invalid input[${idx}] vout: ${inp?.vout}`);
    }
    const opKey = `${txid}:${inp.vout}`;
    if (seenOutpoints.has(opKey)) throw new Error(`Duplicate input outpoint: ${opKey}`);
    seenOutpoints.add(opKey);
    const val = BigInt(inp.value ?? inp.amount);
    if (val <= 0n || val > MAX_BTC_SATS) throw new Error(`Invalid input[${idx}] value: ${val}`);
    totalIn += val;
    const seq = inp.sequence !== undefined ? inp.sequence : sequence;
    return {
      txid,
      prevTxidLE: new Uint8Array([...hexToBytes(txid)].reverse()),
      vout: inp.vout,
      amount: val,
      scriptPubKey: ownSpk,
      sequence: seq >>> 0,
    };
  });

  let totalOut = 0n;
  let opReturnCount = 0;
  const normOutputs = outputs.map((out, idx) => {
    const amount = BigInt(out?.amount ?? out?.value);
    const spk = out?.scriptPubKey instanceof Uint8Array
      ? out.scriptPubKey
      : (typeof out?.scriptPubKeyHex === 'string' ? hexToBytes(out.scriptPubKeyHex) : null);
    if (!spk || spk.length < 2) throw new Error(`Invalid output[${idx}] scriptPubKey`);
    const isOpReturn = spk[0] === 0x6a && spk.length <= 83;
    if (isOpReturn) {
      if (amount !== 0n) throw new Error(`OP_RETURN output[${idx}] must have amount 0n, got ${amount}`);
      opReturnCount++;
      if (opReturnCount > 1) throw new Error('At most one OP_RETURN output is allowed per transaction');
    } else if (amount < 330n || amount > MAX_BTC_SATS) {
      throw new Error(`Output[${idx}] amount below Taproot dust or out of range: ${amount}`);
    }
    totalOut += amount;
    return { amount, scriptPubKey: spk };
  });

  if (totalOut >= totalIn) {
    throw new Error(`Outputs (${totalOut} sats) must be strictly less than inputs (${totalIn} sats) to pay fee`);
  }
  const feeSats = totalIn - totalOut;

  const sighashCache = prepareTaprootKeyPathSighashCache({
    version,
    lockTime,
    inputs: normInputs,
    outputs: normOutputs,
  });
  const signatures = normInputs.map((_, inputIndex) => {
    const sighash = finalizeTaprootKeyPathSighash(sighashCache, inputIndex);
    const aux = typeof auxRandFactory === 'function' ? auxRandFactory(inputIndex) : new Uint8Array(32);
    const sig = schnorrSign(sighash, tweakedPriv, aux);
    if (!schnorrVerify(sighash, outputKey, sig)) {
      throw new Error(`P2TR key-path signature self-verification failed for input[${inputIndex}]`);
    }
    return sig;
  });

  const baseParts = [
    u32LE(version),
    encodeVarInt(normInputs.length),
    ...normInputs.map((inp) => concatBytes(inp.prevTxidLE, u32LE(inp.vout), encodeVarInt(0), u32LE(inp.sequence))),
    encodeVarInt(normOutputs.length),
    ...normOutputs.map((out) => concatBytes(u64LE(out.amount), encodeVarInt(out.scriptPubKey.length), out.scriptPubKey)),
  ];
  const baseBody = concatBytes(...baseParts);
  const legacyTx = concatBytes(baseBody, u32LE(lockTime));
  const txidBytes = sha256(sha256(legacyTx));
  const txid = bytesToHex(new Uint8Array([...txidBytes].reverse()));

  const witnessParts = signatures.map((sig) => concatBytes(encodeVarInt(1), encodeVarInt(sig.length), sig));
  const witnessBlob = concatBytes(...witnessParts);
  const fullTx = concatBytes(
    u32LE(version),
    new Uint8Array([0x00, 0x01]),
    baseBody.subarray(4),
    witnessBlob,
    u32LE(lockTime),
  );
  const weight = legacyTx.length * 4 + 2 + witnessBlob.length;
  return {
    txHex: bytesToHex(fullTx),
    txid,
    feeSats,
    weight,
    vsize: Math.ceil(weight / 4),
  };
}

function bytesToBase64Pure(bytes) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const has1 = i + 1 < bytes.length;
    const has2 = i + 2 < bytes.length;
    const b1 = has1 ? bytes[i + 1] : 0;
    const b2 = has2 ? bytes[i + 2] : 0;
    out += alphabet[b0 >> 2];
    out += alphabet[((b0 & 3) << 4) | (b1 >> 4)];
    out += has1 ? alphabet[((b1 & 15) << 2) | (b2 >> 6)] : '=';
    out += has2 ? alphabet[b2 & 63] : '=';
  }
  return out;
}

function psbtKv(keyBytes, valBytes) {
  return concatBytes(encodeVarInt(keyBytes.length), keyBytes, encodeVarInt(valBytes.length), valBytes);
}

/**
 * Pure-JS BIP-174 unsigned PSBT builder for Xverse/Leather `signPsbt` payments
 * (supports SegWit v0 P2WPKH, P2SH-P2WPKH with redeemScript, and Taproot v1 P2TR inputs,
 * plus standard payment outputs and a single 0-sat OP_RETURN commitment output).
 */
export function buildUnsignedPsbtBase64({
  inputs,
  outputs,
  version = 2,
  lockTime = 0,
  sequence = 0xfffffffd,
}) {
  if (!Array.isArray(inputs) || inputs.length === 0) throw new Error('PSBT requires at least one input');
  if (!Array.isArray(outputs) || outputs.length === 0) throw new Error('PSBT requires at least one output');

  const seen = new Set();
  let totalIn = 0n;
  const normInputs = inputs.map((inp, idx) => {
    const txid = typeof inp?.txid === 'string' ? inp.txid.trim().toLowerCase() : '';
    if (!HTLC_HEX64_RE.test(txid)) throw new Error(`Invalid PSBT input[${idx}] txid`);
    if (!Number.isInteger(inp?.vout) || inp.vout < 0 || inp.vout > 0xffffffff) {
      throw new Error(`Invalid PSBT input[${idx}] vout`);
    }
    const opKey = `${txid}:${inp.vout}`;
    if (seen.has(opKey)) throw new Error(`Duplicate PSBT input outpoint: ${opKey}`);
    seen.add(opKey);
    const amount = BigInt(inp.value ?? inp.amount);
    if (amount <= 0n || amount > MAX_BTC_SATS) throw new Error(`Invalid PSBT input[${idx}] value: ${amount}`);
    const spk = inp.scriptPubKey instanceof Uint8Array
      ? inp.scriptPubKey
      : (typeof inp.scriptPubKeyHex === 'string' ? hexToBytes(inp.scriptPubKeyHex) : null);
    if (!spk || spk.length < 2) throw new Error(`Invalid PSBT input[${idx}] scriptPubKey`);
    const redeemScript = inp.redeemScript instanceof Uint8Array
      ? inp.redeemScript
      : (typeof inp.redeemScriptHex === 'string' ? hexToBytes(inp.redeemScriptHex) : null);
    const tapInternalKey = inp.tapInternalKey instanceof Uint8Array
      ? inp.tapInternalKey
      : (typeof inp.tapInternalKeyHex === 'string' ? hexToBytes(inp.tapInternalKeyHex) : null);
    totalIn += amount;
    return {
      prevTxidLE: new Uint8Array([...hexToBytes(txid)].reverse()),
      vout: inp.vout,
      amount,
      scriptPubKey: spk,
      redeemScript,
      tapInternalKey,
      sequence: (inp.sequence !== undefined ? inp.sequence : sequence) >>> 0,
    };
  });

  let totalOut = 0n;
  let opReturnCount = 0;
  const normOutputs = outputs.map((out, idx) => {
    const amount = BigInt(out?.amount ?? out?.value);
    const spk = out?.scriptPubKey instanceof Uint8Array
      ? out.scriptPubKey
      : (typeof out?.scriptPubKeyHex === 'string' ? hexToBytes(out.scriptPubKeyHex) : null);
    if (!spk || spk.length < 2) throw new Error(`Invalid PSBT output[${idx}] scriptPubKey`);
    const isOpReturn = spk[0] === 0x6a && spk.length <= 83;
    if (isOpReturn) {
      if (amount !== 0n) throw new Error(`PSBT OP_RETURN output[${idx}] must have amount 0n`);
      opReturnCount++;
      if (opReturnCount > 1) throw new Error('At most one OP_RETURN output allowed in PSBT');
    } else if (amount < 330n || amount > MAX_BTC_SATS) {
      throw new Error(`PSBT output[${idx}] amount out of range: ${amount}`);
    }
    totalOut += amount;
    return { amount, scriptPubKey: spk };
  });
  if (totalOut >= totalIn) {
    throw new Error(`PSBT outputs (${totalOut} sats) must be strictly less than inputs (${totalIn} sats)`);
  }

  const unsignedTx = concatBytes(
    u32LE(version),
    encodeVarInt(normInputs.length),
    ...normInputs.map((inp) => concatBytes(inp.prevTxidLE, u32LE(inp.vout), encodeVarInt(0), u32LE(inp.sequence))),
    encodeVarInt(normOutputs.length),
    ...normOutputs.map((out) => concatBytes(u64LE(out.amount), encodeVarInt(out.scriptPubKey.length), out.scriptPubKey)),
    u32LE(lockTime),
  );

  const parts = [
    new Uint8Array([0x70, 0x73, 0x62, 0x74, 0xff]), // "psbt\xff"
    psbtKv(new Uint8Array([0x00]), unsignedTx),      // PSBT_GLOBAL_UNSIGNED_TX
    new Uint8Array([0x00]),                          // global map terminator
  ];

  for (const inp of normInputs) {
    const witnessUtxo = concatBytes(u64LE(inp.amount), encodeVarInt(inp.scriptPubKey.length), inp.scriptPubKey);
    parts.push(psbtKv(new Uint8Array([0x01]), witnessUtxo)); // PSBT_IN_WITNESS_UTXO
    if (inp.redeemScript) {
      parts.push(psbtKv(new Uint8Array([0x04]), inp.redeemScript)); // PSBT_IN_REDEEM_SCRIPT
    }
    if (inp.tapInternalKey && inp.tapInternalKey.length === 32) {
      parts.push(psbtKv(new Uint8Array([0x17]), inp.tapInternalKey)); // PSBT_IN_TAP_INTERNAL_KEY
    }
    parts.push(new Uint8Array([0x00])); // input map terminator
  }
  for (let i = 0; i < normOutputs.length; i++) {
    parts.push(new Uint8Array([0x00])); // empty output map terminator
  }

  const psbtBytes = concatBytes(...parts);
  return {
    psbtBase64: bytesToBase64Pure(psbtBytes),
    psbtHex: bytesToHex(psbtBytes),
    feeSats: totalIn - totalOut,
  };
}

// --- Pure-JS RIPEMD-160 & Base58Check (for Xverse P2SH-P2WPKH payment inputs) ---

const B58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const B58_MAP = (() => {
  const m = new Int16Array(128).fill(-1);
  for (let i = 0; i < B58_ALPHABET.length; i++) m[B58_ALPHABET.charCodeAt(i)] = i;
  return m;
})();

const RMD_RL = new Uint8Array([
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
  7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
  3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
  1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
  4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
]);
const RMD_RR = new Uint8Array([
  5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
  6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
  15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
  8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
  12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
]);
const RMD_SL = new Uint8Array([
  11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
  7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
  11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
  11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
  9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
]);
const RMD_SR = new Uint8Array([
  8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
  9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
  9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
  15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
  8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
]);
const RMD_KL = new Uint32Array([0x00000000, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e]);
const RMD_KR = new Uint32Array([0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0x00000000]);

function rotl32(x, n) {
  return ((x << n) | (x >>> (32 - n))) >>> 0;
}

function rmdF(j, x, y, z) {
  if (j < 16) return (x ^ y ^ z) >>> 0;
  if (j < 32) return ((x & y) | (~x & z)) >>> 0;
  if (j < 48) return ((x | ~y) ^ z) >>> 0;
  if (j < 64) return ((x & z) | (y & ~z)) >>> 0;
  return (x ^ (y | ~z)) >>> 0;
}

export function ripemd160(msg) {
  const bytes = msg instanceof Uint8Array ? msg : new Uint8Array(msg);
  const bitLen = BigInt(bytes.length) * 8n;
  const padLen = ((56 - ((bytes.length + 1) % 64)) + 64) % 64;
  const padded = new Uint8Array(bytes.length + 1 + padLen + 8);
  padded.set(bytes, 0);
  padded[bytes.length] = 0x80;
  let bl = bitLen;
  for (let i = 0; i < 8; i++) {
    padded[padded.length - 8 + i] = Number(bl & 0xffn);
    bl >>= 8n;
  }
  let h0 = 0x67452301;
  let h1 = 0xefcdab89;
  let h2 = 0x98badcfe;
  let h3 = 0x10325476;
  let h4 = 0xc3d2e1f0;
  const x = new Uint32Array(16);
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) {
      const p = off + i * 4;
      x[i] = (padded[p] | (padded[p + 1] << 8) | (padded[p + 2] << 16) | (padded[p + 3] << 24)) >>> 0;
    }
    let al = h0, blv = h1, cl = h2, dl = h3, el = h4;
    let ar = h0, br = h1, cr = h2, dr = h3, er = h4;
    for (let j = 0; j < 80; j++) {
      const r = (j / 16) | 0;
      const tl = (rotl32((al + rmdF(j, blv, cl, dl) + x[RMD_RL[j]] + RMD_KL[r]) >>> 0, RMD_SL[j]) + el) >>> 0;
      al = el; el = dl; dl = rotl32(cl, 10); cl = blv; blv = tl;
      const tr = (rotl32((ar + rmdF(79 - j, br, cr, dr) + x[RMD_RR[j]] + RMD_KR[r]) >>> 0, RMD_SR[j]) + er) >>> 0;
      ar = er; er = dr; dr = rotl32(cr, 10); cr = br; br = tr;
    }
    const t = (h1 + cl + dr) >>> 0;
    h1 = (h2 + dl + er) >>> 0;
    h2 = (h3 + el + ar) >>> 0;
    h3 = (h4 + al + br) >>> 0;
    h4 = (h0 + blv + cr) >>> 0;
    h0 = t;
  }
  const out = new Uint8Array(20);
  const hs = [h0, h1, h2, h3, h4];
  for (let i = 0; i < 5; i++) {
    out[i * 4] = hs[i] & 0xff;
    out[i * 4 + 1] = (hs[i] >>> 8) & 0xff;
    out[i * 4 + 2] = (hs[i] >>> 16) & 0xff;
    out[i * 4 + 3] = (hs[i] >>> 24) & 0xff;
  }
  return out;
}

export function hash160(bytes) {
  return ripemd160(sha256(bytes));
}

export function decodeBase58Check(addr) {
  if (typeof addr !== 'string' || addr.length < 26 || addr.length > 64) {
    throw new Error('Invalid Base58Check length');
  }
  let zeros = 0;
  while (zeros < addr.length && addr[zeros] === '1') zeros++;
  let num = 0n;
  for (let i = zeros; i < addr.length; i++) {
    const code = addr.charCodeAt(i);
    if (code >= 128 || B58_MAP[code] < 0) throw new Error('Invalid Base58 character');
    num = num * 58n + BigInt(B58_MAP[code]);
  }
  const bytes = [];
  while (num > 0n) {
    bytes.push(Number(num & 0xffn));
    num >>= 8n;
  }
  bytes.reverse();
  const full = new Uint8Array(zeros + bytes.length);
  full.set(bytes, zeros);
  if (full.length < 5) throw new Error('Base58Check payload too short');
  const payload = full.subarray(0, full.length - 4);
  const checksum = full.subarray(full.length - 4);
  const expected = sha256(sha256(payload));
  for (let i = 0; i < 4; i++) {
    if (checksum[i] !== expected[i]) throw new Error('Invalid Base58Check checksum');
  }
  return { version: payload[0], hash: payload.subarray(1) };
}

export function decodeP2shAddress(addr, network = 'signet') {
  const { version, hash } = decodeBase58Check(addr);
  const expectedVer = network === 'mainnet' ? 0x05 : 0xc4;
  if (version !== expectedVer || hash.length !== 20) {
    throw new Error(`Invalid ${network} P2SH address`);
  }
  const scriptPubKey = concatBytes(new Uint8Array([0xa9, 0x14]), hash, new Uint8Array([0x87]));
  return { version, hash, scriptPubKey };
}

export function p2shP2wpkhRedeemScriptFromPubkey(compressedPubkeyHex) {
  const pk = typeof compressedPubkeyHex === 'string' ? hexToBytes(compressedPubkeyHex.trim().toLowerCase()) : compressedPubkeyHex;
  if (pk.length !== 33 || (pk[0] !== 0x02 && pk[0] !== 0x03)) {
    throw new Error('Expected 33-byte compressed secp256k1 public key');
  }
  const pubHash = hash160(pk);
  const redeemScript = concatBytes(new Uint8Array([0x00, 0x14]), pubHash);
  const scriptHash = hash160(redeemScript);
  const scriptPubKey = concatBytes(new Uint8Array([0xa9, 0x14]), scriptHash, new Uint8Array([0x87]));
  return { redeemScript, scriptHash, scriptPubKey };
}
