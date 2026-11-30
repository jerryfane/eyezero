// Pure Ord envelope parser, BIP-341 Taproot control-block commitment verifier,
// and bounded streaming response reader shared across Esplora-backed EyeZero tools.

import { encodeVarInt } from '../engine/src/btc-htlc.js';
import { bytesToHex, hexToBytes, taggedHash, taprootTweakPubkey } from '../engine/src/crypto.js';

function cmpBytesLex(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}

/**
 * Parse all Ord inscription envelopes from a Tapscript buffer.
 * Returns [{ body: Buffer | null, contentType: string, contentEncoding: string | null }].
 */
export function parseOrdEnvelopesWithMeta(scriptBytes) {
  const insts = [];
  let off = 0;
  while (off < scriptBytes.length) {
    const op = scriptBytes[off++];
    if (op === 0x00) {
      insts.push({ kind: 'push', data: Buffer.alloc(0) });
    } else if (op >= 0x01 && op <= 0x4b) {
      if (off + op > scriptBytes.length) return [];
      insts.push({ kind: 'push', data: Buffer.from(scriptBytes.subarray(off, off + op)) });
      off += op;
    } else if (op === 0x4c) {
      if (off + 1 > scriptBytes.length) return [];
      const len = scriptBytes[off++];
      if (off + len > scriptBytes.length) return [];
      insts.push({ kind: 'push', data: Buffer.from(scriptBytes.subarray(off, off + len)) });
      off += len;
    } else if (op === 0x4d) {
      if (off + 2 > scriptBytes.length) return [];
      const len = scriptBytes[off] | (scriptBytes[off + 1] << 8);
      off += 2;
      if (off + len > scriptBytes.length) return [];
      insts.push({ kind: 'push', data: Buffer.from(scriptBytes.subarray(off, off + len)) });
      off += len;
    } else if (op === 0x4e) {
      if (off + 4 > scriptBytes.length) return [];
      const len = (
        scriptBytes[off] |
        (scriptBytes[off + 1] << 8) |
        (scriptBytes[off + 2] << 16) |
        (scriptBytes[off + 3] << 24)
      ) >>> 0;
      off += 4;
      if (off + len > scriptBytes.length) return [];
      insts.push({ kind: 'push', data: Buffer.from(scriptBytes.subarray(off, off + len)) });
      off += len;
    } else if (op === 0x4f) {
      insts.push({ kind: 'op', op, pushNumByte: 0x81 });
    } else if (op >= 0x51 && op <= 0x60) {
      insts.push({ kind: 'op', op, pushNumByte: op - 0x50 });
    } else {
      insts.push({ kind: 'op', op, pushNumByte: null });
    }
  }

  const envelopes = [];
  for (let i = 0; i + 2 < insts.length; ) {
    const a = insts[i];
    const b = insts[i + 1];
    const c = insts[i + 2];
    if (
      a.kind === 'push' && a.data.length === 0 &&
      b.kind === 'op' && b.op === 0x63 &&
      c.kind === 'push' && c.data.length === 3 &&
      c.data[0] === 0x6f && c.data[1] === 0x72 && c.data[2] === 0x64
    ) {
      let j = i + 3;
      const payload = [];
      let valid = false;
      while (j < insts.length) {
        const cur = insts[j++];
        if (cur.kind === 'op' && cur.op === 0x68) { valid = true; break; }
        if (cur.kind === 'push') payload.push(cur.data);
        else if (cur.pushNumByte !== null) payload.push(Buffer.from([cur.pushNumByte]));
        else { valid = false; break; }
      }
      if (valid) {
        let body = null;
        let contentType = 'application/octet-stream';
        let contentEncoding = null;
        for (let k = 0; k < payload.length; ) {
          if (payload[k].length === 0) {
            body = Buffer.concat(payload.slice(k + 1));
            break;
          }
          if (payload[k].length === 1 && k + 1 < payload.length) {
            if (payload[k][0] === 1) contentType = payload[k + 1].toString('utf8');
            else if (payload[k][0] === 9 && contentEncoding === null) contentEncoding = payload[k + 1].toString('utf8');
          }
          k += 2;
        }
        envelopes.push({ body, contentType, contentEncoding });
      }
      i = j;
    } else {
      i += 1;
    }
  }
  return envelopes;
}

/**
 * Extract Tapscript and BIP-341 control block from an Esplora vin witness array (handling optional annex).
 */
export function extractTapscriptParts(vin) {
  const raw = Array.isArray(vin?.witness) ? vin.witness : [];
  if (raw.length < 2) return null;
  let len = raw.length;
  if (typeof raw[len - 1] === 'string' && raw[len - 1].slice(0, 2).toLowerCase() === '50') len -= 1;
  if (len < 2) return null;
  try {
    return { tapscript: hexToBytes(raw[len - 2]), controlBlock: hexToBytes(raw[len - 1]) };
  } catch {
    return null;
  }
}

/**
 * Verify BIP-341 Taproot script-path control block commitment against the 32-byte P2TR output x-only pubkey.
 */
export function verifyControlBlock(controlBlock, tapscript, prevOutputKeyHex) {
  if (!(controlBlock instanceof Uint8Array) || controlBlock.length < 33 || (controlBlock.length - 33) % 32 !== 0) {
    return false;
  }
  const leafVersion = controlBlock[0] & 0xfe;
  const expectedParity = controlBlock[0] & 1;
  const internalKey = controlBlock.subarray(1, 33);
  let curHash = taggedHash('TapLeaf', new Uint8Array([leafVersion]), encodeVarInt(tapscript.length), tapscript);
  for (let off = 33; off < controlBlock.length; off += 32) {
    const sibling = controlBlock.subarray(off, off + 32);
    curHash = cmpBytesLex(curHash, sibling) <= 0
      ? taggedHash('TapBranch', curHash, sibling)
      : taggedHash('TapBranch', sibling, curHash);
  }
  try {
    const tweaked = taprootTweakPubkey(internalKey, curHash);
    return bytesToHex(tweaked.xOnly) === prevOutputKeyHex && tweaked.parity === expectedParity;
  } catch {
    return false;
  }
}

/**
 * Select the tx-wide `idx`-th Ord inscription envelope across all vins of an Esplora tx object
 * and verify its BIP-341 Taproot control-block commitment against `vin.prevout.scriptpubkey`.
 */
export function selectVerifiedOrdEnvelope(tx, idx) {
  if (!Number.isInteger(idx) || idx < 0) {
    return { ok: false, status: 400, error: `Invalid inscription index: ${idx}` };
  }
  const vins = Array.isArray(tx?.vin) ? tx.vin : [];
  let txWideIdx = 0;
  let match = null;
  for (const vin of vins) {
    const parts = extractTapscriptParts(vin);
    if (!parts) continue;
    const envs = parseOrdEnvelopesWithMeta(parts.tapscript);
    if (txWideIdx + envs.length > idx) {
      match = { vin, parts, env: envs[idx - txWideIdx] };
      break;
    }
    txWideIdx += envs.length;
  }
  if (!match || !match.env.body) {
    return { ok: false, status: 404, error: `Inscription envelope #${idx} not found` };
  }
  const spk = String(match.vin?.prevout?.scriptpubkey || '').toLowerCase();
  if (!/^5120[0-9a-f]{64}$/.test(spk) || !verifyControlBlock(match.parts.controlBlock, match.parts.tapscript, spk.slice(4))) {
    return { ok: false, status: 422, error: 'Inscription failed Taproot control-block commitment verification' };
  }
  return {
    ok: true,
    body: match.env.body,
    contentType: match.env.contentType,
    contentEncoding: match.env.contentEncoding,
  };
}

/**
 * Stream-read a Fetch Response body with a strict pre-buffering byte cap, canceling immediately on overflow.
 */
export async function readResponseBounded(response, maxBytes, label = 'response') {
  const declaredLen = Number(response.headers?.get?.('content-length'));
  if (Number.isFinite(declaredLen) && declaredLen > maxBytes) {
    await response.body?.cancel?.().catch(() => {});
    const err = new Error(`${label} exceeded ${maxBytes} B (content-length ${declaredLen})`);
    err.status = 502;
    throw err;
  }
  if (!response.body || typeof response.body.getReader !== 'function') {
    const buf = Buffer.from(await response.arrayBuffer());
    if (buf.length > maxBytes) {
      const err = new Error(`${label} exceeded ${maxBytes} B`);
      err.status = 502;
      throw err;
    }
    return buf;
  }
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        const err = new Error(`${label} exceeded ${maxBytes} B`);
        err.status = 502;
        throw err;
      }
      chunks.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
    }
    return Buffer.concat(chunks, total);
  } catch (err) {
    await reader.cancel().catch(() => {});
    throw err;
  }
}
