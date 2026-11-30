#!/usr/bin/env node
// Zero-node Bitcoin Signet ord-compatible read & tx-relay gateway backed by Esplora (mempool.space/signet/api).
// Serves /content/<id>, /r/inscription/<id>, /r/blockheight, /r/blockhash/<h>, /r/block/<hash>, and same-origin /api/tx
// so EyeZero Signet inscriptions run with full active-block Merkle verification and 1-click Xverse browser mining.

import { createServer } from 'node:http';
import { bytesToHex, hexToBytes, taggedHash, taprootTweakPubkey } from '../engine/src/crypto.js';

const HEX64_RE = /^[0-9a-f]{64}$/;
const INSCRIPTION_ID_RE = /^[0-9a-f]{64}i\d+$/;
const MAX_BODY_BYTES = 512 * 1024;
const MAX_TX_POST_BYTES = 400 * 1024;
const MAX_RAW_BLOCK_BYTES = 4 * 1024 * 1024;
const FETCH_TIMEOUT_MS = 15_000;

function encodeVarIntBytes(n) {
  if (n < 0xfd) return Uint8Array.of(n);
  if (n <= 0xffff) return Uint8Array.of(0xfd, n & 0xff, (n >> 8) & 0xff);
  if (n <= 0xffffffff) return Uint8Array.of(0xfe, n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >>> 24) & 0xff);
  throw new Error(`Varint too large: ${n}`);
}

function cmpBytesLex(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}

function parseOrdEnvelopesWithMeta(scriptBytes) {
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
      const len = (scriptBytes[off] | (scriptBytes[off + 1] << 8) | (scriptBytes[off + 2] << 16) | (scriptBytes[off + 3] << 24)) >>> 0;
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

function extractTapscriptParts(vin) {
  const raw = Array.isArray(vin?.witness) ? vin.witness : [];
  if (raw.length < 2) return null;
  let len = raw.length;
  if (typeof raw[len - 1] === 'string' && raw[len - 1].slice(0, 2).toLowerCase() === '50') len -= 1;
  if (len < 2) return null;
  return { tapscript: hexToBytes(raw[len - 2]), controlBlock: hexToBytes(raw[len - 1]) };
}

function verifyControlBlock(controlBlock, tapscript, prevOutputKeyHex) {
  if (controlBlock.length < 33 || (controlBlock.length - 33) % 32 !== 0) return false;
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
  return bytesToHex(tweaked.xOnly) === prevOutputKeyHex && tweaked.parity === expectedParity;
}

export function createSignetGateway({
  esploraUrl = 'https://mempool.space/signet/api',
  defaultIndexId = null,
} = {}) {
  const base = esploraUrl.replace(/\/$/, '');
  const inscriptionCache = new Map();
  const blockHashCache = new Map();
  const rawBlockCache = new Map();
  let cachedTip = { height: null, at: 0 };

  function putBounded(map, k, v, max) {
    if (map.size >= max) map.delete(map.keys().next().value);
    map.set(k, v);
  }

  async function fetchEsplora(path, { asBytes = false, maxBytes = MAX_BODY_BYTES } = {}) {
    for (let attempt = 0; attempt <= 3; attempt++) {
      const r = await fetch(`${base}${path}`, { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
      if (r.status === 429 && attempt < 3) {
        await new Promise((res) => setTimeout(res, (attempt + 1) * 2000));
        continue;
      }
      if (!r.ok) {
        const err = new Error(`Esplora ${path} -> HTTP ${r.status}`);
        err.status = r.status;
        throw err;
      }
      const ab = await r.arrayBuffer();
      if (ab.byteLength > maxBytes) throw new Error(`Esplora ${path} exceeded ${maxBytes} B`);
      return asBytes ? Buffer.from(ab) : Buffer.from(ab).toString('utf8');
    }
    throw new Error(`Esplora ${path} exhausted retries`);
  }

  async function loadInscription(id) {
    if (inscriptionCache.has(id)) return inscriptionCache.get(id);
    const txid = id.slice(0, 64);
    const idx = Number(id.slice(65));
    const tx = JSON.parse(await fetchEsplora(`/tx/${txid}`, { maxBytes: 2 * 1024 * 1024 }));
    const confirmed = Boolean(tx?.status?.confirmed && Number.isInteger(tx.status.block_height) && tx.status.block_height >= 1);
    const height = confirmed ? tx.status.block_height : null;
    const blockhash = confirmed ? String(tx.status.block_hash || '').toLowerCase() : null;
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
      const err = new Error(`Inscription ${id} not found`);
      err.status = 404;
      throw err;
    }
    const spk = String(match.vin?.prevout?.scriptpubkey || '').toLowerCase();
    if (!/^5120[0-9a-f]{64}$/.test(spk) || !verifyControlBlock(match.parts.controlBlock, match.parts.tapscript, spk.slice(4))) {
      const err = new Error(`Inscription ${id} failed Taproot control-block verification`);
      err.status = 422;
      throw err;
    }
    const rec = {
      id,
      body: match.env.body,
      contentType: match.env.contentType,
      contentEncoding: match.env.contentEncoding,
      height,
      blockhash,
      number: 0,
    };
    if (confirmed) putBounded(inscriptionCache, id, rec, 512);
    return rec;
  }

  return createServer(async (req, res) => {
    try {
      const url = new URL(req.url || '/', 'http://localhost');
      const p = url.pathname;

      if (req.method === 'GET' && p === '/') {
        if (defaultIndexId && INSCRIPTION_ID_RE.test(defaultIndexId)) {
          res.writeHead(302, { location: `/content/${defaultIndexId}` });
          return res.end();
        }
        res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' });
        return res.end('EyeZero Signet Gateway running. Open /content/<inscription_id>.');
      }

      if (req.method === 'GET' && p.startsWith('/content/')) {
        const id = p.slice('/content/'.length).toLowerCase();
        if (!INSCRIPTION_ID_RE.test(id)) { res.writeHead(400); return res.end('invalid inscription id'); }
        const rec = await loadInscription(id);
        const headers = {
          'content-type': rec.contentType,
          'cache-control': rec.height ? 'public, max-age=31536000, immutable' : 'no-store',
        };
        if (rec.contentEncoding) headers['content-encoding'] = rec.contentEncoding;
        res.writeHead(200, headers);
        return res.end(rec.body);
      }

      if (req.method === 'GET' && p.startsWith('/r/inscription/')) {
        const id = p.slice('/r/inscription/'.length).toLowerCase();
        if (!INSCRIPTION_ID_RE.test(id)) { res.writeHead(400); return res.end('invalid inscription id'); }
        const rec = await loadInscription(id);
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ id: rec.id, height: rec.height, blockhash: rec.blockhash, number: rec.number }));
      }

      if (req.method === 'GET' && p === '/r/blockheight') {
        if (cachedTip.height === null || Date.now() - cachedTip.at > 5000) {
          const h = Number((await fetchEsplora('/blocks/tip/height')).trim());
          if (!Number.isInteger(h) || h < 1) throw new Error('Invalid tip height');
          cachedTip = { height: h, at: Date.now() };
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify(cachedTip.height));
      }

      if (req.method === 'GET' && p.startsWith('/r/blockhash/')) {
        const hStr = p.slice('/r/blockhash/'.length);
        if (!/^\d+$/.test(hStr)) { res.writeHead(400); return res.end('invalid height'); }
        const h = Number(hStr);
        let hash = blockHashCache.get(h);
        if (!hash) {
          hash = (await fetchEsplora(`/block-height/${h}`)).trim().toLowerCase();
          if (!HEX64_RE.test(hash)) throw new Error('Invalid blockhash');
          putBounded(blockHashCache, h, hash, 2048);
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify(hash));
      }

      if (req.method === 'GET' && p.startsWith('/r/block/')) {
        const hash = p.slice('/r/block/'.length).toLowerCase();
        if (!HEX64_RE.test(hash)) { res.writeHead(400); return res.end('invalid blockhash'); }
        let hex = rawBlockCache.get(hash);
        if (!hex) {
          const raw = await fetchEsplora(`/block/${hash}/raw`, { asBytes: true, maxBytes: MAX_RAW_BLOCK_BYTES });
          hex = raw.toString('hex');
          putBounded(rawBlockCache, hash, hex, 16);
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify(hex));
      }

      if (req.method === 'GET' && p.startsWith('/api/tx/')) {
        const rest = p.slice('/api/tx/'.length);
        const m = rest.match(/^([0-9a-f]{64})(\/status)?$/i);
        if (!m) { res.writeHead(400); return res.end('invalid txid'); }
        const txPath = `/tx/${m[1].toLowerCase()}${m[2] || ''}`;
        const body = await fetchEsplora(txPath, { maxBytes: 2 * 1024 * 1024 });
        res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
        return res.end(body);
      }

      if (req.method === 'POST' && p === '/api/tx') {
        const chunks = [];
        let total = 0;
        for await (const ch of req) {
          total += ch.length;
          if (total > MAX_TX_POST_BYTES) { res.writeHead(413); return res.end('tx too large'); }
          chunks.push(ch);
        }
        const rawHex = Buffer.concat(chunks).toString('utf8').trim();
        if (!/^[0-9a-fA-F]{120,}$/.test(rawHex) || rawHex.length % 2 !== 0) {
          res.writeHead(400);
          return res.end('invalid raw tx hex');
        }
        const r = await fetch(`${base}/tx`, {
          method: 'POST',
          headers: { 'content-type': 'text/plain' },
          body: rawHex,
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        const text = (await r.text()).trim();
        res.writeHead(r.status, { 'content-type': 'text/plain; charset=utf-8' });
        return res.end(text);
      }

      res.writeHead(404);
      res.end('not found');
    } catch (err) {
      res.writeHead(err?.status || 502, { 'content-type': 'text/plain; charset=utf-8' });
      res.end(err?.message || 'gateway error');
    }
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const args = process.argv.slice(2);
  let port = 8787;
  let host = '127.0.0.1';
  let indexId = null;
  let esploraUrl = 'https://mempool.space/signet/api';
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--port') port = Number(args[++i]);
    else if (args[i] === '--host') host = args[++i];
    else if (args[i] === '--index-id') indexId = args[++i];
    else if (args[i] === '--esplora-url') esploraUrl = args[++i];
  }
  const srv = createSignetGateway({ esploraUrl, defaultIndexId: indexId });
  srv.listen(port, host, () => {
    console.log(`EyeZero Signet Gateway listening on http://${host}:${port}${indexId ? ` (index=${indexId})` : ''}`);
  });
}
