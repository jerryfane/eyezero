#!/usr/bin/env node
// Zero-node Bitcoin Signet ord-compatible read & tx-relay gateway backed by Esplora (mempool.space/signet/api).
// Serves /content/<id>, /r/inscription/<id>, /r/blockheight, /r/blockhash/<h>, /r/block/<hash>, and same-origin /api/tx
// so EyeZero Signet inscriptions run with full active-block Merkle verification and 1-click Xverse browser mining.

import { createServer } from 'node:http';
import { brotliDecompressSync } from 'node:zlib';
import { decodeP2shAddress, decodeSegwitAddress } from '../engine/src/btc-htlc.js';
import { readResponseBounded, selectVerifiedOrdEnvelope } from './ord-esplora.mjs';

const HEX64_RE = /^[0-9a-f]{64}$/;
const INSCRIPTION_ID_RE = /^[0-9a-f]{64}i\d+$/;
const MAX_BODY_BYTES = 512 * 1024;
const MAX_TX_JSON_BYTES = 2 * 1024 * 1024;
const MAX_TX_RAW_BYTES = 400 * 1024; // Bitcoin standard 400k weight / 400 KiB raw binary tx
const MAX_TX_POST_HEX_BYTES = MAX_TX_RAW_BYTES * 2 + 1024; // Hex encoding is 2 UTF-8 bytes per raw byte
const MAX_RELAY_RESPONSE_BYTES = 16 * 1024;
const MAX_RAW_BLOCK_BYTES = 4 * 1024 * 1024;
const MAX_BLOCK_TXIDS_BYTES = 4 * 1024 * 1024;
const FETCH_TIMEOUT_MS = 15_000;

const ACTIVE_MARKUP_RE = /(?:^|\/)(?:html|xhtml\+xml|svg\+xml|xml)(?:$|[;\s])/i;
const SCRIPT_MEDIA_RE = /(?:^|\/)(?:javascript|ecmascript|x-javascript)(?:$|[;\s])/i;
const JSON_MEDIA_RE = /(?:^|\/)json(?:$|[;\s])/i;
const APP_CSP = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline'",
  "connect-src 'self' https: wss:",
  "img-src 'self' data:",
  "object-src 'none'",
  "base-uri 'none'",
  "frame-ancestors 'none'",
].join('; ');
const SANDBOX_CSP = "default-src 'none'; sandbox";

function decodeInscriptionText(rec) {
  const buf = rec.contentEncoding === 'br' ? brotliDecompressSync(rec.body) : rec.body;
  return buf.toString('utf8');
}

function extractPinnedSubresourceIds(htmlText) {
  const ids = new Set();
  const re = /\/content\/([0-9a-f]{64}i\d+)/gi;
  let m;
  while ((m = re.exec(htmlText)) !== null) ids.add(m[1].toLowerCase());
  return ids;
}

export function createSignetGateway({
  esploraUrl = 'https://mempool.space/signet/api',
  defaultIndexId = null,
  allowedAppIds = [],
} = {}) {
  const base = esploraUrl.replace(/\/$/, '');
  const pinnedIndexId = typeof defaultIndexId === 'string' && INSCRIPTION_ID_RE.test(defaultIndexId.toLowerCase())
    ? defaultIndexId.toLowerCase()
    : null;
  const approvedSubresourceIds = new Set(
    (Array.isArray(allowedAppIds) ? allowedAppIds : [])
      .map((id) => String(id || '').toLowerCase())
      .filter((id) => INSCRIPTION_ID_RE.test(id)),
  );
  let pinnedIndexScanned = false;

  // Immutable-only caches (keyed strictly by cryptographic blockhash or confirmed id:blockhash)
  const confirmedBodyCache = new Map(); // `${id}:${blockhash}` -> { id, body, contentType, contentEncoding }
  const rawBlockCache = new Map();      // blockhash -> raw block hex
  const blockTxidsCache = new Map();    // blockhash -> Map<txid, txIndex>

  function putBounded(map, k, v, max) {
    if (map.size >= max) map.delete(map.keys().next().value);
    map.set(k, v);
  }

  async function fetchEsplora(path, { asBytes = false, maxBytes = MAX_BODY_BYTES, method = 'GET', headers, body } = {}) {
    for (let attempt = 0; attempt <= 3; attempt++) {
      const r = await fetch(`${base}${path}`, {
        method,
        headers,
        body,
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      });
      if ((r.status === 429 || r.status === 503) && attempt < 3 && method === 'GET') {
        const retryAfter = Number(r.headers.get('retry-after'));
        await r.body?.cancel?.().catch(() => {});
        const waitMs = Number.isFinite(retryAfter) && retryAfter > 0
          ? Math.min(retryAfter * 1000, 10_000)
          : (attempt + 1) * 1500;
        await new Promise((res) => setTimeout(res, waitMs));
        continue;
      }
      if (!r.ok) {
        const errBuf = await readResponseBounded(r, 4096, `Esplora error ${path}`).catch(() => Buffer.alloc(0));
        const err = new Error(errBuf.toString('utf8').trim() || `Esplora ${path} -> HTTP ${r.status}`);
        err.status = r.status;
        throw err;
      }
      const buf = await readResponseBounded(r, maxBytes, `Esplora ${path}`);
      return asBytes ? buf : buf.toString('utf8');
    }
    const err = new Error(`Esplora ${path} exhausted retries`);
    err.status = 502;
    throw err;
  }

  async function getBlockTxIndexMap(blockhash) {
    if (blockTxidsCache.has(blockhash)) return blockTxidsCache.get(blockhash);
    const list = JSON.parse(await fetchEsplora(`/block/${blockhash}/txids`, { maxBytes: MAX_BLOCK_TXIDS_BYTES }));
    if (!Array.isArray(list)) {
      const err = new Error(`Invalid /block/${blockhash}/txids payload`);
      err.status = 502;
      throw err;
    }
    const map = new Map();
    for (let i = 0; i < list.length; i++) {
      if (typeof list[i] === 'string') map.set(list[i].toLowerCase(), i);
    }
    putBounded(blockTxidsCache, blockhash, map, 256);
    return map;
  }

  async function getLiveTxStatus(txid) {
    const st = JSON.parse(await fetchEsplora(`/tx/${txid}/status`, { maxBytes: 16 * 1024 }));
    const confirmed = Boolean(st?.confirmed && Number.isInteger(st.block_height) && st.block_height >= 1 && typeof st.block_hash === 'string' && HEX64_RE.test(st.block_hash.toLowerCase()));
    return {
      confirmed,
      height: confirmed ? st.block_height : null,
      blockhash: confirmed ? st.block_hash.toLowerCase() : null,
    };
  }

  async function loadInscription(id, { includeOrder = false } = {}) {
    const txid = id.slice(0, 64);
    const insIdx = Number(id.slice(65));
    const status = await getLiveTxStatus(txid);

    let bodyRec = status.confirmed ? confirmedBodyCache.get(`${id}:${status.blockhash}`) : null;
    if (!bodyRec) {
      const tx = JSON.parse(await fetchEsplora(`/tx/${txid}`, { maxBytes: MAX_TX_JSON_BYTES }));
      if (typeof tx?.txid === 'string' && tx.txid.toLowerCase() !== txid) {
        const err = new Error(`Upstream /tx/${txid} returned mismatched txid ${tx.txid}`);
        err.status = 502;
        throw err;
      }
      const selected = selectVerifiedOrdEnvelope(tx, insIdx);
      if (!selected.ok) {
        const err = new Error(selected.error);
        err.status = selected.status;
        throw err;
      }
      bodyRec = {
        id,
        body: selected.body,
        contentType: selected.contentType,
        contentEncoding: selected.contentEncoding,
      };
      if (status.confirmed) {
        putBounded(confirmedBodyCache, `${id}:${status.blockhash}`, bodyRec, 512);
      }
    }

    let number = null;
    if (includeOrder && status.confirmed) {
      const txMap = await getBlockTxIndexMap(status.blockhash);
      const txIndex = txMap.get(txid);
      if (Number.isInteger(txIndex) && txIndex >= 0 && txIndex < 100_000 && insIdx < 1000) {
        const candidateNum = (status.height * 100_000 + txIndex) * 1000 + insIdx;
        if (Number.isSafeInteger(candidateNum)) number = candidateNum;
      }
    }

    return {
      ...bodyRec,
      confirmed: status.confirmed,
      height: status.height,
      blockhash: status.blockhash,
      number,
    };
  }

  async function ensurePinnedSubresourcesLoaded() {
    if (!pinnedIndexId || pinnedIndexScanned) return;
    try {
      const indexRec = await loadInscription(pinnedIndexId);
      for (const subId of extractPinnedSubresourceIds(decodeInscriptionText(indexRec))) {
        approvedSubresourceIds.add(subId);
      }
      pinnedIndexScanned = true;
    } catch {
      // Leave unscanned so a later request can retry once upstream recovers
    }
  }

  return createServer(async (req, res) => {
    try {
      const url = new URL(req.url || '/', 'http://localhost');
      const p = url.pathname;

      if (req.method === 'GET' && p === '/') {
        if (pinnedIndexId) {
          res.writeHead(302, { location: `/content/${pinnedIndexId}`, 'cache-control': 'no-store' });
          return res.end();
        }
        res.writeHead(200, {
          'content-type': 'text/plain; charset=utf-8',
          'x-content-type-options': 'nosniff',
          'content-security-policy': SANDBOX_CSP,
        });
        return res.end('EyeZero Signet Gateway running. Start with --index-id <inscription_id> to serve the pinned EyeZero app.');
      }

      if (req.method === 'GET' && p.startsWith('/content/')) {
        const id = p.slice('/content/'.length).toLowerCase();
        if (!INSCRIPTION_ID_RE.test(id)) {
          res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8', 'x-content-type-options': 'nosniff' });
          return res.end('invalid inscription id');
        }
        const rec = await loadInscription(id);

        if (pinnedIndexId && id === pinnedIndexId) {
          if (!pinnedIndexScanned) {
            try {
              for (const subId of extractPinnedSubresourceIds(decodeInscriptionText(rec))) {
                approvedSubresourceIds.add(subId);
              }
              pinnedIndexScanned = true;
            } catch {}
          }
          const headers = {
            'content-type': rec.contentType || 'text/html; charset=utf-8',
            'x-content-type-options': 'nosniff',
            'referrer-policy': 'no-referrer',
            'content-security-policy': APP_CSP,
            'cache-control': rec.confirmed ? 'public, max-age=31536000, immutable' : 'no-store',
          };
          if (rec.contentEncoding) headers['content-encoding'] = rec.contentEncoding;
          res.writeHead(200, headers);
          return res.end(rec.body);
        }

        // Isolate non-pinned inscription content from the wallet application origin
        const media = String(rec.contentType || 'application/octet-stream').trim();
        if (ACTIVE_MARKUP_RE.test(media)) {
          res.writeHead(403, {
            'content-type': 'text/plain; charset=utf-8',
            'x-content-type-options': 'nosniff',
            'content-security-policy': SANDBOX_CSP,
            'cache-control': 'no-store',
          });
          return res.end('Untrusted active HTML/SVG/XML inscription content is blocked on the wallet application origin.');
        }
        if (SCRIPT_MEDIA_RE.test(media)) {
          await ensurePinnedSubresourcesLoaded();
          if (!approvedSubresourceIds.has(id)) {
            res.writeHead(403, {
              'content-type': 'text/plain; charset=utf-8',
              'x-content-type-options': 'nosniff',
              'content-security-policy': SANDBOX_CSP,
              'cache-control': 'no-store',
            });
            return res.end('Untrusted JavaScript inscription is not in the pinned application allowlist.');
          }
        }
        const safeContentType = SCRIPT_MEDIA_RE.test(media)
          ? 'text/javascript; charset=utf-8'
          : JSON_MEDIA_RE.test(media)
            ? 'application/json; charset=utf-8'
            : 'application/octet-stream';
        const headers = {
          'content-type': safeContentType,
          'x-content-type-options': 'nosniff',
          'referrer-policy': 'no-referrer',
          'content-security-policy': SANDBOX_CSP,
          'cache-control': rec.confirmed ? 'public, max-age=31536000, immutable' : 'no-store',
        };
        if (rec.contentEncoding) headers['content-encoding'] = rec.contentEncoding;
        res.writeHead(200, headers);
        return res.end(rec.body);
      }

      if (req.method === 'GET' && p.startsWith('/r/inscription/')) {
        const id = p.slice('/r/inscription/'.length).toLowerCase();
        if (!INSCRIPTION_ID_RE.test(id)) {
          res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8', 'x-content-type-options': 'nosniff' });
          return res.end('invalid inscription id');
        }
        const rec = await loadInscription(id, { includeOrder: true });
        res.writeHead(200, {
          'content-type': 'application/json',
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff',
        });
        return res.end(JSON.stringify({ id: rec.id, height: rec.height, blockhash: rec.blockhash, number: rec.number }));
      }

      if (req.method === 'GET' && (p === '/r/blockheight' || p === '/api/blocks/tip/height')) {
        const h = Number((await fetchEsplora('/blocks/tip/height', { maxBytes: 64 })).trim());
        if (!Number.isInteger(h) || h < 1) throw new Error('Invalid tip height');
        res.writeHead(200, {
          'content-type': 'application/json',
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff',
        });
        return res.end(JSON.stringify(h));
      }

      if (req.method === 'GET' && p.startsWith('/r/blockhash/')) {
        const hStr = p.slice('/r/blockhash/'.length);
        if (!/^\d+$/.test(hStr)) {
          res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8', 'x-content-type-options': 'nosniff' });
          return res.end('invalid height');
        }
        const h = Number(hStr);
        // Never permanently cache mutable height -> active blockhash mappings (reorg safety)
        const hash = (await fetchEsplora(`/block-height/${h}`, { maxBytes: 128 })).trim().toLowerCase();
        if (!HEX64_RE.test(hash)) throw new Error('Invalid blockhash');
        res.writeHead(200, {
          'content-type': 'application/json',
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff',
        });
        return res.end(JSON.stringify(hash));
      }

      if (req.method === 'GET' && p.startsWith('/r/block/')) {
        const hash = p.slice('/r/block/'.length).toLowerCase();
        if (!HEX64_RE.test(hash)) {
          res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8', 'x-content-type-options': 'nosniff' });
          return res.end('invalid blockhash');
        }
        let hex = rawBlockCache.get(hash);
        if (!hex) {
          const raw = await fetchEsplora(`/block/${hash}/raw`, { asBytes: true, maxBytes: MAX_RAW_BLOCK_BYTES });
          hex = raw.toString('hex');
          putBounded(rawBlockCache, hash, hex, 16);
        }
        res.writeHead(200, {
          'content-type': 'application/json',
          'cache-control': 'public, max-age=31536000, immutable',
          'x-content-type-options': 'nosniff',
        });
        return res.end(JSON.stringify(hex));
      }

      if (req.method === 'GET' && p.startsWith('/api/address/')) {
        const rest = p.slice('/api/address/'.length);
        const m = rest.match(/^([^/]+)\/(utxo|txs)$/);
        if (!m) {
          res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8', 'x-content-type-options': 'nosniff' });
          return res.end('invalid address path');
        }
        const rawAddr = m[1];
        const kind = m[2];
        let addr;
        try {
          decodeSegwitAddress(rawAddr, 'signet');
          addr = rawAddr.toLowerCase();
        } catch {
          try {
            decodeP2shAddress(rawAddr, 'signet');
            addr = rawAddr;
          } catch {
            res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8', 'x-content-type-options': 'nosniff' });
            return res.end('invalid Signet address');
          }
        }
        const rawBody = await fetchEsplora(`/address/${addr}/${kind}`, {
          maxBytes: kind === 'txs' ? MAX_TX_JSON_BYTES : MAX_BODY_BYTES,
        });
        const parsed = JSON.parse(rawBody);
        if (!Array.isArray(parsed)) {
          res.writeHead(502, { 'content-type': 'text/plain; charset=utf-8', 'x-content-type-options': 'nosniff' });
          return res.end(`invalid upstream ${kind} response`);
        }
        res.writeHead(200, {
          'content-type': 'application/json',
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff',
        });
        return res.end(JSON.stringify(parsed));
      }

      if (req.method === 'GET' && p.startsWith('/api/tx/')) {
        const rest = p.slice('/api/tx/'.length);
        const m = rest.match(/^([0-9a-f]{64})(\/status)?$/i);
        if (!m) {
          res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8', 'x-content-type-options': 'nosniff' });
          return res.end('invalid txid');
        }
        const txPath = `/tx/${m[1].toLowerCase()}${m[2] || ''}`;
        const body = await fetchEsplora(txPath, { maxBytes: MAX_TX_JSON_BYTES });
        res.writeHead(200, {
          'content-type': 'application/json',
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff',
        });
        return res.end(body);
      }

      if (req.method === 'POST' && p === '/api/tx') {
        const chunks = [];
        let total = 0;
        for await (const ch of req) {
          total += ch.length;
          if (total > MAX_TX_POST_HEX_BYTES) {
            res.writeHead(413, { 'content-type': 'text/plain; charset=utf-8', 'x-content-type-options': 'nosniff' });
            return res.end(`tx hex too large (max ${MAX_TX_RAW_BYTES} raw bytes)`);
          }
          chunks.push(ch);
        }
        const rawHex = Buffer.concat(chunks, total).toString('utf8').trim();
        if (!/^[0-9a-fA-F]{120,}$/.test(rawHex) || rawHex.length % 2 !== 0 || rawHex.length / 2 > MAX_TX_RAW_BYTES) {
          res.writeHead(rawHex.length / 2 > MAX_TX_RAW_BYTES ? 413 : 400, {
            'content-type': 'text/plain; charset=utf-8',
            'x-content-type-options': 'nosniff',
          });
          return res.end('invalid raw tx hex');
        }
        const r = await fetch(`${base}/tx`, {
          method: 'POST',
          headers: { 'content-type': 'text/plain' },
          body: rawHex,
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        const respBuf = await readResponseBounded(r, MAX_RELAY_RESPONSE_BYTES, 'Esplora POST /tx');
        res.writeHead(r.status, {
          'content-type': 'text/plain; charset=utf-8',
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff',
        });
        return res.end(respBuf.toString('utf8').trim());
      }

      res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8', 'x-content-type-options': 'nosniff' });
      res.end('not found');
    } catch (err) {
      res.writeHead(err?.status || 502, {
        'content-type': 'text/plain; charset=utf-8',
        'cache-control': 'no-store',
        'x-content-type-options': 'nosniff',
      });
      res.end(err?.message || 'gateway error');
    }
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const args = process.argv.slice(2);
  let port = 8787;
  let host = '127.0.0.1';
  let indexId = null;
  const allowIds = [];
  let esploraUrl = 'https://mempool.space/signet/api';
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--port') port = Number(args[++i]);
    else if (args[i] === '--host') host = args[++i];
    else if (args[i] === '--index-id') indexId = args[++i];
    else if (args[i] === '--allow-id') allowIds.push(args[++i]);
    else if (args[i] === '--esplora-url') esploraUrl = args[++i];
  }
  const srv = createSignetGateway({ esploraUrl, defaultIndexId: indexId, allowedAppIds: allowIds });
  srv.listen(port, host, () => {
    console.log(`EyeZero Signet Gateway listening on http://${host}:${port}${indexId ? ` (index=${indexId})` : ''}`);
  });
}
