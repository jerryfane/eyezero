import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { runInNewContext } from 'node:vm';
import * as E from '../engine/src/index.js';
import { createSignetGateway } from '../scripts/signet-gateway.mjs';

function nodeSha256(...bufs) {
  const h = createHash('sha256');
  for (const b of bufs) h.update(b);
  return h.digest();
}

function nodeTaggedHash(tag, ...bufs) {
  const tagHash = nodeSha256(Buffer.from(tag, 'utf8'));
  return nodeSha256(tagHash, tagHash, ...bufs);
}

function nodeVarInt(n) {
  if (n < 0xfd) return Buffer.from([n]);
  if (n <= 0xffff) { const b = Buffer.alloc(3); b[0] = 0xfd; b.writeUInt16LE(n, 1); return b; }
  const b = Buffer.alloc(5); b[0] = 0xfe; b.writeUInt32LE(n, 1); return b;
}

// 100% independent BIP-341 Tapscript SIGHASH_DEFAULT implementation using Node's OpenSSL SHA-256
function independentBip341TapscriptSighash({
  version, lockTime, prevTxidLE, prevVout, sequence, prevAmount, prevScriptPubKey, outAmount, outScriptPubKey, tapscript,
}) {
  const u32 = (v) => { const b = Buffer.alloc(4); b.writeUInt32LE(v >>> 0, 0); return b; };
  const u64 = (v) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(v), 0); return b; };
  const leafHash = nodeTaggedHash('TapLeaf', Buffer.from([0xc0]), nodeVarInt(tapscript.length), Buffer.from(tapscript));
  const shaPrevouts = nodeSha256(Buffer.from(prevTxidLE), u32(prevVout));
  const shaAmounts = nodeSha256(u64(prevAmount));
  const shaSpks = nodeSha256(nodeVarInt(prevScriptPubKey.length), Buffer.from(prevScriptPubKey));
  const shaSeqs = nodeSha256(u32(sequence));
  const shaOuts = nodeSha256(u64(outAmount), nodeVarInt(outScriptPubKey.length), Buffer.from(outScriptPubKey));
  return new Uint8Array(nodeTaggedHash(
    'TapSighash',
    Buffer.from([0x00, 0x00]),
    u32(version),
    u32(lockTime),
    shaPrevouts,
    shaAmounts,
    shaSpks,
    shaSeqs,
    shaOuts,
    Buffer.from([0x02]),
    u32(0),
    leafHash,
    Buffer.from([0x00]),
    u32(0xffffffff),
  ));
}

function doubleSha256ReversedHex(bytes) {
  const h = E.sha256(E.sha256(bytes));
  const rev = new Uint8Array(32);
  for (let i = 0; i < 32; i++) rev[i] = h[31 - i];
  return E.bytesToHex(rev);
}

function parseSingleInputSegwitTx(rawHex) {
  const b = E.hexToBytes(rawHex.toLowerCase());
  let off = 0;
  const readU32 = () => {
    const v = (b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24)) >>> 0;
    off += 4;
    return v;
  };
  const readU64 = () => {
    let v = 0n;
    for (let i = 0; i < 8; i++) v |= BigInt(b[off + i]) << BigInt(8 * i);
    off += 8;
    return v;
  };
  const readVarInt = () => {
    const f = b[off++];
    if (f < 0xfd) return f;
    if (f === 0xfd) { const v = b[off] | (b[off + 1] << 8); off += 2; return v; }
    if (f === 0xfe) return readU32();
    throw new Error('64-bit varint unsupported');
  };
  const version = readU32();
  assert.equal(b[off], 0x00, 'missing segwit marker');
  assert.equal(b[off + 1], 0x01, 'missing segwit flag');
  off += 2;
  const bodyStart = off;
  const vinCount = readVarInt();
  assert.equal(vinCount, 1);
  const prevTxidLE = b.subarray(off, off + 32); off += 32;
  const prevVout = readU32();
  const scriptSigLen = readVarInt();
  off += scriptSigLen;
  const sequence = readU32();
  const voutCount = readVarInt();
  assert.equal(voutCount, 1);
  const outAmount = readU64();
  const outSpkLen = readVarInt();
  const outScriptPubKey = b.subarray(off, off + outSpkLen); off += outSpkLen;
  const bodyEnd = off;
  const witCount = readVarInt();
  const witness = [];
  for (let i = 0; i < witCount; i++) {
    const len = readVarInt();
    witness.push(b.subarray(off, off + len));
    off += len;
  }
  const lockTime = readU32();
  assert.equal(off, b.length, 'trailing bytes in raw tx');
  const legacy = E.concatBytes(E.u32LE(version), b.subarray(bodyStart, bodyEnd), E.u32LE(lockTime));
  return {
    version,
    prevTxidLE,
    prevVout,
    sequence,
    outAmount,
    outScriptPubKey,
    witness,
    lockTime,
    txid: doubleSha256ReversedHex(legacy),
  };
}

function loadUiMinerHarness(overrides = {}) {
  const html = readFileSync(new URL('../ui/index.html', import.meta.url), 'utf8');
  const psStart = html.indexOf('    // Scoped Browser Persistence');
  const psEnd = html.indexOf('    // End Scoped Browser Persistence');
  assert(psStart > 0 && psEnd > psStart, 'Could not locate Scoped Browser Persistence section in ui/index.html');
  const swStart = html.indexOf('    function randomHex32()');
  const swEnd = html.indexOf('    let localWallet = createSessionWallet();');
  assert(swStart > 0 && swEnd > swStart, 'Could not locate createSessionWallet in ui/index.html');
  const spvCacheStart = html.indexOf('    // SPV BTC Block Hash Cache');
  const spvCacheEnd = html.indexOf('    // End SPV BTC Block Hash Cache');
  assert(spvCacheStart > 0 && spvCacheEnd > spvCacheStart, 'Could not locate SPV BTC Block Hash Cache in ui/index.html');
  const xvStart = html.indexOf('    // Xverse Bitcoin Wallet Integration');
  const navStart = html.indexOf('    // Navigation');
  assert(xvStart > 0 && navStart > xvStart, 'Could not locate Xverse + browser miner section in ui/index.html');
  const code = html.slice(psStart, psEnd) + '\n' + html.slice(swStart, swEnd) + '\n' + html.slice(spvCacheStart, spvCacheEnd) + '\n' + html.slice(xvStart, navStart);

  const msgs = [];
  const domNodes = {
    'signet-mine-btn': { hidden: false, disabled: false, title: '', textContent: '' },
    'signet-miner-card': { hidden: false, children: [], replaceChildren(...kids) { this.children = kids; } },
    'mine-nav-dot': { hidden: true },
    'mine-kpis': { children: [], replaceChildren(...kids) { this.children = kids; } },
    'mine-control-card': { children: [], replaceChildren(...kids) { this.children = kids; } },
    'mine-fuel-card': { children: [], replaceChildren(...kids) { this.children = kids; } },
    'mine-log-card': { children: [], replaceChildren(...kids) { this.children = kids; } },
  };
  const ctx = {
    E,
    window: { self: null, top: null },
    crypto: globalThis.crypto,
    fetch: overrides.fetch ?? globalThis.fetch,
    AbortController,
    AbortSignal,
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    Date,
    URL,
    Blob: globalThis.Blob,
    atob: globalThis.atob,
    Object,
    Uint8Array,
    BigInt,
    Number,
    String,
    Math,
    JSON,
    Array,
    Map,
    Set,
    Error,
    Promise,
    HEX64_RE: /^[0-9a-f]{64}$/,
    BOOT: { network: 'signet' },
    DEMO_MODE: false,
    PARAMS: E.V1_SIGNET_PARAMS,
    FETCH_TIMEOUT_MS: 5000,
    $: (id) => domNodes[id] ?? null,
    el: (tag, attrs, ...kids) => ({ tag, attrs, kids, replaceChildren(...next) { this.kids = next; } }),
    fmtI0: () => '0',
    shortId: (s) => String(s || '').slice(0, 8),
    showMsg: (_id, msg, cls) => msgs.push({ msg, cls }),
    isSimulatedView: () => Boolean(ctx.simActive),
    simActive: false,
    ordState: null,
    ordBtcHeight: 333110,
    ordConfirmationVerified: true,
    genesisIdPinned: `${'11'.repeat(32)}i0`,
    pendingBySlot: new Map(),
    entmootNet: null,
    activePersona: { pk: E.getPublicKeyHex('11'.repeat(32)) },
    enqueueTipHint: () => {},
    fetchJson: async (url) => {
      const r = await ctx.fetch(url);
      if (!r.ok) { const e = new Error(`HTTP ${r.status}`); e.status = r.status; throw e; }
      return r.json();
    },
    replayVerifiedChainFromOrd: async () => ({
      confirmationVerified: true,
      state: { tipId: ctx.signetMinerState?.inscriptionId, height: ctx.signetMinerState?.announcement?.h },
    }),
    renderAll: () => {},
    renderXverseUi: () => {},
    setPage: () => {},
    findVerifiedFillForHtlc: () => null,
    activeState: () => ctx.ordState,
    ...overrides,
  };
  ctx.window.self = ctx.window;
  if (!('top' in (overrides.window || {})) || ctx.window.top === null) ctx.window.top = ctx.window;
  if (!ctx.window.location) ctx.window.location = { hostname: 'eyezero-signet.themartian.app', protocol: 'https:' };

  runInNewContext(
    code + `\n;this.__api = {
      xverseState,
      signetMinerState,
      fuelWalletState,
      createSessionWallet,
      connectXverse,
      disconnectXverse,
      trySilentReconnectXverse,
      resetXverseSession,
      ensureFuelWallet,
      importFuelWalletKeyHex,
      persistGet,
      persistSet,
      persistRemove,
      isKeyPersisted,
      parseManagedStorageEventKey,
      storageKey,
      userSettings,
      saveUserSettings,
      resetUserSettings,
      ordUrl,
      ordDisplayOrigin,
      esploraUrl,
      normalizeSettingHttpUrl,
      normalizeSettingFeeRate,
      normalizeSettingEntmootAddr,
      refreshFuelWalletUtxos,
      selectFuelUtxosForTarget,
      waitForCommitVisibleOnRelay,
      postRevealWithPropagationRetry,
      canRetryBrowserReveal,
      retryBrowserRevealBroadcast,
      copyText,
      fundFuelWalletFromXverse,
      withdrawFuelWalletTo,
      startContinuousSignetMining,
      stopContinuousSignetMining,
      renderSignetMinerUi,
      deriveBrowserCommitOutput,
      estimateBrowserRevealSizes,
      findCommitVoutInRawTxHex,
      grindAndSignBrowserRevealTx,
      getSignetMinerEligibility,
      postSameOriginRawTx,
      startSignetMinerConfirmPoll,
      stopSignetMinerConfirmPoll,
      mineSignetBlockWithXverse,
    };`,
    ctx,
  );
  ctx.__api.msgs = msgs;
  ctx.__api.domNodes = domNodes;
  ctx.__api.ctx = ctx;
  return ctx.__api;
}

describe('1-click Xverse Signet browser miner and zero-node Signet gateway', () => {
  it('derives Taproot commit, grinds & signs BIP-341 reveal verified from raw bytes, and validates gateway isolation/reorgs/order/size', async () => {
    const api = loadUiMinerHarness();
    const revealPriv = new Uint8Array(randomBytes(32));
    const blockBody = { v: 1, h: 1, prev: `${'ab'.repeat(32)}i0`, btcRef: { h: 333109, hash: '00'.repeat(32) }, txs: [] };
    const bodyBytes = E.utf8ToBytes(JSON.stringify(blockBody));
    const commit = api.deriveBrowserCommitOutput(revealPriv, bodyBytes, 'application/json');

    const dec = E.decodeSegwitAddress(commit.commitAddress, 'signet');
    assert.equal(dec.witnessVersion, 1);
    assert.equal(E.bytesToHex(dec.program), commit.commitSpkHex.slice(4));

    const destAddr = E.encodeSegwitAddress('tb', 1, E.getPublicKey(new Uint8Array(randomBytes(32))));
    const outSpk = E.addressToScriptPubKey(destAddr, 'signet');
    const sizes = api.estimateBrowserRevealSizes(commit.tapscript.length, outSpk.length, commit.controlBlock.length);
    const commitAmt = 546 + Math.max(200, Math.ceil(sizes.vsize * 2));
    const target = E.bitsToTarget(8);

    const rev = await api.grindAndSignBrowserRevealTx({
      commitTxid: 'de'.repeat(32),
      commitVout: 0,
      commitAmountSats: commitAmt,
      commitSpk: commit.commitSpk,
      outAmountSats: 546,
      outSpk,
      tapscript: commit.tapscript,
      leafHash: commit.leafHash,
      controlBlock: commit.controlBlock,
      revealPrivKey: revealPriv,
      revealPubKey: commit.revealPubKey,
      currentBtcHeight: 333110,
      target,
    });

    // Independently parse raw signed reveal bytes and cryptographically verify txid + BIP-341 Schnorr signature!
    const parsed = parseSingleInputSegwitTx(rev.revealHex);
    assert.equal(parsed.txid, rev.revealTxid);
    assert(E.meetsTarget(`${parsed.txid}i0`, target));
    assert.equal(parsed.witness.length, 3);
    const [sigBytes, tapscriptBytes, controlBlockBytes] = parsed.witness;
    assert.equal(sigBytes.length, 64);
    assert.equal(E.bytesToHex(tapscriptBytes), E.bytesToHex(commit.tapscript));
    assert.equal(E.bytesToHex(controlBlockBytes), E.bytesToHex(commit.controlBlock));
    const independentSighash = independentBip341TapscriptSighash({
      version: parsed.version,
      lockTime: parsed.lockTime,
      prevTxidLE: parsed.prevTxidLE,
      prevVout: parsed.prevVout,
      sequence: parsed.sequence,
      prevAmount: BigInt(commitAmt),
      prevScriptPubKey: commit.commitSpk,
      outAmount: parsed.outAmount,
      outScriptPubKey: parsed.outScriptPubKey,
      tapscript: tapscriptBytes,
    });
    assert.equal(E.schnorrVerify(independentSighash, commit.revealPubKey, sigBytes), true);

    // Build a second valid same-block inscription + an untrusted HTML inscription + a pinned HTML index
    const secondPriv = new Uint8Array(randomBytes(32));
    const secondCommit = api.deriveBrowserCommitOutput(secondPriv, E.utf8ToBytes(JSON.stringify({ ...blockBody, nonce: 2 })), 'application/json');
    const secondRev = await api.grindAndSignBrowserRevealTx({
      commitTxid: 'ef'.repeat(32),
      commitVout: 0,
      commitAmountSats: commitAmt,
      commitSpk: secondCommit.commitSpk,
      outAmountSats: 546,
      outSpk,
      tapscript: secondCommit.tapscript,
      leafHash: secondCommit.leafHash,
      controlBlock: secondCommit.controlBlock,
      revealPrivKey: secondPriv,
      revealPubKey: secondCommit.revealPubKey,
      currentBtcHeight: 333110,
      target,
    });
    const parsedSecond = parseSingleInputSegwitTx(secondRev.revealHex);

    const evilPriv = new Uint8Array(randomBytes(32));
    const evilCommit = api.deriveBrowserCommitOutput(evilPriv, E.utf8ToBytes('<script>alert(1)</script>'), 'text/html');
    const evilTxid = 'aa'.repeat(32);

    const pinnedPriv = new Uint8Array(randomBytes(32));
    const pinnedCommit = api.deriveBrowserCommitOutput(pinnedPriv, E.utf8ToBytes('<!doctype html><html><body>ok</body></html>'), 'text/html');
    const pinnedTxid = 'bb'.repeat(32);

    let activeBlockHash = 'cc'.repeat(32);
    let revConfirmed = true;
    const mockEsplora = createServer(async (req, res) => {
      if (req.url === '/blocks/tip/height') { res.writeHead(200); return res.end('333110'); }
      if (req.url === '/block-height/333110') { res.writeHead(200); return res.end(activeBlockHash); }
      if (req.url === `/block/${activeBlockHash}/txids`) {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify(['00'.repeat(32), rev.revealTxid, secondRev.revealTxid, evilTxid, pinnedTxid]));
      }
      if (req.url === `/tx/${rev.revealTxid}/status`) {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify(revConfirmed ? { confirmed: true, block_height: 333110, block_hash: activeBlockHash } : { confirmed: false }));
      }
      if (req.url === `/tx/${rev.revealTxid}`) {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({
          txid: rev.revealTxid,
          status: revConfirmed ? { confirmed: true, block_height: 333110, block_hash: activeBlockHash } : { confirmed: false },
          vin: [{
            prevout: { scriptpubkey: commit.commitSpkHex },
            witness: parsed.witness.map((w) => E.bytesToHex(w)),
          }],
        }));
      }
      if (req.url === `/tx/${secondRev.revealTxid}/status`) {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ confirmed: true, block_height: 333110, block_hash: activeBlockHash }));
      }
      if (req.url === `/tx/${secondRev.revealTxid}`) {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({
          txid: secondRev.revealTxid,
          status: { confirmed: true, block_height: 333110, block_hash: activeBlockHash },
          vin: [{
            prevout: { scriptpubkey: secondCommit.commitSpkHex },
            witness: parsedSecond.witness.map((w) => E.bytesToHex(w)),
          }],
        }));
      }
      if (req.url === `/tx/${evilTxid}/status` || req.url === `/tx/${pinnedTxid}/status`) {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ confirmed: true, block_height: 333110, block_hash: activeBlockHash }));
      }
      if (req.url === `/tx/${evilTxid}`) {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({
          txid: evilTxid,
          status: { confirmed: true, block_height: 333110, block_hash: activeBlockHash },
          vin: [{
            prevout: { scriptpubkey: evilCommit.commitSpkHex },
            witness: [E.bytesToHex(sigBytes), E.bytesToHex(evilCommit.tapscript), E.bytesToHex(evilCommit.controlBlock)],
          }],
        }));
      }
      if (req.url === `/tx/${pinnedTxid}`) {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({
          txid: pinnedTxid,
          status: { confirmed: true, block_height: 333110, block_hash: activeBlockHash },
          vin: [{
            prevout: { scriptpubkey: pinnedCommit.commitSpkHex },
            witness: [E.bytesToHex(sigBytes), E.bytesToHex(pinnedCommit.tapscript), E.bytesToHex(pinnedCommit.controlBlock)],
          }],
        }));
      }
      if (req.method === 'POST' && req.url === '/tx') {
        const chunks = [];
        for await (const ch of req) chunks.push(ch);
        const postedHex = Buffer.concat(chunks).toString('utf8').trim();
        // Derive real txid from posted bytes when valid single-input segwit, else double-sha256
        let txid;
        try { txid = parseSingleInputSegwitTx(postedHex).txid; }
        catch { txid = doubleSha256ReversedHex(E.hexToBytes(postedHex)); }
        res.writeHead(200, { 'content-type': 'text/plain' });
        return res.end(txid);
      }
      res.writeHead(404);
      res.end('not found');
    });
    await new Promise((r) => mockEsplora.listen(0, '127.0.0.1', r));
    const gw = createSignetGateway({
      esploraUrl: `http://127.0.0.1:${mockEsplora.address().port}`,
      defaultIndexId: `${pinnedTxid}i0`,
    });
    await new Promise((r) => gw.listen(0, '127.0.0.1', r));
    const gwBase = `http://127.0.0.1:${gw.address().port}`;
    try {
      // 1. Pinned app HTML renders with strict CSP; arbitrary untrusted HTML is blocked (403 + sandbox CSP)
      const pinnedRes = await fetch(`${gwBase}/content/${pinnedTxid}i0`);
      assert.equal(pinnedRes.status, 200);
      assert.match(pinnedRes.headers.get('content-security-policy') || '', /default-src 'self'/);
      assert.equal(pinnedRes.headers.get('x-content-type-options'), 'nosniff');

      const evilRes = await fetch(`${gwBase}/content/${evilTxid}i0`);
      assert.equal(evilRes.status, 403);
      assert.match(evilRes.headers.get('content-security-policy') || '', /sandbox/);

      // 2. Non-pinned JSON inscription serves with sandbox CSP + nosniff
      const contentRes = await fetch(`${gwBase}/content/${rev.inscriptionId}`);
      assert.equal(contentRes.status, 200);
      assert.match(contentRes.headers.get('content-security-policy') || '', /sandbox/);
      assert.deepEqual(await contentRes.json(), blockBody);

      // 3. Same-block fork-choice ordering produces strictly distinct canonical numbers from block tx order
      const meta1 = await (await fetch(`${gwBase}/r/inscription/${rev.inscriptionId}`)).json();
      const meta2 = await (await fetch(`${gwBase}/r/inscription/${secondRev.inscriptionId}`)).json();
      assert.equal(meta1.height, 333110);
      assert.equal(meta1.blockhash, activeBlockHash);
      assert(Number.isSafeInteger(meta1.number) && meta1.number > 0);
      assert(Number.isSafeInteger(meta2.number) && meta2.number > meta1.number);

      // 4. Reorg immediately updates /r/blockhash and /r/inscription (never serves stale confirmation metadata)
      activeBlockHash = 'dd'.repeat(32);
      revConfirmed = false;
      const reorgHash = await (await fetch(`${gwBase}/r/blockhash/333110`)).json();
      assert.equal(reorgHash, activeBlockHash);
      const reorgMeta = await (await fetch(`${gwBase}/r/inscription/${rev.inscriptionId}`)).json();
      assert.equal(reorgMeta.height, null);
      assert.equal(reorgMeta.blockhash, null);
      assert.equal(reorgMeta.number, null);

      // 5. Relay verifies real txid AND accepts >450k-hex (~228 KB raw) Signet checkpoint transactions
      const pushRes = await fetch(`${gwBase}/api/tx`, { method: 'POST', body: rev.revealHex });
      assert.equal(pushRes.status, 200);
      assert.equal((await pushRes.text()).trim(), rev.revealTxid);

      const checkpointHex = 'aa'.repeat(230_000); // 460,000 hex chars = 230,000 raw bytes (< 400 KiB limit)
      const cpPush = await fetch(`${gwBase}/api/tx`, { method: 'POST', body: checkpointHex });
      assert.equal(cpPush.status, 200);
      assert.equal((await cpPush.text()).trim(), doubleSha256ReversedHex(E.hexToBytes(checkpointHex)));

      const hugePush = await fetch(`${gwBase}/api/tx`, { method: 'POST', body: 'aa'.repeat(401 * 1024) });
      assert.equal(hugePush.status, 413);

      const badPush = await fetch(`${gwBase}/api/tx`, { method: 'POST', body: 'not-hex' });
      assert.equal(badPush.status, 400);
    } finally {
      gw.close();
      mockEsplora.close();
    }
  });

  it('enforces verified non-simulated funding gate, network/account switch invalidation, auto-connect revocation, recovery retention, strict relay receipts, and cancellation', async () => {
    const genesisId = `${'11'.repeat(32)}i0`;
    const baseState = E.createGenesisState(genesisId, E.V1_SIGNET_PARAMS, 333109);
    const signetAddr = E.encodeSegwitAddress('tb', 1, E.getPublicKey(new Uint8Array(randomBytes(32))));
    const mainnetAddr = E.encodeSegwitAddress('bc', 1, E.getPublicKey(new Uint8Array(randomBytes(32))));

    // A. Unverified chain or simulated view must block funding before any wallet call
    let sendTransferCalls = 0;
    const makeProvider = ({ initialNet = 'Signet', initialAddr = signetAddr, onRequest = null } = {}) => {
      const listeners = new Map();
      let curNet = initialNet;
      let curAddr = initialAddr;
      return {
        emit(name, ev) { for (const cb of listeners.get(name) || []) cb(ev); },
        setNet(n, a) { curNet = n; if (a) curAddr = a; },
        addListener(a, b) {
          const name = typeof a === 'string' ? a : a.eventName;
          const cb = typeof a === 'string' ? b : a.cb;
          if (!listeners.has(name)) listeners.set(name, new Set());
          listeners.get(name).add(cb);
          return () => listeners.get(name)?.delete(cb);
        },
        async request(method, params) {
          if (onRequest) {
            const custom = await onRequest(method, params, { curNet, curAddr });
            if (custom !== undefined) return custom;
          }
          if (method === 'wallet_connect') return { status: 'success', result: { addresses: [{ purpose: 'ordinals', address: curAddr }], network: curNet } };
          if (method === 'wallet_getNetwork') return { status: 'success', result: { bitcoin: { name: curNet } } };
          if (method === 'wallet_changeNetwork') { curNet = params.name; curAddr = signetAddr; return { status: 'success', result: { name: curNet } }; }
          if (method === 'getAddresses') return { status: 'success', result: { addresses: [{ purpose: 'ordinals', address: curAddr }] } };
          if (method === 'sendTransfer') { sendTransferCalls++; return { status: 'success', result: { txid: '22'.repeat(32) } }; }
          return { status: 'error', error: { code: -32601, message: 'unsupported' } };
        },
      };
    };

    const h1 = loadUiMinerHarness({ ordState: baseState, ordConfirmationVerified: false, simActive: false });
    h1.ctx.window.BitcoinProvider = makeProvider();
    await h1.mineSignetBlockWithXverse();
    assert.equal(sendTransferCalls, 0);
    assert.equal(h1.getSignetMinerEligibility().ok, false);

    const hSim = loadUiMinerHarness({ ordState: baseState, ordConfirmationVerified: true, simActive: true });
    hSim.ctx.window.BitcoinProvider = makeProvider();
    await hSim.mineSignetBlockWithXverse();
    assert.equal(sendTransferCalls, 0);

    // B. Auto-connect revocation during wallet_getNetwork must abort before sendTransfer
    let provRevoke;
    provRevoke = makeProvider({
      onRequest: async (method) => {
        if (method === 'wallet_connect') return { status: 'success', result: { addresses: [{ purpose: 'ordinals', address: signetAddr }] } };
        if (method === 'wallet_getNetwork') {
          provRevoke.emit('accountDisconnected');
          return { status: 'success', result: { bitcoin: { name: 'Signet' } } };
        }
      },
    });
    const hRev = loadUiMinerHarness({ ordState: baseState, ordConfirmationVerified: true });
    hRev.ctx.window.BitcoinProvider = provRevoke;
    await hRev.mineSignetBlockWithXverse();
    assert.equal(hRev.xverseState.connected, false);
    assert.equal(sendTransferCalls, 0);

    // C. Provider switches to Testnet while /r/blockheight is pending -> must NOT call sendTransfer
    const provSwitch = makeProvider({ initialNet: 'Mainnet', initialAddr: mainnetAddr });
    const hSwitch = loadUiMinerHarness({
      ordState: baseState,
      ordConfirmationVerified: true,
      fetch: async (url) => {
        if (url === '/r/blockheight') {
          provSwitch.setNet('Testnet');
          provSwitch.emit('networkChange', { bitcoin: { name: 'Testnet' } });
          return new Response(JSON.stringify(333110), { status: 200 });
        }
        return new Response(JSON.stringify('00'.repeat(32)), { status: 200 });
      },
    });
    hSwitch.ctx.window.BitcoinProvider = provSwitch;
    await hSwitch.mineSignetBlockWithXverse();
    assert.equal(sendTransferCalls, 0);
    assert.match(hSwitch.signetMinerState.error || '', /network or account changed|Signet/i);

    // D. Complete recovery bundle created & rendered with live miner card DOM before funding (no BigInt stringify throw!)
    //    and retained across a second attempt when outpoint lookup fails
    let txCounter = 0;
    const provFunded = makeProvider({
      onRequest: async (method) => {
        if (method === 'sendTransfer') {
          txCounter++;
          return { status: 'success', result: { txid: String(txCounter).repeat(64) } };
        }
      },
    });
    const hRec = loadUiMinerHarness({
      ordState: baseState,
      ordConfirmationVerified: true,
      setTimeout: (fn) => { fn(); return 0; },
      fetch: async (url) => {
        if (url === '/r/blockheight') return new Response(JSON.stringify(333110), { status: 200 });
        if (url === '/r/blockhash/333110') return new Response(JSON.stringify('00'.repeat(32)), { status: 200 });
        if (url.startsWith('/api/tx/')) return new Response('not found', { status: 404 });
        return new Response('not found', { status: 404 });
      },
    });
    hRec.ctx.window.BitcoinProvider = provFunded;
    await hRec.mineSignetBlockWithXverse();
    await hRec.mineSignetBlockWithXverse();
    assert.equal(txCounter, 2, 'Expected both attempts to reach sendTransfer with rendered miner card');
    assert.equal(hRec.signetMinerState.recoveryRecords.length, 2);
    for (const rec of hRec.signetMinerState.recoveryRecords) {
      assert.equal(rec.kind, 'eyezero-browser-miner-recovery');
      assert.match(rec.revealPrivHex, /^[0-9a-f]{64}$/);
      assert.match(rec.targetHex, /^0x[0-9a-f]+$/);
      assert.doesNotThrow(() => JSON.stringify(rec));
      assert(rec.tapscriptHex.length > 40);
      assert.match(rec.leafHashHex, /^[0-9a-f]{64}$/);
      assert.match(rec.controlBlockHex, /^[0-9a-f]{66}$/);
      assert.match(rec.commitTxid, /^[0-9a-f]{64}$/);
    }

    // D2. Failed getAddresses after switching network must refuse funding (no stale cached address)
    let staleAddrCalls = 0;
    const provBadAddr = makeProvider({
      initialNet: 'Testnet',
      onRequest: async (method) => {
        if (method === 'getAddresses') return { status: 'error', error: { code: -32000, message: 'unavailable' } };
        if (method === 'sendTransfer') { staleAddrCalls++; return { status: 'success', result: { txid: '99'.repeat(32) } }; }
      },
    });
    const hBadAddr = loadUiMinerHarness({ ordState: baseState, ordConfirmationVerified: true });
    hBadAddr.ctx.window.BitcoinProvider = provBadAddr;
    await hBadAddr.mineSignetBlockWithXverse();
    assert.equal(staleAddrCalls, 0);

    // D3. Eligibility changing during final wallet_getNetwork must stop sendTransfer
    let raceCalls = 0;
    let getNetCount = 0;
    const hRace = loadUiMinerHarness({
      ordState: baseState,
      ordConfirmationVerified: true,
      fetch: async (url) => {
        if (url === '/r/blockheight') return new Response(JSON.stringify(333110), { status: 200 });
        if (url === '/r/blockhash/333110') return new Response(JSON.stringify('00'.repeat(32)), { status: 200 });
        return new Response('not found', { status: 404 });
      },
    });
    hRace.ctx.window.BitcoinProvider = makeProvider({
      onRequest: async (method) => {
        if (method === 'wallet_getNetwork') {
          getNetCount++;
          if (getNetCount >= 2) { hRace.ctx.simActive = true; hRace.ctx.ordConfirmationVerified = false; }
          return { status: 'success', result: { bitcoin: { name: 'Signet' } } };
        }
        if (method === 'sendTransfer') { raceCalls++; return { status: 'success', result: { txid: '88'.repeat(32) } }; }
      },
    });
    await hRace.mineSignetBlockWithXverse();
    assert.equal(raceCalls, 0);

    // D4. Ambiguous transport error OR structured internal error (-32603 with "cancelled" in prose) must preserve recovery bundle
    const hAmb = loadUiMinerHarness({
      ordState: baseState,
      ordConfirmationVerified: true,
      fetch: async (url) => {
        if (url === '/r/blockheight') return new Response(JSON.stringify(333110), { status: 200 });
        if (url === '/r/blockhash/333110') return new Response(JSON.stringify('00'.repeat(32)), { status: 200 });
        return new Response('not found', { status: 404 });
      },
    });
    hAmb.ctx.window.BitcoinProvider = makeProvider({
      onRequest: async (method) => {
        if (method === 'sendTransfer') {
          return { status: 'error', error: { code: -32603, message: 'Commit broadcast receipt lookup cancelled: extension channel closed.' } };
        }
      },
    });
    await hAmb.mineSignetBlockWithXverse();
    assert.equal(hAmb.signetMinerState.recoveryRecords.length, 1);
    assert.equal(hAmb.signetMinerState.recoveryRecords[0].status, 'funding_ambiguous');

    // Only documented WBIP004/EIP-1193 user rejection (code 4001) may discard the unfunded pre-funding bundle
    const hRej = loadUiMinerHarness({
      ordState: baseState,
      ordConfirmationVerified: true,
      fetch: async (url) => {
        if (url === '/r/blockheight') return new Response(JSON.stringify(333110), { status: 200 });
        if (url === '/r/blockhash/333110') return new Response(JSON.stringify('00'.repeat(32)), { status: 200 });
        return new Response('not found', { status: 404 });
      },
    });
    hRej.ctx.window.BitcoinProvider = makeProvider({
      onRequest: async (method) => {
        if (method === 'sendTransfer') {
          return { status: 'error', error: { code: 4001, message: 'User rejected' } };
        }
      },
    });
    await hRej.mineSignetBlockWithXverse();
    assert.equal(hRej.signetMinerState.recoveryRecords.length, 0);

    // E. Unrelated HTTP 200 body must NOT be treated as broadcast receipt
    const hRelay = loadUiMinerHarness({
      fetch: async () => new Response('not a broadcast receipt', { status: 200 }),
    });
    const badReceipt = await hRelay.postSameOriginRawTx('02000000', '33'.repeat(32));
    assert.equal(badReceipt.ok, false);
    assert.match(badReceipt.message, /unexpected receipt/i);

    // F. Cancel grind during first yield stops before signing
    const revealPriv = new Uint8Array(randomBytes(32));
    const commit = hRelay.deriveBrowserCommitOutput(revealPriv, E.utf8ToBytes('{}'), 'application/json');
    const outSpk = E.addressToScriptPubKey(signetAddr, 'signet');
    let cancelled = false;
    await assert.rejects(
      () => hRelay.grindAndSignBrowserRevealTx({
        commitTxid: '44'.repeat(32),
        commitVout: 0,
        commitAmountSats: 1500,
        commitSpk: commit.commitSpk,
        outAmountSats: 546,
        outSpk,
        tapscript: commit.tapscript,
        leafHash: commit.leafHash,
        controlBlock: commit.controlBlock,
        revealPrivKey: revealPriv,
        revealPubKey: commit.revealPubKey,
        currentBtcHeight: 333110,
        target: E.bitsToTarget(24),
        isCancelled: () => cancelled,
        onProgress: () => { cancelled = true; },
      }),
      /cancelled/i,
    );

    // G. Retired confirmation poll response cannot overwrite replacement attempt
    let resolveOldFetch;
    const hPoll = loadUiMinerHarness({
      setInterval: (fn) => { fn(); return 123; },
      clearInterval: () => {},
      fetch: (url) => {
        if (url.includes('55'.repeat(32))) {
          return new Promise((resolve) => { resolveOldFetch = resolve; });
        }
        return new Promise(() => {});
      },
    });
    hPoll.startSignetMinerConfirmPoll({ attemptId: 1, revealTxid: '55'.repeat(32), inscriptionId: `${'55'.repeat(32)}i0`, announcement: { id: `${'55'.repeat(32)}i0`, h: 1, prev: genesisId }, recoveryRec: null });
    await Promise.resolve();
    hPoll.startSignetMinerConfirmPoll({ attemptId: 2, revealTxid: '66'.repeat(32), inscriptionId: `${'66'.repeat(32)}i0`, announcement: { id: `${'66'.repeat(32)}i0`, h: 2, prev: genesisId }, recoveryRec: null });
    resolveOldFetch(new Response(JSON.stringify({ confirmed: true, block_height: 333111 }), { status: 200 }));
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(hPoll.signetMinerState.activePollAttemptId, 2);
    assert.equal(hPoll.signetMinerState.confirmedBtcHeight, null);
    hPoll.stopSignetMinerConfirmPoll();
  });

  it('signs BIP-341 Taproot key-path transactions verified against independent OpenSSL sighash & validates /api/address/<addr>/utxo', async () => {
    const parseMultiSegwitTx = (rawHex) => {
      const b = E.hexToBytes(rawHex.toLowerCase());
      let off = 0;
      const readU32 = () => { const v = (b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24)) >>> 0; off += 4; return v; };
      const readU64 = () => { let v = 0n; for (let i = 0; i < 8; i++) v |= BigInt(b[off + i]) << BigInt(8 * i); off += 8; return v; };
      const readVarInt = () => {
        const f = b[off++];
        if (f < 0xfd) return f;
        if (f === 0xfd) { const v = b[off] | (b[off + 1] << 8); off += 2; return v; }
        return readU32();
      };
      const version = readU32();
      assert.equal(b[off], 0x00);
      assert.equal(b[off + 1], 0x01);
      off += 2;
      const bodyStart = off;
      const vinCount = readVarInt();
      const inputs = [];
      for (let i = 0; i < vinCount; i++) {
        const prevTxidLE = b.subarray(off, off + 32); off += 32;
        const vout = readU32();
        const sLen = readVarInt();
        off += sLen;
        const sequence = readU32();
        inputs.push({ prevTxidLE, vout, sequence });
      }
      const voutCount = readVarInt();
      const outputs = [];
      for (let i = 0; i < voutCount; i++) {
        const amount = readU64();
        const spkLen = readVarInt();
        const scriptPubKey = b.subarray(off, off + spkLen); off += spkLen;
        outputs.push({ amount, scriptPubKey });
      }
      const bodyEnd = off;
      const witnesses = [];
      for (let i = 0; i < vinCount; i++) {
        const wCount = readVarInt();
        const items = [];
        for (let j = 0; j < wCount; j++) {
          const len = readVarInt();
          items.push(b.subarray(off, off + len)); off += len;
        }
        witnesses.push(items);
      }
      const lockTime = readU32();
      assert.equal(off, b.length);
      const legacy = E.concatBytes(E.u32LE(version), b.subarray(bodyStart, bodyEnd), E.u32LE(lockTime));
      return { version, inputs, outputs, witnesses, lockTime, txid: doubleSha256ReversedHex(legacy) };
    };

    const independentKeyPathSighash = ({ version, lockTime, inputs, prevAmounts, prevSpk, outputs, inputIndex }) => {
      const u32 = (v) => { const b = Buffer.alloc(4); b.writeUInt32LE(v >>> 0, 0); return b; };
      const u64 = (v) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(v), 0); return b; };
      const shaPrevouts = nodeSha256(...inputs.map((i) => Buffer.concat([Buffer.from(i.prevTxidLE), u32(i.vout)])));
      const shaAmounts = nodeSha256(...prevAmounts.map((a) => u64(a)));
      const shaSpks = nodeSha256(...inputs.map(() => Buffer.concat([nodeVarInt(prevSpk.length), Buffer.from(prevSpk)])));
      const shaSeqs = nodeSha256(...inputs.map((i) => u32(i.sequence)));
      const shaOuts = nodeSha256(...outputs.map((o) => Buffer.concat([u64(o.amount), nodeVarInt(o.scriptPubKey.length), Buffer.from(o.scriptPubKey)])));
      return new Uint8Array(nodeTaggedHash(
        'TapSighash',
        Buffer.from([0x00, 0x00]),
        u32(version),
        u32(lockTime),
        shaPrevouts,
        shaAmounts,
        shaSpks,
        shaSeqs,
        shaOuts,
        Buffer.from([0x00]),
        u32(inputIndex),
      ));
    };

    // Test multiple random keys (covers both even-Y and odd-Y internal keys)
    for (let k = 0; k < 4; k++) {
      const priv = new Uint8Array(randomBytes(32));
      const wallet = E.deriveP2trAddress(priv, 'signet');
      const dec = E.decodeSegwitAddress(wallet.address, 'signet');
      assert.equal(dec.witnessVersion, 1);
      assert.equal(E.bytesToHex(dec.program), E.bytesToHex(wallet.outputKey));

      const destSpk = E.deriveP2trAddress(new Uint8Array(randomBytes(32)), 'signet').scriptPubKey;
      const signed = E.buildAndSignP2trKeyPathTx({
        privKey: priv,
        inputs: [
          { txid: 'aa'.repeat(32), vout: 0, value: 15_000 },
          { txid: 'bb'.repeat(32), vout: 1, value: 10_000 },
        ],
        outputs: [
          { amount: 12_000n, scriptPubKey: destSpk },
          { amount: 12_500n, scriptPubKey: wallet.scriptPubKey },
        ],
      });
      assert.equal(signed.feeSats, 500n);
      const parsed = parseMultiSegwitTx(signed.txHex);
      assert.equal(parsed.txid, signed.txid);
      assert.equal(parsed.inputs.length, 2);
      assert.equal(parsed.outputs.length, 2);
      for (let i = 0; i < 2; i++) {
        assert.equal(parsed.witnesses[i].length, 1);
        assert.equal(parsed.witnesses[i][0].length, 64);
        const sh = independentKeyPathSighash({
          version: parsed.version,
          lockTime: parsed.lockTime,
          inputs: parsed.inputs,
          prevAmounts: [15_000n, 10_000n],
          prevSpk: wallet.scriptPubKey,
          outputs: parsed.outputs,
          inputIndex: i,
        });
        assert.equal(E.schnorrVerify(sh, wallet.outputKey, parsed.witnesses[i][0]), true);
      }

      // Guard checks: duplicate outpoint, dust output, zero/negative fee
      assert.throws(() => E.buildAndSignP2trKeyPathTx({
        privKey: priv,
        inputs: [{ txid: 'aa'.repeat(32), vout: 0, value: 5000 }, { txid: 'aa'.repeat(32), vout: 0, value: 5000 }],
        outputs: [{ amount: 9000n, scriptPubKey: destSpk }],
      }), /Duplicate input outpoint/);
      assert.throws(() => E.buildAndSignP2trKeyPathTx({
        privKey: priv,
        inputs: [{ txid: 'aa'.repeat(32), vout: 0, value: 5000 }],
        outputs: [{ amount: 200n, scriptPubKey: destSpk }],
      }), /dust/);
      assert.throws(() => E.buildAndSignP2trKeyPathTx({
        privKey: priv,
        inputs: [{ txid: 'aa'.repeat(32), vout: 0, value: 5000 }],
        outputs: [{ amount: 5000n, scriptPubKey: destSpk }],
      }), /strictly less than inputs/);
    }

    // Verify Signet gateway /api/address/<tb1...|2...>/utxo and /txs accept Signet and reject Mainnet
    const signetAddr = E.deriveP2trAddress(new Uint8Array(randomBytes(32)), 'signet').address;
    const mainnetAddr = E.deriveP2trAddress(new Uint8Array(randomBytes(32)), 'mainnet').address;
    const p2shInfo = E.p2shP2wpkhRedeemScriptFromPubkey('0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798');
    const b58Check = (ver, hash20) => {
      const alpha = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
      const payload = new Uint8Array([ver, ...hash20]);
      const chk = E.sha256(E.sha256(payload)).subarray(0, 4);
      const full = new Uint8Array([...payload, ...chk]);
      let num = 0n;
      for (const b of full) num = (num << 8n) | BigInt(b);
      let s = '';
      while (num > 0n) { s = alpha[Number(num % 58n)] + s; num /= 58n; }
      return s;
    };
    const signetP2sh = b58Check(0xc4, p2shInfo.scriptHash);
    const mainnetP2sh = b58Check(0x05, p2shInfo.scriptHash);
    const mockEsplora = createServer((req, res) => {
      if (req.url === `/address/${signetAddr}/utxo` || req.url === `/address/${signetP2sh}/utxo`) {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify([{ txid: 'cc'.repeat(32), vout: 0, value: 25000, status: { confirmed: true, block_height: 333115 } }]));
      }
      if (req.url === `/address/${signetAddr}/txs` || req.url === `/address/${signetP2sh}/txs`) {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify([{ txid: 'dd'.repeat(32), status: { confirmed: true, block_height: 333116 }, vout: [] }]));
      }
      res.writeHead(404);
      res.end('not found');
    });
    await new Promise((r) => mockEsplora.listen(0, '127.0.0.1', r));
    const gw = createSignetGateway({ esploraUrl: `http://127.0.0.1:${mockEsplora.address().port}` });
    await new Promise((r) => gw.listen(0, '127.0.0.1', r));
    const gwBase = `http://127.0.0.1:${gw.address().port}`;
    try {
      const okRes = await fetch(`${gwBase}/api/address/${signetAddr}/utxo`);
      assert.equal(okRes.status, 200);
      assert.equal(okRes.headers.get('cache-control'), 'no-store');
      const list = await okRes.json();
      assert.equal(list.length, 1);
      assert.equal(list[0].value, 25000);

      const txsRes = await fetch(`${gwBase}/api/address/${signetAddr}/txs`);
      assert.equal(txsRes.status, 200);
      assert.equal(txsRes.headers.get('cache-control'), 'no-store');
      const txList = await txsRes.json();
      assert.equal(txList.length, 1);
      assert.equal(txList[0].txid, 'dd'.repeat(32));

      const p2shOk = await fetch(`${gwBase}/api/address/${signetP2sh}/utxo`);
      assert.equal(p2shOk.status, 200);
      const p2shMainReject = await fetch(`${gwBase}/api/address/${mainnetP2sh}/utxo`);
      assert.equal(p2shMainReject.status, 400);

      const mainRes = await fetch(`${gwBase}/api/address/${mainnetAddr}/utxo`);
      assert.equal(mainRes.status, 400);

      // Mixed-case Bech32 must be rejected (BIP-173/350), while valid ALL-UPPERCASE succeeds
      const mixedCaseAddr = signetAddr.slice(0, 6).toUpperCase() + signetAddr.slice(6);
      const mixedRes = await fetch(`${gwBase}/api/address/${mixedCaseAddr}/utxo`);
      assert.equal(mixedRes.status, 400);

      const upperRes = await fetch(`${gwBase}/api/address/${signetAddr.toUpperCase()}/utxo`);
      assert.equal(upperRes.status, 200);

      const badPath = await fetch(`${gwBase}/api/address/${signetAddr}/mempool`);
      assert.equal(badPath.status, 400);
    } finally {
      gw.close();
      mockEsplora.close();
    }
  });

  it('auto-retries commit propagation races and runs hands-free continuous Fuel Wallet mining, stop handoff, import guard, and withdrawal', async () => {
    const genesisId = `${'11'.repeat(32)}i0`;
    const baseState = E.createGenesisState(genesisId, E.V1_SIGNET_PARAMS, 333109);
    const easyParams = { ...E.V1_SIGNET_PARAMS, powMinBits: 4 };

    // 1. Propagation helper forwards raw commit hex and retries transient bad-txns-inputs-missingorspent
    const postedHexes = [];
    let revealAttempts = 0;
    const hRetry = loadUiMinerHarness({
      ordState: baseState,
      ordConfirmationVerified: true,
      PARAMS: easyParams,
      setTimeout: (fn) => { fn(); return 0; },
      fetch: async (url, opts) => {
        if (url === '/r/blockheight') return new Response(JSON.stringify(333110), { status: 200 });
        if (url === '/r/blockhash/333110') return new Response(JSON.stringify('00'.repeat(32)), { status: 200 });
        if (url === '/api/tx' && opts?.method === 'POST') {
          postedHexes.push(opts.body);
          if (opts.body.startsWith('02000000aa')) return new Response('12'.repeat(32), { status: 200 });
          revealAttempts++;
          if (revealAttempts < 3) {
            return new Response('sendrawtransaction RPC error: {"code":-25,"message":"bad-txns-inputs-missingorspent"}', { status: 400 });
          }
          return new Response('34'.repeat(32), { status: 200 });
        }
        if (url === `/api/tx/${'12'.repeat(32)}/status`) {
          return new Response(JSON.stringify({ confirmed: false }), { status: 200 });
        }
        return new Response('not found', { status: 404 });
      },
    });
    const visible = await hRetry.waitForCommitVisibleOnRelay('12'.repeat(32), {
      commitHex: '02000000aa' + '00'.repeat(60),
      maxAttempts: 2,
      delayMs: 1,
    });
    assert.equal(visible, true);
    assert.equal(postedHexes.length, 1);

    const { block: cand } = E.buildCandidateBlock(
      baseState,
      { miner: hRetry.ctx.activePersona.pk, btcRef: { h: 333110, hash: '00'.repeat(32) }, txs: [], grindWork: true },
      null,
      easyParams,
    );
    const retryRes = await hRetry.postRevealWithPropagationRetry(
      '02000000bb' + '00'.repeat(60),
      '34'.repeat(32),
      { candidate: cand, parentTipId: genesisId, parentHeight: 0 },
      { maxAttempts: 4, delayMs: 1 },
    );
    assert.equal(retryRes.ok, true);
    assert.equal(revealAttempts, 3);

    // 2. End-to-end hands-free Fuel Wallet continuous miner: mines 1 block with zero Xverse popups, retries missing-input once, confirms, stops cleanly, and sweeps remaining fuel!
    const broadcastTxs = [];
    let firstRevealRejected = false;
    let minedRevealTxid = null;
    let confirmPollCount = 0;
    let hLoop;
    hLoop = loadUiMinerHarness({
      ordState: baseState,
      ordConfirmationVerified: true,
      PARAMS: easyParams,
      setTimeout: (fn) => globalThis.setTimeout(fn, 1),
      enqueueTipHint: () => {
        // Stop right after the first block confirms and is announced
        hLoop.stopContinuousSignetMining();
      },
      replayVerifiedChainFromOrd: async (_g, tipId) => ({
        confirmationVerified: true,
        state: { tipId, height: 1 },
      }),
      fetch: async (url, opts) => {
        if (url === '/r/blockheight') return new Response(JSON.stringify(333110), { status: 200 });
        if (url === '/r/blockhash/333110') return new Response(JSON.stringify('00'.repeat(32)), { status: 200 });
        if (url.startsWith('/api/address/') && url.endsWith('/utxo')) {
          return new Response(JSON.stringify([
            { txid: '77'.repeat(32), vout: 0, value: 25_000, status: { confirmed: true, block_height: 333109 } },
          ]), { status: 200 });
        }
        if (url === '/api/tx' && opts?.method === 'POST') {
          const hex = String(opts.body);
          if (broadcastTxs.length === 1 && !firstRevealRejected) {
            firstRevealRejected = true;
            return new Response('bad-txns-inputs-missingorspent', { status: 400 });
          }
          let txid;
          try {
            txid = parseSingleInputSegwitTx(hex).txid;
          } catch {
            txid = hLoop.signetMinerState.commitTxid || doubleSha256ReversedHex(E.hexToBytes(hex));
          }
          broadcastTxs.push({ hex, txid });
          if (broadcastTxs.length === 2) minedRevealTxid = txid;
          return new Response(txid, { status: 200 });
        }
        if (url.startsWith('/api/tx/') && url.endsWith('/status')) {
          const txid = url.split('/')[3];
          if (minedRevealTxid && txid === minedRevealTxid) {
            confirmPollCount++;
            if (confirmPollCount >= 1) {
              return new Response(JSON.stringify({ confirmed: true, block_height: 333111 }), { status: 200 });
            }
          }
          return new Response(JSON.stringify({ confirmed: false }), { status: 200 });
        }
        return new Response('not found', { status: 404 });
      },
    });

    await hLoop.startContinuousSignetMining();
    assert.equal(firstRevealRejected, true, 'Expected transient reveal retry during hands-free loop');
    assert.equal(broadcastTxs.length, 2, 'Expected commit tx + reveal tx broadcast');
    assert.equal(hLoop.signetMinerState.blocksMinedSession, 1);
    assert.equal(hLoop.signetMinerState.earnedI0Session, E.blockRewardForHeight(1, easyParams));
    assert.equal(hLoop.signetMinerState.loopRunning, false);
    assert(hLoop.fuelWalletState.pendingChangeUtxo !== null, 'Expected change UTXO tracked for next block/withdraw');
    assert.notEqual(hLoop.fuelWalletState.inscriptionAddress, hLoop.fuelWalletState.address);
    assert(hLoop.fuelWalletState.protectedOutpoints.has(`${minedRevealTxid}:0`));
    assert.equal(
      E.bytesToHex(parseSingleInputSegwitTx(broadcastTxs[1].hex).outScriptPubKey),
      E.bytesToHex(hLoop.fuelWalletState.inscriptionSpk),
      'Reveal inscription postage must pay separate inscriptionAddress, never spendable Fuel address',
    );
    assert(hLoop.domNodes['mine-kpis'].children.length === 4, 'Expected 4 KPI tiles on Mining page');
    assert(hLoop.domNodes['mine-control-card'].children.length === 2, 'Expected Mining control card rendered');
    assert(hLoop.domNodes['mine-fuel-card'].children.length === 2, 'Expected Fuel Wallet card rendered');
    assert(hLoop.domNodes['mine-log-card'].children.length === 2, 'Expected Live Mining Log card rendered');

    // Withdraw remaining change UTXO back to a Signet address
    const withdrawDest = E.deriveP2trAddress(new Uint8Array(randomBytes(32)), 'signet').address;
    const withdrew = await hLoop.withdrawFuelWalletTo(withdrawDest);
    assert.equal(withdrew, true);
    assert.equal(broadcastTxs.length, 3, 'Expected withdrawal tx broadcast');
    assert.equal(hLoop.fuelWalletState.pendingChangeUtxo, null);

    // Import key validation + guard while running
    assert.throws(() => hLoop.importFuelWalletKeyHex('not-hex'), /64 hex/);
    const importedKeyHex = '42'.repeat(32);
    const importedAddr = hLoop.importFuelWalletKeyHex(importedKeyHex);
    assert.equal(importedAddr, E.deriveP2trAddress(importedKeyHex, 'signet').address);

    // Refuses import and withdraw while loopRunning is true
    hLoop.signetMinerState.loopRunning = true;
    assert.throws(() => hLoop.importFuelWalletKeyHex('43'.repeat(32)), /Stop mining/);
    const blockedWithdraw = await hLoop.withdrawFuelWalletTo(withdrawDest);
    assert.equal(blockedWithdraw, false);
    hLoop.signetMinerState.loopRunning = false;

    // Stopping while an already-broadcast reveal is pending hands off to passive confirm poll without mining another block
    let pollTriggered = false;
    hLoop.ctx.setInterval = (fn) => { pollTriggered = true; return 456; };
    hLoop.signetMinerState.pendingLoopReveal = {
      attemptId: 99,
      revealTxid: '99'.repeat(32),
      inscriptionId: `${'99'.repeat(32)}i0`,
      announcement: { id: `${'99'.repeat(32)}i0`, h: 2, prev: genesisId },
      recoveryRec: null,
    };
    hLoop.stopContinuousSignetMining();
    assert.equal(pollTriggered, true, 'Expected stop while pending reveal to start passive confirmation poll');
    assert.equal(hLoop.signetMinerState.phase, 'waiting_confirm');
    hLoop.stopSignetMinerConfirmPoll();

    // 3. Regression coverage for all PR #21 review findings:
    // 3a. Imported key also derives a distinct inscription vault address
    assert.notEqual(hLoop.fuelWalletState.inscriptionAddress, hLoop.fuelWalletState.address);

    // 3b. copyText works cleanly with selectable fallback when clipboard is unavailable
    hLoop.copyText('secret-fuel-key-hex', 'Fuel key');
    assert.equal(hLoop.signetMinerState.exportFallback?.text, 'secret-fuel-key-hex');

    // 3c. Ambiguous commit receipt reserves inputs and blocks competing commits AND withdrawals until reconciled
    let ambPosts = 0;
    let ambCommitTxid = null;
    let ambKnownOnRelay = false;
    const hAmbFuel = loadUiMinerHarness({
      ordState: baseState,
      ordConfirmationVerified: true,
      PARAMS: easyParams,
      setTimeout: (fn) => globalThis.setTimeout(fn, 1),
      fetch: async (url, opts) => {
        if (url === '/r/blockheight') return new Response(JSON.stringify(333110), { status: 200 });
        if (url === '/r/blockhash/333110') return new Response(JSON.stringify('00'.repeat(32)), { status: 200 });
        if (url.startsWith('/api/address/') && url.endsWith('/utxo')) {
          return new Response(JSON.stringify([{ txid: '88'.repeat(32), vout: 0, value: 25_000, status: { confirmed: true } }]), { status: 200 });
        }
        if (url === '/api/tx' && opts?.method === 'POST') {
          ambPosts++;
          ambCommitTxid = hAmbFuel.signetMinerState.commitTxid;
          return new Response('upstream 502 gateway timeout', { status: 502 });
        }
        if (url.startsWith('/api/tx/') && url.endsWith('/status')) {
          if (ambKnownOnRelay && ambCommitTxid && url.includes(ambCommitTxid)) {
            return new Response(JSON.stringify({ confirmed: false }), { status: 200 });
          }
          return new Response('not found', { status: 404 });
        }
        return new Response('not found', { status: 404 });
      },
    });
    await hAmbFuel.startContinuousSignetMining();
    assert.equal(ambPosts, 1);
    assert.equal(hAmbFuel.fuelWalletState.ambiguousSpends.length, 1);
    assert(hAmbFuel.fuelWalletState.reservedOutpoints.has(`${'88'.repeat(32)}:0`));
    // Restarting mining, withdrawing, OR reimporting the exact same Fuel key MUST NOT post a competing spend of the reserved outpoint
    await hAmbFuel.startContinuousSignetMining();
    assert.equal(ambPosts, 1, 'Restarting after ambiguous commit must not double-spend');
    const ambWithdraw = await hAmbFuel.withdrawFuelWalletTo(withdrawDest);
    assert.equal(ambWithdraw, false, 'Withdraw must refuse while ambiguous spend is unreconciled');
    assert.equal(ambPosts, 1);
    const sameKeyHex = hAmbFuel.fuelWalletState.privHex;
    hAmbFuel.importFuelWalletKeyHex(sameKeyHex);
    assert.equal(hAmbFuel.fuelWalletState.ambiguousSpends.length, 1, 'Reimporting same Fuel key must preserve ambiguous spend records');
    assert(hAmbFuel.fuelWalletState.reservedOutpoints.has(`${'88'.repeat(32)}:0`), 'Reimporting same Fuel key must preserve reserved outpoints');
    const reimportWithdraw = await hAmbFuel.withdrawFuelWalletTo(withdrawDest);
    assert.equal(reimportWithdraw, false, 'Withdraw after reimporting same Fuel key must still refuse unresolved spend');
    assert.equal(ambPosts, 1);
    // Once relay confirms seeing the exact txid, switching to Wallet B while Wallet A's reconciliation is in-flight
    // must reconcile ONLY Wallet A's tracker and never leak Wallet A's change into Wallet B!
    let resolveAmbStatus;
    const walletAKeyHex = hAmbFuel.fuelWalletState.privHex;
    const walletAAddr = hAmbFuel.fuelWalletState.address;
    const walletBKeyHex = '55'.repeat(32);
    const prevAmbFetch = hAmbFuel.ctx.fetch;
    hAmbFuel.ctx.fetch = async (url, opts) => {
      if (url.startsWith('/api/tx/') && url.endsWith('/status') && ambCommitTxid && url.includes(ambCommitTxid)) {
        return new Promise((resolve) => {
          resolveAmbStatus = () => resolve(new Response(JSON.stringify({ confirmed: false }), { status: 200 }));
        });
      }
      if (url.startsWith('/api/address/') && url.endsWith('/utxo')) {
        return new Response(JSON.stringify([]), { status: 200 });
      }
      return prevAmbFetch(url, opts);
    };
    const reconcilePromise = hAmbFuel.refreshFuelWalletUtxos();
    await new Promise((r) => setTimeout(r, 10));
    hAmbFuel.importFuelWalletKeyHex(walletBKeyHex);
    assert.notEqual(hAmbFuel.fuelWalletState.address, walletAAddr);
    resolveAmbStatus();
    await reconcilePromise;
    // Unfunded Wallet B must still have 0 sats and NO pendingChangeUtxo from Wallet A!
    assert.equal(hAmbFuel.fuelWalletState.pendingChangeUtxo, null, 'Wallet A change must never leak into newly imported Wallet B');
    assert.equal(hAmbFuel.fuelWalletState.totalSats, 0);
    // Switching back to Wallet A shows Wallet A was properly reconciled (0 ambiguous, outpoint spent, change restored)!
    hAmbFuel.importFuelWalletKeyHex(walletAKeyHex);
    assert.equal(hAmbFuel.fuelWalletState.ambiguousSpends.length, 0);
    assert(hAmbFuel.fuelWalletState.spentOutpoints.has(`${'88'.repeat(32)}:0`));
    assert(hAmbFuel.fuelWalletState.pendingChangeUtxo !== null, 'Wallet A change must be preserved on Wallet A tracker');

    // 3c2. Explicit HTTP 400/422 relay rejection releases inputs, drops unfunded commit recovery, and pauses loop for fee change
    let feeRejectOnce = true;
    let feeRetryPosts = 0;
    const hDefRej = loadUiMinerHarness({
      ordState: baseState,
      ordConfirmationVerified: true,
      PARAMS: easyParams,
      setTimeout: (fn) => globalThis.setTimeout(fn, 1),
      fetch: async (url, opts) => {
        if (url === '/r/blockheight') return new Response(JSON.stringify(333110), { status: 200 });
        if (url === '/r/blockhash/333110') return new Response(JSON.stringify('00'.repeat(32)), { status: 200 });
        if (url.startsWith('/api/address/') && url.endsWith('/utxo')) {
          return new Response(JSON.stringify([{ txid: '89'.repeat(32), vout: 0, value: 25_000, status: { confirmed: true } }]), { status: 200 });
        }
        if (url === '/api/tx' && opts?.method === 'POST') {
          feeRetryPosts++;
          if (feeRejectOnce) {
            feeRejectOnce = false;
            return new Response('sendrawtransaction RPC error: {"code":-26,"message":"min relay fee not met"}', { status: 400 });
          }
          return new Response(parseSingleInputSegwitTx(opts.body).txid, { status: 200 });
        }
        return new Response('not found', { status: 404 });
      },
    });
    const firstFail = await hDefRej.withdrawFuelWalletTo(withdrawDest);
    assert.equal(firstFail, false);
    assert.equal(hDefRej.fuelWalletState.ambiguousSpends.length, 0, 'Definitive HTTP 400 rejection must not create ambiguous spend lock');
    assert.equal(hDefRej.fuelWalletState.reservedOutpoints.size, 0, 'Definitive HTTP 400 rejection must release reserved inputs');
    hDefRej.signetMinerState.feeRate = 5;
    const secondOk = await hDefRej.withdrawFuelWalletTo(withdrawDest);
    assert.equal(secondOk, true, 'Higher-fee withdrawal retry must succeed after definitive HTTP 400 rejection');
    assert.equal(feeRetryPosts, 2);

    // Definitive HTTP 422 commit rejection must pause loop cleanly (single attempt, zero retained unfunded recovery records)
    let commit422Posts = 0;
    const h422 = loadUiMinerHarness({
      ordState: baseState,
      ordConfirmationVerified: true,
      PARAMS: easyParams,
      setTimeout: (fn) => globalThis.setTimeout(fn, 1),
      fetch: async (url, opts) => {
        if (url === '/r/blockheight') return new Response(JSON.stringify(333110), { status: 200 });
        if (url === '/r/blockhash/333110') return new Response(JSON.stringify('00'.repeat(32)), { status: 200 });
        if (url.startsWith('/api/address/') && url.endsWith('/utxo')) {
          return new Response(JSON.stringify([{ txid: '8a'.repeat(32), vout: 0, value: 25_000, status: { confirmed: true } }]), { status: 200 });
        }
        if (url === '/api/tx' && opts?.method === 'POST') {
          commit422Posts++;
          return new Response('min relay fee not met', { status: 422 });
        }
        return new Response('not found', { status: 404 });
      },
    });
    await h422.startContinuousSignetMining();
    assert.equal(commit422Posts, 1, 'Definitive commit rejection must pause instead of retrying the same failing fee');
    assert.equal(h422.signetMinerState.loopRunning, false);
    assert.equal(h422.signetMinerState.recoveryRecords.length, 0, 'Unfunded rejected commit needs no recovery bundle');
    assert.equal(h422.fuelWalletState.reservedOutpoints.size, 0, 'Definitive commit rejection must release inputs');

    // 3d. Xverse withdrawal falls back from P2SH payment address to valid Signet Taproot ordinals address,
    //     AND aborts if Xverse disconnects during UTXO refresh!
    const xverseTaprootAddr = E.deriveP2trAddress(new Uint8Array(randomBytes(32)), 'signet').address;
    let disconnectDuringUtxo = false;
    let xverseWithdrawPosts = 0;
    const makeWithdrawProv = () => {
      const listeners = new Map();
      return {
        emit(name, ev) { for (const cb of listeners.get(name) || []) cb(ev); },
        addListener(a, b) {
          const name = typeof a === 'string' ? a : a.eventName;
          const cb = typeof a === 'string' ? b : a.cb;
          if (!listeners.has(name)) listeners.set(name, new Set());
          listeners.get(name).add(cb);
          return () => listeners.get(name)?.delete(cb);
        },
        async request(method) {
          if (method === 'wallet_connect') return { status: 'success', result: { addresses: [{ purpose: 'payment', address: '2N3oefVeg6stiTb5Kh3ozCSkaqmx91FDbsm' }, { purpose: 'ordinals', address: xverseTaprootAddr }], network: 'Signet' } };
          if (method === 'wallet_getNetwork') return { status: 'success', result: { bitcoin: { name: 'Signet' } } };
          if (method === 'getAddresses') return { status: 'success', result: { addresses: [{ purpose: 'payment', address: '2N3oefVeg6stiTb5Kh3ozCSkaqmx91FDbsm' }, { purpose: 'ordinals', address: xverseTaprootAddr }] } };
          return { status: 'error', error: { code: -32601, message: 'unsupported' } };
        },
      };
    };
    const provW = makeWithdrawProv();
    const hW = loadUiMinerHarness({
      ordState: baseState,
      ordConfirmationVerified: true,
      fetch: async (url, opts) => {
        if (url.startsWith('/api/address/') && url.endsWith('/utxo')) {
          if (disconnectDuringUtxo) provW.emit('accountDisconnected');
          return new Response(JSON.stringify([{ txid: '91'.repeat(32), vout: 0, value: 12_000, status: { confirmed: true } }]), { status: 200 });
        }
        if (url === '/api/tx' && opts?.method === 'POST') {
          xverseWithdrawPosts++;
          return new Response(parseSingleInputSegwitTx(opts.body).txid, { status: 200 });
        }
        return new Response('not found', { status: 404 });
      },
    });
    hW.ctx.window.BitcoinProvider = provW;
    // Disconnect during UTXO refresh -> must NOT POST!
    disconnectDuringUtxo = true;
    const abortedW = await hW.withdrawFuelWalletTo();
    assert.equal(abortedW, false);
    assert.equal(xverseWithdrawPosts, 0);
    // Clean session with P2SH payment + Taproot ordinals -> selects Taproot and withdraws cleanly!
    disconnectDuringUtxo = false;
    const okW = await hW.withdrawFuelWalletTo();
    assert.equal(okW, true);
    assert.equal(xverseWithdrawPosts, 1);

    // 3e. Stopping while reveal POST is in-flight still hands off to passive confirmation poll upon receipt
    let resolveInFlightReveal;
    let inFlightPollStarted = false;
    let inFlightPostCount = 0;
    let hStopMid;
    hStopMid = loadUiMinerHarness({
      ordState: baseState,
      ordConfirmationVerified: true,
      PARAMS: easyParams,
      setTimeout: (fn) => globalThis.setTimeout(fn, 1),
      setInterval: () => { inFlightPollStarted = true; return 789; },
      clearInterval: () => {},
      fetch: async (url, opts) => {
        if (url === '/r/blockheight') return new Response(JSON.stringify(333110), { status: 200 });
        if (url === '/r/blockhash/333110') return new Response(JSON.stringify('00'.repeat(32)), { status: 200 });
        if (url.startsWith('/api/address/') && url.endsWith('/utxo')) {
          return new Response(JSON.stringify([{ txid: '92'.repeat(32), vout: 0, value: 25_000, status: { confirmed: true } }]), { status: 200 });
        }
        if (url === '/api/tx' && opts?.method === 'POST') {
          inFlightPostCount++;
          if (inFlightPostCount === 1) {
            return new Response(hStopMid.signetMinerState.commitTxid, { status: 200 });
          }
          const revTxid = parseSingleInputSegwitTx(opts.body).txid;
          return new Promise((resolve) => {
            resolveInFlightReveal = () => resolve(new Response(revTxid, { status: 200 }));
            // Simulate user clicking STOP MINING while reveal POST is still in-flight, then server responds OK!
            setImmediate(() => {
              hStopMid.stopContinuousSignetMining();
              resolveInFlightReveal();
            });
          });
        }
        if (url.startsWith('/api/tx/') && url.endsWith('/status')) {
          return new Response(JSON.stringify({ confirmed: false }), { status: 200 });
        }
        return new Response('not found', { status: 404 });
      },
    });
    await hStopMid.startContinuousSignetMining();
    assert.equal(inFlightPostCount, 2);
    assert.equal(inFlightPollStarted, true, 'Stopping during in-flight reveal POST must hand off to passive confirm poll');
    assert.equal(hStopMid.signetMinerState.phase, 'waiting_confirm');
    hStopMid.stopSignetMinerConfirmPoll();

    // 3f. Retired manual retry must NOT POST once a newer attempt takes ownership during anchor revalidation
    let retiredRetryPosts = 0;
    let releaseRetryValidation;
    const hRetired = loadUiMinerHarness({
      ordState: baseState,
      ordConfirmationVerified: true,
      PARAMS: easyParams,
      fetch: async (url, opts) => {
        if (url === '/r/blockheight') {
          return new Promise((resolve) => {
            releaseRetryValidation = () => resolve(new Response(JSON.stringify(333110), { status: 200 }));
          });
        }
        if (url === '/r/blockhash/333110') return new Response(JSON.stringify('00'.repeat(32)), { status: 200 });
        if (url === '/api/tx' && opts?.method === 'POST') {
          retiredRetryPosts++;
          return new Response('34'.repeat(32), { status: 200 });
        }
        return new Response('not found', { status: 404 });
      },
    });
    hRetired.signetMinerState.activeAttemptId = 1;
    hRetired.signetMinerState.revealHex = '02000000bb' + '00'.repeat(60);
    hRetired.signetMinerState.revealTxid = '34'.repeat(32);
    hRetired.signetMinerState.inscriptionId = `${'34'.repeat(32)}i0`;
    hRetired.signetMinerState.announcement = { id: `${'34'.repeat(32)}i0`, h: 1, prev: genesisId };
    hRetired.signetMinerState.activeValidation = { candidate: cand, parentTipId: genesisId, parentHeight: 0 };
    hRetired.signetMinerState.broadcastOk = false;
    const retryPromise = hRetired.retryBrowserRevealBroadcast(1);
    // Wait until revalidateCandidateAnchor hits /r/blockheight, then supersede attemptId -> 2 before resolving!
    await new Promise((r) => setTimeout(r, 10));
    hRetired.signetMinerState.activeAttemptId = 2;
    releaseRetryValidation();
    const retiredOk = await retryPromise;
    assert.equal(retiredOk, false);
    assert.equal(retiredRetryPosts, 0, 'Retired retry must never POST after losing attempt ownership');

    // 3f2. Reveal retry is strictly single-flight with Xverse auto-connect (Connect & Mine acquires busy lock BEFORE wallet_connect)
    let resolveConnect;
    const hSingleFlight = loadUiMinerHarness({
      ordState: baseState,
      ordConfirmationVerified: true,
      PARAMS: easyParams,
      fetch: async () => new Response('not found', { status: 404 }),
    });
    hSingleFlight.ctx.window.BitcoinProvider = {
      addListener: () => () => {},
      request: (method) => {
        if (method === 'wallet_connect') {
          return new Promise((resolve) => {
            resolveConnect = () => resolve({ status: 'error', error: { code: 4001, message: 'User rejected' } });
          });
        }
        return Promise.resolve({ status: 'error', error: { code: -32601, message: 'unsupported' } });
      },
    };
    hSingleFlight.signetMinerState.activeAttemptId = 1;
    hSingleFlight.signetMinerState.revealHex = '02000000bb' + '00'.repeat(60);
    hSingleFlight.signetMinerState.revealTxid = '34'.repeat(32);
    hSingleFlight.signetMinerState.inscriptionId = `${'34'.repeat(32)}i0`;
    hSingleFlight.signetMinerState.announcement = { id: `${'34'.repeat(32)}i0`, h: 1, prev: genesisId };
    hSingleFlight.signetMinerState.activeValidation = { candidate: cand, parentTipId: genesisId, parentHeight: 0 };
    hSingleFlight.signetMinerState.broadcastOk = false;
    const connectMinePromise = hSingleFlight.mineSignetBlockWithXverse();
    await new Promise((r) => setTimeout(r, 5));
    assert.equal(hSingleFlight.signetMinerState.busy, true, 'mineSignetBlockWithXverse must claim busy lock before wallet_connect');
    const overlapRetry = await hSingleFlight.retryBrowserRevealBroadcast(1);
    assert.equal(overlapRetry, false, 'Reveal retry must be blocked while Xverse auto-connect is in flight');
    resolveConnect();
    await connectMinePromise;

    // 3g. Continuous miner + passive confirm poll after Stop/Restart must NOT double-count or fund a second commit before tip adoption
    let oldParentCommits = 0;
    let adoptionPolls = 0;
    let passiveTickFn = null;
    let hAdopt;
    hAdopt = loadUiMinerHarness({
      ordState: baseState,
      ordConfirmationVerified: true,
      PARAMS: easyParams,
      setTimeout: (fn) => globalThis.setTimeout(fn, 1),
      setInterval: (fn) => { passiveTickFn = fn; return 987; },
      clearInterval: () => { passiveTickFn = null; },
      enqueueTipHint: async () => {
        // Simulate delayed fork-choice adoption (ordState stays at height 0 while loop runs)
        adoptionPolls++;
        if (adoptionPolls === 1) hAdopt.stopContinuousSignetMining();
        if (adoptionPolls >= 3 && hAdopt.signetMinerState.loopRunning) hAdopt.stopContinuousSignetMining();
      },
      replayVerifiedChainFromOrd: async (_g, tipId) => ({
        confirmationVerified: true,
        state: { tipId, height: 1 },
      }),
      fetch: async (url, opts) => {
        if (url === '/r/blockheight') return new Response(JSON.stringify(333110), { status: 200 });
        if (url === '/r/blockhash/333110') return new Response(JSON.stringify('00'.repeat(32)), { status: 200 });
        if (url.startsWith('/api/address/') && url.endsWith('/utxo')) {
          return new Response(JSON.stringify([{ txid: '93'.repeat(32), vout: 0, value: 25_000, status: { confirmed: true } }]), { status: 200 });
        }
        if (url === '/api/tx' && opts?.method === 'POST') {
          let txid;
          try { txid = parseSingleInputSegwitTx(opts.body).txid; }
          catch { oldParentCommits++; txid = hAdopt.signetMinerState.commitTxid; }
          return new Response(txid, { status: 200 });
        }
        if (url.startsWith('/api/tx/') && url.endsWith('/status')) {
          const txid = url.split('/')[3];
          const isRev = hAdopt.signetMinerState.revealTxid && txid === hAdopt.signetMinerState.revealTxid;
          return new Response(JSON.stringify(isRev ? { confirmed: true, block_height: 333111 } : { confirmed: false }), { status: 200 });
        }
        return new Response('not found', { status: 404 });
      },
    });
    await hAdopt.startContinuousSignetMining();
    // Run the passive poll tick while adoption is still held, then restart mining!
    assert(typeof passiveTickFn === 'function', 'Expected stop with unadopted pending reveal to install passive confirm poll');
    await passiveTickFn();
    assert.equal(hAdopt.signetMinerState.blocksMinedSession, 1, 'Passive poll must not double-count confirmed block');
    assert(hAdopt.signetMinerState.pendingLoopReveal !== null, 'Passive poll must not clear pendingLoopReveal before tip adoption');
    // Restarting Fuel while adoption is still held must NOT fund a second commit on the old parent!
    await hAdopt.startContinuousSignetMining();
    assert.equal(oldParentCommits, 1, 'Stop + passive poll + Fuel restart must never fund a second commit on the old parent before tip adoption');
    assert.equal(hAdopt.signetMinerState.blocksMinedSession, 1, 'Restart must not double-count session reward while awaiting tip adoption');
    // Switching to 1-Block Xverse mode while pendingLoopReveal is unadopted must ALSO refuse before touching Xverse!
    let xverseBypassCalls = 0;
    hAdopt.ctx.window.BitcoinProvider = {
      addListener: () => () => {},
      request: async () => { xverseBypassCalls++; return { status: 'success', result: {} }; },
    };
    await hAdopt.mineSignetBlockWithXverse();
    assert.equal(xverseBypassCalls, 0, '1-Block Xverse must refuse to mine while confirmed reveal awaits adoption');
    // When adoption finally completes on passive tick, phase transitions cleanly to confirmed & pendingLoopReveal clears!
    hAdopt.ctx.ordState = { ...baseState, tipId: hAdopt.signetMinerState.pendingLoopReveal.inscriptionId, height: 1 };
    await passiveTickFn();
    assert.equal(hAdopt.signetMinerState.pendingLoopReveal, null);
    assert.equal(hAdopt.signetMinerState.phase, 'confirmed', 'Passive adoption must restore confirmed phase');
    assert.equal(hAdopt.signetMinerState.blocksMinedSession, 1, 'Passive adoption must still never double-count');
    hAdopt.stopSignetMinerConfirmPoll();

    // 3h. Manually retried reveal sets pendingLoopReveal and blocks 1-Block Xverse until adopted
    let retryXverseCalls = 0;
    const hRetryGate = loadUiMinerHarness({
      ordState: baseState,
      ordConfirmationVerified: true,
      PARAMS: easyParams,
      setInterval: () => 555,
      clearInterval: () => {},
      fetch: async (url, opts) => {
        if (url === '/r/blockheight') return new Response(JSON.stringify(333110), { status: 200 });
        if (url === '/r/blockhash/333110') return new Response(JSON.stringify('00'.repeat(32)), { status: 200 });
        if (url === '/api/tx' && opts?.method === 'POST') return new Response('35'.repeat(32), { status: 200 });
        return new Response('not found', { status: 404 });
      },
    });
    hRetryGate.ctx.window.BitcoinProvider = {
      addListener: () => () => {},
      request: async () => { retryXverseCalls++; return { status: 'success', result: {} }; },
    };
    hRetryGate.signetMinerState.activeAttemptId = 1;
    hRetryGate.signetMinerState.revealHex = '02000000cc' + '00'.repeat(60);
    hRetryGate.signetMinerState.revealTxid = '35'.repeat(32);
    hRetryGate.signetMinerState.inscriptionId = `${'35'.repeat(32)}i0`;
    hRetryGate.signetMinerState.announcement = { id: `${'35'.repeat(32)}i0`, h: 1, prev: genesisId };
    hRetryGate.signetMinerState.activeValidation = { candidate: cand, parentTipId: genesisId, parentHeight: 0 };
    hRetryGate.signetMinerState.broadcastOk = false;
    const retriedOk = await hRetryGate.retryBrowserRevealBroadcast(1);
    assert.equal(retriedOk, true);
    assert.equal(hRetryGate.signetMinerState.pendingLoopReveal?.revealTxid, '35'.repeat(32));
    await hRetryGate.mineSignetBlockWithXverse();
    assert.equal(retryXverseCalls, 0, 'Retried reveal must populate pendingLoopReveal and block 1-Block Xverse until adopted');
    hRetryGate.stopSignetMinerConfirmPoll();

    // 3i. Missing Fuel reveal after 5x404 keeps adoption gate, installs passive poll, re-enables Retry Broadcast,
    //     and passive confirmation + adoption clears missing-relay error and hides Retry Broadcast!
    let missingPassiveTick = null;
    let missingStatusConfirmed = false;
    const hMissing = loadUiMinerHarness({
      ordState: baseState,
      ordConfirmationVerified: true,
      PARAMS: easyParams,
      setTimeout: (fn) => globalThis.setTimeout(fn, 1),
      setInterval: (fn) => { missingPassiveTick = fn; return 666; },
      clearInterval: () => { missingPassiveTick = null; },
      replayVerifiedChainFromOrd: async (_g, tipId) => ({
        confirmationVerified: true,
        state: { tipId, height: 1 },
      }),
      fetch: async (url) => {
        if (url.startsWith('/api/tx/') && url.endsWith('/status')) {
          if (missingStatusConfirmed) {
            return new Response(JSON.stringify({ confirmed: true, block_height: 333111 }), { status: 200 });
          }
          return new Response('not found', { status: 404 });
        }
        return new Response('not found', { status: 404 });
      },
    });
    hMissing.signetMinerState.activeAttemptId = 1;
    hMissing.signetMinerState.broadcastOk = true;
    hMissing.signetMinerState.revealHex = '02000000dd' + '00'.repeat(60);
    hMissing.signetMinerState.revealTxid = '36'.repeat(32);
    hMissing.signetMinerState.inscriptionId = `${'36'.repeat(32)}i0`;
    hMissing.signetMinerState.announcement = { id: `${'36'.repeat(32)}i0`, h: 1, prev: genesisId };
    hMissing.signetMinerState.activeValidation = { candidate: cand, parentTipId: genesisId, parentHeight: 0 };
    hMissing.signetMinerState.pendingLoopReveal = {
      attemptId: 1,
      revealTxid: '36'.repeat(32),
      inscriptionId: `${'36'.repeat(32)}i0`,
      announcement: { id: `${'36'.repeat(32)}i0`, h: 1, prev: genesisId },
      recoveryRec: { attemptId: 1, status: 'broadcasted' },
      missingPolls: 0,
    };
    await hMissing.startContinuousSignetMining();
    assert.equal(hMissing.signetMinerState.loopRunning, false);
    assert.equal(hMissing.signetMinerState.broadcastOk, false, 'Missing reveal after 5x404 must re-enable Retry Broadcast');
    assert.equal(hMissing.signetMinerState.phase, 'manual_push');
    assert(hMissing.signetMinerState.pendingLoopReveal !== null, 'Missing reveal must keep adoption gate active');
    assert(typeof missingPassiveTick === 'function', 'Missing reveal must hand off to passive confirmation poll');
    // Now reveal confirms & adopts via passive poll -> clears missing-relay error and hides Retry Broadcast!
    missingStatusConfirmed = true;
    hMissing.ctx.ordState = { ...baseState, tipId: `${'36'.repeat(32)}i0`, height: 1 };
    await missingPassiveTick();
    assert.equal(hMissing.signetMinerState.phase, 'confirmed');
    assert.equal(hMissing.signetMinerState.broadcastOk, true, 'Confirmed reveal must hide Retry Broadcast');
    assert.equal(hMissing.signetMinerState.error, null, 'Confirmed reveal must clear missing-relay error');
    assert.equal(hMissing.signetMinerState.pendingLoopReveal, null);
    hMissing.stopSignetMinerConfirmPoll();

    // 3j. Passive poll 5x404 exposes Retry Broadcast (without unlocking on 404 alone); inconclusive validation keeps gate intact;
    //     verified anchor expiry retires gate & hides Retry Broadcast while keeping recovery; late retry never overwrites verified confirmation!
    let xPassiveTick = null;
    const expiredHeight = cand.btcRef.h + easyParams.btcRefMaxLag + 5;
    let xHeightResp = null; // null height -> inconclusive!
    let xHashResp = 'not-a-valid-hash'; // malformed hash -> inconclusive!
    const hXMissing = loadUiMinerHarness({
      ordState: baseState,
      ordConfirmationVerified: true,
      PARAMS: easyParams,
      setInterval: (fn) => { xPassiveTick = fn; return 777; },
      clearInterval: () => { xPassiveTick = null; },
      fetch: async (url) => {
        if (url === '/r/blockheight') return new Response(JSON.stringify(xHeightResp), { status: 200 });
        if (url === `/r/blockhash/${cand.btcRef.h}`) return new Response(JSON.stringify(xHashResp), { status: 200 });
        if (url.startsWith('/api/tx/') && url.endsWith('/status')) return new Response('not found', { status: 404 });
        return new Response('not found', { status: 404 });
      },
    });
    const xRec = { attemptId: 1, status: 'broadcasted', commitTxid: 'aa'.repeat(32), revealHex: '02000000ee' + '00'.repeat(60) };
    hXMissing.signetMinerState.activeAttemptId = 1;
    hXMissing.signetMinerState.broadcastOk = true;
    hXMissing.signetMinerState.revealHex = xRec.revealHex;
    hXMissing.signetMinerState.revealTxid = '37'.repeat(32);
    hXMissing.signetMinerState.inscriptionId = `${'37'.repeat(32)}i0`;
    hXMissing.signetMinerState.announcement = { id: `${'37'.repeat(32)}i0`, h: 1, prev: genesisId };
    hXMissing.signetMinerState.activeValidation = { candidate: cand, parentTipId: genesisId, parentHeight: 0 };
    hXMissing.signetMinerState.recoveryRecords = [xRec];
    hXMissing.signetMinerState.pendingLoopReveal = {
      attemptId: 1,
      revealTxid: '37'.repeat(32),
      inscriptionId: `${'37'.repeat(32)}i0`,
      announcement: hXMissing.signetMinerState.announcement,
      recoveryRec: xRec,
      missingPolls: 0,
      missingNoticeShown: false,
    };
    hXMissing.startSignetMinerConfirmPoll(hXMissing.signetMinerState.pendingLoopReveal);
    for (let i = 0; i < 5; i++) await xPassiveTick();
    assert.equal(hXMissing.signetMinerState.broadcastOk, false, 'Passive 5x404 must offer Retry Broadcast');
    assert.equal(hXMissing.canRetryBrowserReveal(1), true);
    assert.equal(hXMissing.signetMinerState.phase, 'manual_push');
    assert(hXMissing.signetMinerState.pendingLoopReveal !== null, '404 alone must NOT unlock mining gate');
    // Inconclusive null height / array height / unsafe integer height / array hash / malformed hash must refuse POST yet keep gate & passive poll INTACT!
    for (const [hVal, hashVal, desc] of [
      [null, 'not-a-valid-hash', 'null height'],
      [[expiredHeight], cand.btcRef.hash, '1-element array height'],
      [Number.MAX_SAFE_INTEGER + 2, cand.btcRef.hash, 'unsafe integer height'],
      [cand.btcRef.h, ['ff'.repeat(32)], '1-element array hash'],
      [cand.btcRef.h, 'not-hex', 'malformed hash'],
    ]) {
      xHeightResp = hVal;
      xHashResp = hashVal;
      await hXMissing.retryBrowserRevealBroadcast(1);
      assert(hXMissing.signetMinerState.pendingLoopReveal !== null, `${desc} must NOT retire mining gate`);
      assert(typeof xPassiveTick === 'function', `${desc} must NOT stop passive poll`);
    }
    // Restarting Fuel after 5x404 and seeing another 404 must restore phase=manual_push and missing-relay error!
    await hXMissing.startContinuousSignetMining();
    assert.equal(hXMissing.signetMinerState.phase, 'manual_push', 'Restarting Fuel after 5x404 must restore manual_push phase');
    assert.match(hXMissing.signetMinerState.error || '', /missing on relay/i);
    // Well-formed verified anchor expiry retires gate & hides Retry Broadcast while keeping full recovery bundle!
    xHeightResp = expiredHeight;
    xHashResp = cand.btcRef.hash;
    const retryExpired = await hXMissing.retryBrowserRevealBroadcast(1);
    assert.equal(retryExpired, false);
    assert.equal(hXMissing.signetMinerState.pendingLoopReveal, null, 'Verified anchor expiry must retire mining gate');
    assert.equal(hXMissing.canRetryBrowserReveal(1), false, 'Retired attempt must hide Retry Broadcast');
    assert.equal(hXMissing.signetMinerState.recoveryRecords.length, 1, 'Recovery bundle must remain preserved after anchor expiry');
    assert.equal(xRec.status, 'stale_before_broadcast');
    assert.equal(xPassiveTick, null, 'Passive poll must stop when gate retires on verified expiry');
    // Dismissing the recovery export must NOT restore Retry eligibility for the retired attempt!
    hXMissing.signetMinerState.recoveryRecords = [];
    assert.equal(hXMissing.canRetryBrowserReveal(1), false, 'Dismissing recovery export must not re-enable retired attempt');

    // 3k. Late retry validation expiry AND late retry POST receipt (synchronized on request entry, no timer!) must NEVER overwrite verified confirmation!
    let resolveValEntered;
    const valEntered = new Promise((r) => { resolveValEntered = r; });
    let releaseLateExpiry;
    let latePassiveTick = null;
    const hLateWin = loadUiMinerHarness({
      ordState: baseState,
      ordConfirmationVerified: true,
      PARAMS: easyParams,
      setInterval: (fn) => { latePassiveTick = fn; return 888; },
      clearInterval: () => { latePassiveTick = null; },
      replayVerifiedChainFromOrd: async (_g, tipId) => ({
        confirmationVerified: true,
        state: { tipId, height: 1 },
      }),
      fetch: async (url) => {
        if (url === '/r/blockheight') {
          resolveValEntered();
          return new Promise((resolve) => {
            releaseLateExpiry = () => resolve(new Response(JSON.stringify(expiredHeight), { status: 200 }));
          });
        }
        if (url === `/r/blockhash/${cand.btcRef.h}`) return new Response(JSON.stringify(cand.btcRef.hash), { status: 200 });
        if (url.startsWith('/api/tx/') && url.endsWith('/status')) {
          return new Response(JSON.stringify({ confirmed: true, block_height: 333111 }), { status: 200 });
        }
        return new Response('not found', { status: 404 });
      },
    });
    const lateRec = { attemptId: 1, status: 'manual_push', commitTxid: 'bb'.repeat(32) };
    hLateWin.signetMinerState.activeAttemptId = 1;
    hLateWin.signetMinerState.broadcastOk = false;
    hLateWin.signetMinerState.revealHex = '02000000ff' + '00'.repeat(60);
    hLateWin.signetMinerState.revealTxid = '38'.repeat(32);
    hLateWin.signetMinerState.inscriptionId = `${'38'.repeat(32)}i0`;
    hLateWin.signetMinerState.announcement = { id: `${'38'.repeat(32)}i0`, h: 1, prev: genesisId };
    hLateWin.signetMinerState.activeValidation = { candidate: cand, parentTipId: genesisId, parentHeight: 0 };
    hLateWin.signetMinerState.recoveryRecords = [lateRec];
    hLateWin.signetMinerState.pendingLoopReveal = {
      attemptId: 1,
      revealTxid: '38'.repeat(32),
      inscriptionId: `${'38'.repeat(32)}i0`,
      announcement: hLateWin.signetMinerState.announcement,
      recoveryRec: lateRec,
      missingPolls: 5,
      missingNoticeLogged: true,
    };
    hLateWin.startSignetMinerConfirmPoll(hLateWin.signetMinerState.pendingLoopReveal);
    const lateRetryP = hLateWin.retryBrowserRevealBroadcast(1);
    await valEntered;
    await latePassiveTick();
    assert.equal(lateRec.status, 'confirmed');
    assert.equal(hLateWin.signetMinerState.recordedConfirmAttempts.has(1), true);
    releaseLateExpiry();
    await lateRetryP;
    assert.equal(lateRec.status, 'confirmed', 'Late retry expiry must never overwrite confirmed record');
    assert(hLateWin.signetMinerState.pendingLoopReveal !== null, 'Late retry expiry must not retire unadopted confirmed gate');
    assert(typeof latePassiveTick === 'function', 'Late retry expiry must not stop passive poll before adoption');
    hLateWin.stopSignetMinerConfirmPoll();

    // 3k2. Separate deferred-POST case: in-flight retry POST returning exact txid AFTER confirmation + adoption must not restore gate or downgrade record!
    let resolvePostEntered;
    const postEntered = new Promise((r) => { resolvePostEntered = r; });
    let releaseLatePost;
    let latePostPassiveTick = null;
    const hLatePost = loadUiMinerHarness({
      ordState: baseState,
      ordConfirmationVerified: true,
      PARAMS: easyParams,
      setInterval: (fn) => { latePostPassiveTick = fn; return 889; },
      clearInterval: () => { latePostPassiveTick = null; },
      replayVerifiedChainFromOrd: async (_g, tipId) => ({
        confirmationVerified: true,
        state: { tipId, height: 1 },
      }),
      fetch: async (url, opts) => {
        if (url === '/r/blockheight') return new Response(JSON.stringify(cand.btcRef.h), { status: 200 });
        if (url === `/r/blockhash/${cand.btcRef.h}`) return new Response(JSON.stringify(cand.btcRef.hash), { status: 200 });
        if (url === '/api/tx' && opts?.method === 'POST') {
          resolvePostEntered();
          return new Promise((resolve) => {
            releaseLatePost = () => resolve(new Response('39'.repeat(32), { status: 200 }));
          });
        }
        if (url.startsWith('/api/tx/') && url.endsWith('/status')) {
          return new Response(JSON.stringify({ confirmed: true, block_height: 333111 }), { status: 200 });
        }
        return new Response('not found', { status: 404 });
      },
    });
    const latePostRec = { attemptId: 1, status: 'manual_push', commitTxid: 'bc'.repeat(32) };
    hLatePost.signetMinerState.activeAttemptId = 1;
    hLatePost.signetMinerState.broadcastOk = false;
    hLatePost.signetMinerState.revealHex = '02000000fe' + '00'.repeat(60);
    hLatePost.signetMinerState.revealTxid = '39'.repeat(32);
    hLatePost.signetMinerState.inscriptionId = `${'39'.repeat(32)}i0`;
    hLatePost.signetMinerState.announcement = { id: `${'39'.repeat(32)}i0`, h: 1, prev: genesisId };
    hLatePost.signetMinerState.activeValidation = { candidate: cand, parentTipId: genesisId, parentHeight: 0 };
    hLatePost.signetMinerState.recoveryRecords = [latePostRec];
    hLatePost.signetMinerState.pendingLoopReveal = {
      attemptId: 1,
      revealTxid: '39'.repeat(32),
      inscriptionId: `${'39'.repeat(32)}i0`,
      announcement: hLatePost.signetMinerState.announcement,
      recoveryRec: latePostRec,
      missingPolls: 5,
      missingNoticeLogged: true,
    };
    hLatePost.startSignetMinerConfirmPoll(hLatePost.signetMinerState.pendingLoopReveal);
    const latePostP = hLatePost.retryBrowserRevealBroadcast(1);
    await postEntered;
    hLatePost.ctx.ordState = { ...baseState, tipId: `${'39'.repeat(32)}i0`, height: 1 };
    await latePostPassiveTick();
    assert.equal(hLatePost.signetMinerState.pendingLoopReveal, null);
    assert.equal(latePostRec.status, 'confirmed');
    releaseLatePost();
    await latePostP;
    assert.equal(hLatePost.signetMinerState.pendingLoopReveal, null, 'Delayed POST receipt must not restore already-adopted gate');
    assert.equal(latePostRec.status, 'confirmed', 'Delayed POST receipt must not downgrade confirmed record to broadcasted');
    hLatePost.stopSignetMinerConfirmPoll();

    // 3l. Temporary 503 after commit funding keeps signed reveal eligible for Retry Broadcast; reorg competing tip unlocks gate!
    let anchor503Active = true;
    let fuel503Posts = 0;
    let reorgTick = null;
    let hTemp503;
    hTemp503 = loadUiMinerHarness({
      ordState: baseState,
      ordConfirmationVerified: true,
      PARAMS: easyParams,
      setTimeout: (fn) => globalThis.setTimeout(fn, 1),
      setInterval: (fn) => { reorgTick = fn; return 990; },
      clearInterval: () => { reorgTick = null; },
      fetch: async (url, opts) => {
        if (url === '/r/blockheight') {
          if (fuel503Posts >= 1 && anchor503Active) return new Response('unavailable', { status: 503 });
          return new Response(JSON.stringify(333110), { status: 200 });
        }
        if (url === '/r/blockhash/333110') return new Response(JSON.stringify('00'.repeat(32)), { status: 200 });
        if (url.startsWith('/api/address/') && url.endsWith('/utxo')) {
          return new Response(JSON.stringify([{ txid: '94'.repeat(32), vout: 0, value: 25_000, status: { confirmed: true } }]), { status: 200 });
        }
        if (url === '/api/tx' && opts?.method === 'POST') {
          fuel503Posts++;
          let txid;
          try { txid = parseSingleInputSegwitTx(opts.body).txid; }
          catch { txid = hTemp503.signetMinerState.commitTxid; }
          return new Response(txid, { status: 200 });
        }
        if (url.startsWith('/api/tx/') && url.endsWith('/status')) {
          return new Response(JSON.stringify({ confirmed: false }), { status: 200 });
        }
        return new Response('not found', { status: 404 });
      },
    });
    await hTemp503.startContinuousSignetMining();
    assert.equal(fuel503Posts, 1, 'Commit succeeded before post-signing 503');
    assert.equal(hTemp503.canRetryBrowserReveal(), true, 'Temporary post-signing 503 must keep signed reveal retryable');
    anchor503Active = false;
    const recoveredOk = await hTemp503.retryBrowserRevealBroadcast();
    assert.equal(recoveredOk, true, 'Retry Broadcast must succeed once temporary 503 recovers');
    assert.equal(fuel503Posts, 2);
    // Simulate reorg: competing verified tip adopted at target height -> passive poll clears gate even when old reveal returns 404!
    hTemp503.ctx.ordState = { ...baseState, tipId: `${'ee'.repeat(32)}i0`, height: 1 };
    hTemp503.ctx.fetch = async () => new Response('not found', { status: 404 });
    assert(typeof reorgTick === 'function', 'Expected retry recovery to install passive confirm poll');
    await reorgTick();
    assert.equal(hTemp503.signetMinerState.pendingLoopReveal, null, 'Verified competing tip at target height must unlock mining gate');
    assert.equal(reorgTick, null);
    hTemp503.stopSignetMinerConfirmPoll();

    // 3m. A lower-ranked sibling selected before poll tick must NOT retire a confirmed local reveal before status + replay + fork choice see it!
    let siblingTick = null;
    let siblingHints = [];
    const localRevTxid = '4a'.repeat(32);
    const localInsId = `${localRevTxid}i0`;
    const hSib = loadUiMinerHarness({
      ordState: { ...baseState, tipId: `${'4b'.repeat(32)}i0`, height: 1, tipBtcHeight: 333111 },
      ordConfirmationVerified: true,
      PARAMS: easyParams,
      setInterval: (fn) => { siblingTick = fn; return 991; },
      clearInterval: () => { siblingTick = null; },
      enqueueTipHint: async (id) => {
        siblingHints.push(id);
        // Fork choice compares and adopts our higher-ranked local reveal!
        hSib.ctx.ordState = { ...baseState, tipId: id, height: 1, tipBtcHeight: 333111 };
      },
      replayVerifiedChainFromOrd: async (_g, tipId) => ({
        confirmationVerified: true,
        state: { tipId, height: 1, tipBtcHeight: 333111 },
      }),
      fetch: async (url) => {
        if (url === `/api/tx/${localRevTxid}/status`) {
          return new Response(JSON.stringify({ confirmed: true, block_height: 333111 }), { status: 200 });
        }
        return new Response('not found', { status: 404 });
      },
    });
    const sibRec = { attemptId: 1, status: 'broadcasted' };
    hSib.signetMinerState.activeAttemptId = 1;
    hSib.signetMinerState.pendingLoopReveal = {
      attemptId: 1,
      revealTxid: localRevTxid,
      inscriptionId: localInsId,
      announcement: { id: localInsId, h: 1, prev: genesisId },
      recoveryRec: sibRec,
      missingPolls: 0,
      missingNoticeLogged: false,
    };
    hSib.startSignetMinerConfirmPoll(hSib.signetMinerState.pendingLoopReveal);
    await siblingTick();
    assert.deepEqual(siblingHints, [localInsId], 'Confirmed local reveal must reach fork choice even when a sibling was selected first');
    assert.equal(sibRec.status, 'confirmed');
    assert.equal(hSib.signetMinerState.confirmedBtcHeight, 333111);
    assert.equal(hSib.signetMinerState.blocksMinedSession, 1);
    assert.equal(hSib.signetMinerState.pendingLoopReveal, null);
    hSib.stopSignetMinerConfirmPoll();

    // 3n. Early adoption of our own reveal before first poll still records BTC height, session reward, and stops poll
    let earlyTick = null;
    const earlyInsId = `${'4c'.repeat(32)}i0`;
    const hEarlyOwn = loadUiMinerHarness({
      ordState: { ...baseState, tipId: earlyInsId, height: 1, tipBtcHeight: 333112 },
      ordConfirmationVerified: true,
      PARAMS: easyParams,
      setInterval: (fn) => { earlyTick = fn; return 992; },
      clearInterval: () => { earlyTick = null; },
      fetch: async () => new Response('should not even need fetch', { status: 500 }),
    });
    const earlyRec = { attemptId: 1, status: 'broadcasted' };
    hEarlyOwn.signetMinerState.activeAttemptId = 1;
    hEarlyOwn.signetMinerState.pendingLoopReveal = {
      attemptId: 1,
      revealTxid: '4c'.repeat(32),
      inscriptionId: earlyInsId,
      announcement: { id: earlyInsId, h: 1, prev: genesisId },
      recoveryRec: earlyRec,
      missingPolls: 0,
      missingNoticeLogged: false,
    };
    hEarlyOwn.startSignetMinerConfirmPoll(hEarlyOwn.signetMinerState.pendingLoopReveal);
    await earlyTick();
    assert.equal(hEarlyOwn.signetMinerState.confirmedBtcHeight, 333112, 'Early own-tip adoption must record confirmedBtcHeight');
    assert.equal(hEarlyOwn.signetMinerState.blocksMinedSession, 1, 'Early own-tip adoption must record session block count');
    assert.equal(hEarlyOwn.signetMinerState.earnedI0Session, E.blockRewardForHeight(1, easyParams));
    assert.equal(hEarlyOwn.signetMinerState.phase, 'confirmed');
    assert.equal(earlyRec.status, 'confirmed');
    assert.equal(earlyTick, null);

    // 3o. Verified confirmation -> 5x404 (manual_push) -> reconfirmed before adoption restores phase=confirmed without double-counting
    let reconfTick = null;
    let reconfStatus = 200;
    const reconfTxid = '4d'.repeat(32);
    const reconfInsId = `${reconfTxid}i0`;
    const hReconf = loadUiMinerHarness({
      ordState: baseState,
      ordConfirmationVerified: true,
      PARAMS: easyParams,
      setInterval: (fn) => { reconfTick = fn; return 993; },
      clearInterval: () => { reconfTick = null; },
      replayVerifiedChainFromOrd: async (_g, tipId) => ({
        confirmationVerified: true,
        state: { tipId, height: 1, tipBtcHeight: 333113 },
      }),
      fetch: async () => {
        if (reconfStatus === 404) return new Response('not found', { status: 404 });
        return new Response(JSON.stringify({ confirmed: true, block_height: 333113 }), { status: 200 });
      },
    });
    const reconfRec = { attemptId: 1, status: 'broadcasted' };
    hReconf.signetMinerState.activeAttemptId = 1;
    hReconf.signetMinerState.revealHex = '02000000ab' + '00'.repeat(60);
    hReconf.signetMinerState.revealTxid = reconfTxid;
    hReconf.signetMinerState.inscriptionId = reconfInsId;
    hReconf.signetMinerState.pendingLoopReveal = {
      attemptId: 1,
      revealTxid: reconfTxid,
      inscriptionId: reconfInsId,
      announcement: { id: reconfInsId, h: 1, prev: genesisId },
      recoveryRec: reconfRec,
      missingPolls: 0,
      missingNoticeLogged: false,
    };
    hReconf.startSignetMinerConfirmPoll(hReconf.signetMinerState.pendingLoopReveal);
    await reconfTick();
    assert.equal(hReconf.signetMinerState.blocksMinedSession, 1);
    assert.equal(hReconf.signetMinerState.phase, 'confirmed');
    reconfStatus = 404;
    for (let i = 0; i < 5; i++) await reconfTick();
    assert.equal(hReconf.signetMinerState.phase, 'manual_push');
    reconfStatus = 200;
    await reconfTick();
    assert.equal(hReconf.signetMinerState.phase, 'confirmed', 'Reconfirmation after 5x404 must restore confirmed phase');
    assert.equal(hReconf.signetMinerState.blocksMinedSession, 1, 'Reconfirmation must never double-count rewards');
    assert.equal(hReconf.canRetryBrowserReveal(1), false);
    hReconf.stopSignetMinerConfirmPoll();

    // 3p. Inconclusive fork-choice decision (e.g. transient incumbent-replay 503) must NOT retire a confirmed local winner;
    //     explicit 'lost' decision retires a genuine losing sibling cleanly!
    let incTick = null;
    let incDecision = 'inconclusive';
    const incTxid = '4e'.repeat(32);
    const incInsId = `${incTxid}i0`;
    const hIncFc = loadUiMinerHarness({
      ordState: { ...baseState, tipId: `${'4f'.repeat(32)}i0`, height: 1, tipBtcHeight: 333114 },
      ordConfirmationVerified: true,
      PARAMS: easyParams,
      setInterval: (fn) => { incTick = fn; return 994; },
      clearInterval: () => { incTick = null; },
      enqueueTipHint: async () => incDecision,
      replayVerifiedChainFromOrd: async (_g, tipId) => ({
        confirmationVerified: true,
        state: { tipId, height: 1, tipBtcHeight: 333114 },
      }),
      fetch: async () => new Response(JSON.stringify({ confirmed: true, block_height: 333114 }), { status: 200 }),
    });
    const incRec = { attemptId: 1, status: 'broadcasted' };
    hIncFc.signetMinerState.activeAttemptId = 1;
    hIncFc.signetMinerState.pendingLoopReveal = {
      attemptId: 1,
      revealTxid: incTxid,
      inscriptionId: incInsId,
      announcement: { id: incInsId, h: 1, prev: genesisId },
      recoveryRec: incRec,
      missingPolls: 0,
      missingNoticeLogged: false,
    };
    hIncFc.startSignetMinerConfirmPoll(hIncFc.signetMinerState.pendingLoopReveal);
    await incTick();
    assert(hIncFc.signetMinerState.pendingLoopReveal !== null, 'Inconclusive fork-choice decision must NOT retire confirmed local reveal');
    assert(typeof incTick === 'function', 'Passive poll must keep running after inconclusive fork-choice comparison');
    incDecision = 'lost';
    await incTick();
    assert.equal(hIncFc.signetMinerState.pendingLoopReveal, null, 'Explicit fork-choice loss must retire losing sibling');
    assert.equal(incTick, null);
    hIncFc.stopSignetMinerConfirmPoll();
  });

  it('persists Signet Fuel Wallet key and silently reconnects Xverse across refreshes while falling back cleanly in sandboxed iframes', async () => {
    const genesisId = `${'11'.repeat(32)}i0`;
    const signetAddr = E.encodeSegwitAddress('tb', 1, E.getPublicKey(new Uint8Array(randomBytes(32))));

    // Shared in-memory localStorage mock simulating browser storage across page reloads
    const backing = new Map();
    const mockStorage = {
      getItem: (k) => (backing.has(k) ? backing.get(k) : null),
      setItem: (k, v) => { backing.set(k, String(v)); },
      removeItem: (k) => { backing.delete(k); },
    };

    const makeProv = ({ authorizeSilent = true } = {}) => {
      const calls = [];
      return {
        calls,
        addListener: () => () => {},
        async request(method) {
          calls.push(method);
          if (method === 'wallet_connect') {
            return { result: { addresses: [{ address: signetAddr, purpose: 'payment' }, { address: signetAddr, purpose: 'ordinals' }], network: { bitcoin: { name: 'Signet' } } } };
          }
          if (method === 'wallet_getAccount') {
            if (!authorizeSilent) return { error: { code: 4001, message: 'Unauthorized' } };
            return { result: { addresses: [{ address: signetAddr, purpose: 'payment' }, { address: signetAddr, purpose: 'ordinals' }] } };
          }
          if (method === 'wallet_getNetwork') {
            return { result: { bitcoin: { name: 'Signet' } } };
          }
          if (method === 'wallet_renouncePermissions') {
            return { result: null };
          }
          return { error: { code: -32601, message: 'Unsupported' } };
        },
      };
    };

    // Session 1: generate Trading Wallet + Fuel Wallet + connect Xverse
    const prov1 = makeProv();
    const h1 = loadUiMinerHarness({
      BOOT: { network: 'signet', genesisId },
      localStorage: mockStorage,
      window: { self: null, top: null, XverseProviders: { BitcoinProvider: prov1 } },
    });
    const sw1 = h1.createSessionWallet();
    assert.equal(h1.isKeyPersisted('sessionSk', sw1.sk), true, 'Dedicated wallet origin must persist trading wallet');
    const fw1 = h1.ensureFuelWallet();
    assert(fw1 && fw1.address.startsWith('tb1p'), 'Expected Signet Fuel P2TR address');
    assert.equal(h1.isKeyPersisted('fuelSk', fw1.privHex), true, 'Dedicated wallet origin must persist Fuel wallet');
    const connOk = await h1.connectXverse({ targetNetwork: 'Signet', quiet: true });
    assert.equal(connOk, true);
    assert.equal(h1.persistGet('xverseConnected'), '1');

    // Session 2 (simulated page refresh with same localStorage):
    // Trading wallet & Fuel Wallet restore EXACT same keys/addresses, and Xverse reconnects silently via wallet_getAccount
    const prov2 = makeProv({ authorizeSilent: true });
    const h2 = loadUiMinerHarness({
      BOOT: { network: 'signet', genesisId },
      localStorage: mockStorage,
      window: { self: null, top: null, XverseProviders: { BitcoinProvider: prov2 } },
    });
    const sw2 = h2.createSessionWallet();
    assert.equal(sw2.pk, sw1.pk, 'Trading pubkey must restore identically across page refreshes');
    assert.equal(sw2.sk, sw1.sk);
    assert.equal(h2.isKeyPersisted('sessionSk', sw2.sk), true);
    const fw2 = h2.ensureFuelWallet();
    assert.equal(fw2.address, fw1.address, 'Fuel address must persist across page refreshes');
    assert.equal(fw2.inscriptionAddress, fw1.inscriptionAddress, 'Fuel inscription vault must persist across refreshes');
    assert.equal(fw2.privHex, fw1.privHex, 'Fuel private key must persist across refreshes');
    assert.equal(h2.isKeyPersisted('fuelSk', fw2.privHex), true);

    const silentOk = await h2.trySilentReconnectXverse();
    assert.equal(silentOk, true, 'Expected silent Xverse reconnect after reload');
    assert.equal(h2.xverseState.connected, true);
    assert.equal(h2.xverseState.network, 'Signet');
    assert.equal(h2.xverseState.paymentAddress, signetAddr);
    assert(!prov2.calls.includes('wallet_connect'), 'Silent reconnect must never call wallet_connect popup');
    assert(prov2.calls.includes('wallet_getAccount'), 'Silent reconnect must query wallet_getAccount');

    // Importing a new Fuel key overwrites persisted key for future refreshes
    const importedHex = '22'.repeat(32);
    const importedAddr = h2.importFuelWalletKeyHex(importedHex);
    const h3 = loadUiMinerHarness({ BOOT: { network: 'signet', genesisId }, localStorage: mockStorage });
    assert.equal(h3.ensureFuelWallet().address, importedAddr, 'Imported Fuel key must persist across refreshes');

    // Explicit disconnect clears auto-reconnect flag so reload stays disconnected
    await h2.disconnectXverse();
    assert.equal(h2.persistGet('xverseConnected'), null);
    const prov3 = makeProv({ authorizeSilent: true });
    const h4 = loadUiMinerHarness({
      BOOT: { network: 'signet', genesisId },
      localStorage: mockStorage,
      window: { self: null, top: null, XverseProviders: { BitcoinProvider: prov3 } },
    });
    assert.equal(await h4.trySilentReconnectXverse(), false);
    assert.equal(prov3.calls.length, 0, 'After explicit disconnect, reload must not touch Xverse');

    // Revoked Xverse permission (-32000 Xverse USER_REJECTION) clears persisted auto-reconnect cleanly,
    // while non-revocation errors (-32002 pending, -32603 transport) must preserve xverseConnected!
    h4.persistSet('xverseConnected', '1');
    for (const nonRevoke of [
      { code: -32002, message: 'Request already pending' },
      { code: -32603, message: 'Could not connect to the extension' },
    ]) {
      const provTransient = {
        addListener: () => () => {},
        request: async (m) => (m === 'wallet_getAccount' ? { error: nonRevoke } : { result: null }),
      };
      const hT = loadUiMinerHarness({
        BOOT: { network: 'signet', genesisId },
        localStorage: mockStorage,
        window: { self: null, top: null, XverseProviders: { BitcoinProvider: provTransient } },
      });
      assert.equal(await hT.trySilentReconnectXverse(), false);
      assert.equal(hT.persistGet('xverseConnected'), '1', `Non-revocation error ${nonRevoke.code} must preserve xverseConnected`);
    }

    const provRevoked = {
      addListener: () => () => {},
      request: async (m) => (m === 'wallet_getAccount' ? { error: { code: -32000, message: 'User rejected' } } : { result: null }),
    };
    const h5 = loadUiMinerHarness({
      BOOT: { network: 'signet', genesisId },
      localStorage: mockStorage,
      window: { self: null, top: null, XverseProviders: { BitcoinProvider: provRevoked } },
    });
    assert.equal(await h5.trySilentReconnectXverse(), false);
    assert.equal(h5.persistGet('xverseConnected'), null, 'Documented -32000 rejection must clear auto-reconnect');

    // Same-tab disconnectXverse() while trySilentReconnectXverse() is awaiting must abort the in-flight reconnect
    h4.persistSet('xverseConnected', '1');
    let releaseSilent;
    const provSlow = {
      addListener: () => () => {},
      request: async (m) => {
        if (m === 'wallet_getAccount') {
          await new Promise((r) => { releaseSilent = r; });
          return { result: { addresses: [{ address: signetAddr, purpose: 'payment' }] } };
        }
        return { result: { bitcoin: { name: 'Signet' } } };
      },
    };
    const hRace = loadUiMinerHarness({
      BOOT: { network: 'signet', genesisId },
      localStorage: mockStorage,
      window: { self: null, top: null, XverseProviders: { BitcoinProvider: provSlow } },
    });
    const silentP = hRace.trySilentReconnectXverse();
    await hRace.disconnectXverse();
    releaseSilent();
    assert.equal(await silentP, false, 'In-flight silent reconnect must abort after same-tab disconnect');
    assert.equal(hRace.xverseState.connected, false);
    assert.equal(hRace.persistGet('xverseConnected'), null);

    // Xverse accountDisconnected event clears xverseConnected
    const listeners = new Map();
    const provEvt = {
      addListener: ({ eventName, cb }) => { listeners.set(eventName, cb); return () => listeners.delete(eventName); },
      request: async (m) => m === 'wallet_connect'
        ? { result: { addresses: [{ address: signetAddr, purpose: 'payment' }], network: { bitcoin: { name: 'Signet' } } } }
        : { result: null },
    };
    const hEvt = loadUiMinerHarness({
      BOOT: { network: 'signet', genesisId },
      localStorage: mockStorage,
      window: { self: null, top: null, XverseProviders: { BitcoinProvider: provEvt } },
    });
    assert.equal(await hEvt.connectXverse({ targetNetwork: 'Signet', quiet: true }), true);
    assert.equal(hEvt.persistGet('xverseConnected'), '1');
    listeners.get('accountDisconnected')?.();
    assert.equal(hEvt.xverseState.connected, false);
    assert.equal(hEvt.persistGet('xverseConnected'), null, 'accountDisconnected event must clear xverseConnected');

    // Same-tab disconnectXverse() while manual connectXverse() is awaiting must also abort cleanly
    let releaseManual;
    const provSlowManual = {
      addListener: () => () => {},
      request: async (m) => {
        if (m === 'wallet_connect') {
          await new Promise((r) => { releaseManual = r; });
          return { result: { addresses: [{ address: signetAddr, purpose: 'payment' }], network: { bitcoin: { name: 'Signet' } } } };
        }
        return { result: null };
      },
    };
    const hManualRace = loadUiMinerHarness({
      BOOT: { network: 'signet', genesisId },
      localStorage: mockStorage,
      window: { self: null, top: null, XverseProviders: { BitcoinProvider: provSlowManual } },
    });
    const manualP = hManualRace.connectXverse({ targetNetwork: 'Signet', quiet: true });
    await hManualRace.disconnectXverse();
    releaseManual();
    assert.equal(await manualP, false, 'In-flight manual connect must abort after same-tab disconnect');
    assert.equal(hManualRace.xverseState.connected, false);
    assert.equal(hManualRace.persistGet('xverseConnected'), null);

    // Private keys must NEVER persist on shared explorer origins, the docs handbook origin (MathJax), inside frames, or when genesisId is missing on Signet
    const sharedBacking = new Map();
    const sharedStorage = {
      getItem: (k) => (sharedBacking.has(k) ? sharedBacking.get(k) : null),
      setItem: (k, v) => { sharedBacking.set(k, String(v)); },
      removeItem: (k) => { sharedBacking.delete(k); },
    };
    for (const disallowedHost of ['ordinals.com', 'eyezero.themartian.app']) {
      const hDis = loadUiMinerHarness({
        BOOT: { network: 'signet', genesisId },
        localStorage: sharedStorage,
        window: { self: null, top: null, location: { hostname: disallowedHost, protocol: 'https:' } },
      });
      const swDis = hDis.createSessionWallet();
      const fwDis = hDis.ensureFuelWallet();
      assert.equal(hDis.isKeyPersisted('sessionSk', swDis.sk), false, `${disallowedHost} must not persist trading key`);
      assert.equal(hDis.isKeyPersisted('fuelSk', fwDis.privHex), false, `${disallowedHost} must not persist Fuel key`);
      assert.equal(sharedBacking.size, 0, `${disallowedHost} must write zero sensitive keys to localStorage`);
    }

    // Quota-denied import & cross-tab key replacement must show top-level Fuel warning OUTSIDE <details>
    const quotaStorage = {
      getItem: (k) => mockStorage.getItem(k),
      setItem: () => { throw new Error('QuotaExceededError'); },
      removeItem: () => {},
    };
    const hQuota = loadUiMinerHarness({ BOOT: { network: 'signet', genesisId }, localStorage: quotaStorage });
    hQuota.importFuelWalletKeyHex('66'.repeat(32));
    assert.equal(hQuota.isKeyPersisted('fuelSk', '66'.repeat(32)), false, 'Quota-denied Fuel import must not report persisted');
    hQuota.renderSignetMinerUi();
    const fuelBodyKids = hQuota.domNodes['mine-fuel-card'].children[1].kids;
    const topLevelWarn = fuelBodyKids.some((k) => k?.tag === 'div' && String(k.attrs?.class || '').includes('warn') && JSON.stringify(k.kids).includes('Session-only Fuel key'));
    assert(topLevelWarn, 'Fuel backup warning must render visibly beside top-up controls (outside Advanced details)');

    // Cross-tab rotation: when another tab overwrites fuelSk & sessionSk, Tab 1 immediately sees live isKeyPersisted() === false and shows top-level warning!
    h1.persistSet('sessionSk', '77'.repeat(32));
    h1.persistSet('fuelSk', '88'.repeat(32));
    assert.equal(h1.isKeyPersisted('sessionSk', sw1.sk), false, 'Cross-tab sessionSk replacement must immediately flip saved status');
    assert.equal(h1.isKeyPersisted('fuelSk', fw1.privHex), false, 'Cross-tab fuelSk replacement must immediately flip saved status');
    h1.renderSignetMinerUi();
    const h1TopWarn = h1.domNodes['mine-fuel-card'].children[1].kids.some((k) => k?.tag === 'div' && String(k.attrs?.class || '').includes('warn') && JSON.stringify(k.kids).includes('Session-only Fuel key'));
    assert(h1TopWarn, 'Cross-tab fuelSk replacement must immediately surface visible Fuel warning');

    const hFramed = loadUiMinerHarness({
      BOOT: { network: 'signet', genesisId },
      localStorage: sharedStorage,
      window: { self: null, top: { different: true }, location: { hostname: 'eyezero-signet.themartian.app', protocol: 'https:' } },
    });
    hFramed.ensureFuelWallet();
    assert.equal(hFramed.persistSet('xverseConnected', '1'), false, 'Embedded frame must refuse all persistence');
    assert.equal(sharedBacking.size, 0);

    const hNullGen = loadUiMinerHarness({
      BOOT: { network: 'signet', genesisId: null },
      localStorage: sharedStorage,
    });
    hNullGen.ensureFuelWallet();
    assert.equal(hNullGen.persistSet('sessionSk', '44'.repeat(32)), false, 'Signet with missing genesisId must not persist to local bucket');
    assert.equal(sharedBacking.size, 0);

    // Sandboxed iframe throwing SecurityError on localStorage degrades cleanly without throwing
    const throwingStorage = {
      getItem: () => { throw new Error('SecurityError'); },
      setItem: () => { throw new Error('SecurityError'); },
      removeItem: () => { throw new Error('SecurityError'); },
    };
    const hSandbox = loadUiMinerHarness({ BOOT: { network: 'signet', genesisId }, localStorage: throwingStorage });
    const fwSandbox = hSandbox.ensureFuelWallet();
    assert(fwSandbox && fwSandbox.address.startsWith('tb1p'), 'Sandbox fallback must still derive in-memory Fuel wallet');
    assert.equal(hSandbox.persistSet('sessionSk', '55'.repeat(32)), false);
    assert.equal(await hSandbox.trySilentReconnectXverse(), false);
  });

  it('Settings endpoint routing, validation (250-case seeded fuzz), reset-without-wiping-keys, custom Fuel funding, and CLI download URL', async () => {
    const genesisId = `${'44'.repeat(32)}i0`;
    const minerId = `${'55'.repeat(32)}i0`;
    const store = new Map();
    const mockLs = {
      getItem: (k) => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => { store.set(k, String(v)); },
      removeItem: (k) => { store.delete(k); },
    };

    const h = loadUiMinerHarness({
      BOOT: { network: 'signet', genesisId, minerId, minerPath: `/content/${minerId}` },
      localStorage: mockLs,
      window: { self: null, top: null, location: { hostname: 'eyezero-signet.themartian.app', protocol: 'https:', origin: 'https://eyezero-signet.themartian.app' } },
    });

    // Save private keys first so we can prove resetUserSettings NEVER touches them
    const sw = h.createSessionWallet();
    const fw = h.ensureFuelWallet();
    assert.equal(h.isKeyPersisted('sessionSk', sw.sk), true);
    assert.equal(h.isKeyPersisted('fuelSk', fw.privHex), true);

    // Default routing: relative /content & /r, /api for Esplora, current origin for display
    assert.equal(h.ordUrl(`/content/${minerId}`), `/content/${minerId}`);
    assert.equal(h.esploraUrl('/tx'), '/api/tx');
    assert.equal(h.ordDisplayOrigin(), 'https://eyezero-signet.themartian.app');

    // Saving custom ordinals.com + mempool.space + feeRate=5 + real Ed25519 WebRTC-direct multiaddr routes fetches and persists across reload!
    const validCerthash = Buffer.concat([Buffer.from([18, 32]), Buffer.alloc(32, 0xab)]).toString('base64url');
    const b58Alpha = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
    const encodeB58 = (buf) => {
      let n = 0n;
      for (const b of buf) n = (n << 8n) + BigInt(b);
      let s = '';
      while (n > 0n) { s = b58Alpha[Number(n % 58n)] + s; n /= 58n; }
      for (let i = 0; i < buf.length && buf[i] === 0; i++) s = '1' + s;
      return s;
    };
    const validEd25519PeerId = encodeB58(Buffer.concat([Buffer.from([0x00, 0x24, 0x08, 0x01, 0x12, 0x20]), Buffer.alloc(32, 0x55)]));
    const validEntmootAddr = `/ip4/203.0.113.10/udp/9090/webrtc-direct/certhash/u${validCerthash}/p2p/${validEd25519PeerId}`;
    const validMixedIpv6Addr = `/ip6/::ffff:192.0.2.1/udp/9090/webrtc-direct/certhash/u${validCerthash}/p2p/${validEd25519PeerId}`;
    assert.equal(h.normalizeSettingEntmootAddr(validMixedIpv6Addr), validMixedIpv6Addr, 'Valid mixed IPv6 multiaddr must be accepted');
    // Reject non-entmoot-lite formats (/dns4, wss://), invalid IPv4 octets, invalid Base58 ('0'), and bogus short zero peer ID ('11111111')
    assert.equal(h.normalizeSettingEntmootAddr(`/dns4/relay.example.com/tcp/443/wss/p2p/${validEd25519PeerId}`), null);
    assert.equal(h.normalizeSettingEntmootAddr('wss://relay.example.com'), null);
    assert.equal(h.normalizeSettingEntmootAddr(`/ip4/999.999.999.999/udp/9090/webrtc-direct/certhash/u${validCerthash}/p2p/${validEd25519PeerId}`), null);
    assert.equal(h.normalizeSettingEntmootAddr(`/ip4/203.0.113.10/udp/9090/webrtc-direct/certhash/u${validCerthash}/p2p/0`), null);
    assert.equal(h.normalizeSettingEntmootAddr(`/ip4/203.0.113.10/udp/9090/webrtc-direct/certhash/u${validCerthash}/p2p/11111111`), null);
    assert.throws(() => h.saveUserSettings({ customEntmootAddr: 'wss://relay.example.com' }), /WebRTC-direct/);

    const saved = h.saveUserSettings({
      ordBaseUrl: 'https://ordinals.com/',
      esploraBaseUrl: 'https://mempool.space/signet/api/',
      minerFeeRate: 5,
      customEntmootAddr: validEntmootAddr,
    });
    assert.equal(saved.persisted, true);
    assert.equal(saved.ordBaseUrl, 'https://ordinals.com');
    assert.equal(saved.esploraBaseUrl, 'https://mempool.space/signet/api');
    assert.equal(saved.minerFeeRate, 5);
    assert.equal(saved.customEntmootAddr, validEntmootAddr);
    assert.equal(h.ordUrl(`/content/${minerId}`), `https://ordinals.com/content/${minerId}`);
    assert.equal(h.esploraUrl('/address/tb1pfoo/utxo'), 'https://mempool.space/signet/api/address/tb1pfoo/utxo');
    assert.equal(h.signetMinerState.feeRate, 5);

    // Reload restores Settings AND CLI one-liner uses --compressed + shell-quoted args (verified via bash -n even with parens in URL!)
    const h2 = loadUiMinerHarness({
      BOOT: { network: 'signet', genesisId, minerId, minerPath: `/content/${minerId}` },
      localStorage: mockLs,
      window: { self: null, top: null, location: { hostname: 'eyezero-signet.themartian.app', protocol: 'https:', origin: 'https://eyezero-signet.themartian.app' } },
    });
    assert.equal(h2.userSettings.ordBaseUrl, 'https://ordinals.com');
    assert.equal(h2.userSettings.esploraBaseUrl, 'https://mempool.space/signet/api');
    assert.equal(h2.signetMinerState.feeRate, 5);
    h2.ensureFuelWallet();
    h2.renderSignetMinerUi();
    const logCardJson = JSON.stringify(h2.domNodes['mine-log-card'].children);
    assert(logCardJson.includes(`--compressed --globoff 'https://ordinals.com/content/${minerId}'`), 'CLI one-liner must include --compressed --globoff and quoted URL');
    assert(logCardJson.includes(`--esplora-url 'https://mempool.space/signet/api'`), 'CLI one-liner must include quoted custom Esplora URL');
    assert(logCardJson.includes(`--fee-rate '5'`), 'CLI one-liner must include quoted custom fee rate');
    assert(logCardJson.includes('Download eyezero-miner.mjs'), 'Mining page must expose Download eyezero-miner.mjs button');

    // On stock Ord host (ordinals.com) OR loopback (http://127.0.0.1:8080, which may be stock ord with stock CSP!),
    // browser esploraUrl/ordUrl MUST stay same-origin so stock Ord CSP never breaks browser requests!
    for (const loc of [
      { hostname: 'ordinals.com', protocol: 'https:', origin: 'https://ordinals.com' },
      { hostname: '127.0.0.1', protocol: 'http:', origin: 'http://127.0.0.1:8080' },
    ]) {
      const hOrd = loadUiMinerHarness({
        BOOT: { network: 'signet', genesisId, minerId, minerPath: `/content/${minerId}` },
        localStorage: mockLs,
        window: { self: null, top: null, location: loc },
      });
      assert.equal(hOrd.esploraUrl('/tx'), '/api/tx', `${loc.origin} must keep browser Esplora fetches same-origin`);
      assert.equal(hOrd.ordUrl(`/content/${minerId}`), `/content/${minerId}`, `${loc.origin} must keep browser Ord fetches same-origin`);
    }

    // URL path with parentheses must produce valid shell syntax (bash -n)
    const { execFileSync } = await import('node:child_process');
    h2.saveUserSettings({ ordBaseUrl: 'https://ordinals.com/mirror(1)' });
    h2.renderSignetMinerUi();
    const extractCodeBox = (node) => {
      if (!node || typeof node !== 'object') return null;
      if (node.attrs?.id === 'cli-miner-cmd') return String(node.kids?.[0] || '');
      if (Array.isArray(node.kids)) {
        for (const k of node.kids) { const r = extractCodeBox(k); if (r) return r; }
      }
      return null;
    };
    const parenCmd = extractCodeBox({ kids: h2.domNodes['mine-log-card'].children });
    assert(parenCmd && parenCmd.includes('--compressed'), 'Expected generated cli-miner-cmd');
    execFileSync('bash', ['-n', '-c', parenCmd], { stdio: 'pipe' });

    // Custom Fuel funding input renders alongside presets and rejects invalid amounts cleanly
    const fuelCardKids = h2.domNodes['mine-fuel-card'].children[1].kids;
    const topUpRow = fuelCardKids[1].kids;
    const customInput = topUpRow.find((n) => n?.attrs?.id === 'fuel-custom-sats');
    const customBtn = topUpRow.find((n) => n?.attrs?.id === 'fuel-custom-btn');
    assert(customInput && customBtn, 'Fuel card must include custom sats input and Fund button');
    h2.fuelWalletState.customTopUpDraft = '500';
    customBtn.attrs.onclick();
    assert(h2.msgs.some((m) => m.cls === 'err-b' && m.msg.includes('2,000')), 'Custom Fuel top-up < 2,000 sats must be rejected');

    // Custom Mining Fee Rate input renders inside Mining controls, persists to Settings/localStorage, and rejects out-of-range values
    const findById = (node, id) => {
      if (!node || typeof node !== 'object') return null;
      if (node.attrs?.id === id) return node;
      if (Array.isArray(node.kids)) {
        for (const k of node.kids) { const r = findById(k, id); if (r) return r; }
      }
      return null;
    };
    const mineFeeInput = findById({ kids: h2.domNodes['mine-control-card'].children }, 'mine-fee-custom');
    assert(mineFeeInput, 'Mining control card must render inline #mine-fee-custom fee input');
    mineFeeInput.attrs.onchange({ target: { value: '12' } });
    assert.equal(h2.signetMinerState.feeRate, 12, 'Valid custom Mining fee rate must update signetMinerState.feeRate');
    assert.equal(h2.userSettings.minerFeeRate, 12, 'Valid custom Mining fee rate must sync to userSettings.minerFeeRate');
    assert.equal(h2.persistGet('minerFeeRate'), '12', 'Valid custom Mining fee rate must persist to localStorage');
    const badMsgsBefore = h2.msgs.length;
    mineFeeInput.attrs.onchange({ target: { value: '99' } });
    assert.equal(h2.signetMinerState.feeRate, 12, 'Out-of-range custom Mining fee rate must be ignored');
    assert(h2.msgs.slice(badMsgsBefore).some((m) => m.cls === 'err-b' && m.msg.includes('1 and 50')), 'Out-of-range fee must show error');

    // Resetting settings clears ONLY settings keys and preserves sessionSk + fuelSk!
    const resetRes = h2.resetUserSettings();
    assert.equal(resetRes.cleared, true);
    assert.equal(h2.userSettings.ordBaseUrl, '');
    assert.equal(h2.userSettings.esploraBaseUrl, '');
    assert.equal(h2.userSettings.minerFeeRate, 2);
    assert.equal(h2.isKeyPersisted('sessionSk', sw.sk), true, 'Reset settings must NEVER delete sessionSk');
    assert.equal(h2.isKeyPersisted('fuelSk', fw.privHex), true, 'Reset settings must NEVER delete fuelSk');

    // Quota/storage denial accurately reports persisted: false and cleared: false
    const denyingLs = {
      getItem: () => null,
      setItem: () => { throw new Error('QuotaExceededError'); },
      removeItem: () => { throw new Error('SecurityError'); },
    };
    const hDeny = loadUiMinerHarness({
      BOOT: { network: 'signet', genesisId, minerId },
      localStorage: denyingLs,
      window: { self: null, top: null, location: { hostname: 'eyezero-signet.themartian.app', protocol: 'https:', origin: 'https://eyezero-signet.themartian.app' } },
    });
    assert.equal(hDeny.saveUserSettings({ ordBaseUrl: 'https://ordinals.com' }).persisted, false);
    assert.equal(hDeny.resetUserSettings().cleared, false);

    // Deterministic 250-case seeded fuzzing of settings URL / fee / relay validators (rejects queries, fragments, bad schemes, creds)
    let seed = 0x51a7c0de;
    const nextRand = () => { seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0; return seed; };
    const badSchemes = [
      'javascript:alert(1)',
      'data:text/html,hi',
      'file:///etc/passwd',
      'ftp://example.com',
      'https://user:pass@ordinals.com',
      'http://admin@127.0.0.1:8080',
      'https://ordinals.com/api?foo=bar',
      'https://ordinals.com/api#frag',
      'https://ordinals.com/?',
      'https://ordinals.com/#',
      'not a url',
    ];
    for (const bad of badSchemes) {
      assert.equal(h2.normalizeSettingHttpUrl(bad), null, `Must reject unsafe/query/fragment URL ${bad}`);
      assert.throws(() => h2.saveUserSettings({ ordBaseUrl: bad }), /Ord Viewer URL/);
      assert.throws(() => h2.saveUserSettings({ esploraBaseUrl: bad }), /Esplora/);
    }
    for (let i = 0; i < 250; i++) {
      const r = nextRand();
      const rawUrl = r % 3 === 0
        ? `https://node-${r % 999}.example.org:${1000 + (r % 8000)}/api/${'x'.repeat(r % 12)}///`
        : r % 3 === 1
          ? `${badSchemes[r % badSchemes.length]}#${r}`
          : '';
      const out = h2.normalizeSettingHttpUrl(rawUrl);
      if (out !== null && out !== '') {
        assert(out.startsWith('http://') || out.startsWith('https://'));
        assert(!out.endsWith('/'));
      }
      const feeIn = (r % 120) - 20;
      const feeOut = h2.normalizeSettingFeeRate(feeIn, 2);
      assert(Number.isInteger(feeOut) && feeOut >= 1 && feeOut <= 50);
    }
  });

  it('standalone zero-dependency eyezero-miner.mjs parses args, syncs Ord, mines vanity block with 0600 recovery, and bundles standalone', async () => {
    const standalone = await import('../miner/src/standalone.mjs');
    const { execFileSync } = await import('node:child_process');
    const { mkdtempSync, readFileSync: readFs, rmSync, statSync } = await import('node:fs');
    const { tmpdir } = await import('node:os');
    const { join } = await import('node:path');

    const tmpDir = mkdtempSync(join(tmpdir(), 'eyezero-standalone-test-'));
    try {
      const genesisId = `${'66'.repeat(32)}i0`;
      const minerPk = E.getPublicKeyHex('22'.repeat(32));
      const genParams = Object.freeze({ ...E.V1_TEST_PARAMS, powMinBits: 8 });
      const genDoc = E.buildGenesisDoc('signet', genParams);

      // 1. CLI arg validation (rejects bad schemes, query/fragment URLs, bad fee rate, missing genesis/pubkey)
      const parsed = standalone.parseStandaloneArgs([
        '--network', 'signet',
        '--genesis', genesisId,
        '--ord-url', 'https://ordinals.com/',
        '--esplora-url', 'https://mempool.space/signet/api/',
        '--miner-pubkey', minerPk,
        '--fee-rate', '3',
        '--poll-ms', '1000',
        '--once',
      ]);
      assert.equal(parsed.ordUrl, 'https://ordinals.com');
      assert.equal(parsed.esploraUrl, 'https://mempool.space/signet/api');
      assert.equal(parsed.feeRate, 3);
      assert.throws(() => standalone.parseStandaloneArgs(['--ord-url', 'javascript:alert(1)', '--genesis', genesisId, '--status']), /http: or https:/);
      assert.throws(() => standalone.parseStandaloneArgs(['--ord-url', 'https://ordinals.com/api?x=1', '--genesis', genesisId, '--status']), /query/);
      assert.throws(() => standalone.parseStandaloneArgs(['--esplora-url', 'https://mempool.space/signet/api#frag', '--genesis', genesisId, '--status']), /fragment/);
      assert.throws(() => standalone.parseStandaloneArgs(['--fee-rate', '999', '--genesis', genesisId, '--status']), /fee-rate/);

      // 2. Fuel wallet separates reveal postage vault from Fuel address & requires confirmed UTXOs
      const fuel = standalone.loadOrCreateFuelWallet({ network: 'signet', dataDir: tmpDir });
      assert(fuel.address.startsWith('tb1p'), 'Auto-generated Signet fuel wallet must be tb1p...');
      assert(fuel.inscriptionAddress.startsWith('tb1p') && fuel.inscriptionAddress !== fuel.address, 'Reveal vault address must be separate from Fuel address');
      assert.equal(statSync(fuel.sourcePath).mode & 0o777, 0o600, 'Fuel key file must be chmod 0600');
      const fuelReloaded = standalone.loadOrCreateFuelWallet({ network: 'signet', dataDir: tmpDir });
      assert.equal(fuelReloaded.address, fuel.address, 'Fuel wallet must reload identically from dataDir');
      assert.equal(fuelReloaded.inscriptionAddress, fuel.inscriptionAddress, 'Vault address must reload identically');
      assert.throws(
        () => standalone.loadOrCreateFuelWallet({ network: 'signet', dataDir: tmpDir, ordinalsAddress: fuel.address }),
        /distinct from the Fuel address/,
      );

      // Pending-only Fuel wallet is rejected by default (requireConfirmed: true)
      const pendingOnlySel = standalone.selectFuelUtxos(
        [{ txid: 'bb'.repeat(32), vout: 0, value: 50_000n, confirmed: false }],
        2000n,
        2,
      );
      assert.equal(pendingOnlySel.inputs, null, 'Unconfirmed-only Fuel UTXOs must not be spent');
      assert.equal(pendingOnlySel.unconfirmedSats, 50_000n);

      // Build a real BIP-341 Taproot Genesis envelope so Esplora verification passes!
      const genesisPriv = E.hexToBytes('33'.repeat(32));
      const genesisBytes = E.utf8ToBytes(JSON.stringify(genDoc));
      const genesisCommit = standalone.deriveStandaloneCommitOutput(genesisPriv, genesisBytes, 'signet', 'application/json');
      const genesisTxid = genesisId.slice(0, 64);
      const genesisBlockHash = '11'.repeat(32);
      const activeTipHash = '22'.repeat(32);
      const genesisEsploraTx = {
        txid: genesisTxid,
        status: { confirmed: true, block_height: 333100, block_hash: genesisBlockHash },
        vin: [{
          prevout: { scriptpubkey: genesisCommit.commitSpkHex },
          witness: ['00'.repeat(64), E.bytesToHex(genesisCommit.tapscript), E.bytesToHex(genesisCommit.controlBlock)],
        }],
      };

      // Rejects unconfirmed Genesis (height: null) — never treats null as height 0!
      await assert.rejects(
        () => standalone.syncChainFromOrd({
          ordUrl: parsed.ordUrl,
          esploraUrl: parsed.esploraUrl,
          genesisId,
          network: 'signet',
          fetchImpl: async (url) => {
            const u = String(url);
            if (u.endsWith('/r/blockheight')) return new Response(JSON.stringify(333200), { status: 200 });
            if (u.endsWith(`/r/inscription/${genesisId}`)) return new Response(JSON.stringify({ id: genesisId, number: 1, height: null }), { status: 200 });
            if (u.endsWith(`/tx/${genesisTxid}`)) return new Response(JSON.stringify({ txid: genesisTxid, status: { confirmed: false } }), { status: 200 });
            return new Response('not found', { status: 404 });
          },
        }),
        /not confirmed|unconfirmed/i,
      );

      // Rejects Esplora mismatched txid or txid absent from active block txids!
      await assert.rejects(
        () => standalone.syncChainFromOrd({
          ordUrl: parsed.ordUrl,
          esploraUrl: parsed.esploraUrl,
          genesisId,
          network: 'signet',
          fetchImpl: async (url) => {
            const u = String(url);
            if (u.endsWith('/r/blockheight')) return new Response(JSON.stringify(333200), { status: 200 });
            if (u.endsWith(`/r/inscription/${genesisId}`)) return new Response(JSON.stringify({ id: genesisId, number: 1, height: 333100 }), { status: 200 });
            if (u.endsWith(`/tx/${genesisTxid}`)) return new Response(JSON.stringify({ ...genesisEsploraTx, txid: 'ff'.repeat(32) }), { status: 200 });
            return new Response('not found', { status: 404 });
          },
        }),
        /mismatched txid/,
      );
      await assert.rejects(
        () => standalone.syncChainFromOrd({
          ordUrl: parsed.ordUrl,
          esploraUrl: parsed.esploraUrl,
          genesisId,
          network: 'signet',
          fetchImpl: async (url) => {
            const u = String(url);
            if (u.endsWith('/r/blockheight')) return new Response(JSON.stringify(333200), { status: 200 });
            if (u.endsWith(`/r/inscription/${genesisId}`)) return new Response(JSON.stringify({ id: genesisId, number: 1, height: 333100 }), { status: 200 });
            if (u.endsWith(`/tx/${genesisTxid}`)) return new Response(JSON.stringify(genesisEsploraTx), { status: 200 });
            if (u.endsWith('/block-height/333100')) return new Response(genesisBlockHash, { status: 200 });
            if (u.endsWith(`/block/${genesisBlockHash}/txids`)) return new Response(JSON.stringify(['ee'.repeat(32)]), { status: 200 });
            return new Response('not found', { status: 404 });
          },
        }),
        /not included in active block/,
      );

      // assertFreshAnchor rejects same-height Ord reorg, active Esplora reorg (even while Ord is stale!), AND expired confirmation window!
      await assert.rejects(
        () => standalone.assertFreshAnchor(parsed.ordUrl, { h: 333200, hash: activeTipHash }, 6, {
          esploraUrl: parsed.esploraUrl,
          fetchImpl: async (url) => {
            const u = String(url);
            if (u.endsWith('/r/blockheight')) return new Response(JSON.stringify(333200), { status: 200 });
            if (u.endsWith('/r/blockhash/333200')) return new Response(JSON.stringify(activeTipHash), { status: 200 });
            if (u.endsWith('/blocks/tip/height')) return new Response('333200', { status: 200 });
            if (u.endsWith('/block-height/333200')) return new Response('99'.repeat(32), { status: 200 });
            return new Response('not found', { status: 404 });
          },
        }),
        /reorged on Esplora/,
      );
      await assert.rejects(
        () => standalone.assertFreshAnchor(parsed.ordUrl, { h: 333194, hash: activeTipHash }, 6, {
          esploraUrl: parsed.esploraUrl,
          fetchImpl: async (url) => {
            const u = String(url);
            if (u.endsWith('/r/blockheight')) return new Response(JSON.stringify(333200), { status: 200 });
            if (u.endsWith('/r/blockhash/333194')) return new Response(JSON.stringify(activeTipHash), { status: 200 });
            if (u.endsWith('/blocks/tip/height')) return new Response('333200', { status: 200 });
            if (u.endsWith('/block-height/333194')) return new Response(activeTipHash, { status: 200 });
            return new Response('not found', { status: 404 });
          },
        }),
        /cannot confirm within btcRefMaxLag/,
      );

      const computeRawSegwitTxid = (rawHex) => {
        const b = Buffer.from(rawHex, 'hex');
        let off = 0;
        const readVi = () => {
          const v = b[off++];
          if (v < 0xfd) return v;
          if (v === 0xfd) { const n = b.readUInt16LE(off); off += 2; return n; }
          const n = b.readUInt32LE(off); off += 4; return n;
        };
        const version = b.subarray(0, 4); off = 4;
        const hasWitness = b[off] === 0 && b[off + 1] === 1;
        if (hasWitness) off += 2;
        const bodyStart = off;
        const vin = readVi();
        for (let i = 0; i < vin; i++) { off += 36; const sl = readVi(); off += sl + 4; }
        const vout = readVi();
        for (let i = 0; i < vout; i++) { off += 8; const sl = readVi(); off += sl; }
        const bodyEnd = off;
        const lockTime = b.subarray(b.length - 4);
        return doubleSha256ReversedHex(Buffer.concat([version, b.subarray(bodyStart, bodyEnd), lockTime]));
      };

      const broadcasted = [];
      const confirmedBlockHash333201 = '33'.repeat(32);
      const txById = new Map([[genesisTxid, genesisEsploraTx]]);
      let ordLagMode = '404';
      const mockFetch = async (url, init = {}) => {
        const u = String(url);
        if (u.endsWith('/r/blockheight')) return new Response(JSON.stringify(333200), { status: 200 });
        if (u.endsWith('/blocks/tip/height')) return new Response('333200', { status: 200 });
        if (u.endsWith('/r/blockhash/333200') || u.endsWith('/block-height/333200')) return new Response(u.includes('/r/') ? JSON.stringify(activeTipHash) : activeTipHash, { status: 200 });
        if (u.endsWith('/block-height/333100')) return new Response(genesisBlockHash, { status: 200 });
        if (u.endsWith('/block-height/333201')) return new Response(confirmedBlockHash333201, { status: 200 });
        if (u.endsWith(`/block/${genesisBlockHash}/txids`)) return new Response(JSON.stringify([genesisTxid]), { status: 200 });
        if (u.endsWith(`/block/${confirmedBlockHash333201}/txids`)) {
          return new Response(JSON.stringify(broadcasted.map((b) => b.txid)), { status: 200 });
        }
        if (u.endsWith(`/r/inscription/${genesisId}`)) return new Response(JSON.stringify({ id: genesisId, number: 1, height: 333100 }), { status: 200 });
        if (u.includes('/r/inscription/')) {
          if (ordLagMode === 'timeout') {
            const tErr = new Error('The operation was aborted due to timeout');
            tErr.name = 'TimeoutError';
            throw tErr;
          }
          if (ordLagMode === 'reset') {
            throw new TypeError('fetch failed: ECONNRESET');
          }
          return new Response('not found', { status: 404 });
        }
        for (const [tid, txObj] of txById.entries()) {
          if (u.endsWith(`/tx/${tid}`)) return new Response(JSON.stringify(txObj), { status: 200 });
        }
        if (u.endsWith(`/address/${fuel.address}/utxo`)) {
          return new Response(JSON.stringify([{ txid: 'aa'.repeat(32), vout: 0, value: 50_000, status: { confirmed: true } }]), { status: 200 });
        }
        if (u.endsWith('/tx') && init.method === 'POST') {
          const hex = String(init.body || '');
          const txid = computeRawSegwitTxid(hex);
          broadcasted.push({ txid, hex });
          if (broadcasted.length === 2) {
            // Serve the confirmed reveal tx on Esplora so ONLY Ord is lagging!
            const rev = parseSingleInputSegwitTx(hex);
            const commitBuf = Buffer.from(broadcasted[0].hex, 'hex');
            let o = 4;
            if (commitBuf[o] === 0 && commitBuf[o + 1] === 1) o += 2;
            const vi = () => commitBuf[o++];
            const vinC = vi();
            for (let i = 0; i < vinC; i++) { o += 36; const sl = vi(); o += sl + 4; }
            vi(); // voutCount
            o += 8; // value
            const spkLen = vi();
            const commitSpkHex = commitBuf.subarray(o, o + spkLen).toString('hex');
            txById.set(txid, {
              txid,
              status: { confirmed: true, block_height: 333201, block_hash: confirmedBlockHash333201 },
              vin: [{
                prevout: { scriptpubkey: commitSpkHex },
                witness: rev.witness.map((w) => Buffer.from(w).toString('hex')),
              }],
            });
          }
          return new Response(txid, { status: 200 });
        }
        if (u.includes('/tx/') && u.endsWith('/status')) {
          return new Response(JSON.stringify({ confirmed: true, block_height: 333201, block_hash: confirmedBlockHash333201 }), { status: 200 });
        }
        return new Response('not found', { status: 404 });
      };

      // 3. End-to-end runStandaloneLoop with 4 iterations while Esplora has full confirmed reveal + block txids and ONLY Ord lags
      //    (404 on iter 2, TimeoutError on iter 3, generic ECONNRESET on iter 4): must mine height 1 ONCE (2 POSTs total)!
      const loopLogs = [];
      let ordAttempts = 0;
      const wrappedFetch = async (url, init) => {
        if (String(url).includes('/r/inscription/') && !String(url).endsWith(genesisId)) {
          ordAttempts++;
          ordLagMode = ordAttempts === 1 ? '404' : ordAttempts === 2 ? 'timeout' : 'reset';
        }
        return mockFetch(url, init);
      };
      await standalone.runStandaloneLoop(
        { ...parsed, loop: true, once: false, pollIntervalMs: 10, dataDir: tmpDir },
        fuel,
        { fetchImpl: wrappedFetch, log: (m) => loopLogs.push(m), maxIterations: 4 },
      );
      assert.equal(broadcasted.length, 2, 'Loop must NOT pay for a sibling height-1 block on Ord 404, TimeoutError, or ECONNRESET');
      assert.equal(loopLogs.filter((m) => m.includes('not yet indexed on Ord')).length, 3, 'Loop must hold ORD_INDEX_LAG across 404, TimeoutError, and ECONNRESET');
      const revealParsed = parseSingleInputSegwitTx(broadcasted[1].hex);
      assert.equal(
        E.bytesToHex(revealParsed.outScriptPubKey),
        E.bytesToHex(fuel.inscriptionScriptPubKey),
        'Reveal postage must go to separate inscription vault, never Fuel address',
      );
      assert.equal(E.meetsTarget(`${broadcasted[1].txid}i0`, E.bitsToTarget(8)), true, 'Reveal inscription ID must satisfy PoW target');

      // 3. Bundled inscription artifact dist/.../eyezero-miner.mjs runs cleanly standalone with --help AND wires BOOT.minerId into index.html
      const buildOut = join(tmpDir, 'dist');
      const minerId = `${'77'.repeat(32)}i0`;
      execFileSync(process.execPath, [
        'scripts/build-inscriptions.mjs',
        '--network', 'signet',
        '--offline',
        '--genesis', genesisId,
        '--miner-id', minerId,
        '--out', buildOut,
      ], { cwd: new URL('..', import.meta.url), stdio: 'pipe' });
      const helpOut = execFileSync(process.execPath, [join(buildOut, 'eyezero-miner.mjs'), '--help'], { encoding: 'utf8' });
      assert(helpOut.includes('standalone zero-dependency EyeZero'), 'Bundled eyezero-miner.mjs must run standalone');
      const builtHtml = readFs(join(buildOut, 'index.html'), 'utf8');
      assert(builtHtml.includes(`"minerId":"${minerId}"`), 'Built index.html must embed BOOT.minerId');
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('keeps Signet Fuel Wallet across genesis upgrades, auto-restores funded legacy v1 key over empty v2 key, preserves switch/reload choices, isolates Session Wallet per genesis, and fits Fuel toolbar without clipping', async () => {
    const v1Genesis = `${'11'.repeat(32)}i0`;
    const v2Genesis = `${'22'.repeat(32)}i0`;
    const v3Genesis = `${'33'.repeat(32)}i0`;
    const v1FuelSk = 'aa'.repeat(32);
    const v2FuelSk = 'bb'.repeat(32);
    const v1SessSk = '12'.repeat(32);
    const v2SessSk = '34'.repeat(32);
    const v1Addr = E.deriveP2trAddress(E.hexToBytes(v1FuelSk), 'signet').address;
    const v2Addr = E.deriveP2trAddress(E.hexToBytes(v2FuelSk), 'signet').address;

    const makeStorage = (initialEntries = []) => {
      const map = new Map(initialEntries);
      return {
        map,
        get length() { return map.size; },
        key: (i) => Array.from(map.keys())[i] ?? null,
        getItem: (k) => (map.has(k) ? map.get(k) : null),
        setItem: (k, v) => { map.set(k, String(v)); },
        removeItem: (k) => { map.delete(k); },
      };
    };

    // Case 1: Both legacy v1 (funded 42,000 sats) and legacy v2 (empty 0 sats) exist -> auto-restore funded v1 in 1 fetch/addr!
    const st1 = makeStorage([
      [`eyezero:v1:signet:${v1Genesis}:fuelSk`, v1FuelSk],
      [`eyezero:v1:signet:${v2Genesis}:fuelSk`, v2FuelSk],
      [`eyezero:v1:signet:${v1Genesis}:xverseConnected`, '1'],
      [`eyezero:v1:signet:${v1Genesis}:sessionSk`, v1SessSk],
      [`eyezero:v1:signet:${v2Genesis}:sessionSk`, v2SessSk],
    ]);
    const fetchCounts = new Map();
    const h1 = loadUiMinerHarness({
      BOOT: { network: 'signet', genesisId: v2Genesis },
      localStorage: st1,
      fetch: async (url) => {
        const u = String(url);
        fetchCounts.set(u, (fetchCounts.get(u) || 0) + 1);
        if (u.includes(`/address/${v1Addr}/utxo`)) {
          return new Response(JSON.stringify([{ txid: 'cc'.repeat(32), vout: 0, value: 42000, status: { confirmed: true } }]), { status: 200 });
        }
        if (u.includes(`/address/${v2Addr}/utxo`)) {
          return new Response(JSON.stringify([]), { status: 200 });
        }
        return new Response('not found', { status: 404 });
      },
    });
    h1.ensureFuelWallet();
    await h1.refreshFuelWalletUtxos();
    assert.equal(h1.fuelWalletState.address, v1Addr, 'Must auto-restore funded v1 Signet Fuel Wallet over empty v2 key');
    assert.equal(h1.fuelWalletState.totalSats, 42000, 'Restored Fuel Wallet must display full 42,000 sat balance atomically');
    assert.equal(fetchCounts.get(`/api/address/${v1Addr}/utxo`), 1, 'Auto-restore must reuse validated UTXOs without a second fetch');
    assert.equal(st1.getItem('eyezero:v1:net:signet:fuelSk'), v1FuelSk, 'Restored key must be persisted under network-scoped key');
    assert.equal(st1.getItem(`eyezero:v1:signet:${v1Genesis}:fuelSk`), v1FuelSk, 'Legacy v1 backup key must remain untouched');
    assert.equal(h1.persistGet('xverseConnected'), '1', 'Legacy xverseConnected flag must migrate across genesis upgrade');

    // Session Wallet must stay strictly genesis-scoped (opening v1 then v2 must NEVER shadow v2's L2 Session Wallet!)
    const hSessA = loadUiMinerHarness({ BOOT: { network: 'signet', genesisId: v1Genesis }, localStorage: st1 });
    const hSessB = loadUiMinerHarness({ BOOT: { network: 'signet', genesisId: v2Genesis }, localStorage: st1 });
    assert.equal(hSessA.createSessionWallet().sk, v1SessSk, 'Genesis v1 must keep its own Session Wallet');
    assert.equal(hSessB.createSessionWallet().sk, v2SessSk, 'Genesis v2 must keep its own Session Wallet without shadowing');
    assert.equal(
      hSessB.parseManagedStorageEventKey(`eyezero:v1:signet:${v1Genesis}:sessionSk`),
      null,
      'Storage event listener must ignore another genesis Session Wallet key',
    );
    assert.deepEqual(
      { ...hSessB.parseManagedStorageEventKey(`eyezero:v1:signet:${v2Genesis}:sessionSk`) },
      { clearedAll: false, name: 'sessionSk' },
    );
    assert.deepEqual(
      { ...hSessB.parseManagedStorageEventKey('eyezero:v1:net:signet:fuelSk') },
      { clearedAll: false, name: 'fuelSk' },
    );

    // Explicit disconnect must clear legacy xverseConnected; if legacy removal fails, persistRemove must report false!
    assert.equal(h1.persistRemove('xverseConnected'), true);
    assert.equal(h1.persistGet('xverseConnected'), null, 'Removed xverseConnected must stay cleared and not re-migrate legacy key');
    const denyLegacyRemoveStorage = {
      get length() { return 1; },
      key: (i) => (i === 0 ? `eyezero:v1:signet:${v1Genesis}:ordBaseUrl` : null),
      getItem: (k) => (k === `eyezero:v1:signet:${v1Genesis}:ordBaseUrl` ? 'https://ordinals.com' : null),
      setItem: () => {},
      removeItem: (k) => { if (k.includes(v1Genesis)) throw new Error('Denied'); },
    };
    const hDeny = loadUiMinerHarness({ BOOT: { network: 'signet', genesisId: v2Genesis }, localStorage: denyLegacyRemoveStorage });
    assert.equal(hDeny.persistRemove('ordBaseUrl'), false, 'Failed legacy cleanup must report false instead of success');

    // Subsequent genesis upgrade (v2 -> v3) keeps the exact same network-scoped Fuel Wallet
    const hNext = loadUiMinerHarness({
      BOOT: { network: 'signet', genesisId: v3Genesis },
      localStorage: st1,
    });
    assert.equal(hNext.ensureFuelWallet().address, v1Addr, 'Network-scoped Fuel Wallet must survive future genesis upgrades');

    // Case 2: Both v2 (5,000 sats) and v1 (42,000 sats) are funded -> survive reload AND Switch back-and-forth!
    const st2 = makeStorage([
      [`eyezero:v1:signet:${v1Genesis}:fuelSk`, v1FuelSk],
      [`eyezero:v1:signet:${v2Genesis}:fuelSk`, v2FuelSk],
    ]);
    const dualFetch = async (url) => {
      const u = String(url);
      if (u.includes(`/address/${v1Addr}/utxo`)) {
        return new Response(JSON.stringify([{ txid: 'dd'.repeat(32), vout: 0, value: 42000, status: { confirmed: true } }]), { status: 200 });
      }
      if (u.includes(`/address/${v2Addr}/utxo`)) {
        return new Response(JSON.stringify([{ txid: 'ee'.repeat(32), vout: 0, value: 5000, status: { confirmed: true } }]), { status: 200 });
      }
      return new Response('not found', { status: 404 });
    };
    const h2 = loadUiMinerHarness({ BOOT: { network: 'signet', genesisId: v2Genesis }, localStorage: st2, fetch: dualFetch });
    h2.ensureFuelWallet();
    await h2.refreshFuelWalletUtxos();
    assert.equal(h2.fuelWalletState.address, v2Addr, 'Must not silently drop a funded current Fuel Wallet');
    assert.equal(h2.fuelWalletState.totalSats, 5000);
    assert.equal(h2.fuelWalletState.legacyFundedBackups.length, 1, 'Must surface other funded legacy Fuel Wallet');
    assert.equal(h2.fuelWalletState.legacyFundedBackups[0].totalSats, 42000);

    // Reloading after canonical fuelSk is written must STILL discover the other funded wallet (non-blocking background probe)!
    const h2Reload = loadUiMinerHarness({ BOOT: { network: 'signet', genesisId: v2Genesis }, localStorage: st2, fetch: dualFetch });
    h2Reload.ensureFuelWallet();
    await h2Reload.refreshFuelWalletUtxos();
    await h2Reload.fuelWalletState.backupProbePromise;
    assert.equal(h2Reload.fuelWalletState.address, v2Addr);
    assert.equal(h2Reload.fuelWalletState.legacyFundedBackups.length, 1, 'Reload must keep discovering funded legacy wallet');
    assert.equal(h2Reload.fuelWalletState.legacyFundedBackups[0].address, v1Addr);

    // Clicking Switch to v1 must immediately retain outgoing funded v2 AND keep v2 switchable after reload!
    h2Reload.importFuelWalletKeyHex(v1FuelSk);
    assert.equal(h2Reload.fuelWalletState.address, v1Addr);
    assert.equal(h2Reload.fuelWalletState.utxos.length, 0, 'Switching wallets must immediately clear outgoing wallet UTXOs');
    assert.equal(h2Reload.fuelWalletState.legacyFundedBackups.some((b) => b.address === v2Addr), true, 'Switch must immediately retain outgoing funded wallet');
    await h2Reload.refreshFuelWalletUtxos();
    await h2Reload.fuelWalletState.backupProbePromise;
    assert.equal(h2Reload.fuelWalletState.totalSats, 42000);
    assert.equal(h2Reload.fuelWalletState.legacyFundedBackups.some((b) => b.address === v2Addr && b.totalSats === 5000), true, 'Switch refresh must keep outgoing 5,000-sat wallet switchable');
    const h2AfterSwitchReload = loadUiMinerHarness({ BOOT: { network: 'signet', genesisId: v2Genesis }, localStorage: st2, fetch: dualFetch });
    h2AfterSwitchReload.ensureFuelWallet();
    await h2AfterSwitchReload.refreshFuelWalletUtxos();
    await h2AfterSwitchReload.fuelWalletState.backupProbePromise;
    assert.equal(h2AfterSwitchReload.fuelWalletState.address, v1Addr);
    assert.equal(h2AfterSwitchReload.fuelWalletState.legacyFundedBackups.some((b) => b.address === v2Addr && b.totalSats === 5000), true, 'Reload after Switch must still offer switching back to v2');

    // Case 2b: Seed-fingerprinted immutable fuelKey:<hash> slots eliminate cross-tab read-modify-write races, opposite-parity Taproot collisions, quota loss, and eviction!
    const fuelSlotKey = (sk) => `eyezero:v1:net:signet:fuelKey:${E.bytesToHex(E.sha256(E.utf8ToBytes(`eyezero-fuel-slot-v1:${sk}`))).slice(0, 32)}`;
    const canonicalOnlySk = '77'.repeat(32);
    // When switching to an already-backed key (v1FuelSk in legacy storage) while canonical-only key cannot be archived -> MUST throw & keep canonicalOnlySk!
    const canonicalOnlyBacking = new Map([
      ['eyezero:v1:net:signet:fuelSk', canonicalOnlySk],
      [`eyezero:v1:signet:${v1Genesis}:fuelSk`, v1FuelSk],
    ]);
    const quotaSlotStorage = {
      get length() { return canonicalOnlyBacking.size; },
      key: (i) => Array.from(canonicalOnlyBacking.keys())[i] ?? null,
      getItem: (k) => (canonicalOnlyBacking.has(k) ? canonicalOnlyBacking.get(k) : null),
      setItem: (k, v) => {
        if (k.includes(':fuelKey:')) throw new Error('QuotaExceededError');
        canonicalOnlyBacking.set(k, String(v));
      },
      removeItem: (k) => { canonicalOnlyBacking.delete(k); },
    };
    const hQuotaSwitch = loadUiMinerHarness({ BOOT: { network: 'signet', genesisId: v2Genesis }, localStorage: quotaSlotStorage });
    hQuotaSwitch.ensureFuelWallet();
    assert.throws(
      () => hQuotaSwitch.importFuelWalletKeyHex(v1FuelSk),
      /could not archive the stored Fuel key/i,
      'Switch must refuse overwriting a canonical-only Fuel key when saving its durable slot fails',
    );
    assert.equal(canonicalOnlyBacking.get('eyezero:v1:net:signet:fuelSk'), canonicalOnlySk, 'Canonical-only Fuel key must remain intact on slot quota denial');

    // Opposite-parity secp256k1 keys (d and n - d) share the SAME Taproot address but DIFFERENT inscription vaults -> BOTH must keep distinct stored slots!
    const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
    const negD = (SECP_N - BigInt(`0x${v1FuelSk}`)).toString(16).padStart(64, '0');
    assert.equal(
      E.deriveP2trAddress(E.hexToBytes(v1FuelSk), 'signet').address,
      E.deriveP2trAddress(E.hexToBytes(negD), 'signet').address,
      'Test precondition: d and n-d must share the same P2TR x-only address',
    );
    const stParity = makeStorage([]);
    const hParity = loadUiMinerHarness({ BOOT: { network: 'signet', genesisId: v2Genesis }, localStorage: stParity, fetch: async () => new Response('[]', { status: 200 }) });
    hParity.importFuelWalletKeyHex(v1FuelSk);
    const vaultD = hParity.fuelWalletState.inscriptionAddress;
    hParity.importFuelWalletKeyHex(negD);
    const vaultNegD = hParity.fuelWalletState.inscriptionAddress;
    assert.notEqual(vaultD, vaultNegD, 'd and n-d derive distinct inscription vault addresses');
    assert.equal(stParity.getItem(fuelSlotKey(v1FuelSk)), v1FuelSk, 'Original seed d must remain preserved in its own slot after importing n-d');
    assert.equal(stParity.getItem(fuelSlotKey(negD)), negD, 'Negated seed n-d must be stored in a distinct slot');

    // Interleaved two-tab overlap under quota denial on Tab C's new slot: Tab B succeeds, Tab C's slot write hits quota -> Tab B stays canonical and reloads intact!
    const vCFuelSk = '99'.repeat(32);
    const quotaOverlapBacking = new Map([[`eyezero:v1:signet:${v1Genesis}:fuelSk`, v1FuelSk]]);
    let triggerQuotaOverlapB = false;
    let hQuotaOverlapB;
    const quotaOverlapStorage = {
      get length() { return quotaOverlapBacking.size; },
      key: (i) => Array.from(quotaOverlapBacking.keys())[i] ?? null,
      getItem: (k) => {
        const val = quotaOverlapBacking.has(k) ? quotaOverlapBacking.get(k) : null;
        if (triggerQuotaOverlapB && k === 'eyezero:v1:net:signet:fuelSk') {
          triggerQuotaOverlapB = false;
          hQuotaOverlapB.importFuelWalletKeyHex(v2FuelSk);
        }
        return val;
      },
      setItem: (k, v) => {
        if (k === fuelSlotKey(vCFuelSk)) throw new Error('QuotaExceededError');
        quotaOverlapBacking.set(k, String(v));
      },
      removeItem: (k) => { quotaOverlapBacking.delete(k); },
    };
    const hQuotaOverlapC = loadUiMinerHarness({ BOOT: { network: 'signet', genesisId: v2Genesis }, localStorage: quotaOverlapStorage, fetch: async () => new Response('[]', { status: 200 }) });
    hQuotaOverlapB = loadUiMinerHarness({ BOOT: { network: 'signet', genesisId: v2Genesis }, localStorage: quotaOverlapStorage, fetch: async () => new Response('[]', { status: 200 }) });
    hQuotaOverlapC.ensureFuelWallet();
    hQuotaOverlapB.ensureFuelWallet();
    triggerQuotaOverlapB = true;
    hQuotaOverlapC.importFuelWalletKeyHex(vCFuelSk);
    assert.equal(hQuotaOverlapC.isKeyPersisted('fuelSk', vCFuelSk), false, 'Tab C import whose slot hit quota must remain session-only');
    assert.equal(quotaOverlapBacking.get('eyezero:v1:net:signet:fuelSk'), v2FuelSk, 'Interleaved Tab B canonical key must survive Tab C quota-denied import');
    assert.equal(quotaOverlapBacking.get(fuelSlotKey(v2FuelSk)), v2FuelSk, 'Interleaved Tab B durable slot must survive reload');

    // Overlapping two-tab imports under healthy storage (interleaved between canonical read and write) preserve BOTH keys via independent seed-fingerprinted slots!
    const overlapBacking = new Map([[`eyezero:v1:signet:${v1Genesis}:fuelSk`, v1FuelSk]]);
    let triggerOverlapB = false;
    let hOverlapB;
    const overlapStorage = {
      get length() { return overlapBacking.size; },
      key: (i) => Array.from(overlapBacking.keys())[i] ?? null,
      getItem: (k) => {
        const val = overlapBacking.has(k) ? overlapBacking.get(k) : null;
        if (triggerOverlapB && k === 'eyezero:v1:net:signet:fuelSk') {
          triggerOverlapB = false;
          hOverlapB.importFuelWalletKeyHex(v2FuelSk);
        }
        return val;
      },
      setItem: (k, v) => { overlapBacking.set(k, String(v)); },
      removeItem: (k) => { overlapBacking.delete(k); },
    };
    const hOverlapC = loadUiMinerHarness({ BOOT: { network: 'signet', genesisId: v2Genesis }, localStorage: overlapStorage, fetch: async () => new Response('[]', { status: 200 }) });
    hOverlapB = loadUiMinerHarness({ BOOT: { network: 'signet', genesisId: v2Genesis }, localStorage: overlapStorage, fetch: async () => new Response('[]', { status: 200 }) });
    hOverlapC.ensureFuelWallet();
    hOverlapB.ensureFuelWallet();
    triggerOverlapB = true;
    hOverlapC.importFuelWalletKeyHex(vCFuelSk);
    assert.equal(overlapBacking.get(fuelSlotKey(v2FuelSk)), v2FuelSk, 'Overlapping Tab B key must remain durably stored in its own slot');
    assert.equal(overlapBacking.get(fuelSlotKey(vCFuelSk)), vCFuelSk, 'Overlapping Tab C key must remain durably stored in its own slot');

    const stMany = makeStorage([['eyezero:v1:net:signet:fuelSk', canonicalOnlySk]]);
    const hMany = loadUiMinerHarness({
      BOOT: { network: 'signet', genesisId: v2Genesis },
      localStorage: stMany,
      fetch: async () => new Response('[]', { status: 200 }),
    });
    hMany.ensureFuelWallet();
    for (let i = 1; i <= 35; i++) {
      hMany.importFuelWalletKeyHex(i.toString(16).padStart(64, '0'));
    }
    assert.equal(
      stMany.getItem(fuelSlotKey(canonicalOnlySk)),
      canonicalOnlySk,
      'Seed-fingerprinted immutable slots must retain original key #1 even after 35 imports (zero eviction)',
    );

    // Busy mining refresh must perform ZERO extra Taproot derivations even with many archived keys!
    let busyDerivations = 0;
    const countedE = { ...E, deriveP2trAddress: (...args) => { busyDerivations += 1; return E.deriveP2trAddress(...args); } };
    const hBusy = loadUiMinerHarness({
      E: countedE,
      BOOT: { network: 'signet', genesisId: v2Genesis },
      localStorage: stMany,
      fetch: async () => new Response('[]', { status: 200 }),
    });
    hBusy.ensureFuelWallet();
    busyDerivations = 0;
    hBusy.signetMinerState.loopRunning = true;
    await hBusy.refreshFuelWalletUtxos();
    assert.equal(busyDerivations, 0, 'Busy active-only mining refresh must not derive archived backup wallets');

    // Case 2c: Delayed HTTP 503 from an actually in-flight pre-Switch active refresh must NOT pollute the newly selected wallet's error or UTXOs!
    let releaseStale503;
    let markV1FetchStarted;
    const v1FetchStartedP = new Promise((r) => { markV1FetchStarted = r; });
    const reqOrder = [];
    const hRaceSwitch = loadUiMinerHarness({
      BOOT: { network: 'signet', genesisId: v2Genesis },
      localStorage: makeStorage([['eyezero:v1:net:signet:fuelSk', v1FuelSk]]),
      fetch: async (url) => {
        const u = String(url);
        if (u.includes(`/address/${v1Addr}/utxo`)) {
          reqOrder.push('v1');
          if (reqOrder.filter((x) => x === 'v1').length === 1) {
            markV1FetchStarted();
            await new Promise((r) => { releaseStale503 = r; });
            return new Response('boom', { status: 503 });
          }
          return new Response('[]', { status: 200 });
        }
        if (u.includes(`/address/${v2Addr}/utxo`)) {
          reqOrder.push('v2');
          return new Response(JSON.stringify([{ txid: '19'.repeat(32), vout: 0, value: 9000, status: { confirmed: true } }]), { status: 200 });
        }
        return new Response('[]', { status: 200 });
      },
    });
    hRaceSwitch.ensureFuelWallet();
    const staleRefreshP = hRaceSwitch.refreshFuelWalletUtxos();
    await v1FetchStartedP; // Guarantee A's active UTXO fetch is genuinely in flight before switching!
    assert.equal(reqOrder[0], 'v1', 'Pre-Switch active fetch for v1 must start before switching to v2');
    hRaceSwitch.importFuelWalletKeyHex(v2FuelSk);
    await hRaceSwitch.refreshFuelWalletUtxos();
    assert.equal(hRaceSwitch.fuelWalletState.totalSats, 9000);
    assert.equal(hRaceSwitch.fuelWalletState.lastError, null);
    releaseStale503();
    const staleRes = await staleRefreshP;
    assert.equal(staleRes.length, 0, 'Obsolete pre-Switch refresh must resolve with [] instead of the new wallet UTXOs');
    assert.equal(hRaceSwitch.fuelWalletState.lastError, null, 'Obsolete pre-Switch HTTP 503 must not overwrite newly selected wallet error');
    assert.equal(hRaceSwitch.fuelWalletState.loading, false);

    // Case 2d: Backup discovery must NOT block active balance refresh, and a spent backup (0 sats) must be cleared even when a third backup returns 503!
    const v3FuelSk = 'cc'.repeat(32);
    const v3Addr = E.deriveP2trAddress(E.hexToBytes(v3FuelSk), 'signet').address;
    let holdBackupResolve;
    let v1Spent = false;
    const stPartial = makeStorage([
      ['eyezero:v1:net:signet:fuelSk', v2FuelSk],
      [fuelSlotKey(v2FuelSk), v2FuelSk],
      [fuelSlotKey(v1FuelSk), v1FuelSk],
      [fuelSlotKey(v3FuelSk), v3FuelSk],
    ]);
    const hPartial = loadUiMinerHarness({
      BOOT: { network: 'signet', genesisId: v2Genesis },
      localStorage: stPartial,
      fetch: async (url) => {
        const u = String(url);
        if (u.includes(`/address/${v2Addr}/utxo`)) {
          return new Response(JSON.stringify([{ txid: '28'.repeat(32), vout: 0, value: 5000, status: { confirmed: true } }]), { status: 200 });
        }
        if (u.includes(`/address/${v1Addr}/utxo`)) {
          if (holdBackupResolve) await new Promise((r) => { holdBackupResolve(r); });
          return new Response(JSON.stringify(v1Spent ? [] : [{ txid: '29'.repeat(32), vout: 0, value: 42000, status: { confirmed: true } }]), { status: 200 });
        }
        if (u.includes(`/address/${v3Addr}/utxo`)) {
          return new Response('unavailable', { status: 503 });
        }
        return new Response('[]', { status: 200 });
      },
    });
    hPartial.ensureFuelWallet();
    let releaseBlockedBackup = null;
    holdBackupResolve = (r) => { releaseBlockedBackup = r; };
    const activeFast = await hPartial.refreshFuelWalletUtxos();
    assert.equal(activeFast.length, 1, 'Active refresh must resolve immediately without waiting on hung backup lookup');
    assert.equal(hPartial.fuelWalletState.totalSats, 5000);
    holdBackupResolve = null;
    if (releaseBlockedBackup) releaseBlockedBackup();
    await hPartial.fuelWalletState.backupProbePromise;
    assert.equal(hPartial.fuelWalletState.legacyFundedBackups.some((b) => b.address === v1Addr && b.totalSats === 42000), true);
    assert(hPartial.fuelWalletState.legacyRecoveryError, 'Failed v3 backup probe must surface warning');

    // Now v1 is spent (returns []) while v3 STILL returns 503 -> v1 must disappear from legacyFundedBackups!
    v1Spent = true;
    await hPartial.refreshFuelWalletUtxos();
    await hPartial.fuelWalletState.backupProbePromise;
    assert.equal(
      hPartial.fuelWalletState.legacyFundedBackups.some((b) => b.address === v1Addr),
      false,
      'Succeeded 0-sat backup check must remove stale Switch button even while another backup returns 503',
    );
    assert(hPartial.fuelWalletState.legacyRecoveryError);

    // Case 3: Backup 503 during initial recovery surfaces visible legacyRecoveryError and retries cleanly on next Refresh
    const st3 = makeStorage([
      [`eyezero:v1:signet:${v1Genesis}:fuelSk`, v1FuelSk],
      [`eyezero:v1:signet:${v2Genesis}:fuelSk`, v2FuelSk],
    ]);
    let failV1 = true;
    const h3 = loadUiMinerHarness({
      BOOT: { network: 'signet', genesisId: v2Genesis },
      localStorage: st3,
      fetch: async (url) => {
        const u = String(url);
        if (u.includes(`/address/${v1Addr}/utxo`)) {
          if (failV1) return new Response('unavailable', { status: 503 });
          return new Response(JSON.stringify([{ txid: 'ff'.repeat(32), vout: 0, value: 42000, status: { confirmed: true } }]), { status: 200 });
        }
        if (u.includes(`/address/${v2Addr}/utxo`)) {
          return new Response(JSON.stringify([]), { status: 200 });
        }
        return new Response('not found', { status: 404 });
      },
    });
    h3.ensureFuelWallet();
    await h3.refreshFuelWalletUtxos();
    assert.equal(h3.fuelWalletState.address, v2Addr);
    assert(h3.fuelWalletState.legacyRecoveryError, 'Incomplete legacy recovery must surface a visible warning');
    assert.equal(st3.getItem('eyezero:v1:net:signet:fuelSk'), null, 'Must not finalize canonical key while a legacy probe failed');
    failV1 = false;
    await h3.refreshFuelWalletUtxos();
    assert.equal(h3.fuelWalletState.address, v1Addr, 'Retry refresh after 503 must auto-restore funded v1 wallet');
    assert.equal(h3.fuelWalletState.totalSats, 42000);
    assert.equal(h3.fuelWalletState.legacyRecoveryError, null);

    // Case 4: Fuel action bar renders container-query .fuel-pane-b + single-row .fuel-actions with compact preset labels
    h2AfterSwitchReload.renderSignetMinerUi();
    const fuelPaneBody = h2AfterSwitchReload.domNodes['mine-fuel-card'].children[1];
    assert(String(fuelPaneBody?.attrs?.class || '').includes('fuel-pane-b'), 'Fuel pane body must establish container-query context');
    const actionRow = fuelPaneBody.kids.find((k) => k?.attrs?.class === 'fuel-actions');
    assert(actionRow, 'Fuel action bar must use .fuel-actions container');
    const labels = actionRow.kids.filter((k) => k?.tag === 'button').map((b) => b.kids.join(''));
    assert.deepEqual(labels, ['+10k', '+25k', '+50k', 'Fund', 'Withdraw Xverse', 'Refresh']);
    const uiHtml = readFileSync(new URL('../ui/index.html', import.meta.url), 'utf8');
    assert(uiHtml.includes('.fuel-pane-b {') && uiHtml.includes('container-type: inline-size;') && uiHtml.includes('@container (max-width: 420px)'), 'Fuel pane must adapt toolbar wrapping to card container width');
  });

  it('adopts newest Entmoot tip hints past old genesis history, re-ingests pending txs after tip advance, and computes confirmed-only spendable sell balance', async () => {
    const uiHtml = readFileSync(new URL('../ui/index.html', import.meta.url), 'utf8');

    // 1. Exercise real production getConfirmedSpendableTokenBalance extracted from ui/index.html
    const fnStart = uiHtml.indexOf('    function getConfirmedSpendableTokenBalance(');
    const fnEnd = uiHtml.indexOf('    function renderQuotes(', fnStart);
    assert(fnStart > 0 && fnEnd > fnStart, 'Could not locate getConfirmedSpendableTokenBalance in ui/index.html');
    const balCtx = { E, BigInt, PARAMS: E.V1_SIGNET_PARAMS };
    runInNewContext(uiHtml.slice(fnStart, fnEnd) + '\n;this.fn = getConfirmedSpendableTokenBalance;', balCtx);

    const genesisId = `${'88'.repeat(32)}i0`;
    const userSk = '13'.repeat(32);
    const userPk = E.getPublicKeyHex(userSk);
    const fastParams = { ...E.V1_SIGNET_PARAMS, initialTargetBits: 4 };
    const s0 = E.createGenesisState(genesisId, fastParams, 333171);
    const btcHash = '00'.repeat(32);
    const btcCtx1 = { btcHeight: 333265, inscriptionNumber: 1, getBlockHash: () => btcHash };
    const blk1Id = `0000${'11'.repeat(30)}i0`;
    const blk1Res = E.buildCandidateBlock(s0, { id: blk1Id, miner: userPk, btcRef: { h: 333264, hash: btcHash }, txs: [], grindWork: true }, btcCtx1, fastParams);
    const blk1 = blk1Res.block;
    const s1 = E.applyBlock(s0, blk1, btcCtx1, fastParams);
    const eye0Id = [...s1.tokens.keys()][0];
    assert(eye0Id, 'Genesis must include EYE0');

    // User places an unconfirmed BUY of 30 I0 -> projected state shows EYE0 tokens, but confirmed sellable EYE0 MUST remain 0n!
    const buyTx = E.signTx(s1.chainId, {
      type: 'BUY', from: userPk, tokenId: eye0Id,
      i0In: (30n * E.UNIT).toString(), minTokOut: '0', nonce: 1, fee: '0',
    }, userSk);
    const proj = E.previewPending(s1, [buyTx], 333266, fastParams);
    assert(E.getBalance(proj.projectedState, userPk, eye0Id) > 0n, 'Projected state shows pending bought EYE0');
    assert.equal(balCtx.fn(s1, proj.accepted, userPk, eye0Id), 0n, 'Unconfirmed BUY outputs must NOT count as sellable token balance');
    assert.equal(E.getBalance(proj.projectedState, userPk, 0), 970n * E.UNIT, 'Projected BUY I0 must reflect 30 I0 pending buy debit');

    // 2. Exercise real production Entmoot tip-hint queue + connectEntmoot + recentEntmootTxs re-ingestion against 21 stale v1 hints + v2 Block #1/#2!
    const hintStart = uiHtml.indexOf('    const MAX_PENDING_HINTS =');
    const hintLineEnd = uiHtml.indexOf('\n', hintStart);
    const entStart = uiHtml.indexOf('    function enqueueTipHint(');
    const entEnd = uiHtml.indexOf('    async function syncFromOrd()', entStart);
    assert(hintStart > 0 && entStart > 0 && entEnd > entStart, 'Could not locate Entmoot sync block in ui/index.html');
    const admStart = uiHtml.indexOf('    function validatePendingTxAdmission(');
    const admEnd = uiHtml.indexOf('    async function broadcastTx(', admStart);
    assert(admStart > 0 && admEnd > admStart, 'Could not locate validatePendingTxAdmission in ui/index.html');

    const blk2Id = `0000${'22'.repeat(30)}i0`;
    const btcCtx2 = { btcHeight: 333266, inscriptionNumber: 2, getBlockHash: () => btcHash };
    const blk2Res = E.buildCandidateBlock(s1, { id: blk2Id, miner: userPk, btcRef: { h: 333265, hash: btcHash }, txs: [], grindWork: true }, btcCtx2, fastParams);
    const blk2 = blk2Res.block;
    const s2 = E.applyBlock(s1, blk2, btcCtx2, fastParams);
    const staleV1Hints = Array.from({ length: 21 }, (_, i) => ({
      text: JSON.stringify({ id: `0000${(i + 1).toString(16).padStart(60, 'a')}i0`, h: i + 1, prev: `${'ff'.repeat(32)}i0` }),
    }));
    const v2Hints = [
      { text: JSON.stringify({ id: blk1Id, h: 1, prev: genesisId }) },
      { text: JSON.stringify({ id: blk2Id, h: 2, prev: blk1Id }) },
    ];
    const replayedTips = [];
    const entCtx = {
      E, BigInt, Number, String, JSON, Map, Set, Array, Date, Promise, Error, Math,
      Uint8Array, crypto: globalThis.crypto, console, setInterval: () => 0,
      BOOT: { network: 'signet', entmootConfigPath: '/cfg.json' },
      DEMO_MODE: false,
      PARAMS: E.V1_SIGNET_PARAMS,
      userSettings: { customEntmootAddr: '' },
      MAX_MEMPOOL_SLOTS: 64,
      MAX_VERIFIED_SIGS: 256,
      genesisIdPinned: genesisId,
      ordState: s0,
      ordBootState: s0,
      ordVerifiedBlocks: [],
      ordOhlcByToken: new Map(),
      ordLaunchHeightByToken: new Map(),
      ordGenesisBtcHeight: 333171,
      ordConfirmationVerified: true,
      ordGenesisConfirmationVerified: true,
      verifiedGenesisDoc: null,
      ordTipId: genesisId,
      ordBtcHeight: 333266,
      simActive: false,
      entmootNet: null,
      queuedLiveHintIds: new Set(),
      queuedHistoryHintIds: new Set(),
      retryHints: new Map(),
      hintDrainPromise: null,
      tipHintDecisions: new Map(),
      pendingBySlot: new Map(),
      verifiedSigs: new Set(),
      $: () => null,
      isInEmbeddedFrame: () => false,
      storageScopeNet: () => 'signet',
      setTipHintDecision: (id, d) => entCtx.tipHintDecisions.set(id, d),
      activeState: () => entCtx.ordState,
      invalidateProjection: () => {},
      updateSyncPill: () => {},
      renderAll: () => {},
      scheduleRender: () => {},
      setPill: () => {},
      showMsg: () => {},
      shortId: (s) => String(s || '').slice(0, 8),
      ingestSwapMessage: () => false,
      fetchJson: async () => ({ addr: '/ip4/127.0.0.1/udp/47004/webrtc-direct/certhash/uX/p2p/12D3KooW', groupId: 'g', invite: {} }),
      entmootJoin: async () => ({
        connected: true,
        on: () => {},
        history: async (topic) => {
          if (topic === 'i0-blk') return [...staleV1Hints, ...v2Hints];
          if (topic === 'i0-tx') return [{ text: JSON.stringify(buyTx) }];
          return [];
        },
      }),
      replayVerifiedChainFromOrd: async (g, tipId) => {
        replayedTips.push(tipId);
        if (tipId === genesisId) {
          return { state: s0, bootState: s0, blocks: [], ohlcMap: new Map(), launchMap: new Map(), genesisBtcHeight: 333171, confirmationVerified: true, genesisConfirmationVerified: true, tipOrder: { hostOrderResolved: true } };
        }
        if (tipId === blk2Id) {
          return { state: s2, bootState: s0, blocks: [{ block: { ...blk1, id: blk1Id } }, { block: { ...blk2, id: blk2Id } }], ohlcMap: new Map(), launchMap: new Map(), genesisBtcHeight: 333171, confirmationVerified: true, genesisConfirmationVerified: true, tipOrder: { hostOrderResolved: true } };
        }
        throw new Error('Foreign genesis block');
      },
    };
    const swapFnStart = uiHtml.indexOf('    function isSwapFillMessage(');
    const swapFnEnd = uiHtml.indexOf('    function seedDemoSwapQuotes(', swapFnStart);
    const spvCacheStart = uiHtml.indexOf('    // SPV BTC Block Hash Cache');
    const spvCacheEnd = uiHtml.indexOf('    // End SPV BTC Block Hash Cache');
    assert(swapFnStart > 0 && swapFnEnd > swapFnStart && spvCacheStart > 0 && spvCacheEnd > spvCacheStart, 'Could not locate isSwapFillMessage/SPV cache in ui/index.html');
    const snippet = [
      'const HEX64_RE = /^[0-9a-f]{64}$/;',
      uiHtml.slice(hintStart, hintLineEnd),
      uiHtml.slice(spvCacheStart, spvCacheEnd),
      uiHtml.slice(admStart, admEnd),
      uiHtml.slice(swapFnStart, swapFnEnd),
      uiHtml.slice(entStart, entEnd),
      'this.__ent = { connectEntmoot, drainHintQueue, getOrdState: () => ordState, pendingBySlot };',
    ].join('\n');
    runInNewContext(snippet, entCtx);

    await entCtx.__ent.connectEntmoot();
    await entCtx.__ent.drainHintQueue();
    assert.equal(replayedTips[0], blk2Id, 'Newest Genesis v2 tip must be processed FIRST before old v1 history');
    assert.equal(entCtx.__ent.getOrdState().tipId, blk2Id, 'Second browser must adopt BLK #2 even with 21 old v1 hints in Entmoot history');
    assert.equal(entCtx.__ent.pendingBySlot.size, 1, 'Pending BUY tx received before BLK #2 adopted must auto-reingest once BLK #2 adopts');
    assert.equal([...entCtx.__ent.pendingBySlot.values()][0].tx.sig, buyTx.sig);
    assert(uiHtml.includes('id="bal-pend-sub"') && uiHtml.includes('white-space:normal;overflow-wrap:anywhere'), 'Sidebar pending delta subline must wrap cleanly without ellipsis');
    assert(uiHtml.includes('(PEND)') && !uiHtml.includes('id="bal-pend-sub" style="font-size:9.5px;text-align:right;margin-top:-2px;white-space:nowrap'), 'Mobile pill must label pending balance and desktop subline must not nowrap-clip');
  });

  it('persists Entmoot transport keys per tab slot, recovers from Bitcoin reorgs, preserves live cold-sync tips, and re-ingests txs after fork rollback', async () => {
    const uiHtml = readFileSync(new URL('../ui/index.html', import.meta.url), 'utf8');
    const hintStart = uiHtml.indexOf('    const MAX_PENDING_HINTS =');
    const hintLineEnd = uiHtml.indexOf('\n', hintStart);
    const preClearStart = uiHtml.indexOf('    function computePreClearState(');
    const preClearEnd = uiHtml.indexOf('    function getProjected(', preClearStart);
    const admStart = uiHtml.indexOf('    function validatePendingTxAdmission(');
    const admEnd = uiHtml.indexOf('    async function broadcastTx(', admStart);
    const swapStart = uiHtml.indexOf('    function isSwapFillMessage(');
    const swapEnd = uiHtml.indexOf('    function seedDemoSwapQuotes(', swapStart);
    const entStart = uiHtml.indexOf('    function enqueueTipHint(');
    const entEnd = uiHtml.indexOf('    async function syncFromOrd()', entStart);
    const spvCacheStart = uiHtml.indexOf('    // SPV BTC Block Hash Cache');
    const spvCacheEnd = uiHtml.indexOf('    // End SPV BTC Block Hash Cache');
    assert(hintStart > 0 && preClearStart > 0 && admStart > 0 && swapStart > 0 && entStart > 0 && entEnd > entStart && spvCacheStart > 0 && spvCacheEnd > spvCacheStart);
    const snippet = [
      'const HEX64_RE = /^[0-9a-f]{64}$/;',
      uiHtml.slice(hintStart, hintLineEnd),
      uiHtml.slice(spvCacheStart, spvCacheEnd),
      uiHtml.slice(preClearStart, preClearEnd),
      uiHtml.slice(admStart, admEnd),
      uiHtml.slice(swapStart, swapEnd),
      uiHtml.slice(entStart, entEnd),
      'this.__ent = { computePreClearState, connectEntmoot, drainHintQueue, enqueueTipHint, handleIncomingTipHint, handleIncomingTx, flushPreSyncEntmootBuffers, pruneConfirmedMempool, reingestRecentEntmootTxs, recordRecentEntmootTx, ingestPendingTx, ingestSwapBatch, releaseEntmootSlotLease, pendingBySlot, getOrdState: () => ordState, setOrdState: (s, blocks, tipId, gPin) => { ordState = s; ordVerifiedBlocks = blocks; ordTipId = tipId; if (gPin !== undefined) genesisIdPinned = gPin; }, getNetPill: () => netPillState };',
    ].join('\n');

    function makeStorage() {
      const m = new Map();
      return {
        getItem: (k) => (m.has(k) ? m.get(k) : null),
        setItem: (k, v) => { m.set(k, String(v)); },
        removeItem: (k) => { m.delete(k); },
        _map: m,
      };
    }

    function makeLocks() {
      const held = new Set();
      return {
        held,
        request(name, opts, cb) {
          if (opts?.ifAvailable && held.has(name)) {
            return Promise.resolve(cb(null));
          }
          held.add(name);
          return Promise.resolve(cb({ name })).finally(() => held.delete(name));
        },
      };
    }

    function bootEntmootVm({ localStorage, sessionStorage, locks, joinImpl, fetchImpl, replayImpl, ordState = null, ordTipId = null, ordVerifiedBlocks = [], genesisIdPinned = null, bootGenesisId = null, embedded = false, swapHandlers = null }) {
      const netPillState = { cls: '', text: '', title: '' };
      const pillDom = { title: '' };
      const ctx = {
        E, BigInt, Number, String, Boolean, JSON, Map, Set, Array, Date, Promise, Error, Math,
        Uint8Array, RegExp, crypto: globalThis.crypto, console, setInterval: () => 0,
        BOOT: { network: 'signet', genesisId: bootGenesisId, entmootConfigPath: '/cfg.json' },
        DEMO_MODE: false,
        PARAMS: E.V1_SIGNET_PARAMS,
        userSettings: { customEntmootAddr: '' },
        MAX_MEMPOOL_SLOTS: 64,
        MAX_VERIFIED_SIGS: 256,
        genesisIdPinned,
        ordState,
        ordBootState: ordState,
        ordVerifiedBlocks,
        ordOhlcByToken: new Map(),
        ordLaunchHeightByToken: new Map(),
        ordGenesisBtcHeight: 333171,
        ordConfirmationVerified: true,
        ordGenesisConfirmationVerified: true,
        verifiedGenesisDoc: null,
        ordTipId,
        ordBtcHeight: 333266,
        simActive: false,
        entmootNet: null,
        queuedLiveHintIds: new Set(),
        queuedHistoryHintIds: new Set(),
        retryHints: new Map(),
        hintDrainPromise: null,
        tipHintDecisions: new Map(),
        pendingBySlot: new Map(),
        verifiedSigs: new Set(),
        $: (id) => (id === 'net-pill' ? pillDom : null),
        isInEmbeddedFrame: () => embedded,
        storageScopeNet: () => 'signet',
        activeBtcHeight: () => 333266,
        setTipHintDecision: (id, d) => ctx.tipHintDecisions.set(id, d),
        activeState: () => ctx.ordState,
        invalidateProjection: () => {},
        updateSyncPill: () => {},
        renderAll: () => {},
        scheduleRender: () => {},
        setPill: (_id, cls, text) => { netPillState.cls = cls; netPillState.text = text; },
        showMsg: () => {},
        shortId: (s) => String(s || '').slice(0, 8),
        ingestSwapQuote: swapHandlers?.quote || (() => false),
        ingestSwapFill: swapHandlers?.fill || (() => false),
        fetchJson: fetchImpl || (async () => ({
          addr: '/ip4/127.0.0.1/udp/47004/webrtc-direct/certhash/uX/p2p/12D3KooW',
          groupId: 'Qo1HhZj/y951D3YkYY+Dc9CMtWc+2ohxkHXHMCe01ac=',
          invite: { max_uses: 64 },
        })),
        entmootJoin: joinImpl,
        replayVerifiedChainFromOrd: replayImpl || (async () => { throw new Error('unused'); }),
        netPillState,
        pillDom,
      };
      ctx.globalThis = { localStorage, sessionStorage, navigator: locks ? { locks } : {} };
      runInNewContext(snippet, ctx);
      return ctx;
    }

    // 1. Persistent multi-tab Entmoot transport keypair + serialized dials + preferred slot + ephemeral unlocked fallback + fatal-during-history:
    const sharedLocal = makeStorage();
    const sharedLocks = makeLocks();
    const seenJoinKeys = [];
    const okJoin = async ({ key }) => {
      seenJoinKeys.push(E.bytesToHex(key));
      return { connected: true, on: () => {}, history: async () => [], close: () => {} };
    };
    // 1a. Overlapping startup + Settings Resync dials MUST serialize onto 1 slot (zero lock leak!)
    let releaseCfg;
    let fetchCalls = 0;
    const cfgGate = new Promise((res) => { releaseCfg = res; });
    const closedConns = [];
    const overlapTab = bootEntmootVm({
      localStorage: sharedLocal,
      sessionStorage: makeStorage(),
      locks: sharedLocks,
      fetchImpl: async () => {
        fetchCalls++;
        if (fetchCalls === 1) await cfgGate;
        return { addr: '/ip4/127.0.0.1/udp/47004/webrtc-direct/certhash/uX/p2p/12D3KooW', groupId: 'Qo1HhZj/y951D3YkYY+Dc9CMtWc+2ohxkHXHMCe01ac=', invite: { max_uses: 64 } };
      },
      joinImpl: async ({ key }) => {
        const idx = seenJoinKeys.push(E.bytesToHex(key));
        return { connected: true, on: () => {}, history: async () => [], close: () => closedConns.push(idx) };
      },
    });
    const d1 = overlapTab.__ent.connectEntmoot();
    const d2 = overlapTab.__ent.connectEntmoot();
    releaseCfg();
    const [r1, r2] = await Promise.all([d1, d2]);
    assert.equal(r1.ok, true);
    assert.equal(r2.ok, true);
    assert.equal(sharedLocks.held.size, 1, 'Overlapping dials in one tab must hold only 1 Web Lock slot');
    assert.equal(seenJoinKeys[0], seenJoinKeys[1], 'Serialized dials in one tab must reuse the same slot key');
    assert.deepEqual(closedConns, [1], 'Superseded connection must be cleanly closed');
    const keyTab1 = seenJoinKeys[0];

    // 1b. Tab 2 gets slot 1; when Tab 1 closes and Tab 2 reloads, Tab 2 MUST stay on slot 1 (preferred slot)!
    const tab2Sess = makeStorage();
    const tab2 = bootEntmootVm({ localStorage: sharedLocal, sessionStorage: tab2Sess, locks: sharedLocks, joinImpl: okJoin });
    assert.equal((await tab2.__ent.connectEntmoot()).ok, true);
    const keyTab2 = seenJoinKeys[2];
    assert.notEqual(keyTab2, keyTab1, 'Second concurrent tab must acquire a distinct slot key');

    overlapTab.__ent.releaseEntmootSlotLease();
    tab2.__ent.releaseEntmootSlotLease();
    const tab2Reload = bootEntmootVm({ localStorage: sharedLocal, sessionStorage: tab2Sess, locks: sharedLocks, joinImpl: okJoin });
    assert.equal((await tab2Reload.__ent.connectEntmoot()).ok, true);
    assert.equal(seenJoinKeys[3], keyTab2, 'Reloading Tab 2 after Tab 1 closes must stay on Tab 2 preferred slot key');
    tab2Reload.__ent.releaseEntmootSlotLease();

    // 1c. Without Web Locks, opener-created tab sharing sessionStorage MUST NOT reuse the same key!
    const clonedSess = makeStorage();
    const unlockedKeys = [];
    const unlockedJoin = async ({ key }) => {
      unlockedKeys.push(E.bytesToHex(key));
      return { connected: true, on: () => {}, history: async () => [], close: () => {} };
    };
    const u1 = bootEntmootVm({ localStorage: sharedLocal, sessionStorage: clonedSess, locks: null, joinImpl: unlockedJoin });
    const u2 = bootEntmootVm({ localStorage: sharedLocal, sessionStorage: clonedSess, locks: null, joinImpl: unlockedJoin });
    await u1.__ent.connectEntmoot();
    await u2.__ent.connectEntmoot();
    assert.notEqual(unlockedKeys[0], unlockedKeys[1], 'Unlocked tabs sharing sessionStorage must use distinct ephemeral keys');

    // 1d. Fatal disconnect DURING history loading must mark pill offline and return ok:false!
    let histFatalRelease;
    const histGate = new Promise((res) => { histFatalRelease = res; });
    const histFatalTab = bootEntmootVm({
      localStorage: sharedLocal,
      sessionStorage: makeStorage(),
      locks: sharedLocks,
      joinImpl: async ({ onerror }) => {
        const net = {
          connected: true,
          on: () => {},
          close: () => { net.connected = false; },
          history: async () => {
            await histGate;
            return [];
          },
        };
        setTimeout(() => {
          net.connected = false;
          onerror(Object.assign(new Error('no longer a member of this group'), { fatal: true }));
          histFatalRelease();
        }, 5);
        return net;
      },
    });
    const histFatalRes = await histFatalTab.__ent.connectEntmoot();
    assert.equal(histFatalRes.ok, false, 'Fatal disconnect during history loading must not return ok:true');
    assert.equal(histFatalTab.__ent.getNetPill().cls, 'warn');
    assert.equal(histFatalTab.__ent.getNetPill().text, 'Entmoot offline (local)');
    histFatalTab.__ent.releaseEntmootSlotLease();

    // 1e. Generic unauthorized preserves existing member key; explicit removal rotates once and reconnects
    const unauthTab = bootEntmootVm({
      localStorage: sharedLocal,
      sessionStorage: makeStorage(),
      locks: sharedLocks,
      joinImpl: async () => { throw new Error('/entmoot/membership/1: unauthorized'); },
    });
    const unauthRes = await unauthTab.__ent.connectEntmoot();
    assert.equal(unauthRes.ok, false);
    assert.equal(unauthTab.pillDom.title, '/entmoot/membership/1: unauthorized');
    assert.equal(sharedLocal.getItem('eyezero:v1:net:signet:entmootKey:Qo1HhZjy951D3YkY:0'), keyTab1);
    unauthTab.__ent.releaseEntmootSlotLease();

    const rotatedKeys = [];
    const banTab = bootEntmootVm({
      localStorage: sharedLocal,
      sessionStorage: makeStorage(),
      locks: sharedLocks,
      joinImpl: async ({ key }) => {
        const hex = E.bytesToHex(key);
        rotatedKeys.push(hex);
        if (rotatedKeys.length === 1) throw new Error('no longer a member of this group');
        return { connected: true, on: () => {}, history: async () => [], close: () => {} };
      },
    });
    assert.equal((await banTab.__ent.connectEntmoot()).ok, true);
    assert.equal(rotatedKeys.length, 2);
    assert.equal(rotatedKeys[0], keyTab1);
    assert.notEqual(rotatedKeys[1], keyTab1);
    banTab.__ent.releaseEntmootSlotLease();

    // 2. Bitcoin reorg recovery + fork rollback under 64 rejected gossip messages + pre-clear BUY I0 excluding SELL proceeds:
    const genesisId = `${'88'.repeat(32)}i0`;
    const userSk = '13'.repeat(32);
    const userPk = E.getPublicKeyHex(userSk);
    const bobSk = '14'.repeat(32);
    const bobPk = E.getPublicKeyHex(bobSk);
    const fastParams = { ...E.V1_SIGNET_PARAMS, initialTargetBits: 4 };
    const s0 = E.createGenesisState(genesisId, fastParams, 333171);
    const btcHash = '00'.repeat(32);
    const blk1Id = `0000${'11'.repeat(30)}i0`;
    const btcCtx1 = { btcHeight: 333265, inscriptionNumber: 1, getBlockHash: () => btcHash };
    const blk1 = E.buildCandidateBlock(s0, { id: blk1Id, miner: userPk, btcRef: { h: 333264, hash: btcHash }, txs: [], grindWork: true }, btcCtx1, fastParams).block;
    const s1 = E.applyBlock(s0, blk1, btcCtx1, fastParams);
    const eye0Id = [...s1.tokens.keys()][0];
    const buyTx = E.signTx(s1.chainId, {
      type: 'BUY', from: userPk, tokenId: eye0Id,
      i0In: (10n * E.UNIT).toString(), minTokOut: '0', nonce: 1, fee: '0',
    }, userSk);
    const blk2Id = `0000${'22'.repeat(30)}i0`;
    const btcCtx2 = { btcHeight: 333266, inscriptionNumber: 2, getBlockHash: () => btcHash };
    const blk2 = E.buildCandidateBlock(s1, { id: blk2Id, miner: userPk, btcRef: { h: 333265, hash: btcHash }, txs: [buyTx], grindWork: true }, btcCtx2, fastParams).block;
    const s2 = E.applyBlock(s1, blk2, btcCtx2, fastParams);

    const reorgVm = bootEntmootVm({
      localStorage: makeStorage(),
      sessionStorage: makeStorage(),
      locks: null,
      joinImpl: okJoin,
      genesisIdPinned: genesisId,
      ordState: s1,
      ordTipId: blk1Id,
      ordVerifiedBlocks: [{ block: { ...blk1, id: blk1Id } }],
      replayImpl: async (_g, tipId) => {
        if (tipId === blk1Id) {
          return { state: s1, bootState: s0, blocks: [{ block: { ...blk1, id: blk1Id } }], ohlcMap: new Map(), launchMap: new Map(), genesisBtcHeight: 333171, confirmationVerified: true, genesisConfirmationVerified: true, tipOrder: { hostOrderResolved: true } };
        }
        throw new Error('Orphaned block proof invalid on active Bitcoin chain');
      },
    });
    assert.equal(reorgVm.__ent.ingestPendingTx(buyTx), true);
    reorgVm.__ent.setOrdState(s2, [{ block: { ...blk1, id: blk1Id } }, { block: { ...blk2, id: blk2Id } }], blk2Id);
    reorgVm.__ent.pruneConfirmedMempool(s2);
    // Flood 80 invalid gossip messages after pruning: must NOT evict rollback recovery of buyTx!
    for (let i = 0; i < 80; i++) {
      reorgVm.__ent.handleIncomingTx({ type: 'BUY', from: userPk, nonce: i + 10, sig: `${i.toString(16).padStart(128, 'a')}` });
    }
    const decision = await reorgVm.__ent.enqueueTipHint(blk1Id);
    assert.equal(decision, 'adopted', 'Parent announcement must recover from orphaned incumbent tip');
    assert.equal(reorgVm.__ent.getOrdState().tipId, blk1Id, 'Must roll back to still-valid parent BLK #1');
    assert.equal(reorgVm.__ent.pendingBySlot.size, 1, 'Detached block tx must restore even after 80 invalid gossip messages');
    assert.equal([...reorgVm.__ent.pendingBySlot.values()][0].tx.sig, buyTx.sig);

    // 2b. Pre-clear I0 availability: pending SELL proceeds MUST NOT inflate BUY Max, while incoming TRANSFER MUST count!
    const blk3Id = `0000${'33'.repeat(30)}i0`;
    const btcCtx3 = { btcHeight: 333267, inscriptionNumber: 3, getBlockHash: () => btcHash };
    const blk3 = E.buildCandidateBlock(s2, { id: blk3Id, miner: bobPk, btcRef: { h: 333266, hash: btcHash }, txs: [], grindWork: true }, btcCtx3, fastParams).block;
    const s3 = E.applyBlock(s2, blk3, btcCtx3, fastParams);
    const userConfirmedI0 = E.getBalance(s3, userPk, 0);
    const userConfirmedEye0 = E.getBalance(s3, userPk, eye0Id);
    assert(userConfirmedEye0 > 0n);
    const pendingSell = E.signTx(s3.chainId, {
      type: 'SELL', from: userPk, tokenId: eye0Id,
      tokIn: (userConfirmedEye0 / 2n).toString(), minI0Out: '0', nonce: 2, fee: '0',
    }, userSk);
    const pendingIncomingXfer = E.signTx(s3.chainId, {
      type: 'TRANSFER', from: bobPk, to: userPk, tokenId: 0,
      amount: (50n * E.UNIT).toString(), nonce: 1, fee: '0',
    }, bobSk);
    const projWithSellAndXfer = E.previewPending(s3, [pendingSell, pendingIncomingXfer], 333268, fastParams);
    const postClearI0 = E.getBalance(projWithSellAndXfer.projectedState, userPk, 0);
    const preClearState = reorgVm.__ent.computePreClearState(s3, projWithSellAndXfer.projectedState, projWithSellAndXfer.accepted);
    const preClearI0 = E.getBalance(preClearState, userPk, 0);
    assert(postClearI0 > userConfirmedI0 + 50n * E.UNIT, 'Post-clear projected I0 includes unsettled SELL payout');
    assert.equal(preClearI0, userConfirmedI0 + 50n * E.UNIT, 'Pre-clear BUY I0 must include incoming TRANSFER (+50 I0) and exclude unsettled SELL proceeds');

    // 3. Replay queue + pre-genesis genesis-scoped capacity:
    // 3a. Before genesis is pinned, 32 foreign-genesis live hints MUST NOT displace a local-genesis live tip!
    const foreignGen = `${'77'.repeat(32)}i0`;
    const localLiveTip = `0000${'99'.repeat(30)}i0`;
    const coldReplayed = [];
    const coldVm = bootEntmootVm({
      localStorage: makeStorage(),
      sessionStorage: makeStorage(),
      locks: null,
      joinImpl: okJoin,
      genesisIdPinned: null,
      ordState: null,
      ordTipId: null,
      replayImpl: async (_g, tipId) => {
        coldReplayed.push(tipId);
        throw new Error('stop');
      },
    });
    coldVm.__ent.handleIncomingTipHint(localLiveTip, genesisId, { source: 'live' });
    for (let i = 0; i < 32; i++) {
      coldVm.__ent.handleIncomingTipHint(`0000${(i + 1).toString(16).padStart(60, 'c')}i0`, foreignGen, { source: 'live' });
    }
    coldVm.__ent.setOrdState(s0, [], genesisId, genesisId);
    coldVm.__ent.flushPreSyncEntmootBuffers();
    await coldVm.__ent.drainHintQueue();
    assert.equal(coldReplayed[0], localLiveTip, 'Foreign-genesis hints must never displace a local-genesis live tip before genesis pin');

    // 3b. Once ordState is installed and first replay is held, 32 same-genesis history hints MUST NOT evict a queued live tip!
    let releaseHold;
    const holdReplay = new Promise((res) => { releaseHold = res; });
    const heldId = `0000${'aa'.repeat(30)}i0`;
    const warmLiveTip = `0000${'dd'.repeat(30)}i0`;
    const warmOrder = [];
    const warmVm = bootEntmootVm({
      localStorage: makeStorage(),
      sessionStorage: makeStorage(),
      locks: null,
      joinImpl: okJoin,
      genesisIdPinned: genesisId,
      ordState: s0,
      ordTipId: genesisId,
      replayImpl: async (_g, tipId) => {
        warmOrder.push(tipId);
        if (tipId === heldId) await holdReplay;
        throw new Error('stop');
      },
    });
    const pHeld = warmVm.__ent.enqueueTipHint(heldId, { source: 'history' });
    warmVm.__ent.handleIncomingTipHint(warmLiveTip, genesisId, { source: 'live' });
    for (let i = 0; i < 32; i++) {
      warmVm.__ent.handleIncomingTipHint(`0000${(i + 1).toString(16).padStart(60, 'e')}i0`, genesisId, { source: 'history' });
    }
    releaseHold();
    await pHeld;
    await warmVm.__ent.drainHintQueue();
    assert.equal(warmOrder[1], warmLiveTip, '32 same-genesis history hints must never evict or precede a queued live tip');

    // 4. Production swap batch classification: reverse-ordered [fill, quote] yields quote first, then fill!
    const swapOrder = [];
    const swapVm = bootEntmootVm({
      localStorage: makeStorage(),
      sessionStorage: makeStorage(),
      locks: null,
      joinImpl: okJoin,
      swapHandlers: {
        quote: (q) => { swapOrder.push(`quote:${q.id}`); return true; },
        fill: (f) => { swapOrder.push(`fill:${f.quoteId}`); return true; },
      },
    });
    assert.equal(swapVm.__ent.ingestSwapBatch([{ kind: 'SWAP_FILL', quoteId: 'q1' }, { id: 'q1', side: 'SELL_I0' }]), true);
    assert.deepEqual(swapOrder, ['quote:q1', 'fill:q1'], 'Production ingestSwapBatch must ingest quote before fill even when reversed');
  });

  it('admits 0-I0 SPV ORDER_RESERVE/ORDER_SPV_CLAIM in UI mempool, blocks duplicate HTLC taker fills, and enforces 1,000-sat dust floor', async () => {
    const html = readFileSync(new URL('../ui/index.html', import.meta.url), 'utf8');
    const extractFn = (name) => {
      const asyncIdx = html.indexOf(`async function ${name}(`);
      const start = asyncIdx >= 0 ? asyncIdx : html.indexOf(`function ${name}(`);
      assert.ok(start >= 0, `Missing function ${name} in ui/index.html`);
      let parenDepth = 0;
      let bodyStart = -1;
      for (let i = html.indexOf('(', start); i < html.length; i++) {
        if (html[i] === '(') parenDepth++;
        else if (html[i] === ')') {
          parenDepth--;
          if (parenDepth === 0) { bodyStart = html.indexOf('{', i); break; }
        }
      }
      assert.ok(bodyStart > start, `Missing body for ${name}`);
      let depth = 0;
      for (let i = bodyStart; i < html.length; i++) {
        if (html[i] === '{') depth++;
        else if (html[i] === '}') {
          depth--;
          if (depth === 0) return html.slice(start, i + 1);
        }
      }
      throw new Error(`Unterminated function ${name}`);
    };
    const extractConst = (name) => {
      const m = html.match(new RegExp(`const\\s+${name}\\s*=[^;]+;`));
      assert.ok(m, `Missing const ${name} in ui/index.html`);
      return m[0];
    };
    const snippet = [
      extractConst('HTLC_MIN_SATS'),
      extractConst('SPV_UI_PAY_SAFETY_MARGIN'),
      extractConst('SPV_MAX_PAY_INPUTS'),
      extractConst('SIGNET_MIN_FUEL_CHANGE_SATS'),
      extractConst('MAX_MEMPOOL_SLOTS'),
      extractConst('MAX_VERIFIED_SIGS'),
      extractConst('HEX64_RE'),
      'const spvOrderWatchState = new Map();',
      'const verifiedSigs = new Set();',
      'const fillDeliveryStatus = new Map();',
      'let projectionDirty = true;',
      'let cachedProjection = null;',
      'let spvActionInFlight = false;',
      'let htlcSubmitInFlight = false;',
      'let activeSwapMode = "market";',
      'let activeSwapDir = "buy_i0";',
      'let lastDisplayedMarketMatch = null;',
      'function invalidateProjection() { projectionDirty = true; cachedProjection = null; }',
      'function computePreClearState(s, p) { return p; }',
      'function recordRecentEntmootTx() {}',
      'async function ensureBtcBlockHash() {}',
      extractFn('getProjected'),
      extractFn('nextNonceFor'),
      extractFn('feeForNonce'),
      extractFn('spvPaidResKey'),
      extractFn('getSpvWatchState'),
      extractFn('setSpvWatchState'),
      extractFn('validatePendingTxAdmission'),
      extractFn('insertSlotWithEviction'),
      extractFn('commitPendingTx'),
      extractFn('broadcastTx'),
      extractFn('isValidSegwitForNet'),
      extractFn('defaultSellerSpvBtcAddress'),
      extractFn('spvOrderGraceEndHeight'),
      extractFn('isSpvOrderLocked'),
      extractFn('isSpvPayWindowSafe'),
      extractFn('isHeightActivated'),
      extractFn('hasKnownSpvPaymentAttempt'),
      extractFn('countMyActiveSpvReservations'),
      extractFn('hasAcceptedPendingSpvClaim'),
      extractFn('hasAcceptedPendingSpvUnreserve'),
      extractFn('selectUtxosForSpvPayment'),
      extractFn('matchSpvPaymentTxJson'),
      extractFn('findOpenTakerBuyFill'),
      extractFn('reserveSpvSellOrder'),
      extractFn('unreserveSpvSellOrder'),
      extractFn('resolveMarketSwapQuote'),
      extractFn('renderSwapDesk'),
      'globalThis.__spvUi = { getProjected, invalidateProjection, getSpvWatchState, setSpvWatchState, validatePendingTxAdmission, commitPendingTx, broadcastTx, defaultSellerSpvBtcAddress, isSpvOrderLocked, isSpvPayWindowSafe, isHeightActivated, hasKnownSpvPaymentAttempt, countMyActiveSpvReservations, hasAcceptedPendingSpvClaim, hasAcceptedPendingSpvUnreserve, selectUtxosForSpvPayment, matchSpvPaymentTxJson, findOpenTakerBuyFill, reserveSpvSellOrder, unreserveSpvSellOrder, resolveMarketSwapQuote, renderSwapDesk };',
    ].join('\n\n');

    const genesisId = `${'55'.repeat(32)}i0`;
    const state = E.createGenesisState(genesisId, E.V1_SIGNET_PARAMS, 333100);
    const makerSk = '21'.repeat(32);
    const makerPk = E.getPublicKeyHex(makerSk);
    const buyerSk = '22'.repeat(32);
    const buyerPk = E.getPublicKeyHex(buyerSk);
    const ordOnlyAddr = E.deriveP2trAddress(new Uint8Array(32).fill(7), 'signet').address;
    const fuelAddr = E.deriveP2trAddress(new Uint8Array(32).fill(8), 'signet').address;

    const swapQuotesById = new Map();
    const swapFillsById = new Map();
    const quote = E.signSwapQuote(state.chainId, {
      id: 'q_test_dust',
      maker: makerPk,
      side: 'SELL_I0',
      rateSatsPerI0: '500',
      minI0: (1n * E.UNIT).toString(),
      maxI0: (100n * E.UNIT).toString(),
      network: 'signet',
      expiresAt: Math.floor(Date.now() / 1000) + 3600,
    }, makerSk);
    swapQuotesById.set(`signet:${makerPk}:${quote.id}`, quote);

    const domMap = new Map();
    const makeDomNode = (tag, attrs = {}, children = []) => {
      const node = {
        tag,
        attrs: { ...(attrs || {}) },
        onclick: attrs?.onclick ?? null,
        disabled: Boolean(attrs?.disabled),
        hidden: false,
        value: '',
        className: attrs?.class ?? '',
        textContent: '',
        childNodes: [],
        appendChild(c) {
          if (c !== null && c !== undefined && c !== false) this.childNodes.push(c);
          return c;
        },
        replaceChildren(...kids) {
          this.childNodes = kids.filter((c) => c !== null && c !== undefined && c !== false);
        },
        querySelectorAll() { return []; },
      };
      for (const c of children) {
        if (c === null || c === undefined || c === false) continue;
        if (typeof c === 'string' || typeof c === 'number') {
          node.textContent += String(c);
          node.childNodes.push(String(c));
        } else {
          node.childNodes.push(c);
        }
      }
      return node;
    };
    const collectText = (n) => {
      if (typeof n === 'string' || typeof n === 'number') return String(n);
      if (!n) return '';
      if (n.childNodes?.length) return n.childNodes.map(collectText).join(' ');
      return n.textContent || '';
    };
    const findNodes = (root, pred, out = []) => {
      if (!root || typeof root !== 'object') return out;
      if (pred(root)) out.push(root);
      for (const c of (root.childNodes || [])) findNodes(c, pred, out);
      return out;
    };
    const getDom = (id) => {
      if (!domMap.has(id)) {
        const n = makeDomNode('div', { id });
        if (id === 'htlc-net') n.value = 'signet';
        domMap.set(id, n);
      }
      return domMap.get(id);
    };
    const pendingBySlot = new Map();
    let curState = state;
    let curBtcHeightVal = 333105;
    let lastActionMsg = null;
    const activePersonaObj = { pk: buyerPk, sk: buyerSk };
    const ctx = {
      E, BigInt, Number, String, Boolean, Map, Set, Array, Date, Math, Error, Object, JSON, console,
      UNIT: E.UNIT,
      PARAMS: E.V1_SIGNET_PARAMS,
      PERSONAS: [],
      pendingBySlot,
      swapQuotesById,
      swapFillsById,
      activePersona: activePersonaObj,
      selectedSwapQuoteId: null,
      ordConfirmationVerified: true,
      xverseState: { connected: true, busy: false, ordinalsAddress: ordOnlyAddr, paymentAddress: '2N9s8z4v7L1g2y3x4w5v6u7t8s9r0q1p2o3' },
      fuelWalletState: { address: fuelAddr, privKey: null },
      entmootNet: null,
      activeSpvNetwork: () => 'signet',
      activeState: () => curState,
      activeBtcHeight: () => curBtcHeightVal,
      isSimulatedView: () => false,
      getKnownBtcHash: () => null,
      getPersistedSpvPaidRecord: () => null,
      $: getDom,
      el: (tag, attrs, ...children) => makeDomNode(tag, attrs, children),
      shortId: (v) => String(v || '').slice(0, 8),
      quoteMapKey: (q) => `${q.network}:${q.maker}:${q.id}`,
      fillMapKey: (f) => `${f.network}:${f.taker}:${f.id}`,
      fmtI0: (v) => (Number(v) / 1e8).toFixed(2),
      formatBaseUnitsExact: (v) => (Number(v) / 1e8).toFixed(2),
      tryParseDecimalToBaseUnits: () => ({ ok: false, empty: true, error: '' }),
      parsePositiveIntRate: () => ({ ok: false, empty: true, error: '' }),
      getLiveQuotesForNet: () => ({ sellI0: [quote], buyI0: [] }),
      getLiveFillsForNet: () => [],
      showMsg: (_id, text, cls) => { lastActionMsg = { text, cls }; },
      renderAll: () => {
        const { projectedState, accepted } = ctx.__spvUi.getProjected();
        ctx.__spvUi.renderSwapDesk(curState, projectedState, accepted);
      },
    };
    ctx.globalThis = ctx;
    runInNewContext(snippet, ctx);
    const ui = ctx.__spvUi;

    // 1. 0-I0 newcomer ORDER_RESERVE is admitted by validatePendingTxAdmission, while 0-I0 TRANSFER is rejected
    const orderId = E.computeSellOrderId(state.chainId, makerPk, 1);
    const powNonce = E.grindReservePowNonce(state.chainId, buyerPk, 1, orderId, 4);
    const resTx = E.signTx(state.chainId, {
      type: 'ORDER_RESERVE',
      from: buyerPk,
      orderId,
      expectedAmountI0: (10n * E.UNIT).toString(),
      expectedBtcSats: '1000',
      expectedBtcAddress: fuelAddr,
      powNonce,
      nonce: 1,
      fee: '0',
    }, buyerSk);
    assert.equal(ui.validatePendingTxAdmission(resTx).ok, true, '0-I0 newcomer ORDER_RESERVE must pass UI mempool admission');
    const xferTx = E.signTx(state.chainId, {
      type: 'TRANSFER', from: buyerPk, to: makerPk, tokenId: 0, amount: '1', nonce: 1, fee: '0',
    }, buyerSk);
    assert.equal(ui.validatePendingTxAdmission(xferTx).ok, false, '0-I0 TRANSFER must still be rejected');

    // 2. resolveMarketSwapQuote enforces 1,000-sat dust floor (via HTLC_MIN_SATS)
    const dustRes = ui.resolveMarketSwapQuote('buy_i0', { ok: true, value: 500n }, 'signet');
    assert.equal(dustRes.ok, false);
    assert.match(dustRes.error, /1,000 sats/);
    const okRes = ui.resolveMarketSwapQuote('buy_i0', { ok: true, value: 2_000n }, 'signet');
    assert.equal(okRes.ok, true);
    assert.equal(okRes.btcSats, 2_000n);

    // 3. findOpenTakerBuyFill catches duplicate unexpired taker fill on same quote
    assert.equal(ui.findOpenTakerBuyFill(buyerPk, makerPk, quote.id, 'signet'), null);
    const fill = E.signSwapFill(state.chainId, {
      id: 'fill_dup_1',
      quoteId: quote.id,
      quoteSig: quote.sig,
      maker: makerPk,
      taker: buyerPk,
      side: 'BUY_I0',
      rateSatsPerI0: quote.rateSatsPerI0,
      i0Amount: (4n * E.UNIT).toString(),
      btcSats: '2000',
      network: 'signet',
      expiresAt: Math.floor(Date.now() / 1000) + 900,
    }, buyerSk);
    swapFillsById.set(`signet:${buyerPk}:${fill.id}`, fill);
    assert.equal(ui.findOpenTakerBuyFill(buyerPk, makerPk, quote.id, 'signet')?.id, 'fill_dup_1');

    // 4. isSpvOrderLocked delegates directly to engine (1 + 12 = +13 blocks on Signet)
    const fakeOrder = { reservedBy: buyerPk, reservationId: 'aa'.repeat(16), reservedBtcHeight: 333098, reserveExpiryBtcHeight: 333110, btcSats: 5000n };
    assert.equal(ui.isSpvOrderLocked(fakeOrder, 333122), true, 'Locked inside 12-block settlement grace window (333122 < 333123)');
    assert.equal(ui.isSpvOrderLocked(fakeOrder, 333123), false, 'Unlocked once grace window expires (333123 >= 333123)');

    // 5. P2 UI safety guards: 2-block pay safety margin, 20-input / 4096-byte cap, no ordinalsAddress auto-fill, strictly-1 OP_RETURN tag
    assert.equal(ui.isSpvPayWindowSafe(fakeOrder, 333108), true, 'Safe with 2 blocks left');
    assert.equal(ui.isSpvPayWindowSafe(fakeOrder, 333109), false, 'Unsafe with only 1 block left');
    assert.equal(ui.defaultSellerSpvBtcAddress('signet'), fuelAddr, 'Must never auto-fill Xverse ordinalsAddress');
    const manySmallUtxos = Array.from({ length: 25 }, (_, i) => ({ txid: E.sha256Hex(`u${i}`), vout: 0, value: 600 }));
    const tooManyRes = ui.selectUtxosForSpvPayment(manySmallUtxos, 14_000n, 2);
    assert.equal(tooManyRes.inputs, null);
    assert.equal(tooManyRes.tooManyInputs, true, 'Must cap UTXO count against 4096-byte SPV claim limit');
    const sellerSpkHex = E.bytesToHex(E.addressToScriptPubKey(fuelAddr, 'signet'));
    const tag1 = E.bytesToHex(E.encodeSpvOpReturnScript('aa'.repeat(16)));
    const tag2 = E.bytesToHex(E.encodeSpvOpReturnScript('bb'.repeat(16)));
    const dupTagTx = {
      txid: 'cc'.repeat(32),
      status: { confirmed: true, block_height: 333105 },
      vout: [
        { scriptpubkey: sellerSpkHex, value: 5000 },
        { scriptpubkey: tag1, value: 0 },
        { scriptpubkey: tag2, value: 0 },
      ],
    };
    assert.equal(ui.matchSpvPaymentTxJson(dupTagTx, fakeOrder, sellerSpkHex, tag1), null, 'Must reject tx with >1 EyeZero OP_RETURN tag');

    // 6. Per-reservation watch-state isolation: stale txid from reservation R1 must NEVER leak into re-reservation R2 of the same order
    const ordR1 = { id: orderId, reservationId: 'aa'.repeat(16) };
    const ordR2 = { id: orderId, reservationId: 'bb'.repeat(16) };
    ui.setSpvWatchState(ordR1, { status: 'mempool', txid: 'dd'.repeat(32), msg: 'old R1 payment' });
    assert.equal(ui.getSpvWatchState(ordR1)?.txid, 'dd'.repeat(32));
    assert.equal(ui.getSpvWatchState(ordR2), null, 'R2 must not inherit R1 watch state');

    // 7. Production renderSwapDesk + reserveSpvSellOrder flow on pending ORDER_SELL_I0:
    //    - same-block ordering works even when buyer.pk < seller.pk
    //    - an unexecutable/dropped reserve (missing predecessor nonce) must NOT hide the Reserve button
    //    - clicking the rendered Reserve button queues 1 term-bound ORDER_RESERVE and re-render removes the button
    //    - a same-block create+cancel leaves header count at 0 LIVE (no phantom pending count)
    //    - a higher-fee RBF sell replacement with changed price drops the old reserve and restores Reserve button at new terms
    const [lowKey, highKey] = [
      { sk: '31'.repeat(32), pk: E.getPublicKeyHex('31'.repeat(32)) },
      { sk: '32'.repeat(32), pk: E.getPublicKeyHex('32'.repeat(32)) },
    ].sort((a, b) => (a.pk < b.pk ? -1 : 1));
    const sameBlkBuyer = lowKey;
    const sameBlkSeller = highKey;
    assert.ok(sameBlkBuyer.pk < sameBlkSeller.pk);
    const fundedState = E.cloneState(state);
    fundedState.accounts.set(sameBlkSeller.pk, { nonce: 0, balances: new Map([[0, 50n * E.UNIT]]) });
    fundedState.totalI0Minted = 50n * E.UNIT;
    curState = fundedState;
    activePersonaObj.pk = sameBlkBuyer.pk;
    activePersonaObj.sk = sameBlkBuyer.sk;
    pendingBySlot.clear();
    ui.invalidateProjection();

    const sbOrderId = E.computeSellOrderId(fundedState.chainId, sameBlkSeller.pk, 1);
    const sbSellTx = E.signTx(fundedState.chainId, {
      type: 'ORDER_SELL_I0', from: sameBlkSeller.pk, amountI0: (10n * E.UNIT).toString(), btcSats: '1000', btcAddress: fuelAddr, nonce: 1, fee: '10',
    }, sameBlkSeller.sk);
    const sellAdm = ui.validatePendingTxAdmission(sbSellTx);
    assert.equal(sellAdm.ok, true);
    ui.commitPendingTx(sellAdm);

    // Inject an unexecutable ORDER_RESERVE from a 3rd party with nonce=2 (gap at nonce=1): must NOT hide Reserve button!
    const gapSk = '33'.repeat(32);
    const gapPk = E.getPublicKeyHex(gapSk);
    const gapPow = E.grindReservePowNonce(fundedState.chainId, gapPk, 2, sbOrderId, E.V1_SIGNET_PARAMS.spvReservePowBits);
    const gapResTx = E.signTx(fundedState.chainId, {
      type: 'ORDER_RESERVE',
      from: gapPk,
      orderId: sbOrderId,
      expectedAmountI0: (10n * E.UNIT).toString(),
      expectedBtcSats: '1000',
      expectedBtcAddress: fuelAddr,
      powNonce: gapPow,
      nonce: 2,
      fee: '0',
    }, gapSk);
    const gapAdm = ui.validatePendingTxAdmission(gapResTx);
    assert.equal(gapAdm.ok, true);
    ui.commitPendingTx(gapAdm);

    // Pre-activation (< spvTermBoundReserveBtcHeight): pending card must NOT expose same-block Reserve button
    curBtcHeightVal = E.V1_SIGNET_PARAMS.spvTermBoundReserveBtcHeight - 1;
    ui.invalidateProjection();
    ctx.renderAll();
    const preActCards = findNodes(getDom('swap-spv-orders-list'), (n) => n.attrs?.['data-spv-pending-order-id'] === sbOrderId);
    assert.equal(preActCards.length, 1);
    assert.equal(findNodes(preActCards[0], (n) => n.tag === 'button').length, 0, 'Pre-activation pending order must stay confirmed-only');
    assert.match(collectText(preActCards[0]), /PENDING · WAIT 1 BLK/);

    // Post-activation (>= spvTermBoundReserveBtcHeight): same-block term-bound Reserve is live
    curBtcHeightVal = E.V1_SIGNET_PARAMS.spvTermBoundReserveBtcHeight;
    ui.invalidateProjection();
    ctx.renderAll();
    assert.equal(getDom('swap-spv-orders-cnt').textContent, '0 LIVE · 1 PEND');
    const pendingCardBefore = findNodes(getDom('swap-spv-orders-list'), (n) => n.attrs?.['data-spv-pending-order-id'] === sbOrderId);
    assert.equal(pendingCardBefore.length, 1, 'Expected 1 rendered pending sell order card');
    const reserveBtnsBefore = findNodes(pendingCardBefore[0], (n) => n.tag === 'button' && collectText(n).includes('NOW (SAME BLK · 0 I0)'));
    assert.equal(reserveBtnsBefore.length, 1, 'Dropped/unexecutable reserve must NOT hide the pending Reserve button');

    // Click the actual rendered Reserve button (through real production broadcastTx!)
    lastActionMsg = null;
    await reserveBtnsBefore[0].onclick();
    assert.equal(lastActionMsg?.cls, 'ok-b', `First 0-I0 Reserve must succeed via production broadcastTx (got ${JSON.stringify(lastActionMsg)})`);
    const afterProj = ui.getProjected();
    const myReserves = [...pendingBySlot.values()].filter((e) => e.tx.type === 'ORDER_RESERVE' && e.tx.from === sameBlkBuyer.pk);
    assert.equal(myReserves.length, 1, 'Clicking Reserve must publish exactly one ORDER_RESERVE');
    assert.equal(myReserves[0].tx.orderId, sbOrderId);
    assert.equal(myReserves[0].tx.fee, '0');
    assert.equal(myReserves[0].tx.expectedAmountI0, (10n * E.UNIT).toString());
    assert.equal(myReserves[0].tx.expectedBtcSats, '1000');
    assert.equal(myReserves[0].tx.expectedBtcAddress, fuelAddr);
    assert.deepEqual(afterProj.accepted.map((t) => t.type), ['ORDER_SELL_I0', 'ORDER_RESERVE']);
    assert.equal(afterProj.projectedState.sellOrders.get(sbOrderId)?.reservedBy, sameBlkBuyer.pk);

    // Re-render must remove the Reserve button and display RESERVED BY YOU (SAME BLK)
    const pendingCardAfter = findNodes(getDom('swap-spv-orders-list'), (n) => n.attrs?.['data-spv-pending-order-id'] === sbOrderId);
    assert.equal(pendingCardAfter.length, 1);
    assert.equal(findNodes(pendingCardAfter[0], (n) => n.tag === 'button').length, 0, 'Re-render after reserving must remove Reserve button');
    assert.match(collectText(pendingCardAfter[0]), /RESERVED BY YOU \(SAME BLK\)/);

    // Seller RBF-replaces price 1,000 -> 9,000 sats: buyer's old reserve must NOT bind to 9,000 sats, and Reserve button must return
    const sbSellRepriced = E.signTx(fundedState.chainId, {
      type: 'ORDER_SELL_I0', from: sameBlkSeller.pk, amountI0: (10n * E.UNIT).toString(), btcSats: '9000', btcAddress: fuelAddr, nonce: 1, fee: '50',
    }, sameBlkSeller.sk);
    const repAdm = ui.validatePendingTxAdmission(sbSellRepriced);
    assert.equal(repAdm.ok, true);
    ui.commitPendingTx(repAdm);
    ctx.renderAll();
    const repProj = ui.getProjected();
    assert.deepEqual(repProj.accepted.map((t) => t.type), ['ORDER_SELL_I0']);
    assert.equal(repProj.projectedState.sellOrders.get(sbOrderId)?.reservedBy, null);
    const pendingCardRepriced = findNodes(getDom('swap-spv-orders-list'), (n) => n.attrs?.['data-spv-pending-order-id'] === sbOrderId);
    assert.equal(pendingCardRepriced.length, 1);
    assert.match(collectText(pendingCardRepriced[0]), /9,000 sats/);
    const reserveBtnsRepriced = findNodes(pendingCardRepriced[0], (n) => n.tag === 'button' && collectText(n).includes('NOW (SAME BLK · 0 I0)'));
    assert.equal(reserveBtnsRepriced.length, 1);

    // 0-I0 buyer clicks the restored Reserve button after repricing: production broadcastTx MUST replace the stale 0-fee reserve at fee='0'!
    lastActionMsg = null;
    await reserveBtnsRepriced[0].onclick();
    assert.equal(lastActionMsg?.cls, 'ok-b', `0-I0 retry after reprice must succeed via production broadcastTx (got ${JSON.stringify(lastActionMsg)})`);
    const retryReserves = [...pendingBySlot.values()].filter((e) => e.tx.type === 'ORDER_RESERVE' && e.tx.from === sameBlkBuyer.pk);
    assert.equal(retryReserves.length, 1);
    assert.equal(retryReserves[0].tx.fee, '0', '0-I0 retry must remain fee=0');
    assert.equal(retryReserves[0].tx.expectedBtcSats, '9000');
    const retryProj = ui.getProjected();
    assert.deepEqual(retryProj.accepted.map((t) => t.type), ['ORDER_SELL_I0', 'ORDER_RESERVE']);
    assert.equal(retryProj.projectedState.sellOrders.get(sbOrderId)?.reservedBy, sameBlkBuyer.pk);
    // Replaying the stale 1,000-sat reserve over gossip must NEVER overwrite the live 9,000-sat reserve regardless of sig order
    assert.equal(ui.validatePendingTxAdmission(myReserves[0].tx).ok, false, 'Stale incompatible 0-fee reserve must never displace live 0-fee reserve');
    const pendingCardRetried = findNodes(getDom('swap-spv-orders-list'), (n) => n.attrs?.['data-spv-pending-order-id'] === sbOrderId);
    assert.equal(findNodes(pendingCardRetried[0], (n) => n.tag === 'button').length, 0);
    assert.match(collectText(pendingCardRetried[0]), /RESERVED BY YOU \(SAME BLK\)/);

    // Same-block create + cancel removes order from projection AND from pending count
    // (First remove buyer's active reservation so seller's same-block cancel executes cleanly)
    pendingBySlot.delete(`${sameBlkBuyer.pk}:1`);
    const sbCancelTx = E.signTx(fundedState.chainId, {
      type: 'ORDER_CANCEL', from: sameBlkSeller.pk, orderId: sbOrderId, nonce: 2, fee: '0',
    }, sameBlkSeller.sk);
    const canAdm = ui.validatePendingTxAdmission(sbCancelTx);
    assert.equal(canAdm.ok, true);
    ui.commitPendingTx(canAdm);
    ctx.renderAll();
    assert.equal(getDom('swap-spv-orders-cnt').textContent, '0 LIVE', 'Pending count must match projected pending cards (0 after same-block create+cancel)');
    assert.equal(findNodes(getDom('swap-spv-orders-list'), (n) => Boolean(n.attrs?.['data-spv-pending-order-id'])).length, 0);

    // 8. Confirmed reserved order: a nonce-gapped (dropped) ORDER_SPV_CLAIM + accepted seller ORDER_CANCEL
    //    must NEVER display SPV CLAIM QUEUED and must leave hasAcceptedPendingSpvClaim(id) === false.
    const confState = E.cloneState(fundedState);
    const confOrderId = E.computeSellOrderId(confState.chainId, sameBlkSeller.pk, 1);
    confState.accounts.set(sameBlkSeller.pk, { nonce: 1, balances: new Map([[0, 40n * E.UNIT]]) });
    confState.accounts.set(sameBlkBuyer.pk, { nonce: 1, balances: new Map([[0, 0n]]) });
    confState.sellOrders.set(confOrderId, {
      id: confOrderId,
      seller: sameBlkSeller.pk,
      amountI0: 10n * E.UNIT,
      btcSats: 5000n,
      btcAddress: fuelAddr,
      createdBtcHeight: 333250,
      reservedBy: sameBlkBuyer.pk,
      reservationId: 'aa'.repeat(16),
      reservedBtcHeight: 333251,
      reserveExpiryBtcHeight: 333263,
    });
    curState = confState;
    curBtcHeightVal = 333305; // well past grace end (333263 + 1 + 12 = 333276), so seller ORDER_CANCEL is valid
    pendingBySlot.clear();
    ui.invalidateProjection();
    // Gossip a nonce-gapped ORDER_SPV_CLAIM (nonce=3 while buyer curNonce=1) + valid seller ORDER_CANCEL (nonce=2)
    const gappedClaim = E.signTx(confState.chainId, {
      type: 'ORDER_SPV_CLAIM',
      from: sameBlkBuyer.pk,
      orderId: confOrderId,
      btcBlockHeight: 333255,
      rawHeaderHex: '00'.repeat(80),
      rawTxHex: '01000000000000000000',
      txIndex: 1,
      siblings: ['11'.repeat(32)],
      coinbaseRawTxHex: '01000000000000000000',
      coinbaseSiblings: ['22'.repeat(32)],
      payVout: 0,
      nonce: 3,
      fee: '0',
    }, sameBlkBuyer.sk);
    const gappedClaimAdm = ui.validatePendingTxAdmission(gappedClaim);
    assert.equal(gappedClaimAdm.ok, true);
    ui.commitPendingTx(gappedClaimAdm);
    const sellerCancelConf = E.signTx(confState.chainId, {
      type: 'ORDER_CANCEL', from: sameBlkSeller.pk, orderId: confOrderId, nonce: 2, fee: '0',
    }, sameBlkSeller.sk);
    const sellerCancelAdm = ui.validatePendingTxAdmission(sellerCancelConf);
    assert.equal(sellerCancelAdm.ok, true);
    ui.commitPendingTx(sellerCancelAdm);
    ctx.renderAll();
    assert.equal(ui.hasAcceptedPendingSpvClaim(confOrderId), false, 'Dropped claim + accepted cancel must NOT report accepted pending claim');
    const confCard = findNodes(getDom('swap-spv-orders-list'), (n) => n.attrs?.['data-spv-order-id'] === confOrderId);
    assert.equal(confCard.length, 1);
    assert.equal(collectText(confCard[0]).includes('SPV CLAIM QUEUED'), false, 'Projected cancel must NEVER render SPV CLAIM QUEUED');

    // 9. Post-bond-activation DOM flow:
    //    - Funded buyer sees "0.10 I0 DEPOSIT" and reserves 2 orders concurrently in the same block via production broadcastTx
    //    - 0-I0 newcomer holding 1 active reservation sees "Max 1 free reservation active" on a 2nd open order
    //    - Confirmed bonded reservation shows CANCEL RESERVATION (50% DEPOSIT BACK) when unpaid -> click queues ORDER_UNRESERVE & renders UNRESERVE QUEUED
    //    - Paid reservation hides CANCEL RESERVATION and unreserveSpvSellOrder refuses fail-closed!
    const bondState = E.cloneState(fundedState);
    const fundedBuySk = '44'.repeat(32);
    const fundedBuyPk = E.getPublicKeyHex(fundedBuySk);
    bondState.accounts.set(fundedBuyPk, { nonce: 0, balances: new Map([[0, 20n * E.UNIT]]) });
    bondState.totalI0Minted += 20n * E.UNIT;
    curState = bondState;
    curBtcHeightVal = E.V1_SIGNET_PARAMS.spvReserveBondActivationBtcHeight;
    activePersonaObj.pk = fundedBuyPk;
    activePersonaObj.sk = fundedBuySk;
    pendingBySlot.clear();
    ui.invalidateProjection();

    const pOrderAId = E.computeSellOrderId(bondState.chainId, sameBlkSeller.pk, 1);
    const pOrderBId = E.computeSellOrderId(bondState.chainId, sameBlkSeller.pk, 2);
    for (const [n, sats] of [[1, '1000'], [2, '2000']]) {
      const tx = E.signTx(bondState.chainId, {
        type: 'ORDER_SELL_I0', from: sameBlkSeller.pk, amountI0: (10n * E.UNIT).toString(), btcSats: sats, btcAddress: fuelAddr, nonce: n, fee: '0',
      }, sameBlkSeller.sk);
      const a = ui.validatePendingTxAdmission(tx);
      assert.equal(a.ok, true);
      ui.commitPendingTx(a);
    }
    ctx.renderAll();
    const cardA = findNodes(getDom('swap-spv-orders-list'), (n) => n.attrs?.['data-spv-pending-order-id'] === pOrderAId)[0];
    const cardB = findNodes(getDom('swap-spv-orders-list'), (n) => n.attrs?.['data-spv-pending-order-id'] === pOrderBId)[0];
    const btnA = findNodes(cardA, (n) => n.tag === 'button' && collectText(n).includes('0.10 I0 DEPOSIT'));
    const btnB = findNodes(cardB, (n) => n.tag === 'button' && collectText(n).includes('0.10 I0 DEPOSIT'));
    assert.equal(btnA.length, 1, 'Funded buyer must see 0.10 I0 DEPOSIT label on order A');
    assert.equal(btnB.length, 1, 'Funded buyer must see 0.10 I0 DEPOSIT label on order B');

    // Reserve BOTH orders concurrently via production broadcastTx!
    lastActionMsg = null;
    await btnA[0].onclick();
    assert.equal(lastActionMsg?.cls, 'ok-b', `1st funded reserve failed: ${JSON.stringify(lastActionMsg)}`);
    const cardB2 = findNodes(getDom('swap-spv-orders-list'), (n) => n.attrs?.['data-spv-pending-order-id'] === pOrderBId)[0];
    const btnB2 = findNodes(cardB2, (n) => n.tag === 'button' && collectText(n).includes('0.10 I0 DEPOSIT'));
    assert.equal(btnB2.length, 1, 'Funded buyer holding 1 reservation must STILL be able to reserve a 2nd order');
    lastActionMsg = null;
    await btnB2[0].onclick();
    assert.equal(lastActionMsg?.cls, 'ok-b', `2nd funded reserve failed: ${JSON.stringify(lastActionMsg)}`);
    const afterTwo = ui.getProjected();
    assert.equal(afterTwo.projectedState.sellOrders.get(pOrderAId)?.reservedBy, fundedBuyPk);
    assert.equal(afterTwo.projectedState.sellOrders.get(pOrderBId)?.reservedBy, fundedBuyPk);
    assert.equal(afterTwo.projectedState.sellOrders.get(pOrderAId)?.reserveBondI0, 10_000_000n);
    assert.equal(afterTwo.projectedState.sellOrders.get(pOrderBId)?.reserveBondI0, 10_000_000n);
    assert.equal(E.getBalance(afterTwo.projectedState, fundedBuyPk, 0), 20n * E.UNIT - 20_000_000n);

    // 0-I0 newcomer already holding 1 confirmed reservation sees "Max 1 free reservation active" on a 2nd open order
    const unresState = E.cloneState(bondState);
    const heldOrderId = E.computeSellOrderId(unresState.chainId, sameBlkSeller.pk, 10);
    const openOrderId = E.computeSellOrderId(unresState.chainId, sameBlkSeller.pk, 11);
    const resHeld = {
      id: heldOrderId,
      seller: sameBlkSeller.pk,
      amountI0: 10n * E.UNIT,
      btcSats: 1000n,
      btcAddress: fuelAddr,
      createdBtcHeight: curBtcHeightVal - 2,
      reservedBy: sameBlkBuyer.pk,
      reservationId: 'cd'.repeat(16),
      reservedBtcHeight: curBtcHeightVal - 1,
      reserveExpiryBtcHeight: curBtcHeightVal + 11,
      reserveBondI0: 0n,
    };
    const openOrd = {
      id: openOrderId,
      seller: sameBlkSeller.pk,
      amountI0: 10n * E.UNIT,
      btcSats: 1500n,
      btcAddress: fuelAddr,
      createdBtcHeight: curBtcHeightVal - 2,
      reservedBy: null,
      reservationId: null,
      reservedBtcHeight: 0,
      reserveExpiryBtcHeight: 0,
      reserveBondI0: 0n,
    };
    unresState.accounts.set(sameBlkBuyer.pk, { nonce: 1, balances: new Map([[0, 0n]]) });
    unresState.sellOrders.set(heldOrderId, resHeld);
    unresState.sellOrders.set(openOrderId, openOrd);
    curState = unresState;
    activePersonaObj.pk = sameBlkBuyer.pk;
    activePersonaObj.sk = sameBlkBuyer.sk;
    pendingBySlot.clear();
    ui.invalidateProjection();
    ctx.renderAll();
    const openCardForNewcomer = findNodes(getDom('swap-spv-orders-list'), (n) => n.attrs?.['data-spv-order-id'] === openOrderId)[0];
    assert.equal(findNodes(openCardForNewcomer, (n) => n.tag === 'button').length, 0, '0-I0 newcomer holding 1 reservation must NOT see a 2nd Reserve button');
    assert.match(collectText(openCardForNewcomer), /Max 1 free reservation active/);

    // Confirmed bonded reservation: unpaid shows CANCEL RESERVATION (50% DEPOSIT BACK), paid hides it & handler refuses!
    const bondedHeld = {
      ...resHeld,
      reservedBy: fundedBuyPk,
      reservationId: 'ef'.repeat(16),
      reserveBondI0: 10_000_000n,
    };
    unresState.accounts.set(fundedBuyPk, { nonce: 1, balances: new Map([[0, 19n * E.UNIT]]) });
    unresState.sellOrders.set(heldOrderId, bondedHeld);
    activePersonaObj.pk = fundedBuyPk;
    activePersonaObj.sk = fundedBuySk;
    pendingBySlot.clear();
    ui.invalidateProjection();

    // When a BTC payment attempt is recorded in watch state — EVEN WITHOUT a txid (Xverse mempool path!) —
    // Cancel button MUST be hidden AND unreserveSpvSellOrder MUST refuse fail-closed!
    for (const watchSample of [
      { status: 'mempool', txid: null, msg: 'Xverse payment broadcast (txid pending)' },
      { status: 'mempool', txid: '99'.repeat(32), msg: 'paid' },
    ]) {
      ui.setSpvWatchState(bondedHeld, watchSample);
      ctx.renderAll();
      const paidCard = findNodes(getDom('swap-spv-orders-list'), (n) => n.attrs?.['data-spv-order-id'] === heldOrderId)[0];
      assert.equal(findNodes(paidCard, (n) => n.tag === 'button' && collectText(n).includes('CANCEL RESERVATION')).length, 0, 'Paid reservation (even without txid) must NEVER render CANCEL RESERVATION');
      lastActionMsg = null;
      await ui.unreserveSpvSellOrder(bondedHeld);
      assert.equal(lastActionMsg?.cls, 'err-b');
      assert.match(lastActionMsg?.text || '', /Refusing to cancel reservation/i);
    }

    // Unknown account (not on-chain) must NOT be admitted for ORDER_UNRESERVE
    const unknownSk = '55'.repeat(32);
    const unknownPk = E.getPublicKeyHex(unknownSk);
    const rogueUnres = E.signTx(unresState.chainId, {
      type: 'ORDER_UNRESERVE', from: unknownPk, orderId: heldOrderId, reservationId: bondedHeld.reservationId, nonce: 1, fee: '0',
    }, unknownSk);
    assert.equal(ui.validatePendingTxAdmission(rogueUnres).ok, false, 'Unknown account ORDER_UNRESERVE must be rejected at mempool admission');

    // Clear watch state (unpaid): Cancel button appears, click queues ORDER_UNRESERVE via production broadcastTx & renders UNRESERVE QUEUED
    ui.setSpvWatchState(bondedHeld, null);
    ctx.renderAll();
    const unpaidCard = findNodes(getDom('swap-spv-orders-list'), (n) => n.attrs?.['data-spv-order-id'] === heldOrderId)[0];
    const cancelResBtns = findNodes(unpaidCard, (n) => n.tag === 'button' && collectText(n).includes('CANCEL RESERVATION (50% DEPOSIT BACK)'));
    assert.equal(cancelResBtns.length, 1, 'Unpaid bonded reservation must render CANCEL RESERVATION (50% DEPOSIT BACK)');
    lastActionMsg = null;
    await cancelResBtns[0].onclick();
    assert.equal(lastActionMsg?.cls, 'ok-b', `Unreserve failed: ${JSON.stringify(lastActionMsg)}`);
    assert.equal(ui.hasAcceptedPendingSpvUnreserve(heldOrderId), true);
    const afterUnresCard = findNodes(getDom('swap-spv-orders-list'), (n) => n.attrs?.['data-spv-order-id'] === heldOrderId)[0];
    assert.match(collectText(afterUnresCard), /UNRESERVE QUEUED/);
    assert.equal(findNodes(afterUnresCard, (n) => n.tag === 'button').length, 0);
  });

  it('stops ancestry traversal on tip verification failure (#15) and consumes Entmoot history channels independently (#16)', async () => {
    const uiHtml = readFileSync(new URL('../ui/index.html', import.meta.url), 'utf8');
    const extractFn = (name) => {
      const asyncIdx = uiHtml.indexOf(`async function ${name}(`);
      const start = asyncIdx >= 0 ? asyncIdx : uiHtml.indexOf(`function ${name}(`);
      assert.ok(start >= 0, `Missing function ${name} in ui/index.html`);
      let parenDepth = 0;
      let bodyStart = -1;
      for (let i = uiHtml.indexOf('(', start); i < uiHtml.length; i++) {
        if (uiHtml[i] === '(') parenDepth++;
        else if (uiHtml[i] === ')') {
          parenDepth--;
          if (parenDepth === 0) { bodyStart = uiHtml.indexOf('{', i); break; }
        }
      }
      assert.ok(bodyStart > start, `Missing body for ${name}`);
      let depth = 0;
      for (let i = bodyStart; i < uiHtml.length; i++) {
        if (uiHtml[i] === '{') depth++;
        else if (uiHtml[i] === '}') {
          depth--;
          if (depth === 0) return uiHtml.slice(start, i + 1);
        }
      }
      throw new Error(`Unterminated function ${name}`);
    };

    // --- #15: replayVerifiedChainFromOrd stops immediately on tip 503 or tip blockhash mismatch without fetching parents ---
    const genesisId = `${'10'.repeat(32)}i0`;
    const parentId = `${'20'.repeat(32)}i0`;
    const tipId = `${'30'.repeat(32)}i0`;
    const genesisHash = 'aa'.repeat(32);
    const tipActiveHash = 'bb'.repeat(32);
    const tipWrongHash = 'cc'.repeat(32);
    const rawGenesis = { v: 1, protocol: 'eyezero', network: 'signet', name: 'EyeZero', params: {} };

    function bootReplayVm({ fetchJson }) {
      const ctx = {
        E: {
          ...E,
          parseGenesisDoc: (doc) => ({ doc, params: E.V1_SIGNET_PARAMS }),
          extractBitcoinBlockTxids: (_hex, hash) => {
            if (hash === genesisHash) return { txids: new Set(['10'.repeat(32)]) };
            if (hash === tipActiveHash) return { txids: new Set(['30'.repeat(32)]) };
            return { txids: new Set() };
          },
        },
        BigInt, Number, String, Boolean, JSON, Map, Set, Array, Date, Promise, Error, Math, RegExp, console,
        HEX64_RE: /^[0-9a-f]{64}$/,
        BOOT: { network: 'signet' },
        DEMO_MODE: false,
        BASE_PARAMS: E.V1_SIGNET_PARAMS,
        MAX_SYNC_DEPTH: 100,
        MAX_RAW_BLOCK_BYTES: 9 * 1024 * 1024,
        MAX_VERIFIED_BLOCKS_CACHE: 32,
        pinnedTrustedCheckpoint: null,
        contentBodyCache: new Map(),
        verifiedBlockTxidsCache: new Map(),
        rememberBtcHash: () => {},
        recordBlockOhlc: () => {},
        fetchJson,
      };
      runInNewContext(`${extractFn('replayVerifiedChainFromOrd')}\n;this.__replay = replayVerifiedChainFromOrd;`, ctx);
      return ctx.__replay;
    }

    // 15a: tip raw-block returns HTTP 503 -> must fail immediately without fetching parentId
    const fetched503 = [];
    const replay503 = bootReplayVm({
      fetchJson: async (url) => {
        fetched503.push(url);
        if (url === `/r/inscription/${genesisId}`) return { height: 100, number: 1, blockhash: genesisHash };
        if (url === `/content/${genesisId}`) return rawGenesis;
        if (url === '/r/blockhash/100') return genesisHash;
        if (url === `/r/block/${genesisHash}`) return '00';
        if (url === `/r/inscription/${tipId}`) return { height: 102, number: 3, blockhash: tipActiveHash };
        if (url === `/content/${tipId}`) return { h: 2, prev: parentId, btcRef: { h: 101, hash: genesisHash }, txs: [] };
        if (url === '/r/blockhash/101') return genesisHash;
        if (url === '/r/blockhash/102') return tipActiveHash;
        if (url === `/r/block/${tipActiveHash}`) {
          const e = new Error('HTTP 503');
          e.status = 503;
          throw e;
        }
        throw new Error(`Unexpected fetch after tip 503: ${url}`);
      },
    });
    await assert.rejects(() => replay503(genesisId, tipId), /503/);
    assert.equal(fetched503.some((u) => u.includes(parentId)), false, 'Tip raw-block 503 must stop traversal before fetching parent');

    // 15b: tip meta.blockhash mismatch + parent returns HTTP 404 -> must report mismatch, NOT parent 404, and never fetch parent
    const fetchedMismatch = [];
    const replayMismatch = bootReplayVm({
      fetchJson: async (url) => {
        fetchedMismatch.push(url);
        if (url === `/r/inscription/${genesisId}`) return { height: 100, number: 1, blockhash: genesisHash };
        if (url === `/content/${genesisId}`) return rawGenesis;
        if (url === '/r/blockhash/100') return genesisHash;
        if (url === `/r/block/${genesisHash}`) return '00';
        if (url === `/r/inscription/${tipId}`) return { height: 102, number: 3, blockhash: tipWrongHash };
        if (url === `/content/${tipId}`) return { h: 2, prev: parentId, btcRef: { h: 101, hash: genesisHash }, txs: [] };
        if (url === '/r/blockhash/101') return genesisHash;
        if (url === '/r/blockhash/102') return tipActiveHash;
        if (url.includes(parentId)) {
          const e = new Error('HTTP 404');
          e.status = 404;
          throw e;
        }
        throw new Error(`Unexpected fetch: ${url}`);
      },
    });
    await assert.rejects(() => replayMismatch(genesisId, tipId), /Inconsistent host view: meta\.blockhash disagrees/);
    assert.equal(fetchedMismatch.some((u) => u.includes(parentId)), false, 'Tip blockhash mismatch must stop before fetching parent');

    // 15c (#46): tip passes reveal membership, but tip btcRef.hash disagrees with fetched active hash while parent returns 404
    const fetchedAnchorMismatch = [];
    const replayAnchorMismatch = bootReplayVm({
      fetchJson: async (url) => {
        fetchedAnchorMismatch.push(url);
        if (url === `/r/inscription/${genesisId}`) return { height: 100, number: 1, blockhash: genesisHash };
        if (url === `/content/${genesisId}`) return rawGenesis;
        if (url === '/r/blockhash/100') return genesisHash;
        if (url === `/r/block/${genesisHash}`) return '00';
        if (url === `/r/inscription/${tipId}`) return { height: 102, number: 3, blockhash: tipActiveHash };
        if (url === `/content/${tipId}`) return { h: 2, prev: parentId, btcRef: { h: 101, hash: tipWrongHash }, txs: [] };
        if (url === '/r/blockhash/101') return genesisHash;
        if (url === '/r/blockhash/102') return tipActiveHash;
        if (url === `/r/block/${tipActiveHash}`) return '00';
        if (url.includes(parentId)) {
          const e = new Error('HTTP 404');
          e.status = 404;
          throw e;
        }
        throw new Error(`Unexpected fetch: ${url}`);
      },
    });
    await assert.rejects(() => replayAnchorMismatch(genesisId, tipId), /btcRef hash mismatch at Bitcoin height 101/);
    assert.equal(fetchedAnchorMismatch.some((u) => u.includes(parentId)), false, 'Tip btcRef.hash mismatch must stop before fetching parent');

    // 15d (#48): fast btcRef.hash mismatch must NOT mask a slower retryable HTTP 503 on tip raw-block lookup!
    const fetchedSlow503 = [];
    let releaseRawBlock503 = null;
    const rawBlock503Gate = new Promise((r) => { releaseRawBlock503 = r; });
    const replaySlow503 = bootReplayVm({
      fetchJson: async (url) => {
        fetchedSlow503.push(url);
        if (url === `/r/inscription/${genesisId}`) return { height: 100, number: 1, blockhash: genesisHash };
        if (url === `/content/${genesisId}`) return rawGenesis;
        if (url === '/r/blockhash/100') return genesisHash;
        if (url === `/r/block/${genesisHash}`) return '00';
        if (url === `/r/inscription/${tipId}`) return { height: 102, number: 3, blockhash: tipActiveHash };
        if (url === `/content/${tipId}`) return { h: 2, prev: parentId, btcRef: { h: 101, hash: tipWrongHash }, txs: [] };
        if (url === '/r/blockhash/101') {
          queueMicrotask(() => releaseRawBlock503());
          return genesisHash;
        }
        if (url === '/r/blockhash/102') return tipActiveHash;
        if (url === `/r/block/${tipActiveHash}`) {
          await rawBlock503Gate;
          const e = new Error('HTTP 503');
          e.status = 503;
          throw e;
        }
        throw new Error(`Unexpected fetch: ${url}`);
      },
    });
    await assert.rejects(
      () => replaySlow503(genesisId, tipId),
      (err) => /503/.test(err?.message || '') && err?.isTransient === true,
      'Slower transient tip raw-block 503 must take precedence over fast btcRef.hash mismatch',
    );
    assert.equal(fetchedSlow503.some((u) => u.includes(parentId)), false, 'Transient 503 must stop before fetching parent');

    // --- #16: stalled i0-swap history must NOT block i0-blk hints or i0-tx pending transactions ---
    const hintStart = uiHtml.indexOf('    const MAX_PENDING_HINTS =');
    const hintLineEnd = uiHtml.indexOf('\n', hintStart);
    const preClearStart = uiHtml.indexOf('    function computePreClearState(');
    const preClearEnd = uiHtml.indexOf('    function getProjected(', preClearStart);
    const admStart = uiHtml.indexOf('    function validatePendingTxAdmission(');
    const admEnd = uiHtml.indexOf('    async function broadcastTx(', admStart);
    const swapStart = uiHtml.indexOf('    function isSwapFillMessage(');
    const swapEnd = uiHtml.indexOf('    function seedDemoSwapQuotes(', swapStart);
    const entStart = uiHtml.indexOf('    function enqueueTipHint(');
    const entEnd = uiHtml.indexOf('    async function syncFromOrd()', entStart);
    const spvCacheStart = uiHtml.indexOf('    // SPV BTC Block Hash Cache');
    const spvCacheEnd = uiHtml.indexOf('    // End SPV BTC Block Hash Cache');
    const entSnippet = [
      'const HEX64_RE = /^[0-9a-f]{64}$/;',
      'const FETCH_TIMEOUT_MS = 5000;',
      uiHtml.slice(hintStart, hintLineEnd),
      uiHtml.slice(spvCacheStart, spvCacheEnd),
      uiHtml.slice(preClearStart, preClearEnd),
      uiHtml.slice(admStart, admEnd),
      uiHtml.slice(swapStart, swapEnd),
      uiHtml.slice(entStart, entEnd),
      'this.__ent = { connectEntmoot, pendingBySlot };',
    ].join('\n');

    const baseSt = E.createGenesisState(genesisId, E.V1_SIGNET_PARAMS, 333100);
    const traderSk = '23'.repeat(32);
    const traderPk = E.getPublicKeyHex(traderSk);
    baseSt.accounts.set(traderPk, { nonce: 0, balances: new Map([[0, 50n * E.UNIT]]) });
    baseSt.totalI0Minted += 50n * E.UNIT;
    const tokId = [...baseSt.tokens.keys()][0];
    const histTx = E.signTx(baseSt.chainId, {
      type: 'BUY', from: traderPk, tokenId: tokId, i0In: (10n * E.UNIT).toString(), minTokOut: '1', nonce: 1, fee: '0',
    }, traderSk);
    const histHintId = `${'61'.repeat(32)}i0`;

    let releaseStalledSwap;
    const stalledSwapPromise = new Promise((res) => { releaseStalledSwap = res; });
    const appliedHints = [];
    let renderAllCalls = 0;
    const memMap = new Map();
    const store = {
      getItem: (k) => (memMap.has(k) ? memMap.get(k) : null),
      setItem: (k, v) => { memMap.set(k, String(v)); },
      removeItem: (k) => { memMap.delete(k); },
    };
    const entCtx = {
      E, BigInt, Number, String, Boolean, JSON, Map, Set, Array, Date, Promise, Error, Math,
      Uint8Array, RegExp, crypto: globalThis.crypto, console, setInterval: () => 0, setTimeout, clearTimeout,
      BOOT: { network: 'signet', genesisId, entmootConfigPath: '/cfg.json' },
      DEMO_MODE: false,
      PARAMS: E.V1_SIGNET_PARAMS,
      userSettings: { customEntmootAddr: '' },
      MAX_MEMPOOL_SLOTS: 64,
      MAX_VERIFIED_SIGS: 256,
      genesisIdPinned: genesisId,
      ordState: baseSt,
      ordBootState: baseSt,
      ordVerifiedBlocks: [],
      ordOhlcByToken: new Map(),
      ordLaunchHeightByToken: new Map(),
      ordGenesisBtcHeight: 333100,
      ordConfirmationVerified: true,
      ordGenesisConfirmationVerified: true,
      verifiedGenesisDoc: null,
      ordTipId: genesisId,
      ordBtcHeight: 333100,
      simActive: false,
      entmootNet: null,
      queuedLiveHintIds: new Set(),
      queuedHistoryHintIds: new Set(),
      retryHints: new Map(),
      hintDrainPromise: null,
      tipHintDecisions: new Map(),
      pendingBySlot: new Map(),
      verifiedSigs: new Set(),
      $: () => ({ title: '' }),
      isInEmbeddedFrame: () => false,
      storageScopeNet: () => 'signet',
      activeBtcHeight: () => 333100,
      setTipHintDecision: (id, d) => entCtx.tipHintDecisions.set(id, d),
      activeState: () => entCtx.ordState,
      invalidateProjection: () => {},
      updateSyncPill: () => {},
      renderAll: () => { renderAllCalls++; },
      scheduleRender: () => {},
      setPill: () => {},
      showMsg: () => {},
      shortId: (s) => String(s || '').slice(0, 8),
      ingestSwapQuote: () => false,
      ingestSwapFill: () => false,
      fetchJson: async () => ({
        addr: '/ip4/127.0.0.1/udp/47004/webrtc-direct/certhash/uX/p2p/12D3KooW',
        groupId: 'Qo1HhZj/y951D3YkYY+Dc9CMtWc+2ohxkHXHMCe01ac=',
        invite: { max_uses: 64 },
      }),
      entmootJoin: async () => ({
        connected: true,
        on: () => {},
        close: () => {},
        history: (topic) => {
          if (topic === 'i0-blk') return Promise.resolve([{ text: JSON.stringify({ id: histHintId, g: genesisId }) }]);
          if (topic === 'i0-tx') return Promise.resolve([{ text: JSON.stringify(histTx) }]);
          if (topic === 'i0-swap') return stalledSwapPromise;
          return Promise.resolve([]);
        },
      }),
      replayVerifiedChainFromOrd: async (_g, id) => {
        appliedHints.push(id);
        return { confirmationVerified: false, state: baseSt };
      },
    };
    entCtx.globalThis = { localStorage: store, sessionStorage: store, navigator: {} };
    runInNewContext(entSnippet, entCtx);

    const connP = entCtx.__ent.connectEntmoot();
    for (let i = 0; i < 6; i++) await new Promise((r) => setImmediate(r));
    // While i0-swap is STILL pending, both i0-blk and i0-tx MUST already be applied!
    assert.equal(entCtx.__ent.pendingBySlot.size, 1, 'Successful i0-tx history must apply immediately even while i0-swap is stalled');
    assert.ok(renderAllCalls >= 1, 'Successful i0-tx history must trigger renderAll immediately while i0-swap is stalled');
    assert.ok(appliedHints.includes(histHintId), 'Successful i0-blk history must trigger tip replay immediately while i0-swap is stalled');
    releaseStalledSwap([]);
    const connRes = await connP;
    assert.equal(connRes.ok, true);
  });

  it('fixes mining fee draft/blur/storage sync (#30/#31/#32), Fuel withdraw isolation (#23), Quick-Buy lock (#24), pipeline adoption reward (#25), and token header band (#26)', async () => {
    const uiHtml = readFileSync(new URL('../ui/index.html', import.meta.url), 'utf8');
    const findNodes = (node, pred, out = []) => {
      if (!node || typeof node !== 'object') return out;
      if (pred(node)) out.push(node);
      for (const k of node.kids || node.children || []) findNodes(k, pred, out);
      return out;
    };
    const collectText = (node) => {
      if (typeof node === 'string') return node;
      if (!node || typeof node !== 'object') return '';
      return (node.kids || node.children || []).map(collectText).join('');
    };

    // --- #30, #31, #32: Mining fee draft preservation, in-place blur preserving preset click, cross-tab storage sync ---
    const storeMap = new Map();
    const fakeStorage = {
      getItem: (k) => (storeMap.has(k) ? storeMap.get(k) : null),
      setItem: (k, v) => { storeMap.set(k, String(v)); },
      removeItem: (k) => { storeMap.delete(k); },
    };
    let ctrlCardReplaces = 0;
    const setFeeInput = { value: '2' };
    const cliCmdEl = { textContent: '' };
    const storageListeners = [];
    const customDom = {
      'signet-mine-btn': { hidden: false, disabled: false, title: '', textContent: '' },
      'signet-miner-card': { hidden: false, children: [], replaceChildren(...kids) { this.children = kids; } },
      'mine-nav-dot': { hidden: true },
      'mine-kpis': { children: [], replaceChildren(...kids) { this.children = kids; } },
      'mine-control-card': { children: [], replaceChildren(...kids) { ctrlCardReplaces++; this.children = kids; } },
      'mine-fuel-card': { children: [], replaceChildren(...kids) { this.children = kids; } },
      'mine-log-card': { children: [], replaceChildren(...kids) { this.children = kids; } },
      'set-fee-rate': setFeeInput,
      'cli-miner-cmd': cliCmdEl,
      'action-msg': { hidden: true, textContent: '' },
    };
    const makeClassList = (initial = '') => {
      const set = new Set(String(initial).split(/\s+/).filter(Boolean));
      return {
        toggle(cls, force) {
          if (force === undefined) { if (set.has(cls)) set.delete(cls); else set.add(cls); }
          else if (force) set.add(cls);
          else set.delete(cls);
        },
        add(cls) { set.add(cls); },
        remove(cls) { set.delete(cls); },
        contains(cls) { return set.has(cls); },
      };
    };
    const genesisId = `${'77'.repeat(32)}i0`;
    const halvingParams = { ...E.V1_SIGNET_PARAMS, halvingInterval: 2 };
    const stH1 = { ...E.createGenesisState(genesisId, halvingParams, 333100), height: 1, tipId: `${'78'.repeat(32)}i0` };
    const hFee = loadUiMinerHarness({
      BOOT: { network: 'signet', genesisId },
      PARAMS: halvingParams,
      ordState: stH1,
      ordConfirmationVerified: true,
      fmtI0: (v) => `${(Number(v) / Number(E.UNIT)).toFixed(2)}`,
      $: (id) => customDom[id] ?? null,
      el: (tag, attrs, ...kids) => ({
        tag,
        attrs: attrs || {},
        kids,
        replaceChildren(...next) { this.kids = next; },
        value: attrs?.value ?? '',
        disabled: Boolean(attrs?.disabled),
        classList: makeClassList(attrs?.class || ''),
        onclick: attrs?.onclick,
        oninput: attrs?.oninput,
        onchange: attrs?.onchange,
        onfocus: attrs?.onfocus,
        onblur: attrs?.onblur,
        onkeydown: attrs?.onkeydown,
      }),
      localStorage: fakeStorage,
      window: {
        self: null,
        top: null,
        localStorage: fakeStorage,
        location: { hostname: 'eyezero-signet.themartian.app', protocol: 'https:' },
        addEventListener: (ev, fn) => { if (ev === 'storage') storageListeners.push(fn); },
      },
      syncSettingsInputsFromState: () => { setFeeInput.value = String(hFee.userSettings.minerFeeRate); },
    });
    // Wire exact storage listener from ui/index.html into the harness context
    const storageStart = uiHtml.indexOf("    window.addEventListener('storage',");
    const storageEnd = uiHtml.indexOf("    if (BOOT.network === 'signet'", storageStart);
    assert.ok(storageStart > 0 && storageEnd > storageStart);
    hFee.ctx.renderSettingsPage = () => {};
    runInNewContext(uiHtml.slice(storageStart, storageEnd), hFee.ctx);

    // #30: Starting at 12 sat/vB, typing "9" then "99" + Enter must NOT save 9 and must preserve 12
    hFee.saveUserSettings({ minerFeeRate: 12 });
    hFee.ctx.syncSettingsInputsFromState();
    hFee.renderSignetMinerUi();
    const feeKey = hFee.storageKey('minerFeeRate');
    assert.equal(fakeStorage.getItem(feeKey), '12');
    const feeInput1 = findNodes(customDom['mine-control-card'], (n) => n.attrs?.id === 'mine-fee-custom')[0];
    assert.ok(feeInput1);
    hFee.ctx.document = { activeElement: { id: 'mine-fee-custom' } };
    feeInput1.oninput({ target: { value: '9' } });
    assert.equal(hFee.signetMinerState.feeRate, 12, 'Typing first digit "9" must NOT commit partial rate');
    assert.equal(hFee.userSettings.minerFeeRate, 12);
    assert.equal(fakeStorage.getItem(feeKey), '12');
    feeInput1.oninput({ target: { value: '99' } });
    feeInput1.onkeydown({ key: 'Enter', target: { value: '99' }, preventDefault() {} });
    assert.equal(hFee.signetMinerState.feeRate, 12, 'Rejected "99" on Enter must preserve previous rate 12');
    assert.equal(hFee.userSettings.minerFeeRate, 12);
    assert.equal(fakeStorage.getItem(feeKey), '12');
    assert.equal(setFeeInput.value, '12');
    // #51: Invalid fee sets fee-owned action-msg banner AND correcting 99 -> 12 on Enter clears BOTH banner and inline note!
    const feeNoteInvalid = findNodes(customDom['mine-control-card'], (n) => n.attrs?.id === 'mine-fee-effective-note')[0];
    assert.equal(feeNoteInvalid.hidden, false, 'Invalid 99 must show inline fee validation note');
    assert.match(feeNoteInvalid.textContent || '', /Invalid fee.*99/);
    assert.equal(customDom['action-msg']._feeBannerOwned, true, 'Invalid fee must tag action-msg banner as fee-owned');
    customDom['action-msg'].hidden = false;
    feeInput1.oninput({ target: { value: '12' } });
    feeInput1.onkeydown({ key: 'Enter', target: { value: '12' }, preventDefault() {} });
    assert.equal(feeNoteInvalid.hidden, true, 'Correcting 99 -> 12 on Enter must clear inline fee note');
    assert.equal(customDom['action-msg'].hidden, true, 'Correcting 99 -> 12 on Enter must clear the fee-owned error banner');
    hFee.ctx.document = { activeElement: null };

    // PR #49 P1: Untouched focused fee field (no draft) MUST sync to a newer saved rate from another tab so Enter never overwrites it!
    hFee.saveUserSettings({ minerFeeRate: 12 });
    hFee.renderSignetMinerUi();
    hFee.ctx.document = { activeElement: { id: 'mine-fee-custom' } };
    assert.equal(hFee.signetMinerState.customFeeDraft, null);
    fakeStorage.setItem(feeKey, '5');
    storageListeners[0]({ key: feeKey });
    assert.equal(feeInput1.value, '5', 'Untouched focused fee input (no draft) must update to newer saved rate 5');
    feeInput1.onkeydown({ key: 'Enter', target: { value: feeInput1.value }, preventDefault() {} });
    assert.equal(hFee.signetMinerState.feeRate, 5, 'Pressing Enter in untouched focused fee input must keep 5, never overwrite with stale 12');
    assert.equal(fakeStorage.getItem(feeKey), '5');
    hFee.ctx.document = { activeElement: null };

    // #31: Typing "34" then blurring via preset click must NOT replace control card before preset onclick fires
    hFee.saveUserSettings({ minerFeeRate: 12 });
    hFee.renderSignetMinerUi();
    const replacesBeforeBlur = ctrlCardReplaces;
    const feeInput2 = findNodes(customDom['mine-control-card'], (n) => n.attrs?.id === 'mine-fee-custom')[0];
    const preset1Btn = findNodes(customDom['mine-control-card'], (n) => n.attrs?.['data-mine-fee-preset'] === '1')[0];
    assert.ok(feeInput2 && preset1Btn);
    hFee.ctx.document = { activeElement: { id: 'mine-fee-custom' } };
    feeInput2.oninput({ target: { value: '34' } });
    hFee.ctx.document = { activeElement: null };
    feeInput2.onchange({ target: { value: '34' } });
    feeInput2.onblur();
    assert.equal(hFee.signetMinerState.feeRate, 34, 'Valid blur/change must commit 34');
    assert.equal(ctrlCardReplaces, replacesBeforeBlur, 'Blur/change must update fee UI in place without replacing control card');
    // Original preset button reference is still live and succeeds on first click!
    preset1Btn.onclick();
    assert.equal(hFee.signetMinerState.feeRate, 1, 'First click on 1 sat/vB preset after blur must select 1');
    assert.equal(fakeStorage.getItem(feeKey), '1');

    // #32: Another tab saving 47 to localStorage updates #mine-fee-custom via storage event when not actively editing
    assert.equal(storageListeners.length, 1);
    fakeStorage.setItem(feeKey, '47');
    storageListeners[0]({ key: feeKey });
    assert.equal(hFee.signetMinerState.feeRate, 47);
    assert.equal(hFee.signetMinerState.customFeeDraft, null);
    const feeInputAfterStorage = findNodes(customDom['mine-control-card'], (n) => n.attrs?.id === 'mine-fee-custom')[0];
    assert.equal(feeInputAfterStorage.value, '47', 'Cross-tab Settings save must update Mining fee textbox to 47');

    // PR #43 P1 & PR #47 P1: With 12 saved, typing 34 while focused + another tab saving 47 must keep input mounted,
    // display explicit effective rate note, refuse mining while draft disagrees with effective rate, AND still refresh
    // dynamic Start Mining eligibility when chain sync finishes while the fee input remains focused!
    hFee.saveUserSettings({ minerFeeRate: 12 });
    hFee.ctx.ordConfirmationVerified = false;
    hFee.renderSignetMinerUi();
    const startBtnWhileSyncing = findNodes(customDom['mine-control-card'], (n) => n.tag === 'button' && collectText(n) === 'START MINING')[0];
    assert.equal(startBtnWhileSyncing?.disabled, true, 'START MINING must be disabled while Signet chain sync is incomplete');
    const feeInputFocus = findNodes(customDom['mine-control-card'], (n) => n.attrs?.id === 'mine-fee-custom')[0];
    const feeNoteEl = findNodes(customDom['mine-control-card'], (n) => n.attrs?.id === 'mine-fee-effective-note')[0];
    assert.ok(feeInputFocus && feeNoteEl);
    hFee.ctx.document = { activeElement: { id: 'mine-fee-custom' } };
    feeInputFocus.oninput({ target: { value: '34' } });
    const replacesBeforeCrossTab = ctrlCardReplaces;
    // Chain sync finishes WHILE fee input is still focused -> START MINING must enable without unmounting fee input!
    hFee.ctx.ordConfirmationVerified = true;
    hFee.renderSignetMinerUi();
    assert.equal(ctrlCardReplaces, replacesBeforeCrossTab, 'Chain sync update while fee input is focused must keep fee scaffold mounted');
    const startBtnAfterSync = findNodes(customDom['mine-control-card'], (n) => n.tag === 'button' && collectText(n) === 'START MINING')[0];
    assert.equal(startBtnAfterSync?.disabled, false, 'Focusing #mine-fee-custom during chain sync must NOT freeze START MINING disabled');
    fakeStorage.setItem(feeKey, '47');
    storageListeners[0]({ key: feeKey });
    assert.equal(ctrlCardReplaces, replacesBeforeCrossTab, 'Cross-tab storage update while fee input is focused must NOT replace control card');
    assert.equal(hFee.signetMinerState.feeRate, 47);
    assert.equal(hFee.signetMinerState.customFeeDraft, '34');
    assert.equal(feeNoteEl.hidden, false, 'Mismatch between active fee rate and draft must show explicit effective-rate note');
    assert.match(feeNoteEl.textContent || '', /Active:\s*47 sat\/vB.*34/);
    // Starting mining (both Fuel and Xverse modes) must REFUSE while unapplied draft disagrees with active rate!
    hFee.msgs.length = 0;
    await hFee.startContinuousSignetMining();
    assert.equal(hFee.signetMinerState.loopRunning, false, 'Fuel mining must refuse to start while displayed fee draft disagrees with active rate');
    assert.match(hFee.msgs.at(-1)?.msg || '', /not applied|47 sat\/vB/i);
    hFee.msgs.length = 0;
    await hFee.mineSignetBlockWithXverse();
    assert.equal(hFee.signetMinerState.busy, false, 'Xverse mining must refuse to start while displayed fee draft disagrees with active rate');
    assert.match(hFee.msgs.at(-1)?.msg || '', /not applied|47 sat\/vB/i);
    // Blurring the STILL-MOUNTED input commits 34 and clears the mismatch note!
    hFee.ctx.document = { activeElement: null };
    feeInputFocus.onchange({ target: { value: '34' } });
    feeInputFocus.onblur();
    assert.equal(hFee.signetMinerState.feeRate, 34);
    assert.equal(hFee.signetMinerState.customFeeDraft, null);
    assert.equal(feeNoteEl.hidden, true);

    // --- #23: Withdraw Xverse ignores hidden fw.withdrawDestInput; custom withdraw lives inside Advanced beside input ---
    const fw = hFee.ensureFuelWallet();
    fw.totalSats = 15_000;
    fw.withdrawDestInput = E.deriveP2trAddress(new Uint8Array(32).fill(9), 'signet').address;
    hFee.renderSignetMinerUi();
    const xverseWithdrawBtn = findNodes(customDom['mine-fuel-card'], (n) => n.attrs?.id === 'fuel-withdraw-xverse-btn')[0];
    const detailsNode = findNodes(customDom['mine-fuel-card'], (n) => n.tag === 'details')[0];
    const customWithdrawIn = findNodes(detailsNode, (n) => n.attrs?.id === 'fuel-withdraw-custom-in')[0];
    const customWithdrawBtn = findNodes(detailsNode, (n) => n.attrs?.id === 'fuel-withdraw-custom-btn')[0];
    assert.ok(xverseWithdrawBtn && customWithdrawIn && customWithdrawBtn, 'Must render separate Xverse and Advanced custom withdraw controls');
    assert.match(collectText(xverseWithdrawBtn), /Xverse/);
    // Clicking top-level Withdraw Xverse with hidden fw.withdrawDestInput set MUST attempt Xverse (fail with Xverse msg, NOT sign to custom addr!)
    hFee.msgs.length = 0;
    await xverseWithdrawBtn.onclick();
    assert.match(hFee.msgs.at(-1)?.msg || '', /Xverse/i, 'Top-level Withdraw Xverse must ignore hidden fw.withdrawDestInput and require Xverse');

    // --- #25: Pipeline Step 4 shows awaiting adoption before adoption, and pays mined block's reward (not next halved subsidy) after adoption ---
    const rBlock2 = E.blockRewardForHeight(2, halvingParams);
    const rBlock3 = E.blockRewardForHeight(3, halvingParams);
    assert.notEqual(rBlock2, rBlock3, 'Halving boundary test requires distinct rewards for block #2 and #3');
    const minedInsId = `${'79'.repeat(32)}i0`;
    hFee.signetMinerState.inscriptionId = minedInsId;
    hFee.signetMinerState.pendingLoopReveal = {
      attemptId: 9,
      revealTxid: '79'.repeat(32),
      inscriptionId: minedInsId,
      announcement: { id: minedInsId, h: 2, prev: stH1.tipId },
      recoveryRec: { attemptId: 9, status: 'broadcasted' },
    };
    // Confirmed on Bitcoin, NOT yet adopted (ordState still at height 1)
    runInNewContext(`recordConfirmedMinedAttempt({
      attemptId: 9, blockHeight: 333200, inscriptionId: ${JSON.stringify(minedInsId)},
      announcement: { id: ${JSON.stringify(minedInsId)}, h: 2, prev: ${JSON.stringify(stH1.tipId)} },
      recoveryRec: signetMinerState.pendingLoopReveal.recoveryRec,
    });`, hFee.ctx);
    hFee.renderSignetMinerUi();
    const pipeStepsBefore = findNodes(customDom['mine-control-card'], (n) => String(n.attrs?.class || '').startsWith('mine-pipe-s'));
    assert.equal(pipeStepsBefore.length, 4);
    assert.equal(pipeStepsBefore[3].classList.contains('done'), false, 'Step 4 must NOT be done before fork-choice adoption');
    assert.equal(collectText(pipeStepsBefore[3]).includes('paid'), false, 'Step 4 must NOT claim reward paid before adoption');
    assert.match(collectText(pipeStepsBefore[3]), /awaiting adoption/i);

    // Adopt block #2 onto canonical tip -> ordState.height is now 2, so next-block curReward is halved rBlock3!
    hFee.ctx.ordState = { ...stH1, height: 2, tipId: minedInsId, tipBtcHeight: 333200 };
    hFee.ctx.ordVerifiedBlocks = [{ block: { id: stH1.tipId } }, { block: { id: minedInsId } }];
    await runInNewContext(`tryResolvePendingRevealByActiveTip(signetMinerState.pendingLoopReveal);`, hFee.ctx);
    hFee.renderSignetMinerUi();
    const pipeStepsAfter = findNodes(customDom['mine-control-card'], (n) => String(n.attrs?.class || '').startsWith('mine-pipe-s'));
    assert.equal(pipeStepsAfter[3].classList.contains('done'), true, 'Step 4 must be done after adoption');
    assert.match(collectText(pipeStepsAfter[3]), new RegExp(`\\+${(Number(rBlock2) / Number(E.UNIT)).toFixed(2)} I0 paid`), 'Step 4 must display mined block #2 reward, NOT next block #3 halved subsidy');
    assert.equal(collectText(pipeStepsAfter[3]).includes(`+${(Number(rBlock3) / Number(E.UNIT)).toFixed(2)} I0 paid`), false);

    // #44 & PR #47 P1: Descendant tip keeping mined block in ordVerifiedBlocks stays paid AND resolves pending reveal as confirmed
    // using the mined block's own BTC height (never retiring it as stale_before_broadcast even with allowSiblingRetirement: true)!
    const descInsId = `${'7a'.repeat(32)}i0`;
    hFee.ctx.ordState = { ...stH1, height: 3, tipId: descInsId, tipBtcHeight: 333205 };
    hFee.ctx.ordVerifiedBlocks = [
      { block: { id: stH1.tipId, h: 1 }, meta: { height: 333199 } },
      { block: { id: minedInsId, h: 2 }, meta: { height: 333200 } },
      { block: { id: descInsId, h: 3 }, meta: { height: 333205 } },
    ];
    const descPend = {
      attemptId: 10,
      revealTxid: '79'.repeat(32),
      inscriptionId: minedInsId,
      announcement: { id: minedInsId, h: 2, prev: stH1.tipId },
      recoveryRec: { attemptId: 10, status: 'broadcasted' },
    };
    hFee.signetMinerState.pendingLoopReveal = descPend;
    hFee.signetMinerState.confirmedBtcHeight = null;
    const resolvedDesc = await runInNewContext(`tryResolvePendingRevealByActiveTip(signetMinerState.pendingLoopReveal, { allowSiblingRetirement: true });`, hFee.ctx);
    assert.equal(resolvedDesc, true, 'Verified ancestor in ordVerifiedBlocks must resolve pending reveal');
    assert.equal(descPend.recoveryRec.status, 'confirmed', 'Verified ancestor must be marked confirmed, NEVER stale_before_broadcast');
    assert.equal(hFee.signetMinerState.phase, 'confirmed');
    assert.equal(hFee.signetMinerState.confirmedBtcHeight, 333200, 'Must record matched block confirmation height (333200), NOT descendant height (333205)');
    assert.equal(hFee.signetMinerState.pendingLoopReveal, null);
    hFee.renderSignetMinerUi();
    const pipeStepsDesc = findNodes(customDom['mine-control-card'], (n) => String(n.attrs?.class || '').startsWith('mine-pipe-s'));
    assert.equal(pipeStepsDesc[3].classList.contains('done'), true, 'Descendant tip with mined block in ordVerifiedBlocks must remain paid');
    assert.match(collectText(pipeStepsDesc[3]), new RegExp(`\\+${(Number(rBlock2) / Number(E.UNIT)).toFixed(2)} I0 paid`));

    const fork2Id = `${'7b'.repeat(32)}i0`;
    const fork3Id = `${'7c'.repeat(32)}i0`;
    hFee.ctx.ordState = { ...stH1, height: 3, tipId: fork3Id, tipBtcHeight: 333201 };
    hFee.ctx.ordVerifiedBlocks = [{ block: { id: stH1.tipId } }, { block: { id: fork2Id } }, { block: { id: fork3Id } }];
    hFee.renderSignetMinerUi();
    const pipeStepsReorg = findNodes(customDom['mine-control-card'], (n) => String(n.attrs?.class || '').startsWith('mine-pipe-s'));
    assert.equal(pipeStepsReorg[3].classList.contains('done'), false, 'Block reorged out of ordVerifiedBlocks must NOT remain marked paid');
    assert.equal(collectText(pipeStepsReorg[3]).includes('paid'), false);
    assert.match(collectText(pipeStepsReorg[3]), /awaiting adoption/i);

    // --- #24: Invalid Quick-Buy amount disables Quick-Buy buttons, shows validation error, and blocks quickBuyToken ---
    const qbState = E.createGenesisState(genesisId, E.V1_SIGNET_PARAMS, 333100);
    const qbTokId = [...qbState.tokens.keys()][0];
    const qbPreset10 = { dataset: { qb: '10' }, classList: makeClassList('seg-b active'), onclick: null };
    const qbPreset25 = { dataset: { qb: '25' }, classList: makeClassList('seg-b'), onclick: null };
    const qbCustomIn = { value: '10', oninput: null };
    const qbCustomWrap = { classList: makeClassList('qb-custom-wrap') };
    const qbErrEl = { hidden: true, textContent: '' };
    const laneNew = { children: [], replaceChildren(...kids) { this.children = kids; } };
    const qbMsgs = [];
    let qbBroadcasts = 0;
    const qbDomMap = {
      'explore-qb-seg': { querySelectorAll: () => [qbPreset10, qbPreset25] },
      'explore-qb-custom': qbCustomIn,
      'explore-qb-custom-wrap': qbCustomWrap,
      'explore-qb-err': qbErrEl,
      'explore-filter': { querySelectorAll: () => [] },
      'explore-view-seg': { querySelectorAll: () => [] },
      'explore-search': { value: '' },
      'inspect-genesis-btn': {},
      'lane-new': laneNew,
      'lane-heat': { children: [], replaceChildren(...kids) { this.children = kids; } },
      'lane-top': { children: [], replaceChildren(...kids) { this.children = kids; } },
      'lane-new-cnt': { textContent: '' },
      'lane-heat-cnt': { textContent: '' },
      'lane-top-cnt': { textContent: '' },
      'explore-board': { hidden: false },
      'explore-table-wrap': { hidden: true },
      'explore-tbody': { children: [], replaceChildren(...kids) { this.children = kids; } },
      'explore-kpis': { children: [], replaceChildren(...kids) { this.children = kids; } },
      'bal-pill': { textContent: '' },
      'bal-pend-sub': { textContent: '', hidden: true },
      'mob-bal-pill': { textContent: '', title: '' },
      'nav-tok-count': { textContent: '' },
      'nav-htlc-count': { textContent: '' },
      'nav-mempool-count': { textContent: '' },
      'nav-token-label': { textContent: '' },
      'chain-mode-chip': { textContent: '', className: '' },
      'chain-mode-sub': { textContent: '' },
      'token-batch-chip': { textContent: '' },
      'token-art-box': { children: [], replaceChildren(...kids) { this.children = kids; } },
      'token-title-row': { children: [], replaceChildren(...kids) { this.children = kids; } },
      'token-desc-row': { textContent: '' },
      'token-links-row': { children: [], replaceChildren(...kids) { this.children = kids; } },
      'token-kpis': { children: [], replaceChildren(...kids) { this.children = kids; } },
      'token-curve-progress': { children: [], replaceChildren(...kids) { this.children = kids; } },
      'token-metrics': { children: [], replaceChildren(...kids) { this.children = kids; } },
      'trade-fee-lbl': { textContent: '' },
      'ohlc-page-info': { textContent: '' },
      'ohlc-page-prev': { disabled: false },
      'ohlc-page-next': { disabled: false },
      'ohlc-tbody': { children: [], replaceChildren(...kids) { this.children = kids; } },
      'token-feed': { children: [], replaceChildren(...kids) { this.children = kids; } },
      'wallet-kpis': { children: [], replaceChildren(...kids) { this.children = kids; } },
      'wallet-holdings': { children: [], replaceChildren(...kids) { this.children = kids; } },
      'wallet-history': { children: [], replaceChildren(...kids) { this.children = kids; } },
      'verify-kpis': { children: [], replaceChildren(...kids) { this.children = kids; } },
      'verify-mempool': { children: [], replaceChildren(...kids) { this.children = kids; } },
      'verify-blocks': { children: [], replaceChildren(...kids) { this.children = kids; } },
      'verify-inspector': { children: [], replaceChildren(...kids) { this.children = kids; } },
      'verify-tip-id': { textContent: '' },
      'verify-state-root': { textContent: '' },
      'verify-merkle-pill': { textContent: '', className: '' },
    };
    const parseStart = uiHtml.indexOf('    const formatBaseUnitsExact =');
    const parseEnd = uiHtml.indexOf('    const shortId =', parseStart);
    const qbFnStart = uiHtml.indexOf('    async function quickBuyToken(');
    const qbFnEnd = uiHtml.indexOf('\n    }', qbFnStart) + 6;
    const renderAllStart = uiHtml.indexOf('    function renderAll() {');
    const renderAllEnd = uiHtml.indexOf('    function refreshWalletSelects() {', renderAllStart);
    const qbBindStart = uiHtml.indexOf("    const qbCustomIn = $('explore-qb-custom');");
    const qbBindEnd = uiHtml.indexOf("    for (const btn of $('explore-view-seg')", qbBindStart);
    assert.ok(parseStart > 0 && qbFnStart > 0 && renderAllStart > 0 && renderAllEnd > renderAllStart && qbBindStart > 0 && qbBindEnd > qbBindStart);

    const qbCtx = {
      E, BigInt, Number, String, Boolean, JSON, Map, Set, Array, Date, Promise, Error, Math, RegExp, console,
      UNIT: E.UNIT,
      PARAMS: E.V1_SIGNET_PARAMS,
      activePage: 'explore',
      selectedTokenId: qbTokId,
      activeExploreFilter: 'all',
      activeExploreView: 'board',
      ohlcTablePage: 0,
      OHLC_PAGE_SIZE: 10,
      chartHoverIdx: null,
      quickBuyI0: 10n * E.UNIT,
      quickBuyValid: true,
      quickBuyError: '',
      ordConfirmationVerified: true,
      ordBlocks: [],
      activePersona: { pk: E.getPublicKeyHex('24'.repeat(32)), sk: '24'.repeat(32) },
      $: (id) => qbDomMap[id] ?? { textContent: '', hidden: false, value: '', disabled: false, className: '', children: [], replaceChildren() {}, querySelectorAll: () => [] },
      el: (tag, attrs, ...kids) => ({ tag, attrs: attrs || {}, kids, disabled: Boolean(attrs?.disabled), onclick: attrs?.onclick }),
      fmtI0: (v) => `${(Number(v) / Number(E.UNIT)).toFixed(2)}`,
      fmtTok: (v) => String(v),
      shortId: (s) => String(s || '').slice(0, 8),
      persistGet: () => null,
      persistSet: () => true,
      activeState: () => qbState,
      getProjected: () => ({ projectedState: qbState, accepted: [] }),
      isSimulatedView: () => false,
      activeBtcHeight: () => 333100,
      activeLaunchHeights: () => new Map(),
      activeOhlcMap: () => new Map(),
      spotPriceOf: () => 0.001,
      makeTokenArtNode: () => ({ tag: 'span', kids: [] }),
      makeMiniSpark: () => ({ tag: 'svg', kids: [] }),
      renderXverseUi: () => {},
      renderSettingsPage: () => {},
      renderSwapDesk: () => {},
      renderTradeForms: () => {},
      renderSignetMinerUi: () => {},
      renderInteractiveChart: () => {},
      renderQuotes: () => {},
      renderLaunchReview: () => {},
      buildMempoolNodes: () => [],
      revealSecretVisible: false,
      localWallet: { sk: '24'.repeat(32) },
      isKeyPersisted: () => true,
      simActive: false,
      activeBlocks: () => [],
      entmootNet: null,
      inspectedHeight: null,
      verifiedGenesisDoc: null,
      ordGenesisConfirmationVerified: true,
      getTokenCandles: () => [{ blk: '#1', o: 0.001, h: 0.001, l: 0.001, c: 0.001, vol: 0 }],
      feeSplitPct: () => ({ totalPct: 1, label: '1%', lpPct: 0, creatorPct: 0.5 }),
      setPage: () => {},
      showMsg: (_id, msg, cls) => qbMsgs.push({ msg, cls }),
      computeBuyQuote: () => ({ minTokOut: 1n }),
      nextNonceFor: () => 1,
      feeForNonce: () => '0',
      referrerTxFields: () => ({}),
      broadcastTx: async () => { qbBroadcasts++; return true; },
    };
    // Give persona balance so valid quickBuy wouldn't fail on balance
    qbState.accounts.set(qbCtx.activePersona.pk, { nonce: 0, balances: new Map([[0, 100n * E.UNIT]]) });
    runInNewContext([
      uiHtml.slice(parseStart, parseEnd),
      uiHtml.slice(qbFnStart, qbFnEnd),
      uiHtml.slice(renderAllStart, renderAllEnd),
      uiHtml.slice(qbBindStart, qbBindEnd),
      'this.__qb = { renderAll, quickBuyToken };',
    ].join('\n'), qbCtx);

    qbCtx.__qb.renderAll();
    const qbBtnValid = findNodes(laneNew, (n) => String(n.attrs?.class || '').includes('btn-qb'))[0];
    assert.ok(qbBtnValid && qbBtnValid.disabled === false, 'Valid Quick-Buy amount must keep BUY buttons enabled');
    assert.equal(qbErrEl.hidden, true);

    // Enter invalid Quick-Buy amount -> BUY buttons disabled, error shown, and direct call blocked
    qbCustomIn.value = '0';
    qbCustomIn.oninput();
    assert.equal(qbErrEl.hidden, false, 'Invalid Quick-Buy amount must reveal validation error');
    assert.ok(qbErrEl.textContent.length > 0);
    assert.equal(qbCustomWrap.classList.contains('invalid'), true);
    const qbBtnInvalid = findNodes(laneNew, (n) => String(n.attrs?.class || '').includes('btn-qb'))[0];
    assert.equal(qbBtnInvalid.disabled, true, 'Invalid Quick-Buy amount must disable BUY buttons');
    await qbCtx.__qb.quickBuyToken(qbTokId, qbCtx.quickBuyI0);
    assert.equal(qbBroadcasts, 0, 'Invalid Quick-Buy state must refuse signing any transaction');

    // Selecting a preset restores valid Quick-Buy state and re-enables BUY buttons
    qbPreset25.onclick();
    assert.equal(qbErrEl.hidden, true);
    const qbBtnPreset = findNodes(laneNew, (n) => String(n.attrs?.class || '').includes('btn-qb'))[0];
    assert.equal(qbBtnPreset.disabled, false);
    assert.equal(collectText(qbBtnPreset), 'BUY 25');

    // --- #26: Token detail desktop header keeps bounded band and places metadata links/badges in wrapping row below ---
    const tokenSectionStart = uiHtml.indexOf('<section id="view-token"');
    const tokenKpiIdx = uiHtml.indexOf('id="token-kpis"', tokenSectionStart);
    const tokenHeaderHtml = uiHtml.slice(tokenSectionStart, tokenKpiIdx);
    const bandCloseIdx = tokenHeaderHtml.indexOf('</div>\n          <div class="token-meta-row" id="token-links-row"></div>');
    assert.ok(bandCloseIdx > 0, 'Token metadata row (#token-links-row) must sit outside .page-band in a wrapping row below it');
    assert.equal(tokenHeaderHtml.slice(0, bandCloseIdx).includes('token-links-row'), false, '#token-links-row must not be inside .page-band');
    assert.ok(uiHtml.includes('.page-band-l { flex: 1 1 0; min-width: 0; overflow: hidden; }'));
    assert.ok(uiHtml.includes('.token-meta-row {'));

    const longTok = {
      ...qbState.tokens.get(qbTokId),
      name: 'Super Long Valid Token Name That Would Previously Collapse Header',
      ticker: 'LONGTOK',
      web: 'really-long-valid-subdomain.eyezero-project.example.org/token/details',
      x: 'eyezero_long_handle',
      desc: 'Long token description that truncates inside .page-sub',
    };
    qbState.tokens.set(qbTokId, longTok);
    qbCtx.activePage = 'token';
    qbCtx.__qb.renderAll();
    const titleSpans = qbDomMap['token-title-row'].children;
    assert.equal(titleSpans[0]?.attrs?.class, 'token-title-name', 'Token title span must use bounded .token-title-name class');
    assert.ok(uiHtml.includes('.token-title-name {') && uiHtml.includes('.token-band .page-h1 {'), 'Mobile token header wrapping must be scoped to .token-band classes');
    const linksText = collectText(qbDomMap['token-links-row']);
    assert.ok(linksText.includes(longTok.web) && linksText.includes(`@${longTok.x}`), 'Token website and X metadata must render in the wrapping row below .page-band');
  });
});
