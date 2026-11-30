import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { brotliCompressSync } from 'node:zlib';
import {
  V1_SIGNET_PARAMS,
  buildCandidateBlock,
  buildGenesisDoc,
  bytesToHex,
  computeStateRoot,
  concatBytes,
  createGenesisState,
  getPublicKeyHex,
  taggedHash,
  taprootTweakPubkey,
} from '../engine/src/index.js';
import {
  DEFAULT_SIGNET_ESPLORA_URL,
  DEFAULT_SIGNET_GENESIS_ID,
  fetchInscriptionFromEsplora,
  resolveMinerOptions,
  runMinerLoop,
  syncBestTipFromOrd,
} from '../miner/src/cli.mjs';

function encodePush(data) {
  const b = Buffer.from(data);
  if (b.length === 0) return Buffer.from([0x00]);
  if (b.length <= 75) return Buffer.concat([Buffer.from([b.length]), b]);
  if (b.length <= 0xff) return Buffer.concat([Buffer.from([0x4c, b.length]), b]);
  const hdr = Buffer.alloc(3);
  hdr[0] = 0x4d;
  hdr.writeUInt16LE(b.length, 1);
  return Buffer.concat([hdr, b]);
}

function encodeVarInt(n) {
  if (n < 0xfd) return Uint8Array.of(n);
  if (n <= 0xffff) return Uint8Array.of(0xfd, n & 0xff, (n >> 8) & 0xff);
  throw new Error('too big');
}

function makeTaprootRevealFixture({ bodyBytes, contentType = 'application/json', contentEncoding = null, internalKeyHex = getPublicKeyHex('11'.repeat(32)) }) {
  const chunks = [
    Buffer.from([0x00, 0x63]), // OP_FALSE OP_IF
    encodePush(Buffer.from('ord', 'utf8')),
    encodePush(Buffer.from([0x01])),
    encodePush(Buffer.from(contentType, 'utf8')),
  ];
  if (contentEncoding) {
    chunks.push(encodePush(Buffer.from([0x09])), encodePush(Buffer.from(contentEncoding, 'utf8')));
  }
  chunks.push(Buffer.from([0x00])); // body separator
  for (let off = 0; off < bodyBytes.length; off += 520) {
    chunks.push(encodePush(bodyBytes.subarray(off, off + 520)));
  }
  chunks.push(Buffer.from([0x68])); // OP_ENDIF
  const tapscript = Buffer.concat(chunks);

  const internalKey = Buffer.from(internalKeyHex, 'hex');
  const leafVersion = 0xc0;
  const leafHash = taggedHash('TapLeaf', new Uint8Array([leafVersion]), encodeVarInt(tapscript.length), tapscript);
  const tweaked = taprootTweakPubkey(internalKey, leafHash);
  const controlBlock = Buffer.concat([Buffer.from([leafVersion | (tweaked.parity & 1)]), internalKey]);
  const scriptpubkey = `5120${bytesToHex(tweaked.xOnly)}`;

  return {
    scriptpubkey,
    witness: ['00'.repeat(64), tapscript.toString('hex'), controlBlock.toString('hex')],
  };
}

describe('Zero-node Esplora miner and --loop mode', () => {
  it('resolveMinerOptions fills Signet Esplora and Genesis defaults without affecting regtest', () => {
    const signet = resolveMinerOptions({ network: 'signet' });
    assert.equal(signet['esplora-url'], DEFAULT_SIGNET_ESPLORA_URL);
    assert.equal(signet.genesis, DEFAULT_SIGNET_GENESIS_ID);

    const customSignet = resolveMinerOptions({ network: 'signet', 'ord-url': 'http://127.0.0.1:8080', genesis: `${'aa'.repeat(32)}i0` });
    assert.equal(customSignet['esplora-url'], undefined);
    assert.equal(customSignet.genesis, `${'aa'.repeat(32)}i0`);

    const regtest = resolveMinerOptions({ network: 'regtest' });
    assert.equal(regtest['esplora-url'], undefined);
    assert.equal(regtest.genesis, undefined);
  });

  it('fetchInscriptionFromEsplora verifies P2TR witness envelopes (raw + Brotli) and rejects spoofed/unconfirmed reveals', async () => {
    const genDoc = buildGenesisDoc('signet', V1_SIGNET_PARAMS);
    const genBytes = Buffer.from(JSON.stringify(genDoc), 'utf8');
    const brBytes = brotliCompressSync(genBytes);

    const rawFix = makeTaprootRevealFixture({ bodyBytes: genBytes });
    const brFix = makeTaprootRevealFixture({ bodyBytes: brBytes, contentEncoding: 'br' });

    const txRawId = '11'.repeat(32);
    const txBrId = '22'.repeat(32);
    const txUnconfId = '33'.repeat(32);
    const txReorgId = '44'.repeat(32);
    const txBadSpkId = '55'.repeat(32);
    const txMissingId = '66'.repeat(32);
    const activeBlockHash = 'aa'.repeat(32);

    const txs = new Map([
      [txRawId, { txid: txRawId, status: { confirmed: true, block_height: 333109, block_hash: activeBlockHash }, vin: [{ witness: rawFix.witness, prevout: { scriptpubkey: rawFix.scriptpubkey } }] }],
      [txBrId, { txid: txBrId, status: { confirmed: true, block_height: 333109, block_hash: activeBlockHash }, vin: [{ witness: brFix.witness, prevout: { scriptpubkey: brFix.scriptpubkey } }] }],
      [txUnconfId, { txid: txUnconfId, status: { confirmed: false }, vin: [{ witness: rawFix.witness, prevout: { scriptpubkey: rawFix.scriptpubkey } }] }],
      [txReorgId, { txid: txReorgId, status: { confirmed: true, block_height: 333109, block_hash: 'bb'.repeat(32) }, vin: [{ witness: rawFix.witness, prevout: { scriptpubkey: rawFix.scriptpubkey } }] }],
      [txBadSpkId, { txid: txBadSpkId, status: { confirmed: true, block_height: 333109, block_hash: activeBlockHash }, vin: [{ witness: rawFix.witness, prevout: { scriptpubkey: `5120${'ff'.repeat(32)}` } }] }],
      [txMissingId, { status: { confirmed: true, block_height: 333109, block_hash: activeBlockHash }, vin: [{ witness: rawFix.witness, prevout: { scriptpubkey: rawFix.scriptpubkey } }] }],
    ]);

    const srv = createServer((req, res) => {
      if (req.url === '/block-height/333109') {
        res.writeHead(200, { 'content-type': 'text/plain' });
        return res.end(activeBlockHash);
      }
      if (req.url?.startsWith('/tx/')) {
        const id = req.url.slice(4);
        if (txs.has(id)) {
          res.writeHead(200, { 'content-type': 'application/json' });
          return res.end(JSON.stringify(txs.get(id)));
        }
      }
      res.writeHead(404);
      res.end('not found');
    });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    const base = `http://127.0.0.1:${srv.address().port}`;
    try {
      const okRaw = await fetchInscriptionFromEsplora(base, `${txRawId}i0`);
      assert.equal(okRaw.meta.height, 333109);
      assert.deepEqual(JSON.parse(okRaw.rawBodyBytes.toString('utf8')), genDoc);

      const okBr = await fetchInscriptionFromEsplora(base, `${txBrId}i0`);
      assert.deepEqual(JSON.parse(okBr.rawBodyBytes.toString('utf8')), genDoc);

      await assert.rejects(() => fetchInscriptionFromEsplora(base, `${txUnconfId}i0`), /not yet confirmed/);
      await assert.rejects(() => fetchInscriptionFromEsplora(base, `${txReorgId}i0`), /not on active chain/);
      await assert.rejects(() => fetchInscriptionFromEsplora(base, `${txBadSpkId}i0`), /commitment does not match P2TR prevout/);
      await assert.rejects(() => fetchInscriptionFromEsplora(base, `${txMissingId}i0`), /missing or mismatched txid/);
    } finally {
      srv.close();
    }
  });

  it('syncBestTipFromOrd replays Genesis -> Block #1 purely via Esplora (zero ord/bitcoind)', async () => {
    const testParams = { ...V1_SIGNET_PARAMS, powMinBits: 4 };
    const genDoc = buildGenesisDoc('signet', testParams);
    const genBytes = Buffer.from(JSON.stringify(genDoc), 'utf8');
    const genTxid = 'ab'.repeat(32);
    const genId = `${genTxid}i0`;
    const h100Hash = '01'.repeat(32);
    const h101Hash = '02'.repeat(32);

    const minerPk = getPublicKeyHex('42'.repeat(32));
    const genState = createGenesisState(genId, testParams, 100);
    const b1Txid = `00${'cd'.repeat(31)}`;
    const b1Id = `${b1Txid}i0`;
    const { block: blk1 } = buildCandidateBlock(
      genState,
      { id: b1Id, miner: minerPk, btcRef: { h: 100, hash: h100Hash }, txs: [], grindWork: true },
      { btcHeight: 101, inscriptionNumber: 0, getBlockHash: (h) => (h === 100 ? h100Hash : null) },
      testParams,
    );
    const { id: _omitId, ...blk1Payload } = blk1;
    const b1Bytes = Buffer.from(JSON.stringify(blk1Payload), 'utf8');

    const genFix = makeTaprootRevealFixture({ bodyBytes: genBytes });
    const b1Fix = makeTaprootRevealFixture({ bodyBytes: b1Bytes });

    const srv = createServer((req, res) => {
      if (req.url === '/block-height/100') { res.writeHead(200); return res.end(h100Hash); }
      if (req.url === '/block-height/101') { res.writeHead(200); return res.end(h101Hash); }
      if (req.url === `/tx/${genTxid}`) {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ txid: genTxid, status: { confirmed: true, block_height: 100, block_hash: h100Hash }, vin: [{ witness: genFix.witness, prevout: { scriptpubkey: genFix.scriptpubkey } }] }));
      }
      if (req.url === `/tx/${b1Txid}`) {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ txid: b1Txid, status: { confirmed: true, block_height: 101, block_hash: h101Hash }, vin: [{ witness: b1Fix.witness, prevout: { scriptpubkey: b1Fix.scriptpubkey } }] }));
      }
      res.writeHead(404);
      res.end('not found');
    });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    const base = `http://127.0.0.1:${srv.address().port}`;
    try {
      const synced = await syncBestTipFromOrd({
        ordUrl: null,
        esploraUrl: base,
        genesisId: genId,
        candidateTipIds: [genId, b1Id],
        params: testParams,
      });
      assert.equal(synced.blockCount, 1);
      assert.equal(synced.state.tipId, b1Id);
      assert.equal(computeStateRoot(synced.state), blk1.stateRoot);
      assert.equal(synced.trustModel, 'esplora-trusted-p2tr-commitment');
    } finally {
      srv.close();
    }
  });

  it('resolves same-block equal-work fork choice deterministically via /block/<hash>/txids and rejects unresolved ties', async () => {
    const testParams = { ...V1_SIGNET_PARAMS, powMinBits: 4 };
    const genDoc = buildGenesisDoc('signet', testParams);
    const genBytes = Buffer.from(JSON.stringify(genDoc), 'utf8');
    const genTxid = 'ab'.repeat(32);
    const genId = `${genTxid}i0`;
    const h100Hash = '01'.repeat(32);
    const h101Hash = '02'.repeat(32);

    const minerA = getPublicKeyHex('42'.repeat(32));
    const minerB = getPublicKeyHex('43'.repeat(32));
    const genState = createGenesisState(genId, testParams, 100);
    const b1ATxid = `00${'aa'.repeat(31)}`;
    const b1BTxid = `00${'bb'.repeat(31)}`;
    const b1AId = `${b1ATxid}i0`;
    const b1BId = `${b1BTxid}i0`;

    const { block: blkA } = buildCandidateBlock(genState, { id: b1AId, miner: minerA, btcRef: { h: 100, hash: h100Hash }, txs: [], grindWork: true }, { btcHeight: 101, inscriptionNumber: 0, getBlockHash: (h) => (h === 100 ? h100Hash : null) }, testParams);
    const { block: blkB } = buildCandidateBlock(genState, { id: b1BId, miner: minerB, btcRef: { h: 100, hash: h100Hash }, txs: [], grindWork: true }, { btcHeight: 101, inscriptionNumber: 1, getBlockHash: (h) => (h === 100 ? h100Hash : null) }, testParams);
    const { id: _a, ...payA } = blkA;
    const { id: _b, ...payB } = blkB;
    const genFix = makeTaprootRevealFixture({ bodyBytes: genBytes });
    const fixA = makeTaprootRevealFixture({ bodyBytes: Buffer.from(JSON.stringify(payA), 'utf8') });
    const fixB = makeTaprootRevealFixture({ bodyBytes: Buffer.from(JSON.stringify(payB), 'utf8') });

    let serveTxids = true;
    let failFirstTxids = false;
    let txidsCalls = 0;
    const srv = createServer((req, res) => {
      if (req.url === '/block-height/100') { res.writeHead(200); return res.end(h100Hash); }
      if (req.url === '/block-height/101') { res.writeHead(200); return res.end(h101Hash); }
      if (req.url === `/block/${h101Hash}/txids` && serveTxids) {
        txidsCalls += 1;
        if (failFirstTxids && txidsCalls === 1) {
          res.writeHead(503);
          return res.end('transient txids error');
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify(['00'.repeat(32), b1BTxid, b1ATxid])); // B is earlier in block than A!
      }
      if (req.url === `/tx/${genTxid}`) {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ txid: genTxid, status: { confirmed: true, block_height: 100, block_hash: h100Hash }, vin: [{ witness: genFix.witness, prevout: { scriptpubkey: genFix.scriptpubkey } }] }));
      }
      if (req.url === `/tx/${b1ATxid}`) {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ txid: b1ATxid, status: { confirmed: true, block_height: 101, block_hash: h101Hash }, vin: [{ witness: fixA.witness, prevout: { scriptpubkey: fixA.scriptpubkey } }] }));
      }
      if (req.url === `/tx/${b1BTxid}`) {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ txid: b1BTxid, status: { confirmed: true, block_height: 101, block_hash: h101Hash }, vin: [{ witness: fixB.witness, prevout: { scriptpubkey: fixB.scriptpubkey } }] }));
      }
      res.writeHead(404);
      res.end('not found');
    });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    const base = `http://127.0.0.1:${srv.address().port}`;
    try {
      // Both hint orderings MUST deterministically pick b1BId (txIndex 1 < txIndex 2)!
      const r1 = await syncBestTipFromOrd({ ordUrl: null, esploraUrl: base, genesisId: genId, candidateTipIds: [b1AId, b1BId], params: testParams });
      const r2 = await syncBestTipFromOrd({ ordUrl: null, esploraUrl: base, genesisId: genId, candidateTipIds: [b1BId, b1AId], params: testParams });
      assert.equal(r1.state.tipId, b1BId);
      assert.equal(r2.state.tipId, b1BId);

      // Even when the first /block/<hash>/txids returns HTTP 503 and the second succeeds, the 0 sentinel must NEVER win!
      failFirstTxids = true;
      txidsCalls = 0;
      const r3 = await syncBestTipFromOrd({ ordUrl: null, esploraUrl: base, genesisId: genId, candidateTipIds: [b1AId, b1BId], params: testParams });
      assert.equal(r3.state.tipId, b1BId);
      txidsCalls = 0;
      const r4 = await syncBestTipFromOrd({ ordUrl: null, esploraUrl: base, genesisId: genId, candidateTipIds: [b1BId, b1AId], params: testParams });
      assert.equal(r4.state.tipId, b1BId);
      failFirstTxids = false;

      // Without /block/<hash>/txids, equal-work same-block tie MUST error instead of picking first hint!
      serveTxids = false;
      await assert.rejects(
        () => syncBestTipFromOrd({ ordUrl: null, esploraUrl: base, genesisId: genId, candidateTipIds: [b1AId, b1BId], params: testParams }),
        /Unresolved equal-work same-block fork tie/,
      );
    } finally {
      srv.close();
    }
  });

  it('runMinerLoop rejects --sync-only/--announce and cancels hung fetches immediately on AbortSignal', async () => {
    await assert.rejects(
      () => runMinerLoop({ network: 'signet', 'sync-only': true }),
      /--loop cannot be combined with --sync-only/,
    );
    await assert.rejects(
      () => runMinerLoop({ network: 'signet', announce: `${'aa'.repeat(32)}i0` }),
      /--loop cannot be combined with --announce/,
    );

    const ac = new AbortController();
    const srv = createServer((_req, _res) => {
      // Intentionally hang response until AbortSignal fires
    });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    const base = `http://127.0.0.1:${srv.address().port}`;
    try {
      const t0 = Date.now();
      setTimeout(() => ac.abort(), 60);
      const summary = await runMinerLoop(
        {
          network: 'signet',
          genesis: `${'aa'.repeat(32)}i0`,
          'esplora-url': base,
          'miner-pubkey': getPublicKeyHex('42'.repeat(32)),
          'interval-ms': '5000',
          'dry-run': true,
        },
        { signal: ac.signal, onEvent: () => {} },
      );
      const elapsed = Date.now() - t0;
      assert.equal(summary.stopped, true);
      assert(elapsed < 1500, `Expected immediate abort (<1500ms), got ${elapsed}ms`);
    } finally {
      srv.close();
    }
  });

  it('runMinerLoop retries cleanly on waiting errors and stops immediately on AbortSignal', async () => {
    const ac = new AbortController();
    const events = [];
    const srv = createServer((_req, res) => { res.writeHead(503); res.end('unavailable'); });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    const base = `http://127.0.0.1:${srv.address().port}`;
    try {
      const summary = await runMinerLoop(
        {
          network: 'signet',
          genesis: `${'aa'.repeat(32)}i0`,
          'esplora-url': base,
          'miner-pubkey': getPublicKeyHex('42'.repeat(32)),
          'interval-ms': '1000',
          'dry-run': true,
        },
        {
          signal: ac.signal,
          onEvent: (ev) => {
            events.push(ev);
            if (events.length >= 1) ac.abort();
          },
        },
      );
      assert.equal(summary.minedBlocks, 0);
      assert.equal(summary.stopped, true);
      assert.equal(events[0].event, 'waiting');

      // Caller-supplied >16 explicit hints must actually reach replay (not be dropped by the 16-entry learned cap)!
      const genDoc = buildGenesisDoc('signet', V1_SIGNET_PARAMS);
      const genFix = makeTaprootRevealFixture({ bodyBytes: Buffer.from(JSON.stringify(genDoc), 'utf8') });
      const genTxid = 'ab'.repeat(32);
      const genId = `${genTxid}i0`;
      const manyHints = Array.from({ length: 18 }, (_, i) => `${(i + 1).toString(16).padStart(2, '0').repeat(32)}i0`);
      const requestedTxids = new Set();
      const srvHints = createServer((req, res) => {
        if (req.url === '/block-height/100') { res.writeHead(200); return res.end('01'.repeat(32)); }
        if (req.url === `/tx/${genTxid}`) {
          res.writeHead(200, { 'content-type': 'application/json' });
          return res.end(JSON.stringify({ txid: genTxid, status: { confirmed: true, block_height: 100, block_hash: '01'.repeat(32) }, vin: [{ witness: genFix.witness, prevout: { scriptpubkey: genFix.scriptpubkey } }] }));
        }
        if (req.url?.startsWith('/tx/')) {
          requestedTxids.add(req.url.slice(4));
        }
        res.writeHead(404);
        res.end('not found');
      });
      await new Promise((r) => srvHints.listen(0, '127.0.0.1', r));
      const ac2 = new AbortController();
      try {
        const s2 = await runMinerLoop(
          {
            network: 'signet',
            genesis: genId,
            'esplora-url': `http://127.0.0.1:${srvHints.address().port}`,
            'tip-hints': manyHints.join(','),
            'miner-pubkey': getPublicKeyHex('42'.repeat(32)),
            'interval-ms': '1000',
            'dry-run': true,
          },
          {
            signal: ac2.signal,
            onEvent: () => ac2.abort(),
          },
        );
        for (const h of manyHints) {
          assert(s2.knownTips.includes(h), `Missing explicit hint ${h} in knownTips`);
          assert(requestedTxids.has(h.slice(0, 64)), `Explicit hint ${h} was never queried during replay`);
        }
      } finally {
        srvHints.close();
      }
    } finally {
      srv.close();
    }
  });
});
