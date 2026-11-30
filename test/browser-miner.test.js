import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { runInNewContext } from 'node:vm';
import * as E from '../engine/src/index.js';
import { createSignetGateway } from '../scripts/signet-gateway.mjs';

function loadBrowserMinerApi() {
  const html = readFileSync(new URL('../ui/index.html', import.meta.url), 'utf8');
  for (const forbidden of ['innerHTML', 'outerHTML', 'localStorage', 'sessionStorage', 'window.open']) {
    assert.equal(html.includes(forbidden), false, `ui/index.html must not contain ${forbidden}`);
  }
  const start = html.indexOf('    // 1-Click Xverse Signet Browser Miner');
  const end = html.indexOf('    // Navigation');
  assert(start > 0 && end > start, 'Could not locate browser miner block in ui/index.html');
  const code = html.slice(start, end);
  const ctx = {
    E,
    crypto: globalThis.crypto,
    setTimeout,
    setInterval,
    clearInterval,
    Date,
    Uint8Array,
    BigInt,
    Number,
    String,
    Math,
    JSON,
    Array,
    Error,
    Promise,
    HEX64_RE: /^[0-9a-f]{64}$/,
    BOOT: { network: 'signet' },
    DEMO_MODE: false,
    PARAMS: E.V1_SIGNET_PARAMS,
    FETCH_TIMEOUT_MS: 5000,
    $: () => null,
    el: () => ({}),
    fmtI0: () => '0',
    shortId: (s) => String(s || '').slice(0, 8),
    showMsg: () => {},
    xverseState: { connected: false, busy: false },
    ordState: null,
    entmootNet: null,
    activePersona: { pk: E.getPublicKeyHex('11'.repeat(32)) },
  };
  runInNewContext(
    code + '\n;this.__api = { buildBrowserInscriptionTapscript, deriveBrowserCommitOutput, estimateBrowserRevealVsize, findCommitVoutInRawTxHex, grindAndSignBrowserRevealTx };',
    ctx,
  );
  return ctx.__api;
}

describe('1-click Xverse Signet browser miner and zero-node Signet gateway', () => {
  it('derives Taproot commit output, grinds vanity reveal txid, and passes Signet gateway Taproot verification', async () => {
    const api = loadBrowserMinerApi();
    const revealPriv = new Uint8Array(randomBytes(32));
    const blockBody = { v: 1, h: 1, prev: `${'ab'.repeat(32)}i0`, btcRef: { h: 333109, hash: '00'.repeat(32) }, txs: [] };
    const bodyBytes = E.utf8ToBytes(JSON.stringify(blockBody));
    const commit = api.deriveBrowserCommitOutput(revealPriv, bodyBytes, 'application/json');

    // Commit address must be a valid Signet P2TR Bech32m address matching commitSpk
    const dec = E.decodeSegwitAddress(commit.commitAddress, 'signet');
    assert.equal(dec.witnessVersion, 1);
    assert.equal(E.bytesToHex(dec.program), commit.commitSpkHex.slice(4));

    const destAddr = E.encodeSegwitAddress('tb', 1, E.getPublicKey(new Uint8Array(randomBytes(32))));
    const outSpk = E.addressToScriptPubKey(destAddr, 'signet');
    const vsize = api.estimateBrowserRevealVsize(commit.tapscript.length, outSpk.length);
    const commitAmt = 546 + Math.max(200, Math.ceil(vsize * 2));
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
    assert(E.meetsTarget(rev.inscriptionId, target));
    assert.match(rev.revealTxid, /^[0-9a-f]{64}$/);
    assert(rev.revealHex.length > 200);

    // Verify Signet gateway serves & cryptographically validates the browser-mined Taproot reveal!
    const blockHash = 'cc'.repeat(32);
    const mockEsplora = createServer((req, res) => {
      if (req.url === '/blocks/tip/height') { res.writeHead(200); return res.end('333110'); }
      if (req.url === '/block-height/333110') { res.writeHead(200); return res.end(blockHash); }
      if (req.url === `/tx/${rev.revealTxid}`) {
        res.writeHead(200, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({
          status: { confirmed: true, block_height: 333110, block_hash: blockHash },
          vin: [{
            prevout: { scriptpubkey: commit.commitSpkHex },
            witness: ['00'.repeat(64), E.bytesToHex(commit.tapscript), E.bytesToHex(commit.controlBlock)],
          }],
        }));
      }
      if (req.method === 'POST' && req.url === '/tx') {
        res.writeHead(200, { 'content-type': 'text/plain' });
        return res.end(rev.revealTxid);
      }
      res.writeHead(404);
      res.end('not found');
    });
    await new Promise((r) => mockEsplora.listen(0, '127.0.0.1', r));
    const gw = createSignetGateway({
      esploraUrl: `http://127.0.0.1:${mockEsplora.address().port}`,
      defaultIndexId: rev.inscriptionId,
    });
    await new Promise((r) => gw.listen(0, '127.0.0.1', r));
    const gwBase = `http://127.0.0.1:${gw.address().port}`;
    try {
      const contentRes = await fetch(`${gwBase}/content/${rev.inscriptionId}`);
      assert.equal(contentRes.status, 200);
      assert.deepEqual(await contentRes.json(), blockBody);

      const metaRes = await (await fetch(`${gwBase}/r/inscription/${rev.inscriptionId}`)).json();
      assert.equal(metaRes.height, 333110);
      assert.equal(metaRes.blockhash, blockHash);

      const pushRes = await fetch(`${gwBase}/api/tx`, { method: 'POST', body: rev.revealHex });
      assert.equal(pushRes.status, 200);
      assert.equal((await pushRes.text()).trim(), rev.revealTxid);

      const badPush = await fetch(`${gwBase}/api/tx`, { method: 'POST', body: 'not-hex' });
      assert.equal(badPush.status, 400);
    } finally {
      gw.close();
      mockEsplora.close();
    }
  });
});
