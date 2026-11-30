import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import {
  I0_TOKEN_ID,
  UNIT,
  V1_MAINNET_PARAMS,
  V1_SIGNET_PARAMS,
  V1_TEST_PARAMS,
  applyBlock,
  assertStateConservation,
  bitsToTarget,
  blockRewardForHeight,
  buildAndSignHtlcClaimTx,
  buildAndSignHtlcRefundTx,
  buildCandidateBlock,
  buildGenesisDoc,
  bytesToHex,
  compareChainTips,
  computeBlockTradeStats,
  computeGenesisTokenId,
  computeStateRoot,
  computeSwapId,
  computeTokenId,
  concatBytes,
  createGenesisState,
  decodeSegwitAddress,
  deriveTaprootHtlc,
  exportCheckpointPages,
  extractBitcoinBlockTxids,
  getBalance,
  getBip341NumsXOnly,
  getFeeSchedule,
  getPublicKeyHex,
  grindBlockWorkNonce,
  hexToBytes,
  importCheckpoint,
  importCheckpointPages,
  isCanonicalPubkey,
  meetsTarget,
  nextTarget,
  parseGenesisDoc,
  previewPending,
  resolvePendingMempool,
  sha256,
  sha256Hex,
  signSwapFill,
  signSwapQuote,
  signTx,
  splitLaunchFee,
  splitTradeFee,
  taggedHash,
  taprootTweakPubkey,
  validateLaunchMetadata,
  verifySwapFill,
  verifySwapQuote,
} from '../engine/src/index.js';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseOrdEnvelopes, runMinerOnce, syncChainFromOrd } from '../miner/src/cli.mjs';

const GENESIS_ID = '0000000000000000000000000000000000000000000000000000000000000001i0';
const GENESIS_BTC_H = 900_000;

function keyFor(seedInt) {
  const sk = seedInt.toString(16).padStart(64, '0');
  const pk = getPublicKeyHex(sk);
  return { sk, pk };
}

function fakeBlockHash(h) {
  return sha256Hex(`btc-block-${h}`);
}

function makeBlockId(tag, target) {
  const t = typeof target === 'bigint' ? target : bitsToTarget(target);
  for (let n = 0; n < 200_000; n++) {
    const id = sha256Hex(`i0-blk-${tag}-${n}`) + 'i0';
    if (meetsTarget(id, t)) return id;
  }
  throw new Error('Could not grind test block ID');
}

function mineBlock(state, { miner, txs = [], btcHeight, inscriptionNumber = 100, btcRefHeight, id, params = V1_TEST_PARAMS }) {
  const refH = btcRefHeight ?? btcHeight - 1;
  const target = nextTarget(state, params);
  const blkId = id ?? makeBlockId(`${state.height + 1}-${btcHeight}-${inscriptionNumber}`, target);
  const btcCtx = {
    btcHeight,
    inscriptionNumber,
    getBlockHash: fakeBlockHash,
  };
  const { block } = buildCandidateBlock(
    state,
    { id: blkId, miner, btcRef: { h: refH, hash: fakeBlockHash(refH) }, txs, grindWork: true },
    btcCtx,
    params,
  );
  const next = applyBlock(state, block, btcCtx, params);
  return { block, next, btcCtx };
}

describe('Dual-bound PoW, exact retargeting, Genesis anchor, and fork choice', () => {
  it('enforces both vanity ID target and payload-bound workHash target', () => {
    const miner = keyFor(1);
    const g = createGenesisState(GENESIS_ID, V1_TEST_PARAMS, GENESIS_BTC_H);
    const btcCtx = { btcHeight: 900_001, inscriptionNumber: 1, getBlockHash: fakeBlockHash };

    // Bad vanity ID fails even if payload workHash passes
    const badId = 'ff' + '00'.repeat(31) + 'i0';
    const { block: badIdBlk } = buildCandidateBlock(
      g,
      { id: badId, miner: miner.pk, btcRef: { h: 900_000, hash: fakeBlockHash(900_000) }, txs: [], grindWork: true },
      btcCtx,
      V1_TEST_PARAMS,
    );
    assert.throws(() => applyBlock(g, badIdBlk, btcCtx, V1_TEST_PARAMS), /Block ID .* fails PoW target/);

    // Good vanity ID with unground/tampered workHash fails payload-bound PoW check
    const goodId = makeBlockId('good-id', 8);
    const { block: validBlk } = buildCandidateBlock(
      g,
      { id: goodId, miner: miner.pk, btcRef: { h: 900_000, hash: fakeBlockHash(900_000) }, txs: [], grindWork: true },
      btcCtx,
      V1_TEST_PARAMS,
    );
    // Find a nonce that fails workHash and assert rejection actually occurred
    let badNonce = validBlk.nonce + 1;
    let rejectedWork = false;
    while (badNonce < validBlk.nonce + 10_000) {
      try {
        applyBlock(g, { ...validBlk, nonce: badNonce }, btcCtx, V1_TEST_PARAMS);
        badNonce++;
      } catch (err) {
        assert.match(err.message, /workHash fails PoW target/);
        rejectedWork = true;
        break;
      }
    }
    assert.ok(rejectedWork, 'Expected tampered nonce to fail payload workHash PoW check');
  });

  it('rejects first child at or before genesisBtcHeight and rejects stale/mismatched btcRef anchors', () => {
    const miner = keyFor(1);
    const g = createGenesisState(GENESIS_ID, V1_TEST_PARAMS, GENESIS_BTC_H);
    const id0 = makeBlockId('same-btc-as-genesis', 8);
    const sameCtx = { btcHeight: GENESIS_BTC_H, inscriptionNumber: 2, getBlockHash: fakeBlockHash };
    const { block: sameBlk } = buildCandidateBlock(
      g,
      { id: id0, miner: miner.pk, btcRef: { h: GENESIS_BTC_H - 1, hash: fakeBlockHash(GENESIS_BTC_H - 1) }, txs: [] },
      sameCtx,
      V1_TEST_PARAMS,
    );
    assert.throws(() => applyBlock(g, sameBlk, sameCtx, V1_TEST_PARAMS), /must exceed parent btcHeight/);

    const { next: s1 } = mineBlock(g, { miner: miner.pk, btcHeight: 900_010 });

    const id = makeBlockId('stale-ref', 8);
    const btcCtx = { btcHeight: 900_015, inscriptionNumber: 2, getBlockHash: fakeBlockHash };
    const { block: staleBlock } = buildCandidateBlock(
      s1,
      { id, miner: miner.pk, btcRef: { h: 900_009, hash: fakeBlockHash(900_009) }, txs: [] },
      btcCtx,
      V1_TEST_PARAMS,
    );
    assert.throws(() => applyBlock(s1, staleBlock, btcCtx, V1_TEST_PARAMS), /older than parent/);

    const btcCtxLag = { btcHeight: 900_020, inscriptionNumber: 3, getBlockHash: fakeBlockHash };
    const { block: lagBlock } = buildCandidateBlock(
      s1,
      { id, miner: miner.pk, btcRef: { h: 900_010, hash: fakeBlockHash(900_010) }, txs: [] },
      btcCtxLag,
      V1_TEST_PARAMS,
    );
    assert.throws(() => applyBlock(s1, lagBlock, btcCtxLag, V1_TEST_PARAMS), /exceeds max lag/);

    const { block: wrongHash } = buildCandidateBlock(
      s1,
      { id, miner: miner.pk, btcRef: { h: 900_014, hash: '00'.repeat(32) }, txs: [] },
      btcCtx,
      V1_TEST_PARAMS,
    );
    assert.throws(() => applyBlock(s1, wrongHash, btcCtx, V1_TEST_PARAMS), /hash mismatch/);

    // Extra keys on btcRef must be rejected
    const { block: baseOk } = buildCandidateBlock(
      s1,
      { id, miner: miner.pk, btcRef: { h: 900_014, hash: fakeBlockHash(900_014) }, txs: [] },
      btcCtx,
      V1_TEST_PARAMS,
    );
    assert.throws(
      () => applyBlock(s1, { ...baseOk, btcRef: { h: 900_014, hash: fakeBlockHash(900_014), extra: 1 } }, btcCtx, V1_TEST_PARAMS),
      /exact keys \{h, hash\}/,
    );
  });

  it('keeps target exactly constant at 1:1 cadence and adjusts smoothly for faster/slower epochs', () => {
    const params = { ...V1_TEST_PARAMS, retargetInterval: 4, powMinBits: 8, targetBtcBlocksPerBlock: 2n };
    const miner = keyFor(1);

    // Exact 2:1 target cadence across 4 blocks (span = 8 vs expected 8) -> target stays IDENTICAL!
    let sExact = createGenesisState(GENESIS_ID, params, GENESIS_BTC_H);
    const initialTarget = sExact.target;
    for (let i = 0; i < 4; i++) {
      ({ next: sExact } = mineBlock(sExact, { miner: miner.pk, btcHeight: GENESIS_BTC_H + (i + 1) * 2, params }));
    }
    assert.equal(nextTarget(sExact, params), initialTarget, 'Target must remain constant at exact target cadence');

    // Faster cadence: 1 BTC block per i0 block across 4 blocks (span = 4 vs expected 8) -> target halves!
    let sFast = createGenesisState(GENESIS_ID, params, GENESIS_BTC_H);
    for (let i = 0; i < 4; i++) {
      ({ next: sFast } = mineBlock(sFast, { miner: miner.pk, btcHeight: GENESIS_BTC_H + i + 1, params }));
    }
    assert.equal(nextTarget(sFast, params), (initialTarget * 4n) / 8n);

    // Also verify exact 1:1 cadence with default targetBtcBlocksPerBlock=1n stays constant (fixes old 7/8 bug)
    const params1 = { ...V1_TEST_PARAMS, retargetInterval: 8, powMinBits: 8 };
    let sOneToOne = createGenesisState(GENESIS_ID, params1, GENESIS_BTC_H);
    const t0 = sOneToOne.target;
    for (let i = 0; i < 8; i++) {
      ({ next: sOneToOne } = mineBlock(sOneToOne, { miner: miner.pk, btcHeight: GENESIS_BTC_H + i + 1, params: params1 }));
    }
    assert.equal(nextTarget(sOneToOne, params1), t0, 'Target must stay constant at 1:1 Bitcoin cadence');
  });

  it('breaks equal-work fork ties by earliest btcHeight, then lowest inscription_number', () => {
    assert.equal(
      compareChainTips(
        { cumulativeWork: 200n, tipBtcHeight: 900_010, tipInscriptionNumber: 50 },
        { cumulativeWork: 100n, tipBtcHeight: 900_001, tipInscriptionNumber: 1 },
      ),
      1,
    );
    assert.equal(
      compareChainTips(
        { cumulativeWork: 100n, tipBtcHeight: 900_001, tipInscriptionNumber: 99 },
        { cumulativeWork: 100n, tipBtcHeight: 900_002, tipInscriptionNumber: 1 },
      ),
      1,
    );
    assert.equal(
      compareChainTips(
        { cumulativeWork: 100n, tipBtcHeight: 900_005, tipInscriptionNumber: 12 },
        { cumulativeWork: 100n, tipBtcHeight: 900_005, tipInscriptionNumber: 40 },
      ),
      1,
    );
  });
});

describe('Mandatory bounded paged checkpoints & emission', () => {
  it('enforces inline and multi-page checkpoints, grants 1.5x reward, and round-trips stateRoot', () => {
    const params = { ...V1_TEST_PARAMS, checkpointInterval: 3 };
    const miner = keyFor(1);
    let s = createGenesisState(GENESIS_ID, params, GENESIS_BTC_H);

    ({ next: s } = mineBlock(s, { miner: miner.pk, btcHeight: 900_001, params }));
    ({ next: s } = mineBlock(s, { miner: miner.pk, btcHeight: 900_002, params }));

    const id3 = makeBlockId('cp-3', 8);
    const btcCtx3 = { btcHeight: 900_003, inscriptionNumber: 10, getBlockHash: fakeBlockHash };
    const { block: blk3 } = buildCandidateBlock(
      s,
      { id: id3, miner: miner.pk, btcRef: { h: 900_002, hash: fakeBlockHash(900_002) }, txs: [] },
      btcCtx3,
      params,
    );
    assert.ok(blk3.checkpoint !== null && blk3.checkpoint.mode === 'inline');

    // Missing checkpoint must be rejected specifically by checkpoint rule (even after re-grinding workHash!)
    const noCpReground = grindBlockWorkNonce({ ...blk3, checkpoint: null }, nextTarget(s, params));
    assert.throws(() => applyBlock(s, noCpReground, btcCtx3, params), /Mandatory checkpoint missing/);

    const s3 = applyBlock(s, blk3, btcCtx3, params);
    assert.equal(getBalance(s3, miner.pk, I0_TOKEN_ID), 3_500n * UNIT);

    const restored = importCheckpoint(blk3.checkpoint, { expectedStateRoot: blk3.stateRoot });
    assert.equal(computeStateRoot(restored, params), blk3.stateRoot);
    assertStateConservation(restored, params);

    // Multi-page checkpoint test: small page budget forces deterministic paging without overflowing block size!
    const pagedParams = { ...V1_TEST_PARAMS, checkpointInterval: 2, maxCheckpointPageBytes: 600 };
    let sp = createGenesisState(GENESIS_ID, pagedParams, GENESIS_BTC_H);
    ({ next: sp } = mineBlock(sp, { miner: miner.pk, btcHeight: 900_001, params: pagedParams }));
    const fundMany = [];
    for (let i = 2; i <= 8; i++) {
      fundMany.push(signTx(sp.chainId, { type: 'TRANSFER', from: miner.pk, to: keyFor(i).pk, tokenId: 0, amount: (50n * UNIT).toString(), nonce: i - 1, fee: '0' }, miner.sk));
    }
    const { block: pagedBlk, next: sp2 } = mineBlock(sp, { miner: miner.pk, txs: fundMany, btcHeight: 900_002, params: pagedParams });
    assert.equal(pagedBlk.checkpoint.mode, 'paged');
    assert.ok(pagedBlk.checkpoint.totalPages > 1, `expected >1 checkpoint pages, got ${pagedBlk.checkpoint.totalPages}`);
    const { pages, stateRoot } = exportCheckpointPages(sp2, pagedParams.maxCheckpointPageBytes);
    assert.equal(stateRoot, pagedBlk.stateRoot);
    const restoredPaged = importCheckpointPages(pages, { expectedStateRoot: pagedBlk.stateRoot });
    assert.equal(computeStateRoot(restoredPaged, pagedParams), pagedBlk.stateRoot);
    assertStateConservation(restoredPaged, pagedParams);
  });

  it('halves block reward every halvingInterval blocks', () => {
    assert.equal(blockRewardForHeight(1, V1_TEST_PARAMS), 1_000n * UNIT);
    assert.equal(blockRewardForHeight(21_001, V1_TEST_PARAMS), 500n * UNIT);
    assert.equal(blockRewardForHeight(42_001, V1_TEST_PARAMS), 250n * UNIT);
  });
});

describe('Uniform batch clearing, zero MEV, immutable tokenIds, metadata safety & joint preview', () => {
  it('produces identical stateRoot and payouts regardless of BUY/SELL ordering and binds immutable tokenIds', () => {
    const miner = keyFor(1);
    const creator = keyFor(2);
    const alice = keyFor(3);
    const bob = keyFor(4);
    const carol = keyFor(5);

    let s = createGenesisState(GENESIS_ID, V1_TEST_PARAMS, GENESIS_BTC_H);
    ({ next: s } = mineBlock(s, { miner: miner.pk, btcHeight: 900_001 }));
    const fundTxs = [
      signTx(s.chainId, { type: 'TRANSFER', from: miner.pk, to: creator.pk, tokenId: 0, amount: (200n * UNIT).toString(), nonce: 1, fee: '0' }, miner.sk),
      signTx(s.chainId, { type: 'TRANSFER', from: miner.pk, to: alice.pk, tokenId: 0, amount: (250n * UNIT).toString(), nonce: 2, fee: '0' }, miner.sk),
      signTx(s.chainId, { type: 'TRANSFER', from: miner.pk, to: bob.pk, tokenId: 0, amount: (250n * UNIT).toString(), nonce: 3, fee: '0' }, miner.sk),
      signTx(s.chainId, { type: 'TRANSFER', from: miner.pk, to: carol.pk, tokenId: 0, amount: (250n * UNIT).toString(), nonce: 4, fee: '0' }, miner.sk),
    ];
    ({ next: s } = mineBlock(s, { miner: miner.pk, txs: fundTxs, btcHeight: 900_002 }));

    // Launch two tokens in different orders -> full 256-bit launch-bound tokenId for EYE0 is identical regardless of order!
    const launchCreatorSpec = { type: 'LAUNCH', from: creator.pk, ticker: 'EYE0', name: 'EyeZero Coin', artId: GENESIS_ID, initialBuy: (100n * UNIT).toString(), nonce: 1, fee: '0' };
    const eye0Id = computeTokenId(s.chainId, launchCreatorSpec);
    // Competing same-ticker launch with different metadata MUST yield a distinct 256-bit tokenId!
    const competingId = computeTokenId(s.chainId, { ...launchCreatorSpec, name: 'Different Coin' });
    assert.notEqual(eye0Id, competingId);
    assert.equal(eye0Id.length, 66); // "t_" + 64 hex chars
    const launchCreator = signTx(s.chainId, launchCreatorSpec, creator.sk);
    const launchOther = signTx(s.chainId, { type: 'LAUNCH', from: carol.pk, ticker: 'OTHER', name: 'Other Coin', artId: '', initialBuy: '0', nonce: 1, fee: '0' }, carol.sk);
    const buyEye0 = signTx(s.chainId, { type: 'BUY', from: alice.pk, tokenId: eye0Id, i0In: (100n * UNIT).toString(), minTokOut: '1', nonce: 1, fee: '0' }, alice.sk);

    const { next: sOrderA } = mineBlock(s, { miner: miner.pk, txs: [launchCreator, launchOther, buyEye0], btcHeight: 900_003 });
    const { next: sOrderB } = mineBlock(s, { miner: miner.pk, txs: [launchOther, launchCreator, buyEye0], btcHeight: 900_003 });
    assert.equal(getBalance(sOrderA, alice.pk, eye0Id), getBalance(sOrderB, alice.pk, eye0Id));
    assert.equal(getBalance(sOrderA, creator.pk, eye0Id), getBalance(sOrderA, alice.pk, eye0Id));
    s = sOrderA;

    const aliceSellAmt = getBalance(s, alice.pk, eye0Id) / 2n;
    const txBob = signTx(s.chainId, { type: 'BUY', from: bob.pk, tokenId: eye0Id, i0In: (150n * UNIT).toString(), minTokOut: '1', nonce: 1, fee: '0' }, bob.sk);
    const txCarol = signTx(s.chainId, { type: 'BUY', from: carol.pk, tokenId: eye0Id, i0In: (50n * UNIT).toString(), minTokOut: '1', nonce: 2, fee: '0' }, carol.sk);
    const txAlice = signTx(s.chainId, { type: 'SELL', from: alice.pk, tokenId: eye0Id, tokIn: aliceSellAmt.toString(), minI0Out: '1', nonce: 2, fee: '0' }, alice.sk);

    const permutations = [
      [txBob, txCarol, txAlice],
      [txAlice, txCarol, txBob],
      [txCarol, txAlice, txBob],
      [txBob, txAlice, txCarol],
    ];
    const roots = new Set();
    const miner2 = keyFor(99);
    const id4 = makeBlockId('perm-4', 8);

    for (const perm of permutations) {
      const { next: s4 } = mineBlock(s, { miner: miner2.pk, txs: perm, btcHeight: 900_004, id: id4 });
      roots.add(computeStateRoot(s4, V1_TEST_PARAMS));
      assert.ok(getBalance(s4, creator.pk, 0) > getBalance(s, creator.pk, 0));
    }
    assert.equal(roots.size, 1, 'All trade order permutations must yield identical stateRoot');
  });

  it('rejects HTML-unsafe token metadata, extra unsigned tx fields, and unfunded zero-fee CANCELs', () => {
    const miner = keyFor(1);
    const attacker = keyFor(2);
    const unfunded = keyFor(77);
    let s = createGenesisState(GENESIS_ID, V1_TEST_PARAMS, GENESIS_BTC_H);
    ({ next: s } = mineBlock(s, { miner: miner.pk, btcHeight: 900_001 }));
    ({ next: s } = mineBlock(s, {
      miner: miner.pk,
      txs: [signTx(s.chainId, { type: 'TRANSFER', from: miner.pk, to: attacker.pk, tokenId: 0, amount: (200n * UNIT).toString(), nonce: 1, fee: '0' }, miner.sk)],
      btcHeight: 900_002,
    }));

    const xssLaunch = signTx(s.chainId, { type: 'LAUNCH', from: attacker.pk, ticker: 'XSS', name: '<img src=x onerror=alert(1)>', artId: '', initialBuy: '0', nonce: 1, fee: '0' }, attacker.sk);
    assert.throws(() => mineBlock(s, { miner: miner.pk, txs: [xssLaunch], btcHeight: 900_003 }), /Invalid token name/);

    const badArtLaunch = signTx(s.chainId, { type: 'LAUNCH', from: attacker.pk, ticker: 'BADART', name: 'Bad Art', artId: 'not-an-inscription-id', initialBuy: '0', nonce: 1, fee: '0' }, attacker.sk);
    assert.throws(() => mineBlock(s, { miner: miner.pk, txs: [badArtLaunch], btcHeight: 900_003 }), /Invalid artId/);

    // Unsigned bloat field stripped by resolvePendingMempool and rejected by applyBlock
    const cleanTx = signTx(s.chainId, { type: 'TRANSFER', from: attacker.pk, to: miner.pk, tokenId: 0, amount: (1n * UNIT).toString(), nonce: 1, fee: '0' }, attacker.sk);
    const bloatedTx = { ...cleanTx, unsignedBloat: 'A'.repeat(5000) };
    const resolved = resolvePendingMempool(s, [bloatedTx]);
    assert.equal(resolved.length, 1);
    assert.equal('unsignedBloat' in resolved[0], false);

    const ctx = { btcHeight: 900_003, inscriptionNumber: 5, getBlockHash: fakeBlockHash };
    const { block } = buildCandidateBlock(s, { id: makeBlockId('bloat', 8), miner: miner.pk, btcRef: { h: 900_002, hash: fakeBlockHash(900_002) }, txs: [cleanTx] }, ctx, V1_TEST_PARAMS);
    const bloatedBlock = grindBlockWorkNonce({ ...block, txs: [bloatedTx] }, nextTarget(s, V1_TEST_PARAMS));
    assert.throws(
      () => applyBlock(s, bloatedBlock, ctx, V1_TEST_PARAMS),
      /extra unsigned fields/,
    );

    // Unfunded zero-fee CANCEL rejected
    const spamCancel = signTx(s.chainId, { type: 'CANCEL', from: unfunded.pk, nonce: 1, fee: '0' }, unfunded.sk);
    assert.throws(() => mineBlock(s, { miner: miner.pk, txs: [spamCancel], btcHeight: 900_003 }), /Zero-fee CANCEL rejected/);
  });

  it('previewPending only returns orders that pass joint batch execution together', () => {
    const miner = keyFor(1);
    const alice = keyFor(2);
    const bob = keyFor(3);
    let s = createGenesisState(GENESIS_ID, V1_TEST_PARAMS, GENESIS_BTC_H);
    ({ next: s } = mineBlock(s, { miner: miner.pk, btcHeight: 900_001 }));
    ({ next: s } = mineBlock(s, { miner: miner.pk, btcHeight: 900_002 }));
    ({ next: s } = mineBlock(s, {
      miner: miner.pk,
      txs: [
        signTx(s.chainId, { type: 'TRANSFER', from: miner.pk, to: alice.pk, tokenId: 0, amount: (950n * UNIT).toString(), nonce: 1, fee: '0' }, miner.sk),
        signTx(s.chainId, { type: 'TRANSFER', from: miner.pk, to: bob.pk, tokenId: 0, amount: (950n * UNIT).toString(), nonce: 2, fee: '0' }, miner.sk),
      ],
      btcHeight: 900_003,
    }));
    const launchSlip = { type: 'LAUNCH', from: alice.pk, ticker: 'SLIP', name: 'Slippage Test', artId: '', initialBuy: '0', nonce: 1, fee: '0' };
    const tokenId = computeTokenId(s.chainId, launchSlip);
    ({ next: s } = mineBlock(s, {
      miner: miner.pk,
      txs: [signTx(s.chainId, launchSlip, alice.sk)],
      btcHeight: 900_004,
    }));

    // Compute exact solo output for a 900 I0 buy; set minTokOut = 99.5% of solo output.
    // Individually each passes, but TOGETHER the combined 1,800 I0 batch pushes price up and violates minTokOut!
    const gross = 900n * UNIT;
    const netB = gross - (gross * V1_TEST_PARAMS.tradeFeeBps) / V1_TEST_PARAMS.bpsDenom;
    const soloOut = (netB * V1_TEST_PARAMS.initialTokSupply) / (V1_TEST_PARAMS.virtualI0 + netB);
    const tightMin = (soloOut * 995n) / 1000n;

    const buyA = signTx(s.chainId, { type: 'BUY', from: alice.pk, tokenId, i0In: gross.toString(), minTokOut: tightMin.toString(), nonce: 2, fee: '0' }, alice.sk);
    const buyB = signTx(s.chainId, { type: 'BUY', from: bob.pk, tokenId, i0In: gross.toString(), minTokOut: '0', nonce: 1, fee: '0' }, bob.sk);

    const { accepted, dropped } = previewPending(s, [buyA, buyB], 900_005, V1_TEST_PARAMS);
    assert.equal(accepted.length, 1, 'Only one tight-slippage buy can clear together');
    assert.equal(dropped.length, 1);

    // Must cleanly pass buildCandidateBlock + applyBlock!
    const { next } = mineBlock(s, { miner: miner.pk, txs: accepted, btcHeight: 900_005 });
    assertStateConservation(next, V1_TEST_PARAMS);
  });

  it('makes creator wash-trading strictly unprofitable (0.5% always goes to miners)', () => {
    const miner = keyFor(1);
    const creator = keyFor(2);
    let s = createGenesisState(GENESIS_ID, V1_TEST_PARAMS, GENESIS_BTC_H);
    ({ next: s } = mineBlock(s, { miner: miner.pk, btcHeight: 900_001 }));
    ({ next: s } = mineBlock(s, {
      miner: miner.pk,
      txs: [signTx(s.chainId, { type: 'TRANSFER', from: miner.pk, to: creator.pk, tokenId: 0, amount: (500n * UNIT).toString(), nonce: 1, fee: '0' }, miner.sk)],
      btcHeight: 900_002,
    }));
    const launchWash = { type: 'LAUNCH', from: creator.pk, ticker: 'WASH', name: 'WashCoin', artId: '', initialBuy: '0', nonce: 1, fee: '0' };
    const washId = computeTokenId(s.chainId, launchWash);
    ({ next: s } = mineBlock(s, {
      miner: miner.pk,
      txs: [signTx(s.chainId, launchWash, creator.sk)],
      btcHeight: 900_003,
    }));

    const i0Before = getBalance(s, creator.pk, 0);
    ({ next: s } = mineBlock(s, {
      miner: miner.pk,
      txs: [signTx(s.chainId, { type: 'BUY', from: creator.pk, tokenId: washId, i0In: (200n * UNIT).toString(), minTokOut: '1', nonce: 2, fee: '0' }, creator.sk)],
      btcHeight: 900_004,
    }));
    const tokBought = getBalance(s, creator.pk, washId);
    ({ next: s } = mineBlock(s, {
      miner: miner.pk,
      txs: [signTx(s.chainId, { type: 'SELL', from: creator.pk, tokenId: washId, tokIn: tokBought.toString(), minI0Out: '1', nonce: 3, fee: '0' }, creator.sk)],
      btcHeight: 900_005,
    }));
    const i0After = getBalance(s, creator.pk, 0);
    assert.ok(i0After < i0Before - (19n * UNIT) / 10n);
  });
});

describe('HTLC atomic swaps, strict Taproot validation, and cancel/replace', () => {
  it('completes HTLC_LOCK -> HTLC_CLAIM with valid preimage, and enforces timeout HTLC_REFUND', () => {
    const miner = keyFor(1);
    const alice = keyFor(2);
    const bob = keyFor(3);
    let s = createGenesisState(GENESIS_ID, V1_TEST_PARAMS, GENESIS_BTC_H);
    ({ next: s } = mineBlock(s, { miner: miner.pk, btcHeight: 900_001 }));
    ({ next: s } = mineBlock(s, {
      miner: miner.pk,
      txs: [signTx(s.chainId, { type: 'TRANSFER', from: miner.pk, to: alice.pk, tokenId: 0, amount: (300n * UNIT).toString(), nonce: 1, fee: '0' }, miner.sk)],
      btcHeight: 900_002,
    }));

    const secret1 = 'deadbeef'.repeat(8);
    const hash1 = sha256Hex(Buffer.from(secret1, 'hex'));
    const secret2 = 'cafebabe'.repeat(8);
    const hash2 = sha256Hex(Buffer.from(secret2, 'hex'));

    const lock1 = signTx(s.chainId, { type: 'HTLC_LOCK', from: alice.pk, recipient: bob.pk, amount: (100n * UNIT).toString(), hashlock: hash1, timeoutBtcHeight: 900_020, nonce: 1, fee: '0' }, alice.sk);
    const lock2 = signTx(s.chainId, { type: 'HTLC_LOCK', from: alice.pk, recipient: bob.pk, amount: (100n * UNIT).toString(), hashlock: hash2, timeoutBtcHeight: 900_010, nonce: 2, fee: '0' }, alice.sk);
    ({ next: s } = mineBlock(s, { miner: miner.pk, txs: [lock1, lock2], btcHeight: 900_003 }));

    const swap1 = computeSwapId(s.chainId, alice.pk, 1);
    const swap2 = computeSwapId(s.chainId, alice.pk, 2);
    assert.equal(getBalance(s, alice.pk, 0), 100n * UNIT);

    const badClaim = signTx(s.chainId, { type: 'HTLC_CLAIM', from: bob.pk, swapId: swap1, preimage: '00'.repeat(32), nonce: 1, fee: '0' }, bob.sk);
    assert.throws(() => mineBlock(s, { miner: miner.pk, txs: [badClaim], btcHeight: 900_004 }), /preimage hash mismatch/);

    const earlyRefund = signTx(s.chainId, { type: 'HTLC_REFUND', from: alice.pk, swapId: swap2, nonce: 3, fee: '0' }, alice.sk);
    assert.throws(() => mineBlock(s, { miner: miner.pk, txs: [earlyRefund], btcHeight: 900_005 }), /timeout not yet reached/);

    const goodClaim = signTx(s.chainId, { type: 'HTLC_CLAIM', from: bob.pk, swapId: swap1, preimage: secret1, nonce: 1, fee: '0' }, bob.sk);
    ({ next: s } = mineBlock(s, { miner: miner.pk, txs: [goodClaim], btcHeight: 900_006 }));
    assert.equal(getBalance(s, bob.pk, 0), 100n * UNIT);

    const lateClaim = signTx(s.chainId, { type: 'HTLC_CLAIM', from: bob.pk, swapId: swap2, preimage: secret2, nonce: 2, fee: '0' }, bob.sk);
    assert.throws(() => mineBlock(s, { miner: miner.pk, txs: [lateClaim], btcHeight: 900_011 }), /timed out/);

    const goodRefund = signTx(s.chainId, { type: 'HTLC_REFUND', from: alice.pk, swapId: swap2, nonce: 3, fee: '0' }, alice.sk);
    ({ next: s } = mineBlock(s, { miner: miner.pk, txs: [goodRefund], btcHeight: 900_011 }));
    assert.equal(getBalance(s, alice.pk, 0), 200n * UNIT);
    assertStateConservation(s, V1_TEST_PARAMS);
  });

  it('rejects off-curve HTLC keys, mixed-case/cross-network addresses, wrong keys/secrets, and protects NUMS bytes', () => {
    const alice = keyFor(10);
    const bob = keyFor(11);
    const secret = 'ab'.repeat(32);
    const hashlock = sha256Hex(Buffer.from(secret, 'hex'));

    // x = 5 is NOT a quadratic residue mod p on secp256k1 (5^3 + 7 = 132)
    const offCurve = '0000000000000000000000000000000000000000000000000000000000000005';
    assert.throws(
      () => deriveTaprootHtlc({ alicePubkey: offCurve, bobPubkey: bob.pk, hashlock, timeoutBtcHeight: 100, network: 'signet' }),
      /not a valid secp256k1/,
    );

    const htlc = deriveTaprootHtlc({ alicePubkey: alice.pk, bobPubkey: bob.pk, hashlock, timeoutBtcHeight: 100, network: 'signet' });
    // Mutating returned NUMS copy must not alter subsequent derivations
    const numsCopy = getBip341NumsXOnly();
    numsCopy.fill(0);
    const htlc2 = deriveTaprootHtlc({ alicePubkey: alice.pk, bobPubkey: bob.pk, hashlock, timeoutBtcHeight: 100, network: 'signet' });
    assert.equal(htlc2.address, htlc.address);

    // Mixed-case Bech32m rejected
    const mixedCase = htlc.address.slice(0, 4).toUpperCase() + htlc.address.slice(4);
    assert.throws(() => decodeSegwitAddress(mixedCase), /Mixed-case/);

    // Cross-network destination rejected (mainnet bc1p address on signet HTLC)
    const mainnetHtlc = deriveTaprootHtlc({ alicePubkey: alice.pk, bobPubkey: bob.pk, hashlock, timeoutBtcHeight: 100, network: 'mainnet' });
    const fakeUtxo = { txid: '11'.repeat(32), vout: 0, value: 50_000n, scriptPubKeyHex: htlc.outputScriptHex, confirmations: 1 };
    // Missing scriptPubKeyHex, omitted confirmations, or 0-conf UTXO must be rejected before emitting witness hex
    assert.throws(
      () => buildAndSignHtlcClaimTx({ utxo: { txid: '11'.repeat(32), vout: 0, value: 50_000n }, htlc, secretHex: secret, alicePrivKey: alice.sk, destinationAddress: htlc.address }),
      /scriptPubKeyHex is required/,
    );
    assert.throws(
      () => buildAndSignHtlcClaimTx({ utxo: { txid: '11'.repeat(32), vout: 0, value: 50_000n, scriptPubKeyHex: htlc.outputScriptHex }, htlc, secretHex: secret, alicePrivKey: alice.sk, destinationAddress: htlc.address }),
      /confirmations >= 1/,
    );
    assert.throws(
      () => buildAndSignHtlcClaimTx({ utxo: { ...fakeUtxo, confirmations: 0 }, htlc, secretHex: secret, alicePrivKey: alice.sk, destinationAddress: htlc.address }),
      /confirmations >= 1/,
    );
    assert.throws(
      () => buildAndSignHtlcClaimTx({ utxo: fakeUtxo, htlc, secretHex: secret, alicePrivKey: alice.sk, destinationAddress: mainnetHtlc.address }),
      /network mismatch/,
    );

    // Wrong secret or wrong signing key rejected BEFORE emitting witness hex
    assert.throws(
      () => buildAndSignHtlcClaimTx({ utxo: fakeUtxo, htlc, secretHex: '00'.repeat(32), alicePrivKey: alice.sk, destinationAddress: htlc.address }),
      /does not match contract hashlock/,
    );
    assert.throws(
      () => buildAndSignHtlcClaimTx({ utxo: fakeUtxo, htlc, secretHex: secret, alicePrivKey: bob.sk, destinationAddress: htlc.address }),
      /does not match HTLC claim pubkey/,
    );
    assert.throws(
      () => buildAndSignHtlcRefundTx({ utxo: fakeUtxo, htlc, bobPrivKey: alice.sk, destinationAddress: htlc.address }),
      /does not match HTLC refund pubkey/,
    );
  });

  it('replaces or cancels pending mempool orders using same nonce with higher fee', () => {
    const miner = keyFor(1);
    const alice = keyFor(2);
    let s = createGenesisState(GENESIS_ID, V1_TEST_PARAMS, GENESIS_BTC_H);
    ({ next: s } = mineBlock(s, { miner: miner.pk, btcHeight: 900_001 }));
    ({ next: s } = mineBlock(s, {
      miner: miner.pk,
      txs: [signTx(s.chainId, { type: 'TRANSFER', from: miner.pk, to: alice.pk, tokenId: 0, amount: (100n * UNIT).toString(), nonce: 1, fee: '0' }, miner.sk)],
      btcHeight: 900_002,
    }));

    const txLow = signTx(s.chainId, { type: 'TRANSFER', from: alice.pk, to: miner.pk, tokenId: 0, amount: (50n * UNIT).toString(), nonce: 1, fee: '100' }, alice.sk);
    const txCancel = signTx(s.chainId, { type: 'CANCEL', from: alice.pk, nonce: 1, fee: '500' }, alice.sk);

    const selected = resolvePendingMempool(s, [txLow, txCancel]);
    assert.equal(selected.length, 1);
    assert.equal(selected[0].type, 'CANCEL');

    const { projectedState } = previewPending(s, [txLow, txCancel], 900_003, V1_TEST_PARAMS);
    assert.equal(getBalance(projectedState, alice.pk, 0), 100n * UNIT - 500n);

    // Forged copy reusing a valid tx's sig with modified body & higher fee must NOT bypass signature cache!
    const forgedCopy = { ...txLow, amount: (90n * UNIT).toString(), fee: '999999' };
    const { accepted: safeAccepted } = previewPending(s, [txLow, forgedCopy], 900_003, V1_TEST_PARAMS);
    assert.equal(safeAccepted.length, 1);
    assert.equal(safeAccepted[0].amount, (50n * UNIT).toString());
    assert.equal(safeAccepted[0].fee, '100');
  });

  it('rejects unpinned self-certified checkpoints and syncs pinned inline & multi-page checkpoints across long chains', async () => {
    // Use tiny maxCheckpointPageBytes=600 so Block #4 produces a real MULTI-PAGE checkpoint (totalPages > 1)!
    const params = { ...V1_TEST_PARAMS, checkpointInterval: 4, retargetInterval: 8, powMinBits: 8, maxCheckpointPageBytes: 600 };
    const miner = keyFor(1);
    let s = createGenesisState(GENESIS_ID, params, GENESIS_BTC_H);
    const routes = new Map([
      [`/r/inscription/${GENESIS_ID}`, { id: GENESIS_ID, number: 1, height: GENESIS_BTC_H }],
    ]);

    let tipId = GENESIS_ID;
    let cpBlock = null;
    let cpPages = null;
    for (let i = 1; i <= 6; i++) {
      const btcH = GENESIS_BTC_H + i;
      const txs = i === 2
        ? [2, 3, 4, 5, 6, 7].map((k, idx) =>
            signTx(s.chainId, { type: 'TRANSFER', from: miner.pk, to: keyFor(k).pk, tokenId: 0, amount: (50n * UNIT).toString(), nonce: idx + 1, fee: '0' }, miner.sk),
          )
        : [];
      const { block, next } = mineBlock(s, { miner: miner.pk, txs, btcHeight: btcH, inscriptionNumber: i + 1, params });
      s = next;
      tipId = block.id;
      const bodyWithoutId = { ...block };
      delete bodyWithoutId.id;
      routes.set(`/content/${block.id}`, bodyWithoutId);
      routes.set(`/r/inscription/${block.id}`, { id: block.id, number: i + 1, height: btcH });
      routes.set(`/r/blockhash/${btcH - 1}`, fakeBlockHash(btcH - 1));
      if (i === 4) {
        cpBlock = block;
        cpPages = exportCheckpointPages(s, params.maxCheckpointPageBytes).pages;
      }
    }
    assert.equal(cpBlock.checkpoint.mode, 'paged');
    assert.ok(cpPages.length > 1);
    const companionIds = [];
    for (let p = 1; p < cpPages.length; p++) {
      const pid = sha256Hex(`cp-page-${p}`) + 'i0';
      companionIds.push(pid);
      routes.set(`/content/${pid}`, cpPages[p]);
    }

    const server = createServer((req, res) => {
      const val = routes.get(req.url);
      if (val === undefined) {
        res.writeHead(404).end('not found');
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(val));
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const { port } = server.address();
    try {
      // 1. Without a pinned trustedCheckpoint, sync MUST NOT trust Block #4's self-declared checkpoint (hits maxDepth=3)!
      await assert.rejects(
        () => syncChainFromOrd({ ordUrl: `http://127.0.0.1:${port}`, genesisId: GENESIS_ID, tipId, params, maxDepth: 3 }),
        /exceeded maxDepth/,
      );

      // 2. With an explicit out-of-band pinned trustedCheckpoint + companion pageIds, sync verifies ALL pages against stateRoot!
      const res = await syncChainFromOrd({
        ordUrl: `http://127.0.0.1:${port}`,
        genesisId: GENESIS_ID,
        tipId,
        params,
        maxDepth: 3,
        trustedCheckpoint: {
          blockId: cpBlock.id,
          stateRoot: cpBlock.stateRoot,
          pageIds: companionIds,
        },
      });
      assert.equal(res.bootedFromCheckpoint, true);
      assert.equal(res.replayedBlocks, 2);
      assert.equal(res.blockCount, 6);
      assert.equal(computeStateRoot(res.state, params), computeStateRoot(s, params));

      // 3. Tampered stateRoot pin MUST be rejected!
      await assert.rejects(
        () => syncChainFromOrd({
          ordUrl: `http://127.0.0.1:${port}`,
          genesisId: GENESIS_ID,
          tipId,
          params,
          maxDepth: 3,
          trustedCheckpoint: {
            blockId: cpBlock.id,
            stateRoot: '00'.repeat(32),
            pageIds: companionIds,
          },
        }),
        /stateRoot mismatch/,
      );
    } finally {
      server.close();
    }
  });

  it('extractBitcoinBlockTxids verifies header hash, Merkle root, and SegWit/legacy tx membership', () => {
    const rev32 = (b) => Uint8Array.from(b).reverse();
    const sha256d = (b) => sha256(sha256(b));
    // Legacy coinbase tx (1 input, 1 output)
    const coinbase = concatBytes(
      new Uint8Array([1, 0, 0, 0]),
      new Uint8Array([1]),
      new Uint8Array(32),
      new Uint8Array([0xff, 0xff, 0xff, 0xff]),
      new Uint8Array([2, 0x51, 0x01]),
      new Uint8Array([0xff, 0xff, 0xff, 0xff]),
      new Uint8Array([1]),
      new Uint8Array([0x00, 0xe1, 0xf5, 0x05, 0, 0, 0, 0]),
      new Uint8Array([1, 0x51]),
      new Uint8Array([0, 0, 0, 0]),
    );
    // BIP-144 SegWit/Taproot tx (witness stripped for txid!)
    const swVersion = new Uint8Array([2, 0, 0, 0]);
    const swFlag = new Uint8Array([0x00, 0x01]);
    const swBody = concatBytes(
      new Uint8Array([1]),
      new Uint8Array(32).fill(0x22),
      new Uint8Array([0, 0, 0, 0]),
      new Uint8Array([0]),
      new Uint8Array([0xfd, 0xff, 0xff, 0xff]),
      new Uint8Array([1]),
      new Uint8Array([0x22, 0x02, 0, 0, 0, 0, 0, 0]),
      new Uint8Array([2, 0x51, 0x20]),
    );
    const swWitness = new Uint8Array([1, 4, 0xde, 0xad, 0xbe, 0xef]);
    const swLock = new Uint8Array([0, 0, 0, 0]);
    const swFull = concatBytes(swVersion, swFlag, swBody, swWitness, swLock);
    const swStripped = concatBytes(swVersion, swBody, swLock);

    const cbHash = sha256d(coinbase);
    const swHash = sha256d(swStripped);
    const merkle = sha256d(concatBytes(cbHash, swHash));
    const header = concatBytes(
      new Uint8Array([0, 0, 0, 0x20]),
      new Uint8Array(32).fill(0x11),
      merkle,
      new Uint8Array([0x10, 0x20, 0x30, 0x65]),
      new Uint8Array([0xff, 0xff, 0x7f, 0x20]),
      new Uint8Array([1, 2, 3, 4]),
    );
    const blockHash = bytesToHex(rev32(sha256d(header)));
    const rawBlock = concatBytes(header, new Uint8Array([2]), coinbase, swFull);
    const rawBlockHex = bytesToHex(rawBlock);

    const parsed = extractBitcoinBlockTxids(rawBlockHex, blockHash);
    assert.equal(parsed.blockHash, blockHash);
    assert.equal(parsed.txids.has(bytesToHex(rev32(cbHash))), true);
    assert.equal(parsed.txids.has(bytesToHex(rev32(swHash))), true);
    assert.equal(parsed.txids.has('00'.repeat(32)), false);

    assert.throws(() => extractBitcoinBlockTxids(rawBlockHex, 'ff'.repeat(32)), /does not match expected/);
    const badMerkle = Uint8Array.from(rawBlock);
    badMerkle[36] ^= 0xff;
    assert.throws(() => extractBitcoinBlockTxids(bytesToHex(badMerkle)), /Merkle root/);
  });
});

describe('Signet production parameters and inscription build CLI', () => {
  it('V1_SIGNET_PARAMS inherits mainnet monetary safety with Signet PoW/checkpoint cadence', () => {
    assert.equal(V1_SIGNET_PARAMS.powMinBits, 16);
    assert.equal(V1_SIGNET_PARAMS.retargetInterval, 18);
    assert.equal(V1_SIGNET_PARAMS.checkpointInterval, 24);
    assert.equal(V1_SIGNET_PARAMS.initialBlockReward, V1_MAINNET_PARAMS.initialBlockReward);
    assert.equal(V1_SIGNET_PARAMS.halvingInterval, V1_MAINNET_PARAMS.halvingInterval);
    assert.equal(V1_SIGNET_PARAMS.maxSupply, V1_MAINNET_PARAMS.maxSupply);
    assert.equal(V1_SIGNET_PARAMS.launchFee, V1_MAINNET_PARAMS.launchFee);
    assert.equal(V1_SIGNET_PARAMS.tradeFeeBps, V1_MAINNET_PARAMS.tradeFeeBps);
    assert.equal(V1_SIGNET_PARAMS.htlcSafeMarginBtcBlocks, V1_MAINNET_PARAMS.htlcSafeMarginBtcBlocks);

    const g = createGenesisState(GENESIS_ID, V1_SIGNET_PARAMS, 250_000);
    assert.equal(nextTarget(g, V1_SIGNET_PARAMS), bitsToTarget(16));
  });

  it('Signet miner CLI uses V1_SIGNET_PARAMS matching the built Signet UI', async () => {
    const miner = keyFor(55);
    const signetGenesis = '0000000000000000000000000000000000000000000000000000000000000042i0';
    const gSig = createGenesisState(signetGenesis, V1_SIGNET_PARAMS, 250_000);
    const sigBlk = mineBlock(gSig, {
      miner: miner.pk,
      btcHeight: 250_001,
      inscriptionNumber: 500,
      params: V1_SIGNET_PARAMS,
    });
    const gWeak = createGenesisState(signetGenesis, V1_TEST_PARAMS, 250_000);
    // Construct a block that passes 8-bit V1_TEST_PARAMS but fails 16-bit V1_SIGNET_PARAMS!
    let weakId = null;
    for (let n = 0; n < 200_000; n++) {
      const cand = sha256Hex(`weak-sig-${n}`) + 'i0';
      if (meetsTarget(cand, bitsToTarget(8)) && !meetsTarget(cand, bitsToTarget(16))) {
        weakId = cand;
        break;
      }
    }
    const weakBlk = mineBlock(gWeak, {
      miner: miner.pk,
      btcHeight: 250_001,
      inscriptionNumber: 501,
      id: weakId,
      params: V1_TEST_PARAMS,
    });

    const server = createServer((req, res) => {
      res.setHeader('content-type', 'application/json');
      if (req.url === '/r/blockheight') return res.end('250001');
      if (req.url === '/r/blockhash/250000') return res.end(JSON.stringify(fakeBlockHash(250_000)));
      if (req.url === '/r/blockhash/250001') return res.end(JSON.stringify(fakeBlockHash(250_001)));
      if (req.url === `/r/inscription/${signetGenesis}`) return res.end(JSON.stringify({ height: 250_000, number: 499 }));
      if (req.url === `/content/${signetGenesis}`) {
        return res.end(JSON.stringify(buildGenesisDoc('signet', V1_SIGNET_PARAMS)));
      }
      if (req.url === `/r/inscription/${sigBlk.block.id}`) return res.end(JSON.stringify({ height: 250_001, number: 500 }));
      if (req.url === `/content/${sigBlk.block.id}`) return res.end(JSON.stringify(sigBlk.block));
      if (req.url === `/r/inscription/${weakBlk.block.id}`) return res.end(JSON.stringify({ height: 250_001, number: 501 }));
      if (req.url === `/content/${weakBlk.block.id}`) return res.end(JSON.stringify(weakBlk.block));
      res.statusCode = 404;
      res.end('not found');
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    try {
      const ordUrl = `http://127.0.0.1:${server.address().port}`;
      const ok = await runMinerOnce({
        network: 'signet',
        'sync-only': true,
        'ord-url': ordUrl,
        genesis: signetGenesis,
        tip: sigBlk.block.id,
      });
      assert.equal(ok.height, 1);
      assert.equal(ok.tipId, sigBlk.block.id);

      await assert.rejects(
        () => runMinerOnce({
          network: 'signet',
          'sync-only': true,
          'ord-url': ordUrl,
          genesis: signetGenesis,
          tip: weakBlk.block.id,
        }),
        /fails PoW target/,
      );
    } finally {
      server.close();
    }
  });

  it('build-inscriptions.mjs validates flags, requires explicit Signet Entmoot choice, handles # paths, and cleans stale files', () => {
    const tmpRoot = mkdtempSync(join(tmpdir(), 'eyezero-build-test-'));
    const validId = '0'.repeat(63) + '1i0';
    const validI1 = '0'.repeat(63) + '2i1';
    try {
      // Unknown flag rejected
      assert.throws(
        () => execFileSync(process.execPath, ['scripts/build-inscriptions.mjs', '--network', 'signet', '--offline', '--genesiss', validId], { stdio: 'pipe' }),
        /Unknown option: --genesiss/,
      );
      // Empty supplied pin values rejected
      assert.throws(
        () => execFileSync(process.execPath, ['scripts/build-inscriptions.mjs', '--network', 'signet', '--offline', '--genesis', ''], { stdio: 'pipe' }),
        /requires a non-empty value/,
      );
      assert.throws(
        () => execFileSync(process.execPath, ['scripts/build-inscriptions.mjs', '--network', 'signet', '--offline', '--initial-tip', ''], { stdio: 'pipe' }),
        /requires a non-empty value/,
      );
      // Signet refuses to silently ship the 64-use demo invite
      assert.throws(
        () => execFileSync(process.execPath, ['scripts/build-inscriptions.mjs', '--network', 'signet', '--out', join(tmpRoot, 'no-cfg')], { stdio: 'pipe' }),
        /refusing to silently bundle the 64-use demo invite/,
      );
      // Non-genesis i1 initial-tip rejected
      assert.throws(
        () => execFileSync(
          process.execPath,
          ['scripts/build-inscriptions.mjs', '--network', 'signet', '--offline', '--genesis', validId, '--initial-tip', validI1],
          { stdio: 'pipe' },
        ),
        /must end in i0/,
      );
      // Path with '#' works, explicit --entmoot-config writes entmoot-config.json, and rebuilding with --entmoot-cfg-id removes stale entmoot-config.json
      const hashOut = join(tmpRoot, 'signet#dry');
      const prodCfgPath = join(tmpRoot, 'prod-entmoot.json');
      writeFileSync(prodCfgPath, JSON.stringify({ groupId: '11'.repeat(32), addr: '/ip4/127.0.0.1/udp/9/webrtc-direct', invite: {} }));
      execFileSync(
        process.execPath,
        ['scripts/build-inscriptions.mjs', '--network', 'signet', '--genesis', validId, '--entmoot-config', prodCfgPath, '--out', hashOut],
        { stdio: 'pipe' },
      );
      assert.equal(existsSync(join(hashOut, 'entmoot-config.json')), true);

      execFileSync(
        process.execPath,
        ['scripts/build-inscriptions.mjs', '--network', 'signet', '--genesis', validId, '--entmoot-cfg-id', validId, '--out', hashOut],
        { stdio: 'pipe' },
      );
      assert.equal(existsSync(join(hashOut, 'g-rules.js')), true);
      assert.equal(existsSync(join(hashOut, 'index.html')), true);
      assert.equal(existsSync(join(hashOut, 'entmoot-config.json')), false);
    } finally {
      rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it('LAUNCH metadata (desc/web/x) binds tokenId, round-trips checkpoints, and rejects XSS/bad schemes across 200 seeded inputs', () => {
    const miner = keyFor(70);
    const creator = keyFor(71);
    let s = createGenesisState(GENESIS_ID, V1_TEST_PARAMS, GENESIS_BTC_H);
    s = mineBlock(s, { miner: miner.pk, btcHeight: GENESIS_BTC_H + 1, inscriptionNumber: 10 }).next;
    s = mineBlock(s, {
      miner: miner.pk,
      btcHeight: GENESIS_BTC_H + 2,
      inscriptionNumber: 11,
      txs: [signTx(s.chainId, { type: 'TRANSFER', from: miner.pk, to: creator.pk, tokenId: 0, amount: (100n * UNIT).toString(), nonce: 1, fee: '0' }, miner.sk)],
    }).next;

    const launchBody = {
      type: 'LAUNCH',
      from: creator.pk,
      ticker: 'META',
      name: 'Meta Coin',
      artId: GENESIS_ID,
      desc: 'Fair Bitcoin token with on-chain metadata.',
      web: 'eyezero.themartian.app/meta',
      x: 'eyezero_btc',
      initialBuy: (10n * UNIT).toString(),
      nonce: 1,
      fee: '0',
    };
    const tidWithMeta = computeTokenId(s.chainId, launchBody);
    const tidWithoutMeta = computeTokenId(s.chainId, { ...launchBody, desc: '', web: '', x: '' });
    assert.notEqual(tidWithMeta, tidWithoutMeta, 'Metadata must bind into immutable tokenId');

    const res = mineBlock(s, {
      miner: miner.pk,
      btcHeight: GENESIS_BTC_H + 3,
      inscriptionNumber: 12,
      txs: [signTx(s.chainId, launchBody, creator.sk)],
    });
    const tok = res.next.tokens.get(tidWithMeta);
    assert.ok(tok);
    assert.equal(tok.desc, launchBody.desc);
    assert.equal(tok.web, launchBody.web);
    assert.equal(tok.x, launchBody.x);

    // Round-trip through checkpoint pages
    const { pages, stateRoot } = exportCheckpointPages(res.next);
    const restored = importCheckpointPages(pages, { tipId: res.block.id, tipBtcHeight: GENESIS_BTC_H + 3, expectedStateRoot: stateRoot });
    const rTok = restored.tokens.get(tidWithMeta);
    assert.equal(rTok.desc, launchBody.desc);
    assert.equal(rTok.web, launchBody.web);
    assert.equal(rTok.x, launchBody.x);

    // Deterministic seeded fuzz pass (200 cases) asserting bad schemes, HTML, and oversized fields are rejected
    let seed = 0x51a7c0de;
    const rand = () => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    const badWebs = ['javascript:alert(1)', 'data:text/html,<svg>', 'http://insecure.example', 'https://with-scheme.example', 'bad.example/<script>', 'localhost', 'ftp://foo.bar'];
    const badDescs = ['hello <img src=x>', 'bad & entity', 'quote "test"', "single 'quote'", 'back`tick', 'a'.repeat(161), 'ctrl\x07char'];
    const badXs = ['@leading_at', 'way_too_long_handle_16', 'bad-dash', 'bad space', '<xss>'];
    for (let i = 0; i < 200; i++) {
      const kind = i % 3;
      if (kind === 0) {
        const w = badWebs[Math.floor(rand() * badWebs.length)];
        assert.throws(() => validateLaunchMetadata({ ticker: 'OK', name: 'Valid', artId: '', web: w }, V1_TEST_PARAMS));
      } else if (kind === 1) {
        const d = badDescs[Math.floor(rand() * badDescs.length)];
        assert.throws(() => validateLaunchMetadata({ ticker: 'OK', name: 'Valid', artId: '', desc: d }, V1_TEST_PARAMS));
      } else {
        const x = badXs[Math.floor(rand() * badXs.length)];
        assert.throws(() => validateLaunchMetadata({ ticker: 'OK', name: 'Valid', artId: '', x }, V1_TEST_PARAMS));
      }
    }
  });

  it('signSwapQuote and verifySwapQuote authenticate P2P swap orderbook quotes', () => {
    const maker = keyFor(80);
    const other = keyFor(81);
    const chainId = GENESIS_ID.slice(0, 16);
    const q = signSwapQuote(chainId, {
      id: 'q_test_1',
      maker: maker.pk,
      side: 'SELL_I0',
      rateSatsPerI0: '1420',
      minI0: (1n * UNIT).toString(),
      maxI0: (100n * UNIT).toString(),
      network: 'signet',
      expiresAt: 2_000_000_000,
    }, maker.sk);
    assert.equal(verifySwapQuote(chainId, q), true);
    assert.equal(verifySwapQuote(chainId, { ...q, rateSatsPerI0: '1400' }), false);
    assert.equal(verifySwapQuote(chainId, { ...q, maker: other.pk }), false);
    assert.equal(verifySwapQuote('deadbeef00000000', q), false);
    assert.throws(() => signSwapQuote(chainId, { ...q, minI0: (200n * UNIT).toString(), maxI0: (100n * UNIT).toString() }, maker.sk), /maxI0 < minI0/);
  });

  it('signSwapFill and verifySwapFill cryptographically bind agreed BTC sats, quote, and HTLC escrow', () => {
    const maker = keyFor(82);
    const taker = keyFor(83);
    const chainId = GENESIS_ID.slice(0, 16);
    const q = signSwapQuote(chainId, {
      id: 'q_fill_1',
      maker: maker.pk,
      side: 'BUY_I0',
      rateSatsPerI0: '1385',
      minI0: (1n * UNIT).toString(),
      maxI0: (180n * UNIT).toString(),
      network: 'signet',
      expiresAt: 2_000_000_000,
    }, maker.sk);
    const swapId = computeSwapId(chainId, taker.pk, 1);
    const hashlock = sha256Hex('preimage-secret-test');
    const i0Amount = 25n * UNIT;
    const btcSats = (i0Amount * 1385n) / UNIT;
    const fill = signSwapFill(chainId, {
      id: 'fill_test_1',
      quoteId: q.id,
      quoteSig: q.sig,
      maker: maker.pk,
      taker: taker.pk,
      side: 'SELL_I0',
      rateSatsPerI0: q.rateSatsPerI0,
      i0Amount: i0Amount.toString(),
      btcSats: btcSats.toString(),
      network: 'signet',
      swapId,
      hashlock,
      expiresAt: 2_000_000_000,
    }, taker.sk);
    assert.equal(verifySwapFill(chainId, fill), true);
    assert.equal(verifySwapFill(chainId, { ...fill, btcSats: (btcSats + 1n).toString() }), false);
    assert.equal(verifySwapFill(chainId, { ...fill, quoteId: 'q_other' }), false);
    assert.equal(verifySwapFill(chainId, { ...fill, swapId: 'ab'.repeat(32) }), false);
    assert.equal(verifySwapFill('deadbeef00000000', fill), false);
    assert.throws(() => signSwapFill(chainId, { ...fill, taker: maker.pk }, maker.sk), /maker and taker must differ/);
    assert.throws(() => signSwapFill(chainId, { ...fill, btcSats: '999999' }, taker.sk), /does not match/);
    assert.throws(() => signSwapFill(chainId, { ...fill, hashlock: undefined }, taker.sk), /set together/);

    // BUY_I0 fill (no swapId/hashlock yet) + maker completion bind (signedBy: 'maker') both verify cleanly
    const buyFill = signSwapFill(chainId, {
      id: 'fill_buy_1',
      quoteId: q.id,
      quoteSig: q.sig,
      maker: maker.pk,
      taker: taker.pk,
      side: 'BUY_I0',
      rateSatsPerI0: q.rateSatsPerI0,
      i0Amount: i0Amount.toString(),
      btcSats: btcSats.toString(),
      network: 'signet',
      expiresAt: 2_000_000_000,
    }, taker.sk);
    assert.equal(verifySwapFill(chainId, buyFill), true);

    const makerSwapId = computeSwapId(chainId, maker.pk, 1);
    const makerBind = signSwapFill(chainId, {
      id: 'bind_maker_1',
      signedBy: 'maker',
      quoteId: q.id,
      quoteSig: q.sig,
      takerFillId: buyFill.id,
      takerFillSig: buyFill.sig,
      maker: maker.pk,
      taker: taker.pk,
      side: 'BUY_I0',
      rateSatsPerI0: q.rateSatsPerI0,
      i0Amount: i0Amount.toString(),
      btcSats: btcSats.toString(),
      network: 'signet',
      swapId: makerSwapId,
      hashlock,
      expiresAt: 2_000_000_000,
    }, maker.sk);
    assert.equal(verifySwapFill(chainId, makerBind), true);
    assert.equal(verifySwapFill(chainId, { ...makerBind, takerFillSig: '00'.repeat(64) }), false);
    assert.equal(verifySwapFill(chainId, { ...makerBind, sig: buyFill.sig }), false);
    assert.throws(() => signSwapFill(chainId, { ...makerBind, swapId: undefined, hashlock: undefined }, maker.sk), /requires swapId and hashlock/);
  });

  it('computeBlockTradeStats matches exact settled gross turnover and uniform clearing price', () => {
    const miner = keyFor(84);
    const alice = keyFor(85);
    const bob = keyFor(86);
    let state = createGenesisState(GENESIS_ID, V1_TEST_PARAMS, GENESIS_BTC_H);
    state = mineBlock(state, { miner: miner.pk, btcHeight: GENESIS_BTC_H + 1 }).next;

    const txs2 = [
      signTx(state.chainId, { type: 'TRANSFER', from: miner.pk, to: alice.pk, tokenId: I0_TOKEN_ID, amount: (400n * UNIT).toString(), nonce: 1, fee: '0' }, miner.sk),
      signTx(state.chainId, { type: 'TRANSFER', from: miner.pk, to: bob.pk, tokenId: I0_TOKEN_ID, amount: (400n * UNIT).toString(), nonce: 2, fee: '0' }, miner.sk),
    ];
    state = mineBlock(state, { miner: miner.pk, txs: txs2, btcHeight: GENESIS_BTC_H + 2 }).next;

    const launchTx = signTx(state.chainId, { type: 'LAUNCH', from: bob.pk, ticker: 'EXACT', name: 'Exact Batch', artId: '', initialBuy: (100n * UNIT).toString(), nonce: 1, fee: '0' }, bob.sk);
    const tid = computeTokenId(state.chainId, launchTx);
    state = mineBlock(state, { miner: miner.pk, txs: [launchTx], btcHeight: GENESIS_BTC_H + 3 }).next;

    const bobTok = getBalance(state, bob.pk, tid);
    const sellAmt = bobTok / 2n;
    const buyAmt = 60n * UNIT;
    const txs4 = [
      signTx(state.chainId, { type: 'BUY', from: alice.pk, tokenId: tid, i0In: buyAmt.toString(), minTokOut: '0', nonce: 1, fee: '0' }, alice.sk),
      signTx(state.chainId, { type: 'SELL', from: bob.pk, tokenId: tid, tokIn: sellAmt.toString(), minI0Out: '0', nonce: 2, fee: '0' }, bob.sk),
    ];
    const prev = state;
    const { block: b4, next } = mineBlock(state, { miner: miner.pk, txs: txs4, btcHeight: GENESIS_BTC_H + 4 });

    const st = computeBlockTradeStats(prev, b4.txs, V1_TEST_PARAMS).get(tid);
    const tokPre = prev.tokens.get(tid);
    const tokPost = next.tokens.get(tid);
    const expectedSettledSellGross = tokPre.realI0 + st.netBuyI0 + st.lpFeeI0 - tokPost.realI0;
    assert.equal(st.settledSellGrossI0, expectedSettledSellGross);
    assert.ok(st.lpFeeI0 > 0n, 'expected positive auto-deepening LP fee on BUY+SELL batch');
    assert.equal(st.grossVolI0, buyAmt + expectedSettledSellGross);
    const expectedClear = Number(tokPre.virtualI0 + tokPre.realI0 + st.netBuyI0) / Number(tokPre.realTok + sellAmt);
    assert.equal(st.clearPrice, expectedClear);
  });

  it('resolvePendingMempool and previewPending allow same-block BUY on a pending LAUNCH regardless of pubkey order, and drop BUY on RBF CANCEL', () => {
    const miner = keyFor(90);
    // Pick two users and ensure buyerPubkey < launcherPubkey to prove pubkey sorting cannot block same-block BUY!
    const u1 = keyFor(91);
    const u2 = keyFor(92);
    const [buyer, launcher] = u1.pk < u2.pk ? [u1, u2] : [u2, u1];
    assert.ok(buyer.pk < launcher.pk);

    let state = createGenesisState(GENESIS_ID, V1_TEST_PARAMS, GENESIS_BTC_H);
    state = mineBlock(state, { miner: miner.pk, btcHeight: GENESIS_BTC_H + 1 }).next;
    const fundTxs = [
      signTx(state.chainId, { type: 'TRANSFER', from: miner.pk, to: launcher.pk, tokenId: I0_TOKEN_ID, amount: (200n * UNIT).toString(), nonce: 1, fee: '0' }, miner.sk),
      signTx(state.chainId, { type: 'TRANSFER', from: miner.pk, to: buyer.pk, tokenId: I0_TOKEN_ID, amount: (200n * UNIT).toString(), nonce: 2, fee: '0' }, miner.sk),
    ];
    state = mineBlock(state, { miner: miner.pk, txs: fundTxs, btcHeight: GENESIS_BTC_H + 2 }).next;

    const launchTx = signTx(state.chainId, {
      type: 'LAUNCH', from: launcher.pk, ticker: 'INST', name: 'Instant Token', artId: '',
      initialBuy: (10n * UNIT).toString(), nonce: 1, fee: '0',
    }, launcher.sk);
    const tid = computeTokenId(state.chainId, launchTx);
    const buyTx = signTx(state.chainId, {
      type: 'BUY', from: buyer.pk, tokenId: tid, i0In: (10n * UNIT).toString(), minTokOut: '1', nonce: 1, fee: '0',
    }, buyer.sk);

    // 1. Even though buyer.pk < launcher.pk, resolvePendingMempool orders LAUNCH before BUY!
    const resolved = resolvePendingMempool(state, [buyTx, launchTx]);
    assert.deepEqual(resolved.map((t) => t.type), ['LAUNCH', 'BUY']);

    // 2. previewPending + applyBlock clear BOTH initialBuy and buyer's same-block BUY at the exact same uniform price!
    const { accepted, projectedState } = previewPending(state, [buyTx, launchTx], GENESIS_BTC_H + 3, V1_TEST_PARAMS);
    assert.equal(accepted.length, 2);
    const launcherTok = getBalance(projectedState, launcher.pk, tid);
    const buyerTok = getBalance(projectedState, buyer.pk, tid);
    assert.ok(buyerTok > 0n);
    assert.equal(buyerTok, launcherTok, 'Creator initialBuy and same-block buyer with equal I0 must receive identical token count (0% MEV)');

    const { next: confirmed } = mineBlock(state, { miner: miner.pk, txs: accepted, btcHeight: GENESIS_BTC_H + 3 });
    assert.equal(getBalance(confirmed, buyer.pk, tid), buyerTok);
    assert.equal(getBalance(confirmed, launcher.pk, tid), launcherTok);

    // 3. Mutual same-block launches (each sender launches one token and buys the other's pending launch!)
    const launchA = signTx(state.chainId, { type: 'LAUNCH', from: buyer.pk, ticker: 'MUTA', name: 'Mutual A', artId: '', initialBuy: '0', nonce: 1, fee: '0' }, buyer.sk);
    const launchB = signTx(state.chainId, { type: 'LAUNCH', from: launcher.pk, ticker: 'MUTB', name: 'Mutual B', artId: '', initialBuy: '0', nonce: 1, fee: '0' }, launcher.sk);
    const tidA = computeTokenId(state.chainId, launchA);
    const tidB = computeTokenId(state.chainId, launchB);
    const buyB = signTx(state.chainId, { type: 'BUY', from: buyer.pk, tokenId: tidB, i0In: (5n * UNIT).toString(), minTokOut: '1', nonce: 2, fee: '0' }, buyer.sk);
    const buyA = signTx(state.chainId, { type: 'BUY', from: launcher.pk, tokenId: tidA, i0In: (5n * UNIT).toString(), minTokOut: '1', nonce: 2, fee: '0' }, launcher.sk);
    const mutPreview = previewPending(state, [buyA, buyB, launchB, launchA], GENESIS_BTC_H + 3, V1_TEST_PARAMS);
    assert.equal(mutPreview.accepted.length, 4);
    assert.ok(getBalance(mutPreview.projectedState, buyer.pk, tidB) > 0n);
    assert.ok(getBalance(mutPreview.projectedState, launcher.pk, tidA) > 0n);

    // 4. If launcher cancels LAUNCH via RBF CANCEL, buyer's pending BUY is cleanly dropped and buyer keeps 100% of I0!
    const cancelLaunch = signTx(state.chainId, { type: 'CANCEL', from: launcher.pk, nonce: 1, fee: '1000' }, launcher.sk);
    const afterCancel = previewPending(state, [launchTx, cancelLaunch, buyTx], GENESIS_BTC_H + 3, V1_TEST_PARAMS);
    assert.equal(afterCancel.accepted.length, 1);
    assert.equal(afterCancel.accepted[0].type, 'CANCEL');
    assert.equal(afterCancel.dropped.length, 1);
    assert.equal(afterCancel.dropped[0].tx.sig, buyTx.sig);
    assert.equal(getBalance(afterCancel.projectedState, buyer.pk, I0_TOKEN_ID), 200n * UNIT);
    assert.equal(afterCancel.projectedState.tokens.has(tid), false);

    // 5. LAUNCH behind a phase-2 BUY/SELL nonce on the launcher still unblocks a lower-pk same-block buyer!
    const existingTokId = tid;
    const stateWithExisting = confirmed; // launcher & buyer both hold existingTokId at nonce 1!
    const launcherSell = signTx(stateWithExisting.chainId, {
      type: 'SELL', from: launcher.pk, tokenId: existingTokId, tokIn: (100n * UNIT).toString(), minI0Out: '0', nonce: 2, fee: '0',
    }, launcher.sk);
    const launchBehindTrade = signTx(stateWithExisting.chainId, {
      type: 'LAUNCH', from: launcher.pk, ticker: 'BEHIND', name: 'Behind Trade', artId: '', initialBuy: (5n * UNIT).toString(), nonce: 3, fee: '0',
    }, launcher.sk);
    const tidBehind = computeTokenId(stateWithExisting.chainId, launchBehindTrade);
    const loBuyBehind = signTx(stateWithExisting.chainId, {
      type: 'BUY', from: buyer.pk, tokenId: tidBehind, i0In: (5n * UNIT).toString(), minTokOut: '1', nonce: 2, fee: '0',
    }, buyer.sk);
    const behindRes = previewPending(stateWithExisting, [loBuyBehind, launcherSell, launchBehindTrade], GENESIS_BTC_H + 4, V1_TEST_PARAMS);
    assert.equal(behindRes.accepted.length, 3, 'Lower-pk BUY must wait for launcher SELL -> LAUNCH instead of being dropped');
    assert.deepEqual(behindRes.accepted.map((t) => t.type), ['SELL', 'LAUNCH', 'BUY']);
    assert.ok(getBalance(behindRes.projectedState, buyer.pk, tidBehind) > 0n);

    // 6. Same-block HTLC_LOCK -> HTLC_CLAIM settles even when claimer.pk < locker.pk!
    const preimage = '33'.repeat(32);
    const hashlock = sha256Hex(new Uint8Array(32).fill(0x33));
    const lockTx = signTx(state.chainId, {
      type: 'HTLC_LOCK', from: launcher.pk, recipient: buyer.pk, amount: (20n * UNIT).toString(),
      hashlock, timeoutBtcHeight: GENESIS_BTC_H + 50, nonce: 1, fee: '0',
    }, launcher.sk);
    const sid = computeSwapId(state.chainId, launcher.pk, 1);
    const claimTx = signTx(state.chainId, {
      type: 'HTLC_CLAIM', from: buyer.pk, swapId: sid, preimage, nonce: 1, fee: '0',
    }, buyer.sk);
    const htlcRes = previewPending(state, [claimTx, lockTx], GENESIS_BTC_H + 3, V1_TEST_PARAMS);
    assert.equal(htlcRes.accepted.length, 2, 'Same-block HTLC_CLAIM must wait for HTLC_LOCK even when claimer.pk < locker.pk');
    assert.deepEqual(htlcRes.accepted.map((t) => t.type), ['HTLC_LOCK', 'HTLC_CLAIM']);
    assert.equal(getBalance(htlcRes.projectedState, buyer.pk, I0_TOKEN_ID), 220n * UNIT);
    const { next: htlcConfirmed } = mineBlock(state, { miner: miner.pk, txs: htlcRes.accepted, btcHeight: GENESIS_BTC_H + 3 });
    assert.equal(getBalance(htlcConfirmed, buyer.pk, I0_TOKEN_ID), 220n * UNIT);

    // 7. Zero-padded initialBuy ("00") behind a phase-2 HTLC_LOCK derives exact consensus tokenId and unblocks lower-pk BUY!
    const zpLock = signTx(state.chainId, {
      type: 'HTLC_LOCK', from: launcher.pk, recipient: buyer.pk, amount: (10n * UNIT).toString(),
      hashlock, timeoutBtcHeight: GENESIS_BTC_H + 50, nonce: 1, fee: '0',
    }, launcher.sk);
    const zpLaunch = signTx(state.chainId, {
      type: 'LAUNCH', from: launcher.pk, ticker: 'ZPAD', name: 'Zero Padded', artId: '',
      initialBuy: '00', nonce: 2, fee: '0',
    }, launcher.sk);
    const zpTid = computeTokenId(state.chainId, zpLaunch);
    const zpBuy = signTx(state.chainId, {
      type: 'BUY', from: buyer.pk, tokenId: zpTid, i0In: (5n * UNIT).toString(), minTokOut: '1', nonce: 1, fee: '0',
    }, buyer.sk);
    const zpRes = previewPending(state, [zpBuy, zpLock, zpLaunch], GENESIS_BTC_H + 3, V1_TEST_PARAMS);
    assert.equal(zpRes.accepted.length, 3, 'Lower-pk BUY must wait for LOCK -> zero-padded LAUNCH');
    assert.deepEqual(zpRes.accepted.map((t) => t.type), ['HTLC_LOCK', 'LAUNCH', 'BUY']);
    const { next: zpConfirmed } = mineBlock(state, { miner: miner.pk, txs: zpRes.accepted, btcHeight: GENESIS_BTC_H + 3 });
    assert.ok(getBalance(zpConfirmed, buyer.pk, zpTid) > 0n);
  });

  it('resolvePendingMempool keeps HTLC_LOCK in phase 2 so a lower-pk BUY credits creator royalties before creator HTLC_LOCK', () => {
    const miner = keyFor(93);
    const u1 = keyFor(94);
    const u2 = keyFor(95);
    const [buyer, creator] = u1.pk < u2.pk ? [u1, u2] : [u2, u1];
    assert.ok(buyer.pk < creator.pk);

    let state = createGenesisState(GENESIS_ID, V1_TEST_PARAMS, GENESIS_BTC_H);
    state = mineBlock(state, { miner: miner.pk, btcHeight: GENESIS_BTC_H + 1 }).next;
    const fundTxs = [
      signTx(state.chainId, { type: 'TRANSFER', from: miner.pk, to: creator.pk, tokenId: I0_TOKEN_ID, amount: (50n * UNIT).toString(), nonce: 1, fee: '0' }, miner.sk),
      signTx(state.chainId, { type: 'TRANSFER', from: miner.pk, to: buyer.pk, tokenId: I0_TOKEN_ID, amount: (200n * UNIT).toString(), nonce: 2, fee: '0' }, miner.sk),
    ];
    state = mineBlock(state, { miner: miner.pk, txs: fundTxs, btcHeight: GENESIS_BTC_H + 2 }).next;

    const launchTx = signTx(state.chainId, {
      type: 'LAUNCH', from: creator.pk, ticker: 'ROY1', name: 'Royalty Token', artId: '', initialBuy: '0', nonce: 1, fee: '0',
    }, creator.sk);
    const tokId = computeTokenId(state.chainId, launchTx);
    state = mineBlock(state, { miner: miner.pk, txs: [launchTx], btcHeight: GENESIS_BTC_H + 3 }).next;

    const creatorBal = getBalance(state, creator.pk, I0_TOKEN_ID);
    const hashlock = sha256Hex(new Uint8Array(32).fill(0x44));
    const feeBuy = signTx(state.chainId, {
      type: 'BUY', from: buyer.pk, tokenId: tokId, i0In: (100n * UNIT).toString(), minTokOut: '1', nonce: 1, fee: '0',
    }, buyer.sk);
    const lockUsingRoyalty = signTx(state.chainId, {
      type: 'HTLC_LOCK', from: creator.pk, recipient: buyer.pk, amount: (creatorBal + 1n).toString(),
      hashlock, timeoutBtcHeight: GENESIS_BTC_H + 50, nonce: 2, fee: '0',
    }, creator.sk);
    const res = previewPending(state, [lockUsingRoyalty, feeBuy], GENESIS_BTC_H + 4, V1_TEST_PARAMS);
    assert.equal(res.accepted.length, 2, 'Lower-pk BUY must credit creator fee before higher-pk creator HTLC_LOCK');
    assert.deepEqual(res.accepted.map((t) => t.type), ['BUY', 'HTLC_LOCK']);
    const { next: confirmed } = mineBlock(state, { miner: miner.pk, txs: res.accepted, btcHeight: GENESIS_BTC_H + 4 });
    assert.equal(confirmed.htlcs.size, 1);
  });

  it('Hybrid fee model splits launch fees (50/50) and trade fees (0.5% treasury / 0.5% creator / 0.25% miner + optional referrer) with exact conservation', () => {
    const miner = keyFor(96);
    const treasury = keyFor(97);
    const creator = keyFor(98);
    const trader = keyFor(99);
    const referrer = keyFor(100);
    const hybridParams = Object.freeze({
      ...V1_TEST_PARAMS,
      protocolTreasuryPubkey: treasury.pk,
    });

    let state = createGenesisState(GENESIS_ID, hybridParams, GENESIS_BTC_H);
    state = mineBlock(state, { miner: miner.pk, btcHeight: GENESIS_BTC_H + 1, params: hybridParams }).next;
    const fundTxs = [
      signTx(state.chainId, { type: 'TRANSFER', from: miner.pk, to: creator.pk, tokenId: I0_TOKEN_ID, amount: (200n * UNIT).toString(), nonce: 1, fee: '0' }, miner.sk),
      signTx(state.chainId, { type: 'TRANSFER', from: miner.pk, to: trader.pk, tokenId: I0_TOKEN_ID, amount: (200n * UNIT).toString(), nonce: 2, fee: '0' }, miner.sk),
    ];
    state = mineBlock(state, { miner: miner.pk, txs: fundTxs, btcHeight: GENESIS_BTC_H + 2, params: hybridParams }).next;

    // 1. LAUNCH with initialBuy=0 splits 10 I0 launch fee 50/50 (5 I0 treasury, 5 I0 miner)
    const lf = splitLaunchFee(hybridParams);
    assert.equal(lf.protocolFee, 5n * UNIT);
    assert.equal(lf.minerFee, 5n * UNIT);
    const launchTx = signTx(state.chainId, {
      type: 'LAUNCH', from: creator.pk, ticker: 'HYBR', name: 'Hybrid Coin', artId: '', initialBuy: '0', nonce: 1, fee: '0',
    }, creator.sk);
    const tokId = computeTokenId(state.chainId, launchTx);
    state = mineBlock(state, { miner: miner.pk, txs: [launchTx], btcHeight: GENESIS_BTC_H + 3, params: hybridParams }).next;
    assert.equal(getBalance(state, treasury.pk, I0_TOKEN_ID), 5n * UNIT);

    // 2. BUY 100 I0 with 25 bps (0.25%) referrer fee:
    //    0.30 I0 auto-LP + 0.35 I0 treasury + 0.35 I0 creator + 0.25 I0 miner + 0.25 I0 referrer = 1.50 I0 total fee
    const buyAmt = 100n * UNIT;
    const buySplit = splitTradeFee(buyAmt, hybridParams, 25n);
    assert.equal(buySplit.lpFee, (buyAmt * 30n) / 10_000n);
    assert.equal(buySplit.protocolFee, (buyAmt * 35n) / 10_000n);
    assert.equal(buySplit.creatorFee, (buyAmt * 35n) / 10_000n);
    assert.equal(buySplit.minerFee, (buyAmt * 25n) / 10_000n);
    assert.equal(buySplit.referrerFee, (buyAmt * 25n) / 10_000n);
    assert.equal(buySplit.totalFee, (buyAmt * 150n) / 10_000n);

    const creatorBefore = getBalance(state, creator.pk, I0_TOKEN_ID);
    const treasuryBefore = getBalance(state, treasury.pk, I0_TOKEN_ID);
    const realI0Before = state.tokens.get(tokId).realI0;
    const buyTx = signTx(state.chainId, {
      type: 'BUY', from: trader.pk, tokenId: tokId, i0In: buyAmt.toString(), minTokOut: '1',
      referrer: referrer.pk, refFeeBps: 25, nonce: 1, fee: '0',
    }, trader.sk);
    state = mineBlock(state, { miner: miner.pk, txs: [buyTx], btcHeight: GENESIS_BTC_H + 4, params: hybridParams }).next;
    assert.equal(getBalance(state, treasury.pk, I0_TOKEN_ID) - treasuryBefore, buySplit.protocolFee);
    assert.equal(getBalance(state, creator.pk, I0_TOKEN_ID) - creatorBefore, buySplit.creatorFee);
    assert.equal(getBalance(state, referrer.pk, I0_TOKEN_ID), buySplit.referrerFee);
    assert.equal(state.tokens.get(tokId).realI0 - realI0Before, buySplit.netI0 + buySplit.lpFee);

    // 3. SELL half of trader's tokens with 50 bps (0.50% max) referrer fee
    const traderTok = getBalance(state, trader.pk, tokId);
    const sellTok = traderTok / 2n;
    const refBeforeSell = getBalance(state, referrer.pk, I0_TOKEN_ID);
    const tresBeforeSell = getBalance(state, treasury.pk, I0_TOKEN_ID);
    const sellTx = signTx(state.chainId, {
      type: 'SELL', from: trader.pk, tokenId: tokId, tokIn: sellTok.toString(), minI0Out: '1',
      referrer: referrer.pk, refFeeBps: 50, nonce: 2, fee: '0',
    }, trader.sk);
    const prevSell = state;
    const { block: bSell, next: afterSell } = mineBlock(state, { miner: miner.pk, txs: [sellTx], btcHeight: GENESIS_BTC_H + 5, params: hybridParams });
    const sellStats = computeBlockTradeStats(prevSell, bSell.txs, hybridParams).get(tokId);
    const sellSplit = splitTradeFee(sellStats.settledSellGrossI0, hybridParams, 50n);
    assert.equal(getBalance(afterSell, treasury.pk, I0_TOKEN_ID) - tresBeforeSell, sellSplit.protocolFee);
    assert.equal(getBalance(afterSell, referrer.pk, I0_TOKEN_ID) - refBeforeSell, sellSplit.referrerFee);
    assertStateConservation(afterSell, hybridParams);

    // 4. Rejects invalid refFeeBps (>50, 0, explicit null, or unpaired referrer) AND prevents higher-fee malformed tx from displacing valid pending tx!
    const validPendingBuy = signTx(afterSell.chainId, {
      type: 'BUY', from: trader.pk, tokenId: tokId, i0In: (10n * UNIT).toString(), minTokOut: '0',
      nonce: 3, fee: '0',
    }, trader.sk);
    for (const bad of [
      { referrer: referrer.pk, refFeeBps: 51 },
      { referrer: referrer.pk, refFeeBps: 0 },
      { referrer: referrer.pk },
      { refFeeBps: 10 },
      { referrer: null, refFeeBps: null },
    ]) {
      const badTx = signTx(afterSell.chainId, {
        type: 'BUY', from: trader.pk, tokenId: tokId, i0In: (10n * UNIT).toString(), minTokOut: '0',
        ...bad, nonce: 3, fee: '5000',
      }, trader.sk);
      const solo = previewPending(afterSell, [badTx], GENESIS_BTC_H + 6, hybridParams);
      assert.equal(solo.accepted.length, 0, `Invalid referrer fields ${JSON.stringify(bad)} must be rejected`);
      const raced = previewPending(afterSell, [validPendingBuy, badTx], GENESIS_BTC_H + 6, hybridParams);
      assert.equal(raced.accepted.length, 1, `Higher-fee malformed referrer tx must NOT displace valid pending tx`);
      assert.equal(raced.accepted[0].sig, validPendingBuy.sig);
    }

    // 4b. getFeeSchedule returns unified single-source bps, caches frozen data configs (not getters or mutable objects),
    //     rejects non-canonical uppercase treasury at configuration boundary,
    //     and computeBlockTradeStats rejects malformed SELL referral fields consistently with settlement!
    const sched = getFeeSchedule(hybridParams, 25n);
    assert.equal(sched.lpBps, 30n);
    assert.equal(sched.protocolBps, 35n);
    assert.equal(sched.creatorBps, 35n);
    assert.equal(sched.minerBps, 25n);
    assert.equal(sched.referrerBps, 25n);
    assert.equal(sched.totalTradeBps, 150n);

    // Frozen accessor-backed getter params must NOT cache stale values across getter mutations!
    let dynamicTreasury = treasury.pk;
    const getterParams = Object.freeze({
      ...hybridParams,
      get protocolTreasuryPubkey() {
        return dynamicTreasury;
      },
    });
    assert.equal(splitLaunchFee(getterParams).protocolFee, 5n * UNIT);
    dynamicTreasury = null;
    assert.equal(splitLaunchFee(getterParams).protocolFee, 0n);
    assert.equal(splitLaunchFee(getterParams).treasuryPubkey, null);

    // Inherited prototype-getter params (even frozen with Object.prototype) must NOT cache stale values!
    let inheritedTreasury = treasury.pk;
    const protoWithGetter = Object.defineProperty({}, 'protocolTreasuryPubkey', {
      get() { return inheritedTreasury; },
      enumerable: true,
      configurable: true,
    });
    const inheritedParams = Object.create(protoWithGetter);
    for (const [k, v] of Object.entries(hybridParams)) {
      if (k !== 'protocolTreasuryPubkey') inheritedParams[k] = v;
    }
    Object.freeze(inheritedParams);
    assert.equal(splitLaunchFee(inheritedParams).protocolFee, 5n * UNIT);
    inheritedTreasury = null;
    assert.equal(splitLaunchFee(inheritedParams).protocolFee, 0n);
    assert.equal(splitLaunchFee(inheritedParams).treasuryPubkey, null);

    // Mutable params object must NEVER return stale cached treasury after mutation!
    const mutableParams = { ...hybridParams };
    assert.equal(splitLaunchFee(mutableParams).protocolFee, 5n * UNIT);
    mutableParams.protocolTreasuryPubkey = null;
    assert.equal(splitLaunchFee(mutableParams).protocolFee, 0n);
    assert.equal(splitLaunchFee(mutableParams).treasuryPubkey, null);

    // Non-canonical uppercase treasury key is explicitly rejected (distinguishes invalid supplied key from absent null)!
    const upperParams = Object.freeze({ ...hybridParams, protocolTreasuryPubkey: treasury.pk.toUpperCase() });
    assert.throws(() => splitLaunchFee(upperParams), /Invalid canonical lowercase protocolTreasuryPubkey/);

    const badNullSell = signTx(afterSell.chainId, {
      type: 'SELL', from: trader.pk, tokenId: tokId, tokIn: (10n * UNIT).toString(), minI0Out: '0',
      referrer: null, refFeeBps: null, nonce: 3, fee: '5000',
    }, trader.sk);
    assert.throws(
      () => computeBlockTradeStats(afterSell, [badNullSell], hybridParams),
      /non-null valid values/,
      'computeBlockTradeStats must reject malformed SELL referral fields consistently with settlement',
    );

    // 5. Build CLI pins --treasury into g-rules.js & genesis.json and --referrer/--ref-fee-bps into index.html,
    //    and rejects incompatible --rules-id combinations!
    const tmpOut = mkdtempSync(join(tmpdir(), 'eyezero-hybrid-build-'));
    try {
      execFileSync(
        process.execPath,
        [
          'scripts/build-inscriptions.mjs',
          '--network', 'signet', '--offline',
          '--treasury', treasury.pk,
          '--referrer', referrer.pk,
          '--ref-fee-bps', '25',
          '--out', tmpOut,
        ],
        { stdio: 'pipe' },
      );
      const rulesSrc = readFileSync(join(tmpOut, 'g-rules.js'), 'utf8');
      const genesisJson = JSON.parse(readFileSync(join(tmpOut, 'genesis.json'), 'utf8'));
      const indexHtml = readFileSync(join(tmpOut, 'index.html'), 'utf8');
      assert.ok(rulesSrc.includes(`protocolTreasuryPubkey: '${treasury.pk}'`));
      assert.equal(genesisJson.protocolTreasuryPubkey, treasury.pk);
      assert.equal(genesisJson.token.ticker, 'I0');
      assert.equal(genesisJson.token.premine, '0');
      assert.equal(genesisJson.token.initialBlockReward, V1_SIGNET_PARAMS.initialBlockReward.toString());
      assert.equal(genesisJson.token.halvingInterval, V1_SIGNET_PARAMS.halvingInterval);
      assert.equal(genesisJson.fees.tradeFeeBps, Number(V1_SIGNET_PARAMS.tradeFeeBps));
      assert.equal(genesisJson.curve.initialTokSupply, V1_SIGNET_PARAMS.initialTokSupply.toString());
      const parsedOut = parseGenesisDoc(genesisJson, { expectedNetwork: 'signet', baseParams: V1_SIGNET_PARAMS });
      assert.deepEqual(parsedOut.params, Object.freeze({ ...V1_SIGNET_PARAMS, protocolTreasuryPubkey: treasury.pk }));
      assert.ok(indexHtml.includes(`"referrer":"${referrer.pk}"`) && indexHtml.includes('"refFeeBps":25'));

      const fakeRulesId = 'aa'.repeat(32) + 'i0';
      const fakeGenesisId = 'bb'.repeat(32) + 'i0';
      assert.throws(
        () => execFileSync(process.execPath, ['scripts/build-inscriptions.mjs', '--rules-id', fakeRulesId, '--out', tmpOut], { stdio: 'pipe' }),
        /Cannot combine --rules-id with demo mode/,
      );
      assert.throws(
        () => execFileSync(process.execPath, ['scripts/build-inscriptions.mjs', '--network', 'signet', '--offline', '--rules-id', fakeRulesId, '--out', tmpOut], { stdio: 'pipe' }),
        /Cannot use --rules-id without --genesis/,
      );
      assert.throws(
        () => execFileSync(process.execPath, ['scripts/build-inscriptions.mjs', '--network', 'signet', '--offline', '--genesis', fakeGenesisId, '--treasury', treasury.pk, '--rules-id', fakeRulesId, '--out', tmpOut], { stdio: 'pipe' }),
        /Cannot combine --treasury with --rules-id/,
      );
      // Pinning BOTH --genesis and --rules-id succeeds, removes stale genesis.json, and allows protocol-wide --ref-fee-bps (e.g. 75 <= 1000)!
      execFileSync(
        process.execPath,
        [
          'scripts/build-inscriptions.mjs',
          '--network', 'signet', '--offline',
          '--genesis', fakeGenesisId, '--rules-id', fakeRulesId,
          '--referrer', referrer.pk, '--ref-fee-bps', '75',
          '--out', tmpOut,
        ],
        { stdio: 'pipe' },
      );
      assert.equal(existsSync(join(tmpOut, 'genesis.json')), false, 'Pinned --rules-id build must not emit a fresh genesis.json');
      assert.ok(readFileSync(join(tmpOut, 'index.html'), 'utf8').includes('"refFeeBps":75'));
      assert.throws(
        () => execFileSync(
          process.execPath,
          ['scripts/build-inscriptions.mjs', '--network', 'signet', '--offline', '--referrer', referrer.pk, '--ref-fee-bps', '75', '--out', tmpOut],
          { stdio: 'pipe' },
        ),
        /--ref-fee-bps must be 1\.\.50/,
      );
      assert.throws(
        () => execFileSync(
          process.execPath,
          ['scripts/build-inscriptions.mjs', '--network', 'signet', '--offline', '--genesis', fakeGenesisId, '--rules-id', fakeRulesId, '--referrer', referrer.pk, '--ref-fee-bps', '1001', '--out', tmpOut],
          { stdio: 'pipe' },
        ),
        /--ref-fee-bps must be 1\.\.1000/,
      );
    } finally {
      rmSync(tmpOut, { recursive: true, force: true });
    }
  });

  it('Miner CLI resolves protocolTreasuryPubkey from pinned Genesis inscription and rejects conflicting --treasury', async () => {
    const miner = keyFor(101);
    const treasury = keyFor(102);
    const wrongTreasury = keyFor(103);
    const signetGenesis = '0000000000000000000000000000000000000000000000000000000000000099i0';
    const sigParams = Object.freeze({ ...V1_SIGNET_PARAMS, protocolTreasuryPubkey: treasury.pk });
    let s = createGenesisState(signetGenesis, sigParams, 260_000);
    const b1 = mineBlock(s, { miner: miner.pk, btcHeight: 260_001, inscriptionNumber: 600, params: sigParams });
    s = b1.next;
    const launchTx = signTx(s.chainId, {
      type: 'LAUNCH', from: miner.pk, ticker: 'MTR', name: 'Miner Treasury', artId: '', initialBuy: '0', nonce: 1, fee: '0',
    }, miner.sk);
    const b2 = mineBlock(s, { miner: miner.pk, txs: [launchTx], btcHeight: 260_002, inscriptionNumber: 601, params: sigParams });

    const validGenesisDoc = buildGenesisDoc('signet', sigParams);
    let genesisResponse = {
      status: 200,
      body: JSON.stringify(validGenesisDoc),
    };
    let reqCount = 0;
    const srv = createServer((req, res) => {
      reqCount += 1;
      res.setHeader('content-type', 'application/json');
      if (req.url === '/r/blockheight') return res.end('260002');
      if (req.url === '/r/blockhash/260000') return res.end(JSON.stringify(fakeBlockHash(260_000)));
      if (req.url === '/r/blockhash/260001') return res.end(JSON.stringify(fakeBlockHash(260_001)));
      if (req.url === '/r/blockhash/260002') return res.end(JSON.stringify(fakeBlockHash(260_002)));
      if (req.url === `/r/inscription/${signetGenesis}`) return res.end(JSON.stringify({ height: 260_000, number: 599 }));
      if (req.url === `/content/${signetGenesis}`) {
        res.statusCode = genesisResponse.status;
        return res.end(genesisResponse.body);
      }
      if (req.url === `/r/inscription/${b1.block.id}`) return res.end(JSON.stringify({ height: 260_001, number: 600 }));
      if (req.url === `/content/${b1.block.id}`) return res.end(JSON.stringify(b1.block));
      if (req.url === `/r/inscription/${b2.block.id}`) return res.end(JSON.stringify({ height: 260_002, number: 601 }));
      if (req.url === `/content/${b2.block.id}`) return res.end(JSON.stringify(b2.block));
      res.statusCode = 404; res.end('not found');
    });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    try {
      const ordUrl = `http://127.0.0.1:${srv.address().port}`;
      // 1. Omitting --treasury auto-adopts pinned Genesis treasury and syncs fee-bearing block #2 cleanly!
      const auto = await runMinerOnce({ network: 'signet', 'sync-only': true, 'ord-url': ordUrl, genesis: signetGenesis, tip: b2.block.id });
      assert.equal(auto.height, 2);
      // 2. Matching --treasury succeeds!
      const exact = await runMinerOnce({ network: 'signet', 'sync-only': true, 'ord-url': ordUrl, genesis: signetGenesis, tip: b2.block.id, treasury: treasury.pk });
      assert.equal(exact.height, 2);
      // 3. Conflicting --treasury, --pow-bits, or --checkpoint-interval is rejected BEFORE sync!
      await assert.rejects(
        () => runMinerOnce({ network: 'signet', 'sync-only': true, 'ord-url': ordUrl, genesis: signetGenesis, tip: b2.block.id, treasury: wrongTreasury.pk }),
        /conflicts with Genesis inscription protocolTreasuryPubkey/,
      );
      await assert.rejects(
        () => runMinerOnce({ network: 'signet', 'sync-only': true, 'ord-url': ordUrl, genesis: signetGenesis, tip: b2.block.id, 'pow-bits': 8 }),
        /conflicts with Genesis inscription consensus\.powMinBits/,
      );
      await assert.rejects(
        () => runMinerOnce({ network: 'signet', 'sync-only': true, 'ord-url': ordUrl, genesis: signetGenesis, tip: b2.block.id, 'checkpoint-interval': 6 }),
        /conflicts with Genesis inscription consensus\.checkpointInterval/,
      );
      // 4. Fail-closed on malformed --genesis (zero HTTP requests!), uppercase treasury, HTTP 503, malformed JSON, wrong op, wrong version, and wrong network!
      const reqsBeforeBadGenesis = reqCount;
      await assert.rejects(
        () => runMinerOnce({ network: 'signet', 'sync-only': true, 'ord-url': ordUrl, genesis: 'not-an-inscription', tip: 'not-an-inscription' }),
        /Invalid --genesis inscription ID/,
      );
      assert.equal(reqCount, reqsBeforeBadGenesis, 'Malformed --genesis must fail BEFORE hitting ord HTTP');

      for (const bad of [
        { status: 200, body: JSON.stringify({ ...validGenesisDoc, protocolTreasuryPubkey: treasury.pk.toUpperCase() }), pat: /Invalid canonical lowercase Genesis protocolTreasuryPubkey/ },
        { status: 503, body: 'unavailable', pat: /Cannot load pinned Genesis inscription/ },
        { status: 200, body: '{not json', pat: /Invalid JSON in pinned Genesis inscription/ },
        { status: 200, body: JSON.stringify({ ...validGenesisDoc, op: 'not-genesis' }), pat: /Invalid Genesis header/ },
        { status: 200, body: JSON.stringify({ ...validGenesisDoc, v: 2 }), pat: /Invalid Genesis header/ },
        { status: 200, body: JSON.stringify({ ...validGenesisDoc, network: 'regtest' }), pat: /does not match expected network/ },
        { status: 200, body: JSON.stringify({ ...validGenesisDoc, token: { ...validGenesisDoc.token, premine: '100' } }), pat: /Invalid Genesis token\.premine/ },
      ]) {
        genesisResponse = bad;
        await assert.rejects(
          () => runMinerOnce({ network: 'signet', 'sync-only': true, 'ord-url': ordUrl, genesis: signetGenesis, tip: signetGenesis }),
          bad.pat,
        );
        await assert.rejects(
          () => runMinerOnce({ network: 'signet', 'sync-only': true, 'ord-url': ordUrl, genesis: signetGenesis, tip: signetGenesis, treasury: treasury.pk }),
          bad.pat,
        );
      }
    } finally {
      srv.close();
    }
  });

  it('Canonical Genesis JSON spec round-trips all I0 monetary/consensus/fee/curve params and passes 300-case seeded parser property suite', async () => {
    // 1. Custom Genesis monetary & fee parameters drive real applyBlock() + runMinerOnce() end-to-end!
    const miner = keyFor(105);
    const treasury = keyFor(106);
    const customGenesisId = '00000000000000000000000000000000000000000000000000000000000000aai0';
    const customParams = Object.freeze({
      ...V1_TEST_PARAMS,
      initialBlockReward: 500n * UNIT,
      halvingInterval: 10_000,
      checkpointInterval: 2,
      checkpointRewardNum: 2n,
      checkpointRewardDen: 1n,
      launchFee: 20n * UNIT,
      lpFeeBps: 20n,
      protocolFeeBps: 30n,
      creatorFeeBps: 30n,
      tradeFeeBps: 100n,
      maxReferrerFeeBps: 25n,
      protocolTreasuryPubkey: treasury.pk,
    });
    const customDoc = buildGenesisDoc('regtest', customParams);
    const reparsed = parseGenesisDoc(JSON.parse(JSON.stringify(customDoc)), { expectedNetwork: 'regtest' });
    assert.deepEqual(reparsed.params, customParams);
    assert.equal(isCanonicalPubkey(treasury.pk), true);
    assert.equal(isCanonicalPubkey(treasury.pk.toUpperCase()), false);

    // buildGenesisDoc rejects lossy/wrong input types before serialization (unsafe Number, empty string, boolean, null)
    for (const badParamOverride of [
      { initialBlockReward: 1e20 },
      { launchFee: '' },
      { tradeFeeBps: true },
      { protocolFeeBps: null },
      { halvingInterval: 21000n },
      { powMinBits: '16' },
    ]) {
      assert.throws(
        () => buildGenesisDoc('signet', { ...V1_SIGNET_PARAMS, ...badParamOverride }),
        /Invalid Genesis param/,
        `buildGenesisDoc must reject lossy param ${Object.keys(badParamOverride)[0]}`,
      );
    }

    // 1b. RPC-mode runMinerOnce authenticates Genesis body bytes against the active Bitcoin P2TR envelope!
    const makeOrdTapscript = (bodyBytes) => {
      const pushData = (buf) => {
        if (buf.length <= 0x4b) return Buffer.concat([Buffer.from([buf.length]), buf]);
        if (buf.length <= 0xff) return Buffer.concat([Buffer.from([0x4c, buf.length]), buf]);
        const hdr = Buffer.alloc(3);
        hdr[0] = 0x4d;
        hdr.writeUInt16LE(buf.length, 1);
        return Buffer.concat([hdr, buf]);
      };
      const chunks = [];
      for (let off = 0; off < bodyBytes.length; off += 520) {
        chunks.push(pushData(bodyBytes.subarray(off, Math.min(bodyBytes.length, off + 520))));
      }
      return Buffer.concat([
        Buffer.from([0x00, 0x63]),
        pushData(Buffer.from('ord', 'ascii')),
        Buffer.from([0x01, 0x01]),
        pushData(Buffer.from('application/json', 'ascii')),
        Buffer.from([0x00]),
        ...chunks,
        Buffer.from([0x68]),
      ]);
    };
    const encodeVarInt = (n) => {
      if (n < 0xfd) return Buffer.from([n]);
      const b = Buffer.alloc(3);
      b[0] = 0xfd;
      b.writeUInt16LE(n, 1);
      return b;
    };
    const trueGenBytes = Buffer.from(JSON.stringify(customDoc), 'utf8');
    const tamperedGenBytes = Buffer.from(
      JSON.stringify({ ...customDoc, token: { ...customDoc.token, initialBlockReward: (1_000n * UNIT).toString() } }),
      'utf8',
    );
    const genTapscript = makeOrdTapscript(trueGenBytes);
    const genInternalKey = hexToBytes(miner.pk);
    const genLeafHash = taggedHash('TapLeaf', new Uint8Array([0xc0]), encodeVarInt(genTapscript.length), genTapscript);
    const genTweaked = taprootTweakPubkey(genInternalKey, genLeafHash);
    const genControlBlock = Buffer.concat([Buffer.from([0xc0 | genTweaked.parity]), Buffer.from(genInternalKey)]);
    const genCommitTxid = 'cc'.repeat(32);
    const genRevealTxid = customGenesisId.slice(0, 64);
    const genBlockHash = fakeBlockHash(300_000);
    const bodylessEnv = Buffer.concat([
      Buffer.from([0x00, 0x63, 0x03]),
      Buffer.from('ord', 'ascii'),
      Buffer.from([0x01, 0x01, 0x0a]),
      Buffer.from('text/plain', 'ascii'),
      Buffer.from([0x68]),
    ]);
    const bodylessThenGenTapscript = Buffer.concat([bodylessEnv, genTapscript]);
    const bodylessLeafHash = taggedHash('TapLeaf', new Uint8Array([0xc0]), encodeVarInt(bodylessThenGenTapscript.length), bodylessThenGenTapscript);
    const bodylessTweaked = taprootTweakPubkey(genInternalKey, bodylessLeafHash);
    const bodylessControlBlock = Buffer.concat([Buffer.from([0xc0 | bodylessTweaked.parity]), Buffer.from(genInternalKey)]);
    // Ord 0.29.1 edge cases:
    //  a) OP_NOP inside an envelope drops it completely (does NOT consume i0!) -> Genesis stays i0, no i1
    const nopEnvThenGenTapscript = Buffer.concat([
      Buffer.from([0x00, 0x63, 0x03]), Buffer.from('ord', 'ascii'), Buffer.from([0x61, 0x68]),
      genTapscript,
    ]);
    const nopLeafHash = taggedHash('TapLeaf', new Uint8Array([0xc0]), encodeVarInt(nopEnvThenGenTapscript.length), nopEnvThenGenTapscript);
    const nopTweaked = taprootTweakPubkey(genInternalKey, nopLeafHash);
    const nopControlBlock = Buffer.concat([Buffer.from([0xc0 | nopTweaked.parity]), Buffer.from(genInternalKey)]);
    //  b) Non-minimal OP_PUSHDATA1 0 start prefix counts as a valid empty-push envelope start (i0) -> Genesis is i1
    const pushdata0EnvThenGenTapscript = Buffer.concat([
      Buffer.from([0x4c, 0x00, 0x63, 0x03]), Buffer.from('ord', 'ascii'), Buffer.from([0x68]),
      genTapscript,
    ]);
    const pd0LeafHash = taggedHash('TapLeaf', new Uint8Array([0xc0]), encodeVarInt(pushdata0EnvThenGenTapscript.length), pushdata0EnvThenGenTapscript);
    const pd0Tweaked = taprootTweakPubkey(genInternalKey, pd0LeafHash);
    const pd0ControlBlock = Buffer.concat([Buffer.from([0xc0 | pd0Tweaked.parity]), Buffer.from(genInternalKey)]);
    //  c) Pushnum opcode OP_1 in body decodes as byte 0x01 (matching Ord pushnum test)
    const pushnumScript = Buffer.concat([
      Buffer.from([0x00, 0x63, 0x03]), Buffer.from('ord', 'ascii'), Buffer.from([0x00, 0x51, 0x68]),
    ]);
    assert.deepEqual(parseOrdEnvelopes(pushnumScript), [{ body: Buffer.from([0x01]) }]);
    //  d) Truncated trailing push drops the ENTIRE input (matching Ord 0.29.1 ignore_unparsable_scripts)
    assert.deepEqual(parseOrdEnvelopes(Buffer.concat([bodylessEnv, Buffer.from([0x01])])), []);
    assert.deepEqual(parseOrdEnvelopes(Buffer.concat([genTapscript, Buffer.from([0x50, 0x01])])), []);

    const multiInCommitTxid = 'dd'.repeat(32);
    const bodylessCommitTxid = 'ee'.repeat(32);
    const nopCommitTxid = 'f1'.repeat(32);
    const pd0CommitTxid = 'f2'.repeat(32);
    const multiInGenesisId = '00000000000000000000000000000000000000000000000000000000000000bbi0';
    const bodylessGenesisTxid = '00000000000000000000000000000000000000000000000000000000000000cc';
    const nopGenesisTxid = '00000000000000000000000000000000000000000000000000000000000000dd';
    const pd0GenesisTxid = '00000000000000000000000000000000000000000000000000000000000000ee';
    const p2wshPrefixTxid = '00000000000000000000000000000000000000000000000000000000000000ff';
    let serveTamperedGenesis = false;
    let genesisContentFetches = 0;
    const rpcOrdSrv = createServer((req, res) => {
      if (req.method === 'POST') {
        const parts = [];
        req.on('data', (c) => parts.push(c));
        req.on('end', () => {
          const body = JSON.parse(Buffer.concat(parts).toString('utf8'));
          res.setHeader('content-type', 'application/json');
          if (body.method === 'getblockhash' && body.params[0] === 300_000) {
            return res.end(JSON.stringify({ result: genBlockHash, error: null }));
          }
          if (body.method === 'getrawtransaction' && body.params[0] === genRevealTxid) {
            return res.end(JSON.stringify({
              result: {
                txid: genRevealTxid,
                confirmations: 5,
                blockhash: genBlockHash,
                vin: [{
                  txid: genCommitTxid,
                  vout: 0,
                  txinwitness: [genTapscript.toString('hex'), genControlBlock.toString('hex')],
                }],
              },
              error: null,
            }));
          }
          if (body.method === 'getrawtransaction' && body.params[0] === multiInGenesisId.slice(0, 64)) {
            return res.end(JSON.stringify({
              result: {
                txid: multiInGenesisId.slice(0, 64),
                confirmations: 5,
                blockhash: genBlockHash,
                vin: [
                  // vin[0]: P2WPKH key-spend (33-byte compressed pubkey starting with 0x02, zero envelopes)
                  { txid: '11'.repeat(32), vout: 0, txinwitness: ['3044' + '00'.repeat(69), '02' + '22'.repeat(32)] },
                  // vin[1]: P2TR script-path reveal containing Genesis envelope i0
                  { txid: multiInCommitTxid, vout: 0, txinwitness: [genTapscript.toString('hex'), genControlBlock.toString('hex')] },
                ],
              },
              error: null,
            }));
          }
          if (body.method === 'getrawtransaction' && body.params[0] === p2wshPrefixTxid) {
            return res.end(JSON.stringify({
              result: {
                txid: p2wshPrefixTxid,
                confirmations: 5,
                blockhash: genBlockHash,
                vin: [
                  // vin[0]: non-P2TR witness carrying a bodyless envelope (Ord Witness::tapscript() still counts it as i0!)
                  { txid: '12'.repeat(32), vout: 0, txinwitness: [bodylessEnv.toString('hex'), '51'] },
                  // vin[1]: P2TR Genesis -> Ord index i1!
                  { txid: multiInCommitTxid, vout: 0, txinwitness: [genTapscript.toString('hex'), genControlBlock.toString('hex')] },
                ],
              },
              error: null,
            }));
          }
          if (body.method === 'getrawtransaction' && body.params[0] === bodylessGenesisTxid) {
            return res.end(JSON.stringify({
              result: {
                txid: bodylessGenesisTxid,
                confirmations: 5,
                blockhash: genBlockHash,
                vin: [{
                  txid: bodylessCommitTxid,
                  vout: 0,
                  txinwitness: [bodylessThenGenTapscript.toString('hex'), bodylessControlBlock.toString('hex')],
                }],
              },
              error: null,
            }));
          }
          if (body.method === 'getrawtransaction' && body.params[0] === nopGenesisTxid) {
            return res.end(JSON.stringify({
              result: {
                txid: nopGenesisTxid,
                confirmations: 5,
                blockhash: genBlockHash,
                vin: [{
                  txid: nopCommitTxid,
                  vout: 0,
                  txinwitness: [nopEnvThenGenTapscript.toString('hex'), nopControlBlock.toString('hex')],
                }],
              },
              error: null,
            }));
          }
          if (body.method === 'getrawtransaction' && body.params[0] === pd0GenesisTxid) {
            return res.end(JSON.stringify({
              result: {
                txid: pd0GenesisTxid,
                confirmations: 5,
                blockhash: genBlockHash,
                vin: [{
                  txid: pd0CommitTxid,
                  vout: 0,
                  txinwitness: [pushdata0EnvThenGenTapscript.toString('hex'), pd0ControlBlock.toString('hex')],
                }],
              },
              error: null,
            }));
          }
          if (body.method === 'getrawtransaction' && (body.params[0] === genCommitTxid || body.params[0] === multiInCommitTxid)) {
            return res.end(JSON.stringify({
              result: {
                txid: body.params[0],
                vout: [{ scriptPubKey: { type: 'witness_v1_taproot', hex: `5120${bytesToHex(genTweaked.xOnly)}` } }],
              },
              error: null,
            }));
          }
          if (body.method === 'getrawtransaction' && body.params[0] === bodylessCommitTxid) {
            return res.end(JSON.stringify({
              result: {
                txid: bodylessCommitTxid,
                vout: [{ scriptPubKey: { type: 'witness_v1_taproot', hex: `5120${bytesToHex(bodylessTweaked.xOnly)}` } }],
              },
              error: null,
            }));
          }
          if (body.method === 'getrawtransaction' && body.params[0] === nopCommitTxid) {
            return res.end(JSON.stringify({
              result: {
                txid: nopCommitTxid,
                vout: [{ scriptPubKey: { type: 'witness_v1_taproot', hex: `5120${bytesToHex(nopTweaked.xOnly)}` } }],
              },
              error: null,
            }));
          }
          if (body.method === 'getrawtransaction' && body.params[0] === pd0CommitTxid) {
            return res.end(JSON.stringify({
              result: {
                txid: pd0CommitTxid,
                vout: [{ scriptPubKey: { type: 'witness_v1_taproot', hex: `5120${bytesToHex(pd0Tweaked.xOnly)}` } }],
              },
              error: null,
            }));
          }
          res.end(JSON.stringify({ result: null, error: { message: `unexpected rpc ${body.method}` } }));
        });
        return;
      }
      res.setHeader('content-type', 'application/json');
      if (req.url === '/r/blockheight') return res.end('300000');
      if (req.url === '/r/blockhash/300000') return res.end(JSON.stringify(genBlockHash));
      if (req.url.startsWith('/r/inscription/')) return res.end(JSON.stringify({ height: 300_000, number: 699 }));
      if (req.url.startsWith('/content/')) {
        genesisContentFetches += 1;
        return res.end(serveTamperedGenesis ? tamperedGenBytes : trueGenBytes);
      }
      res.statusCode = 404; res.end('not found');
    });
    await new Promise((r) => rpcOrdSrv.listen(0, '127.0.0.1', r));
    try {
      const baseUrl = `http://127.0.0.1:${rpcOrdSrv.address().port}`;
      // Simple i0 authenticates once (single /content fetch, no duplicate RPC pass)
      genesisContentFetches = 0;
      const rpcOk = await runMinerOnce({
        network: 'regtest', 'sync-only': true,
        'ord-url': baseUrl, 'rpc-url': baseUrl,
        genesis: customGenesisId, tip: customGenesisId,
      });
      assert.equal(rpcOk.height, 0);
      assert.equal(rpcOk.trustModel, 'bitcoind-rpc-verified-p2tr-envelope');
      assert.equal(genesisContentFetches, 1, 'Authenticated Genesis must be fetched once per sync');

      // Multi-input reveal (Genesis in vin[1] after P2WPKH vin[0]) resolves tx-wide index i0 cleanly!
      const multiInOk = await runMinerOnce({
        network: 'regtest', 'sync-only': true,
        'ord-url': baseUrl, 'rpc-url': baseUrl,
        genesis: multiInGenesisId, tip: multiInGenesisId,
      });
      assert.equal(multiInOk.height, 0);

      // Non-P2TR vin[0] witness carrying a bodyless envelope consumes i0 -> Genesis in vin[1] is i1 (not i0)!
      await assert.rejects(
        () => runMinerOnce({
          network: 'regtest', 'sync-only': true,
          'ord-url': baseUrl, 'rpc-url': baseUrl,
          genesis: `${p2wshPrefixTxid}i0`, tip: `${p2wshPrefixTxid}i0`,
        }),
        /invalid Taproot control block length/,
      );
      const p2wshI1Ok = await runMinerOnce({
        network: 'regtest', 'sync-only': true,
        'ord-url': baseUrl, 'rpc-url': baseUrl,
        genesis: `${p2wshPrefixTxid}i1`, tip: `${p2wshPrefixTxid}i1`,
      });
      assert.equal(p2wshI1Ok.height, 0);

      // OP_NOP inside preceding envelope drops it without indexing -> Genesis is i0, and i1 does NOT exist!
      const nopI0Ok = await runMinerOnce({
        network: 'regtest', 'sync-only': true,
        'ord-url': baseUrl, 'rpc-url': baseUrl,
        genesis: `${nopGenesisTxid}i0`, tip: `${nopGenesisTxid}i0`,
      });
      assert.equal(nopI0Ok.height, 0);
      await assert.rejects(
        () => runMinerOnce({
          network: 'regtest', 'sync-only': true,
          'ord-url': baseUrl, 'rpc-url': baseUrl,
          genesis: `${nopGenesisTxid}i1`, tip: `${nopGenesisTxid}i1`,
        }),
        /no Ordinals inscription envelope at tx-wide index #1/,
      );

      // Non-minimal OP_PUSHDATA1 0 start counts as i0 (bodyless) -> Genesis is i1, i0 rejected!
      await assert.rejects(
        () => runMinerOnce({
          network: 'regtest', 'sync-only': true,
          'ord-url': baseUrl, 'rpc-url': baseUrl,
          genesis: `${pd0GenesisTxid}i0`, tip: `${pd0GenesisTxid}i0`,
        }),
        /envelope #0 has no body/,
      );
      const pd0I1Ok = await runMinerOnce({
        network: 'regtest', 'sync-only': true,
        'ord-url': baseUrl, 'rpc-url': baseUrl,
        genesis: `${pd0GenesisTxid}i1`, tip: `${pd0GenesisTxid}i1`,
      });
      assert.equal(pd0I1Ok.height, 0);

      // Bodyless envelope #0 followed by Genesis envelope #1: i0 MUST be rejected, i1 MUST succeed!
      await assert.rejects(
        () => runMinerOnce({
          network: 'regtest', 'sync-only': true,
          'ord-url': baseUrl, 'rpc-url': baseUrl,
          genesis: `${bodylessGenesisTxid}i0`, tip: `${bodylessGenesisTxid}i0`,
        }),
        /envelope #0 has no body/,
      );
      const bodylessI1Ok = await runMinerOnce({
        network: 'regtest', 'sync-only': true,
        'ord-url': baseUrl, 'rpc-url': baseUrl,
        genesis: `${bodylessGenesisTxid}i1`, tip: `${bodylessGenesisTxid}i1`,
      });
      assert.equal(bodylessI1Ok.height, 0);

      // Forged unbranded verifiedGenesis passed to syncChainFromOrd cannot skip bitcoind RPC authentication!
      await assert.rejects(
        () => syncChainFromOrd({
          ordUrl: baseUrl,
          rpcUrl: 'http://127.0.0.1:1',
          genesisId: customGenesisId,
          tipId: customGenesisId,
          params: customParams,
          verifiedGenesis: { genesisId: customGenesisId, genesisBtcHeight: 123, params: customParams },
        }),
      );

      serveTamperedGenesis = true;
      await assert.rejects(
        () => runMinerOnce({
          network: 'regtest', 'sync-only': true,
          'ord-url': baseUrl, 'rpc-url': baseUrl,
          genesis: customGenesisId, tip: customGenesisId,
        }),
        /committed Taproot envelope bytes do not match ord \/content payload/,
      );
    } finally {
      rpcOrdSrv.close();
    }

    // Block #1 mints 500 I0 (custom reward), Block #2 (checkpointInterval=2) mints 1000 I0 (2x custom checkpoint bonus)!
    let s = createGenesisState(customGenesisId, reparsed.params, 300_000);
    const b1 = mineBlock(s, { miner: miner.pk, btcHeight: 300_001, inscriptionNumber: 700, params: reparsed.params });
    assert.equal(getBalance(b1.next, miner.pk, I0_TOKEN_ID), 500n * UNIT);
    const b2 = mineBlock(b1.next, { miner: miner.pk, btcHeight: 300_002, inscriptionNumber: 701, params: reparsed.params });
    assert.equal(getBalance(b2.next, miner.pk, I0_TOKEN_ID), 1_500n * UNIT);

    // Miner CLI auto-adopts custom I0 reward & checkpoint multiplier purely from /content/<genesisId>!
    const srv = createServer((req, res) => {
      res.setHeader('content-type', 'application/json');
      if (req.url === '/r/blockheight') return res.end('300002');
      if (req.url === '/r/blockhash/300000') return res.end(JSON.stringify(fakeBlockHash(300_000)));
      if (req.url === '/r/blockhash/300001') return res.end(JSON.stringify(fakeBlockHash(300_001)));
      if (req.url === '/r/blockhash/300002') return res.end(JSON.stringify(fakeBlockHash(300_002)));
      if (req.url === `/r/inscription/${customGenesisId}`) return res.end(JSON.stringify({ height: 300_000, number: 699 }));
      if (req.url === `/content/${customGenesisId}`) return res.end(JSON.stringify(customDoc));
      if (req.url === `/r/inscription/${b1.block.id}`) return res.end(JSON.stringify({ height: 300_001, number: 700 }));
      if (req.url === `/content/${b1.block.id}`) return res.end(JSON.stringify(b1.block));
      if (req.url === `/r/inscription/${b2.block.id}`) return res.end(JSON.stringify({ height: 300_002, number: 701 }));
      if (req.url === `/content/${b2.block.id}`) return res.end(JSON.stringify(b2.block));
      res.statusCode = 404; res.end('not found');
    });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    try {
      const synced = await runMinerOnce({
        network: 'regtest',
        'sync-only': true,
        'ord-url': `http://127.0.0.1:${srv.address().port}`,
        genesis: customGenesisId,
        tip: b2.block.id,
      });
      assert.equal(synced.height, 2);
      assert.equal(synced.tipId, b2.block.id);
    } finally {
      srv.close();
    }

    // 2. Deterministic 300-case seeded property/fuzz suite for parseGenesisDoc()!
    let seed = 0x10a5e3d1;
    const nextRand = () => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return seed;
    };
    const randInt = (min, max) => min + (nextRand() % (max - min + 1));
    const networks = ['mainnet', 'signet', 'regtest', 'testnet', 'testnet4', 'demo'];

    // 150 randomized valid Genesis configurations round-trip identically, AND each distinct generated
    // document fails closed when mutated with a seeded invalid field/boundary!
    const validGeneratedDocs = [];
    for (let i = 0; i < 150; i++) {
      const net = networks[i % networks.length];
      const protocolFeeBps = BigInt(randInt(0, 200));
      const creatorFeeBps = BigInt(randInt(0, 200));
      const minerExtraBps = BigInt(randInt(0, 200));
      const tradeFeeBps = protocolFeeBps + creatorFeeBps + minerExtraBps;
      const maxReferrerFeeBps = BigInt(randInt(0, 500));
      const den = BigInt(randInt(1, 8));
      const num = den + BigInt(randInt(0, 8));
      const p = Object.freeze({
        ...V1_TEST_PARAMS,
        initialBlockReward: BigInt(randInt(1, 50_000)) * UNIT,
        halvingInterval: randInt(1, 500_000),
        maxHalvings: randInt(1, 64),
        checkpointRewardNum: num,
        checkpointRewardDen: den,
        powMinBits: randInt(1, 255),
        retargetInterval: randInt(1, 2016),
        targetBtcBlocksPerBlock: BigInt(randInt(1, 20)),
        retargetClampNum: BigInt(randInt(2, 16)),
        btcRefMaxLag: randInt(1, 144),
        checkpointInterval: randInt(1, 1000),
        launchFee: BigInt(randInt(0, 1000)) * UNIT,
        launchProtocolFeeBps: BigInt(randInt(0, 10_000)),
        tradeFeeBps,
        lpFeeBps: 0n,
        protocolFeeBps,
        creatorFeeBps,
        maxReferrerFeeBps,
        virtualI0: BigInt(randInt(100, 100_000)) * UNIT,
        initialTokSupply: BigInt(randInt(1_000, 1_000_000_000)) * UNIT,
        protocolTreasuryPubkey: i % 2 === 0 ? treasury.pk : null,
      });
      const built = buildGenesisDoc(net, p);
      validGeneratedDocs.push(built);
      const { params: decoded } = parseGenesisDoc(JSON.parse(JSON.stringify(built)), { expectedNetwork: net, baseParams: p });
      assert.deepEqual(decoded, p);
      assert.ok(blockRewardForHeight(1, decoded) > 0n);
      const lf = splitLaunchFee(decoded);
      assert.equal(lf.protocolFee + lf.minerFee, lf.totalFee);
      const tf = splitTradeFee(100n * UNIT, decoded, maxReferrerFeeBps);
      assert.equal(tf.lpFee + tf.protocolFee + tf.creatorFee + tf.minerFee + tf.referrerFee, tf.totalFee);
    }

    // Explicit lower & upper boundary table + 150 distinct mutated generated documents MUST fail closed
    const baseDoc = buildGenesisDoc('signet', V1_SIGNET_PARAMS);
    const boundaryMutations = [
      ['extra top-level field', (m) => { m.extraField = 1; }],
      ['missing treasury key', (m) => { delete m.protocolTreasuryPubkey; }],
      ['non-zero premine', (m) => { m.token.premine = '1'; }],
      ['leading-zero reward', (m) => { m.token.initialBlockReward = '001000'; }],
      ['numeric reward instead of string', (m) => { m.token.initialBlockReward = 1000; }],
      ['zero reward', (m) => { m.token.initialBlockReward = '0'; }],
      ['halvingInterval lower bound (0)', (m) => { m.token.halvingInterval = 0; }],
      ['halvingInterval upper bound', (m) => { m.token.halvingInterval = 10_000_001; }],
      ['maxHalvings lower bound (0)', (m) => { m.token.maxHalvings = 0; }],
      ['maxHalvings upper bound (65)', (m) => { m.token.maxHalvings = 65; }],
      ['checkpoint multiplier < 1x', (m) => { m.token.checkpointRewardNum = 1; m.token.checkpointRewardDen = 2; }],
      ['powMinBits lower bound (0)', (m) => { m.consensus.powMinBits = 0; }],
      ['powMinBits upper bound (256)', (m) => { m.consensus.powMinBits = 256; }],
      ['retargetClampNum lower bound (1)', (m) => { m.consensus.retargetClampNum = 1; }],
      ['btcRefMaxLag upper bound (145)', (m) => { m.consensus.btcRefMaxLag = 145; }],
      ['lp+protocol+creator > tradeFeeBps', (m) => { m.fees.lpFeeBps = 30; m.fees.protocolFeeBps = 50; m.fees.creatorFeeBps = 50; m.fees.tradeFeeBps = 125; }],
      ['lpFeeBps negative', (m) => { m.fees.lpFeeBps = -1; }],
      ['genesisTokens non-array', (m) => { m.genesisTokens = {}; }],
      ['genesisTokens duplicate ticker', (m) => { m.genesisTokens.push({ ...m.genesisTokens[0] }); }],
      ['genesisTokens HTML-unsafe name', (m) => { m.genesisTokens[0].name = '<script>'; }],
      ['genesisTokens bad creator pubkey', (m) => { m.genesisTokens[0].creator = 'ff'.repeat(32); }],
      ['tradeFeeBps+maxReferrerFeeBps >= bpsDenom', (m) => { m.fees.tradeFeeBps = 9500; m.fees.maxReferrerFeeBps = 500; }],
      ['maxReferrerFeeBps upper bound (1001)', (m) => { m.fees.maxReferrerFeeBps = 1001; }],
      ['bpsDenom != 10000', (m) => { m.fees.bpsDenom = 1000; }],
      ['virtualI0 lower bound (0)', (m) => { m.curve.virtualI0 = '0'; }],
      ['extra curve key', (m) => { m.curve.extra = 'x'; }],
      ['uppercase treasury pubkey', (m) => { m.protocolTreasuryPubkey = treasury.pk.toUpperCase(); }],
      ['off-curve treasury pubkey', (m) => { m.protocolTreasuryPubkey = 'ff'.repeat(32); }],
      ['invalid network', (m) => { m.network = 'bitcoin-invalid'; }],
    ];
    for (const [label, mutate] of boundaryMutations) {
      const m = JSON.parse(JSON.stringify(baseDoc));
      mutate(m);
      assert.throws(() => parseGenesisDoc(m), `Boundary mutation "${label}" must fail closed`);
    }
    for (let i = 0; i < validGeneratedDocs.length; i++) {
      const m = JSON.parse(JSON.stringify(validGeneratedDocs[i]));
      const [, mutate] = boundaryMutations[randInt(0, boundaryMutations.length - 1)];
      mutate(m);
      assert.throws(() => parseGenesisDoc(m), `Mutated generated doc #${i} must fail closed`);
    }
  });

  it('Genesis-hardcoded EYE0 seeds at height 0 with 0.65% auto-LP, checkpoint round-trip, and permanent realI0 growth across buy/sell round-trips', () => {
    const miner = keyFor(107);
    const alice = keyFor(108);
    const treasury = keyFor(109);
    const params = Object.freeze({
      ...V1_TEST_PARAMS,
      checkpointInterval: 4,
      protocolTreasuryPubkey: treasury.pk,
    });

    // 1. Height 0 already contains flagship EYE0 with creator=null, realI0=0, realTok=initialTokSupply, and exact conservation
    let state = createGenesisState(GENESIS_ID, params, GENESIS_BTC_H);
    const eye0Id = computeGenesisTokenId(state.chainId, 'EYE0');
    assert.equal(state.tokens.has(eye0Id), true, 'Genesis state must seed EYE0 at height 0');
    const eye0At0 = state.tokens.get(eye0Id);
    assert.equal(eye0At0.ticker, 'EYE0');
    assert.equal(eye0At0.creator, null);
    assert.equal(eye0At0.realI0, 0n);
    assert.equal(eye0At0.realTok, params.initialTokSupply);
    assertStateConservation(state, params);

    // 2. Fund Alice via Block #1 -> Block #2
    state = mineBlock(state, { miner: miner.pk, btcHeight: GENESIS_BTC_H + 1, params }).next;
    state = mineBlock(state, {
      miner: miner.pk,
      btcHeight: GENESIS_BTC_H + 2,
      params,
      txs: [
        signTx(state.chainId, { type: 'TRANSFER', from: miner.pk, to: alice.pk, tokenId: I0_TOKEN_ID, amount: (500n * UNIT).toString(), nonce: 1, fee: '0' }, miner.sk),
      ],
    }).next;

    // 3. BUY 100 I0 of Genesis EYE0 in Block #3: 0.65% (lpFeeBps 30 + creatorFeeBps 35) stays in EYE0's realI0!
    const buyAmt = 100n * UNIT;
    const buySplit = splitTradeFee(buyAmt, params, 0n, { creatorIsNull: true });
    assert.equal(buySplit.creatorFee, 0n);
    assert.equal(buySplit.lpFee, (buyAmt * 65n) / 10_000n);
    assert.equal(buySplit.protocolFee, (buyAmt * 35n) / 10_000n);
    assert.equal(buySplit.minerFee, (buyAmt * 25n) / 10_000n);

    const buyTx = signTx(state.chainId, {
      type: 'BUY', from: alice.pk, tokenId: eye0Id, i0In: buyAmt.toString(), minTokOut: '1', nonce: 1, fee: '0',
    }, alice.sk);
    state = mineBlock(state, { miner: miner.pk, btcHeight: GENESIS_BTC_H + 3, params, txs: [buyTx] }).next;
    assert.equal(state.tokens.get(eye0Id).realI0, buySplit.netI0 + buySplit.lpFee);
    assertStateConservation(state, params);

    // 4. SELL 100% of Alice's EYE0 back in checkpoint Block #4:
    //    realI0 MUST remain strictly positive (permanent auto-LP growth) AND checkpoint must round-trip creator=null!
    const aliceEye0 = getBalance(state, alice.pk, eye0Id);
    assert.ok(aliceEye0 > 0n);
    const sellTx = signTx(state.chainId, {
      type: 'SELL', from: alice.pk, tokenId: eye0Id, tokIn: aliceEye0.toString(), minI0Out: '1', nonce: 2, fee: '0',
    }, alice.sk);
    const { block: b4, next: afterSell } = mineBlock(state, { miner: miner.pk, btcHeight: GENESIS_BTC_H + 4, params, txs: [sellTx] });
    assert.equal(getBalance(afterSell, alice.pk, eye0Id), 0n);
    assert.ok(afterSell.tokens.get(eye0Id).realI0 >= buySplit.lpFee, 'Permanent auto-LP floor must survive 100% sell-off');
    assertStateConservation(afterSell, params);

    // Verify mandatory checkpoint Block #4 preserves creator: null and exact stateRoot
    assert.ok(b4.checkpoint, 'Block #4 must include mandatory checkpoint');
    const restored = importCheckpoint(b4.checkpoint, { expectedStateRoot: b4.stateRoot, tipId: b4.id });
    assert.equal(restored.tokens.get(eye0Id).creator, null);
    assert.equal(restored.tokens.get(eye0Id).realI0, afterSell.tokens.get(eye0Id).realI0);
    assert.equal(computeStateRoot(restored, params), b4.stateRoot);

    // Legacy v1 Genesis without lpFeeBps/genesisTokens still parses cleanly with lpFeeBps=0n and genesisTokens=[]
    const legacyDoc = buildGenesisDoc('signet', V1_SIGNET_PARAMS);
    delete legacyDoc.fees.lpFeeBps;
    delete legacyDoc.genesisTokens;
    const legacyParsed = parseGenesisDoc(legacyDoc, { expectedNetwork: 'signet' });
    assert.equal(legacyParsed.params.lpFeeBps, 0n);
    assert.equal(legacyParsed.params.genesisTokens.length, 0);
  });
});
