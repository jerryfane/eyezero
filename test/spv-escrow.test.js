import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as E from '../engine/src/index.js';

const { UNIT } = E;

function makeDeterministicKey(seedLabel) {
  const sk = E.sha256Hex(seedLabel);
  const pk = E.getPublicKeyHex(sk);
  return { sk, pk, skBytes: E.hexToBytes(sk) };
}

function u32LE(n) {
  const b = new Uint8Array(4);
  b[0] = n & 0xff;
  b[1] = (n >>> 8) & 0xff;
  b[2] = (n >>> 16) & 0xff;
  b[3] = (n >>> 24) & 0xff;
  return b;
}

function encodeVarInt(n) {
  if (n < 0xfd) return new Uint8Array([n]);
  if (n <= 0xffff) return new Uint8Array([0xfd, n & 0xff, (n >>> 8) & 0xff]);
  return new Uint8Array([0xfe, n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff]);
}

function concatBytes(...arrs) {
  const total = arrs.reduce((acc, a) => acc + a.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrs) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

function sha256d(bytes) {
  return E.sha256(E.sha256(bytes));
}

function revBytes(bytes) {
  const out = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) out[i] = bytes[bytes.length - 1 - i];
  return out;
}

function buildDummyCoinbaseTx(heightSeed = 1) {
  // Valid non-64-byte synthetic coinbase tx: prevTxid=00..00, prevVout=0xffffffff, BIP-34-like scriptSig
  const scriptSig = new Uint8Array([0x03, heightSeed & 0xff, (heightSeed >> 8) & 0xff, 0x01, 0x49, 0x30, 0x2d, 0x63, 0x62]);
  return concatBytes(
    u32LE(2),
    new Uint8Array([1]),
    new Uint8Array(32).fill(0x00),
    u32LE(0xffffffff),
    encodeVarInt(scriptSig.length),
    scriptSig,
    u32LE(0xffffffff),
    new Uint8Array([1]),
    new Uint8Array([0x00, 0xf2, 0x05, 0x2a, 0x01, 0x00, 0x00, 0x00]), // 50 BTC
    new Uint8Array([22, 0x00, 0x14, ...new Uint8Array(20).fill(0x42)]),
    u32LE(0),
  );
}

function buildDummyLegacyTx(tagByte) {
  // Minimal valid non-coinbase legacy tx: v2, 1 input, 1 output (5000 sats OP_TRUE)
  return concatBytes(
    u32LE(2),
    new Uint8Array([1]),
    new Uint8Array(32).fill(tagByte || 0x11),
    u32LE(0),
    new Uint8Array([0]),
    u32LE(0xffffffff),
    new Uint8Array([1]),
    new Uint8Array([0x88, 0x13, 0, 0, 0, 0, 0, 0]),
    new Uint8Array([1, 0x51]),
    u32LE(0),
  );
}

function buildSyntheticRawBitcoinBlock(nonCoinbaseTxBytesList, nonceVal = 7) {
  const rawTxBytesList = [buildDummyCoinbaseTx(nonceVal), ...nonCoinbaseTxBytesList];
  const txidsLE = rawTxBytesList.map((raw) => {
    const parsed = E.parseBitcoinTx(E.bytesToHex(raw));
    return revBytes(E.hexToBytes(parsed.txid));
  });
  let level = txidsLE;
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : level[i];
      next.push(sha256d(concatBytes(left, right)));
    }
    level = next;
  }
  const merkleRootLE = level[0];
  const header = concatBytes(
    u32LE(0x20000000),
    new Uint8Array(32).fill(0x11),
    merkleRootLE,
    u32LE(1_700_000_000 + nonceVal),
    u32LE(0x1d00ffff),
    u32LE(nonceVal),
  );
  const blockHash = E.bytesToHex(revBytes(sha256d(header)));
  const rawBlock = concatBytes(header, encodeVarInt(rawTxBytesList.length), ...rawTxBytesList);
  return { rawBlockHex: E.bytesToHex(rawBlock), blockHash };
}

function mineBlock(state, minerPk, txs, btcHeight, hashMap, params) {
  const refH = btcHeight - 1;
  if (!hashMap.has(refH)) hashMap.set(refH, E.sha256Hex(`btc-hash-${refH}`));
  const btcRef = { h: refH, hash: hashMap.get(refH) };
  const target = E.nextTarget(state, params);
  let winId = null;
  for (let i = 1; i <= 500_000; i++) {
    const cand = `${E.sha256Hex(`blk-${state.height + 1}-${btcHeight}-${i}`)}i0`;
    if (E.meetsTarget(cand, target)) {
      winId = cand;
      break;
    }
  }
  assert.ok(winId, 'Failed to grind vanity block ID');
  const ctx = {
    btcHeight,
    inscriptionNumber: 1000 + state.height + 1,
    getBlockHash: (h) => hashMap.get(h) ?? null,
  };
  const { block } = E.buildCandidateBlock(
    state,
    { id: winId, miner: minerPk, btcRef, txs, grindWork: true },
    ctx,
    params,
  );
  const nextState = E.applyBlock(state, block, ctx, params);
  E.assertStateConservation(nextState, params);
  return { block, state: nextState };
}

function applyForgedBlockDirectly(state, minerPk, txs, btcHeight, hashMap, params) {
  const refH = btcHeight - 1;
  if (!hashMap.has(refH)) hashMap.set(refH, E.sha256Hex(`btc-hash-${refH}`));
  const btcRef = { h: refH, hash: hashMap.get(refH) };
  const target = E.nextTarget(state, params);
  let winId = null;
  for (let i = 1; i <= 500_000; i++) {
    const cand = `${E.sha256Hex(`forged-${state.height + 1}-${btcHeight}-${i}`)}i0`;
    if (E.meetsTarget(cand, target)) {
      winId = cand;
      break;
    }
  }
  assert.ok(winId, 'Failed to grind vanity block ID for forged block');
  const rawBlock = E.grindBlockWorkNonce({
    v: params.version,
    id: winId,
    h: state.height + 1,
    prev: state.tipId,
    btcRef,
    miner: minerPk,
    nonce: 0,
    stateRoot: '00'.repeat(32),
    diff: {},
    checkpoint: null,
    txs,
  }, target);
  const ctx = {
    btcHeight,
    inscriptionNumber: 1000 + state.height + 1,
    getBlockHash: (h) => hashMap.get(h) ?? null,
  };
  return E.applyBlock(state, rawBlock, ctx, params);
}

function encodeBase58Check(versionByte, payloadBytes) {
  const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  const payload = concatBytes(new Uint8Array([versionByte]), payloadBytes);
  const checksum = sha256d(payload).subarray(0, 4);
  const full = concatBytes(payload, checksum);
  let zeros = 0;
  while (zeros < full.length && full[zeros] === 0) zeros++;
  let num = 0n;
  for (const b of full) num = (num << 8n) | BigInt(b);
  let out = '';
  while (num > 0n) {
    out = alphabet[Number(num % 58n)] + out;
    num /= 58n;
  }
  return '1'.repeat(zeros) + out;
}

describe('Trustless Bitcoin SPV Direct-Pay Sell Order Escrow (Option #2)', () => {
  const params = Object.freeze({
    ...E.V1_TEST_PARAMS,
    powMinBits: 4,
    retargetInterval: 200,
    checkpointInterval: 4,
    spvNetwork: 'signet',
    spvMinSats: 1_000n,
    spvReserveBtcBlocks: 12,
    spvClaimGraceBtcBlocks: 12,
    spvReservePowBits: 4,
    spvConfirmations: 1,
  });

  it('runs full 0-I0 newcomer SPV lifecycle (ORDER_SELL_I0 -> ORDER_RESERVE -> BTC P2TR+OP_RETURN -> ORDER_SPV_CLAIM) and round-trips checkpoints', () => {
    const seller = makeDeterministicKey('spv-seller-1');
    const buyer = makeDeterministicKey('spv-buyer-newcomer-0-i0');
    const miner = makeDeterministicKey('spv-miner-1');
    const sellerBtcWallet = E.deriveP2trAddress(seller.skBytes, 'signet');
    const buyerBtcWallet = E.deriveP2trAddress(buyer.skBytes, 'signet');

    const genesisId = `${'ab'.repeat(32)}i0`;
    const hashMap = new Map();
    let state = E.createGenesisState(genesisId, params, 100);

    // Block 1: seller mines block 1 to earn initial I0
    ({ state } = mineBlock(state, seller.pk, [], 102, hashMap, params));
    const sellerStartBal = E.getBalance(state, seller.pk, 0);
    assert.ok(sellerStartBal >= 50n * UNIT);
    assert.equal(state.accounts.has(buyer.pk), false, 'Buyer starts with 0 I0 and no on-chain account');

    // Block 2: Seller posts 1-click offline ORDER_SELL_I0 (25 I0 for 50,000 sats)
    const sellAmountI0 = 25n * UNIT;
    const sellBtcSats = 50_000n;
    const sellTx = E.signTx(state.chainId, {
      type: 'ORDER_SELL_I0',
      from: seller.pk,
      amountI0: sellAmountI0.toString(),
      btcSats: sellBtcSats.toString(),
      btcAddress: sellerBtcWallet.address,
      nonce: 1,
      fee: '0',
    }, seller.sk);
    const expectedOrderId = E.computeSellOrderId(state.chainId, seller.pk, 1);
    ({ state } = mineBlock(state, miner.pk, [sellTx], 103, hashMap, params));

    assert.equal(E.getBalance(state, seller.pk, 0), sellerStartBal - sellAmountI0);
    const order = state.sellOrders.get(expectedOrderId);
    assert.ok(order);
    assert.equal(order.seller, seller.pk);
    assert.equal(order.amountI0, sellAmountI0);
    assert.equal(order.btcSats, sellBtcSats);
    assert.equal(order.btcAddress, sellerBtcWallet.address);
    assert.equal(order.reservedBy, null);

    // Block 3: Brand-new 0-I0 Buyer submits ORDER_RESERVE with light anti-spam PoW
    const powNonce = E.grindReservePowNonce(state.chainId, buyer.pk, 1, order.id, params.spvReservePowBits);
    const reserveTx = E.signTx(state.chainId, {
      type: 'ORDER_RESERVE',
      from: buyer.pk,
      orderId: order.id,
      expectedAmountI0: order.amountI0.toString(),
      expectedBtcSats: order.btcSats.toString(),
      expectedBtcAddress: order.btcAddress,
      powNonce,
      nonce: 1,
      fee: '0',
    }, buyer.sk);
    ({ state } = mineBlock(state, miner.pk, [reserveTx], 104, hashMap, params));
    // Note: btcRef.h for block 3 is 103
    const reservedOrder = state.sellOrders.get(expectedOrderId);
    assert.equal(reservedOrder.reservedBy, buyer.pk);
    assert.equal(reservedOrder.reservedBtcHeight, 103);
    assert.equal(reservedOrder.reserveExpiryBtcHeight, 103 + params.spvReserveBtcBlocks);
    assert.equal(reservedOrder.reservationId, E.computeReservationId(state.chainId, order.id, buyer.pk, 1));

    // Block 4 (checkpoint block!): checkpoint round-trip preserves active sellOrders with reservation!
    const { block: cpBlk, state: cpState } = mineBlock(state, miner.pk, [], 105, hashMap, params);
    state = cpState;
    assert.ok(cpBlk.checkpoint, 'Block 4 must contain checkpoint');
    const restoredWithOrder = E.importCheckpoint(cpBlk.checkpoint, {
      tipId: cpBlk.id,
      tipBtcHeight: 105,
      tipInscriptionNumber: 1004,
      expectedStateRoot: cpBlk.stateRoot,
    });
    assert.equal(restoredWithOrder.sellOrders.size, 1);
    assert.deepEqual(restoredWithOrder.sellOrders.get(expectedOrderId), state.sellOrders.get(expectedOrderId));

    // Buyer signs a REAL BIP-341 Taproot key-path payment tx to sellerBtcWallet + OP_RETURN(reservationId)
    const opReturnSpk = E.encodeSpvOpReturnScript(reservedOrder.reservationId);
    const payTx = E.buildAndSignP2trKeyPathTx({
      privKey: buyer.skBytes,
      inputs: [{ txid: '77'.repeat(32), vout: 0, value: 100_000 }],
      outputs: [
        { amount: sellBtcSats, scriptPubKey: sellerBtcWallet.scriptPubKey },
        { amount: 0n, scriptPubKey: opReturnSpk },
        { amount: 49_400n, scriptPubKey: buyerBtcWallet.scriptPubKey },
      ],
    });
    // Mine Buyer's payment tx into Bitcoin block #105 (strictly > reservedBtcHeight=103 and <= 109)
    const { rawBlockHex, blockHash: payBlockHash } = buildSyntheticRawBitcoinBlock([
      buildDummyLegacyTx(0xaa),
      E.hexToBytes(payTx.txHex),
      buildDummyLegacyTx(0xbb),
    ], 42);
    hashMap.set(105, payBlockHash);

    // Extract Merkle proof directly from the raw Bitcoin block (identical to browser /r/block/<hash> flow!)
    const proof = E.buildBitcoinMerkleProofFromRawBlock(rawBlockHex, payTx.txid);
    assert.equal(proof.blockHash, payBlockHash);
    assert.equal(proof.txIndex, 2);
    assert.equal(proof.siblings.length, 2);
    assert.equal(proof.coinbaseSiblings.length, 2);

    // Block 5 (btcRef.h = 105): Buyer submits ORDER_SPV_CLAIM -> receives 25 I0 trustlessly while Seller is offline!
    const claimTx = E.signTx(state.chainId, {
      type: 'ORDER_SPV_CLAIM',
      from: buyer.pk,
      orderId: order.id,
      btcBlockHeight: 105,
      rawHeaderHex: proof.rawHeaderHex,
      rawTxHex: proof.rawTxHex,
      txIndex: proof.txIndex,
      siblings: proof.siblings,
      coinbaseRawTxHex: proof.coinbaseRawTxHex,
      coinbaseSiblings: proof.coinbaseSiblings,
      payVout: 0,
      nonce: 2,
      fee: '0',
    }, buyer.sk);

    // Verify previewPending accepts ORDER_SPV_CLAIM with getBlockHash
    const prev = E.previewPending(state, [claimTx], 105, params, {
      getBlockHash: (h) => hashMap.get(h) ?? null,
    });
    assert.equal(prev.accepted.length, 1);
    assert.equal(E.getBalance(prev.projectedState, buyer.pk, 0), sellAmountI0);

    ({ state } = mineBlock(state, miner.pk, [claimTx], 106, hashMap, params));
    assert.equal(E.getBalance(state, buyer.pk, 0), sellAmountI0);
    assert.equal(state.sellOrders.has(expectedOrderId), false);

    // Mine up to Block 8 (checkpoint) and verify post-claim checkpoint round-trips cleanly with zero state bloat!
    ({ state } = mineBlock(state, miner.pk, [], 107, hashMap, params));
    ({ state } = mineBlock(state, miner.pk, [], 108, hashMap, params));
    const { block: cpBlk2, state: cpState2 } = mineBlock(state, miner.pk, [], 109, hashMap, params);
    const restoredAfterClaim = E.importCheckpoint(cpBlk2.checkpoint, {
      tipId: cpBlk2.id,
      tipBtcHeight: 109,
      tipInscriptionNumber: 1008,
      expectedStateRoot: cpBlk2.stateRoot,
    });
    assert.equal(restoredAfterClaim.sellOrders.size, 0);
    assert.equal(E.getBalance(restoredAfterClaim, buyer.pk, 0), sellAmountI0);
    E.assertStateConservation(cpState2, params);
  });

  it('rejects SPV hijacks, underpayments, wrong network/address, CVE-2012-2459 forgery, replay, premature cancel, and anti-spam violations', () => {
    const kA = makeDeterministicKey('spv-sec-party-a');
    const kB = makeDeterministicKey('spv-sec-party-b');
    // Guarantee seller.pk < buyer1.pk so the P1 cancel-vs-claim race test strictly exercises the lower-seller-pubkey attack!
    const [seller, buyer1] = kA.pk < kB.pk ? [kA, kB] : [kB, kA];
    assert.ok(seller.pk < buyer1.pk, 'Test setup requires seller.pk < buyer1.pk');
    const buyer2 = makeDeterministicKey('spv-sec-buyer-2');
    const miner = makeDeterministicKey('spv-sec-miner');
    const sellerBtc = E.deriveP2trAddress(seller.skBytes, 'signet');
    const mainnetBtc = E.deriveP2trAddress(seller.skBytes, 'mainnet');
    const buyerBtc = E.deriveP2trAddress(buyer1.skBytes, 'signet');

    const secParams = Object.freeze({ ...params, spvConfirmations: 2 });
    const hashMap = new Map();
    let state = E.createGenesisState(`${'cd'.repeat(32)}i0`, secParams, 200);
    ({ state } = mineBlock(state, seller.pk, [], 202, hashMap, secParams));

    // 1. Reject wrong-network BTC address & dust < 1,000 sats
    const badNetTx = E.signTx(state.chainId, {
      type: 'ORDER_SELL_I0',
      from: seller.pk,
      amountI0: (5n * UNIT).toString(),
      btcSats: '5000',
      btcAddress: mainnetBtc.address,
      nonce: 1,
      fee: '0',
    }, seller.sk);
    assert.throws(() => mineBlock(state, miner.pk, [badNetTx], 203, hashMap, secParams), /btcAddress|HRP|network/i);

    const dustTx = E.signTx(state.chainId, {
      type: 'ORDER_SELL_I0',
      from: seller.pk,
      amountI0: (5n * UNIT).toString(),
      btcSats: '999',
      btcAddress: sellerBtc.address,
      nonce: 1,
      fee: '0',
    }, seller.sk);
    assert.throws(() => mineBlock(state, miner.pk, [dustTx], 203, hashMap, secParams), /between 1000|minimum/i);

    // Post 2 valid sell orders
    const order1Tx = E.signTx(state.chainId, {
      type: 'ORDER_SELL_I0',
      from: seller.pk,
      amountI0: (10n * UNIT).toString(),
      btcSats: '10000',
      btcAddress: sellerBtc.address,
      nonce: 1,
      fee: '0',
    }, seller.sk);
    const order2Tx = E.signTx(state.chainId, {
      type: 'ORDER_SELL_I0',
      from: seller.pk,
      amountI0: (10n * UNIT).toString(),
      btcSats: '10000',
      btcAddress: sellerBtc.address,
      nonce: 2,
      fee: '0',
    }, seller.sk);
    const order1Id = E.computeSellOrderId(state.chainId, seller.pk, 1);
    const order2Id = E.computeSellOrderId(state.chainId, seller.pk, 2);
    ({ state } = mineBlock(state, miner.pk, [order1Tx, order2Tx], 203, hashMap, secParams));

    // 2. Reject self-reservation by seller
    const selfPow = E.grindReservePowNonce(state.chainId, seller.pk, 3, order1Id, secParams.spvReservePowBits);
    const selfRes = E.signTx(state.chainId, {
      type: 'ORDER_RESERVE',
      from: seller.pk,
      orderId: order1Id,
      expectedAmountI0: (10n * UNIT).toString(),
      expectedBtcSats: '10000',
      expectedBtcAddress: sellerBtc.address,
      powNonce: selfPow,
      nonce: 3,
      fee: '0',
    }, seller.sk);
    assert.throws(() => mineBlock(state, miner.pk, [selfRes], 204, hashMap, secParams), /own sell order/i);

    // 3. Reject invalid anti-spam PoW nonce
    let badPowNonce = 0;
    while (E.meetsLeadingZeroBits(E.computeReservePowHash(state.chainId, buyer1.pk, 1, order1Id, badPowNonce), secParams.spvReservePowBits)) {
      badPowNonce++;
    }
    const badPowRes = E.signTx(state.chainId, {
      type: 'ORDER_RESERVE',
      from: buyer1.pk,
      orderId: order1Id,
      expectedAmountI0: (10n * UNIT).toString(),
      expectedBtcSats: '10000',
      expectedBtcAddress: sellerBtc.address,
      powNonce: badPowNonce,
      nonce: 1,
      fee: '0',
    }, buyer1.sk);
    assert.throws(() => mineBlock(state, miner.pk, [badPowRes], 204, hashMap, secParams), /PoW/i);

    // Valid reserve by buyer1 at btcRef.h = 203 (expiry = 215, grace end = 215 + 2 + 12 = 229)
    const pow1 = E.grindReservePowNonce(state.chainId, buyer1.pk, 1, order1Id, secParams.spvReservePowBits);
    const res1 = E.signTx(state.chainId, {
      type: 'ORDER_RESERVE',
      from: buyer1.pk,
      orderId: order1Id,
      expectedAmountI0: (10n * UNIT).toString(),
      expectedBtcSats: '10000',
      expectedBtcAddress: sellerBtc.address,
      powNonce: pow1,
      nonce: 1,
      fee: '0',
    }, buyer1.sk);
    ({ state } = mineBlock(state, miner.pk, [res1], 204, hashMap, secParams));
    const rOrder1 = state.sellOrders.get(order1Id);
    assert.equal(rOrder1.reservedBtcHeight, 203);
    assert.equal(rOrder1.reserveExpiryBtcHeight, 215);
    assert.equal(E.sellOrderLockUntilBtcHeight(rOrder1, secParams), 229);

    // 4. Reject buyer1 reserving a 2nd concurrent order (max 1 active reservation per buyer)
    const pow1b = E.grindReservePowNonce(state.chainId, buyer1.pk, 2, order2Id, secParams.spvReservePowBits);
    const res1b = E.signTx(state.chainId, {
      type: 'ORDER_RESERVE',
      from: buyer1.pk,
      orderId: order2Id,
      expectedAmountI0: (10n * UNIT).toString(),
      expectedBtcSats: '10000',
      expectedBtcAddress: sellerBtc.address,
      powNonce: pow1b,
      nonce: 2,
      fee: '0',
    }, buyer1.sk);
    assert.throws(() => mineBlock(state, miner.pk, [res1b], 205, hashMap, secParams), /active SPV reservations|active reservation/i);

    // 5. Reject seller ORDER_CANCEL during active reservation AND during full 12-block settlement grace window (btcRef.h = 228 < 229)
    const cancelEarly = E.signTx(state.chainId, {
      type: 'ORDER_CANCEL',
      from: seller.pk,
      orderId: order1Id,
      nonce: 3,
      fee: '0',
    }, seller.sk);
    assert.throws(() => mineBlock(state, miner.pk, [cancelEarly], 205, hashMap, secParams), /actively reserved/i);
    assert.throws(() => mineBlock(state, miner.pk, [cancelEarly], 229, hashMap, secParams), /actively reserved/i);

    // 6. Reject hijack payment (missing OP_RETURN / wrong reservationId)
    const noTagPay = E.buildAndSignP2trKeyPathTx({
      privKey: buyer1.skBytes,
      inputs: [{ txid: '12'.repeat(32), vout: 0, value: 30_000 }],
      outputs: [{ amount: 10_000n, scriptPubKey: sellerBtc.scriptPubKey }, { amount: 19_500n, scriptPubKey: buyerBtc.scriptPubKey }],
    });
    const noTagBlk = buildSyntheticRawBitcoinBlock([E.hexToBytes(noTagPay.txHex)], 10);
    hashMap.set(205, noTagBlk.blockHash);
    const noTagProof = E.buildBitcoinMerkleProofFromRawBlock(noTagBlk.rawBlockHex, noTagPay.txid);
    const noTagClaim = E.signTx(state.chainId, {
      type: 'ORDER_SPV_CLAIM',
      from: buyer1.pk,
      orderId: order1Id,
      btcBlockHeight: 205,
      rawHeaderHex: noTagProof.rawHeaderHex,
      rawTxHex: noTagProof.rawTxHex,
      txIndex: noTagProof.txIndex,
      siblings: noTagProof.siblings,
      coinbaseRawTxHex: noTagProof.coinbaseRawTxHex,
      coinbaseSiblings: noTagProof.coinbaseSiblings,
      payVout: 0,
      nonce: 2,
      fee: '0',
    }, buyer1.sk);
    assert.throws(() => mineBlock(state, miner.pk, [noTagClaim], 207, hashMap, secParams), /OP_RETURN/i);

    // 7. Reject underpayment (9,999 < 10,000 sats)
    const underPay = E.buildAndSignP2trKeyPathTx({
      privKey: buyer1.skBytes,
      inputs: [{ txid: '13'.repeat(32), vout: 0, value: 30_000 }],
      outputs: [
        { amount: 9_999n, scriptPubKey: sellerBtc.scriptPubKey },
        { amount: 0n, scriptPubKey: E.encodeSpvOpReturnScript(rOrder1.reservationId) },
        { amount: 19_500n, scriptPubKey: buyerBtc.scriptPubKey },
      ],
    });
    const underBlk = buildSyntheticRawBitcoinBlock([E.hexToBytes(underPay.txHex)], 11);
    hashMap.set(205, underBlk.blockHash);
    const underProof = E.buildBitcoinMerkleProofFromRawBlock(underBlk.rawBlockHex, underPay.txid);
    const underClaim = E.signTx(state.chainId, {
      type: 'ORDER_SPV_CLAIM',
      from: buyer1.pk,
      orderId: order1Id,
      btcBlockHeight: 205,
      rawHeaderHex: underProof.rawHeaderHex,
      rawTxHex: underProof.rawTxHex,
      txIndex: underProof.txIndex,
      siblings: underProof.siblings,
      coinbaseRawTxHex: underProof.coinbaseRawTxHex,
      coinbaseSiblings: underProof.coinbaseSiblings,
      payVout: 0,
      nonce: 2,
      fee: '0',
    }, buyer1.sk);
    assert.throws(() => mineBlock(state, miner.pk, [underClaim], 207, hashMap, secParams), /below required/i);

    // 8. Valid payment at BTC #205: reject insufficient confirmations, reject CVE-2012-2459, reject bogus coinbase depth proof, and verify ORDER_SPV_CLAIM beats ORDER_CANCEL even when seller.pk < buyer.pk!
    const goodPay = E.buildAndSignP2trKeyPathTx({
      privKey: buyer1.skBytes,
      inputs: [{ txid: '14'.repeat(32), vout: 0, value: 30_000 }],
      outputs: [
        { amount: 10_000n, scriptPubKey: sellerBtc.scriptPubKey },
        { amount: 0n, scriptPubKey: E.encodeSpvOpReturnScript(rOrder1.reservationId) },
        { amount: 19_500n, scriptPubKey: buyerBtc.scriptPubKey },
      ],
    });
    const goodBlk = buildSyntheticRawBitcoinBlock([E.hexToBytes(goodPay.txHex)], 12);
    hashMap.set(205, goodBlk.blockHash);
    const goodProof = E.buildBitcoinMerkleProofFromRawBlock(goodBlk.rawBlockHex, goodPay.txid);
    // Test CVE-2012-2459 directly: forging index=1 with duplicate sibling equal to txid!
    const forgedBlock = buildSyntheticRawBitcoinBlock([E.hexToBytes(goodPay.txHex), E.hexToBytes(goodPay.txHex)], 13);
    assert.throws(
      () => E.verifyBitcoinMerkleProof({
        txid: goodPay.txid,
        txIndex: 1,
        siblings: [goodPay.txid],
        expectedMerkleRootInternal: E.hexToBytes(forgedBlock.rawBlockHex).subarray(36, 68),
      }),
      /CVE-2012-2459|duplicate/i,
    );
    // Test 64-byte depth-binding defense: mismatched coinbase proof depth or non-coinbase tx rejected!
    assert.throws(
      () => E.verifyBitcoinSpvPayment({
        rawHeaderHex: goodProof.rawHeaderHex,
        rawTxHex: goodProof.rawTxHex,
        txIndex: goodProof.txIndex,
        siblings: goodProof.siblings,
        coinbaseRawTxHex: goodProof.rawTxHex, // non-coinbase passed as coinbase!
        coinbaseSiblings: goodProof.coinbaseSiblings,
        payVout: 0,
        expectedBlockHash: goodBlk.blockHash,
        expectedBtcAddress: sellerBtc.address,
        expectedNetwork: 'signet',
        minSats: 10_000n,
        expectedReservationId: rOrder1.reservationId,
      }),
      /not a valid Bitcoin coinbase/i,
    );
    assert.throws(
      () => E.verifyBitcoinSpvPayment({
        rawHeaderHex: goodProof.rawHeaderHex,
        rawTxHex: goodProof.rawTxHex,
        txIndex: goodProof.txIndex,
        siblings: goodProof.siblings,
        coinbaseRawTxHex: goodProof.coinbaseRawTxHex,
        coinbaseSiblings: [], // mismatched depth!
        payVout: 0,
        expectedBlockHash: goodBlk.blockHash,
        expectedBtcAddress: sellerBtc.address,
        expectedNetwork: 'signet',
        minSats: 10_000n,
        expectedReservationId: rOrder1.reservationId,
      }),
      /depth must match/i,
    );
    // Test strictly-1 EyeZero OP_RETURN tag rule (prevents multi-order replay without unbounded state!)
    const multiTagRawTx = concatBytes(
      u32LE(2),
      new Uint8Array([1]),
      new Uint8Array(32).fill(0x55),
      u32LE(0),
      new Uint8Array([0]),
      u32LE(0xffffffff),
      new Uint8Array([3]),
      // out 0: seller payment
      new Uint8Array([0x10, 0x27, 0, 0, 0, 0, 0, 0]),
      encodeVarInt(sellerBtc.scriptPubKey.length),
      sellerBtc.scriptPubKey,
      // out 1: valid tag for rOrder1
      new Uint8Array(8),
      encodeVarInt(20),
      E.encodeSpvOpReturnScript(rOrder1.reservationId),
      // out 2: second EyeZero tag trying to double-claim a second order
      new Uint8Array(8),
      encodeVarInt(20),
      E.encodeSpvOpReturnScript('ff'.repeat(16)),
      u32LE(0),
    );
    const multiTagBlk = buildSyntheticRawBitcoinBlock([multiTagRawTx], 14);
    const multiTagParsed = E.parseBitcoinTx(E.bytesToHex(multiTagRawTx));
    const multiTagProof = E.buildBitcoinMerkleProofFromRawBlock(multiTagBlk.rawBlockHex, multiTagParsed.txid);
    assert.throws(
      () => E.verifyBitcoinSpvPayment({
        rawHeaderHex: multiTagProof.rawHeaderHex,
        rawTxHex: multiTagProof.rawTxHex,
        txIndex: multiTagProof.txIndex,
        siblings: multiTagProof.siblings,
        coinbaseRawTxHex: multiTagProof.coinbaseRawTxHex,
        coinbaseSiblings: multiTagProof.coinbaseSiblings,
        payVout: 0,
        expectedBlockHash: multiTagBlk.blockHash,
        expectedBtcAddress: sellerBtc.address,
        expectedNetwork: 'signet',
        minSats: 10_000n,
        expectedReservationId: rOrder1.reservationId,
      }),
      /strictly one 0-sat OP_RETURN/i,
    );

    const goodClaim = E.signTx(state.chainId, {
      type: 'ORDER_SPV_CLAIM',
      from: buyer1.pk,
      orderId: order1Id,
      btcBlockHeight: 205,
      rawHeaderHex: goodProof.rawHeaderHex,
      rawTxHex: goodProof.rawTxHex,
      txIndex: goodProof.txIndex,
      siblings: goodProof.siblings,
      coinbaseRawTxHex: goodProof.coinbaseRawTxHex,
      coinbaseSiblings: goodProof.coinbaseSiblings,
      payVout: 0,
      nonce: 2,
      fee: '0',
    }, buyer1.sk);
    // Too few confirmations: btcRef.h = 205 -> only 1 conf, needs 2
    assert.throws(() => mineBlock(state, miner.pk, [goodClaim], 206, hashMap, secParams), /confirmation/i);

    // P1 regression: even AFTER grace expires (btcRef=229) and even if seller.pk < buyer1.pk,
    // previewPending/resolvePendingMempool MUST drain ORDER_SPV_CLAIM ahead of competing ORDER_CANCEL!
    const raceCancel = E.signTx(state.chainId, {
      type: 'ORDER_CANCEL',
      from: seller.pk,
      orderId: order1Id,
      nonce: 3,
      fee: '0',
    }, seller.sk);
    const raceRes = E.previewPending(state, [raceCancel, goodClaim], 229, secParams, {
      getBlockHash: (h) => hashMap.get(h) ?? null,
    });
    assert.deepEqual(raceRes.accepted.map((t) => t.type), ['ORDER_SPV_CLAIM'], 'Valid ORDER_SPV_CLAIM must always beat competing ORDER_CANCEL regardless of pubkey sort order');
    assert.equal(E.getBalance(raceRes.projectedState, buyer1.pk, 0), 10n * UNIT);

    // At btcHeight=207 (btcRef.h=206 -> 2 confs >= 2): succeeds!
    ({ state } = mineBlock(state, miner.pk, [goodClaim], 207, hashMap, secParams));
    assert.equal(E.getBalance(state, buyer1.pk, 0), 10n * UNIT);

    // 9. Seller cancels unreserved order2 cleanly and gets exact I0 refunded
    const cancelOrder2 = E.signTx(state.chainId, {
      type: 'ORDER_CANCEL',
      from: seller.pk,
      orderId: order2Id,
      nonce: 3,
      fee: '0',
    }, seller.sk);
    const sellerBeforeCancel = E.getBalance(state, seller.pk, 0);
    ({ state } = mineBlock(state, miner.pk, [cancelOrder2], 208, hashMap, secParams));
    assert.equal(E.getBalance(state, seller.pk, 0), sellerBeforeCancel + 10n * UNIT);
    assert.equal(state.sellOrders.size, 0);

    // 10. Verify post-grace cancellation succeeds after buyer2 reserves and ghosts
    const order3Tx = E.signTx(state.chainId, {
      type: 'ORDER_SELL_I0',
      from: seller.pk,
      amountI0: (5n * UNIT).toString(),
      btcSats: '5000',
      btcAddress: sellerBtc.address,
      nonce: 4,
      fee: '0',
    }, seller.sk);
    const order3Id = E.computeSellOrderId(state.chainId, seller.pk, 4);
    ({ state } = mineBlock(state, miner.pk, [order3Tx], 209, hashMap, secParams));
    const pow2 = E.grindReservePowNonce(state.chainId, buyer2.pk, 1, order3Id, secParams.spvReservePowBits);
    const res2 = E.signTx(state.chainId, {
      type: 'ORDER_RESERVE',
      from: buyer2.pk,
      orderId: order3Id,
      expectedAmountI0: (5n * UNIT).toString(),
      expectedBtcSats: '5000',
      expectedBtcAddress: sellerBtc.address,
      powNonce: pow2,
      nonce: 1,
      fee: '0',
    }, buyer2.sk);
    ({ state } = mineBlock(state, miner.pk, [res2], 210, hashMap, secParams));
    // reservedBtcHeight=209, expiry=221, graceEnd=221+2+12=235; cancel at btcRef.h=235 (btcHeight=236) succeeds!
    const cancelOrder3 = E.signTx(state.chainId, {
      type: 'ORDER_CANCEL',
      from: seller.pk,
      orderId: order3Id,
      nonce: 5,
      fee: '0',
    }, seller.sk);
    assert.throws(() => mineBlock(state, miner.pk, [cancelOrder3], 235, hashMap, secParams), /actively reserved/i);
    ({ state } = mineBlock(state, miner.pk, [cancelOrder3], 236, hashMap, secParams));
    assert.equal(state.sellOrders.has(order3Id), false);

    // 10. Same-block RBF sell replacement with modified economic terms MUST reject the buyer's prior ORDER_RESERVE,
    //     while a benign fee-only RBF bump with identical terms MUST still accept it!
    const order4Id = E.computeSellOrderId(state.chainId, seller.pk, 6);
    const sellOrig = E.signTx(state.chainId, {
      type: 'ORDER_SELL_I0',
      from: seller.pk,
      amountI0: (4n * UNIT).toString(),
      btcSats: '1000',
      btcAddress: sellerBtc.address,
      nonce: 6,
      fee: '10',
    }, seller.sk);
    const sellRepriced = E.signTx(state.chainId, {
      type: 'ORDER_SELL_I0',
      from: seller.pk,
      amountI0: (4n * UNIT).toString(),
      btcSats: '9000',
      btcAddress: sellerBtc.address,
      nonce: 6,
      fee: '50',
    }, seller.sk);
    const sellOtherAmt = E.signTx(state.chainId, {
      type: 'ORDER_SELL_I0',
      from: seller.pk,
      amountI0: (2n * UNIT).toString(),
      btcSats: '1000',
      btcAddress: sellerBtc.address,
      nonce: 6,
      fee: '50',
    }, seller.sk);
    const sellOtherAddr = E.signTx(state.chainId, {
      type: 'ORDER_SELL_I0',
      from: seller.pk,
      amountI0: (4n * UNIT).toString(),
      btcSats: '1000',
      btcAddress: buyerBtc.address,
      nonce: 6,
      fee: '50',
    }, seller.sk);
    const sellFeeBumpOnly = E.signTx(state.chainId, {
      type: 'ORDER_SELL_I0',
      from: seller.pk,
      amountI0: (4n * UNIT).toString(),
      btcSats: '1000',
      btcAddress: sellerBtc.address,
      nonce: 6,
      fee: '50',
    }, seller.sk);
    const pow4 = E.grindReservePowNonce(state.chainId, buyer2.pk, 2, order4Id, secParams.spvReservePowBits);
    const res4OrigTerms = E.signTx(state.chainId, {
      type: 'ORDER_RESERVE',
      from: buyer2.pk,
      orderId: order4Id,
      expectedAmountI0: (4n * UNIT).toString(),
      expectedBtcSats: '1000',
      expectedBtcAddress: sellerBtc.address,
      powNonce: pow4,
      nonce: 2,
      fee: '0',
    }, buyer2.sk);
    // Preview/miner selection drops buyer2's reservation when seller replaces 1,000 sats -> 9,000 sats
    const rbfPrev = E.previewPending(state, [sellOrig, res4OrigTerms, sellRepriced], 236, secParams);
    assert.deepEqual(rbfPrev.accepted.map((t) => t.type), ['ORDER_SELL_I0']);
    assert.equal(rbfPrev.projectedState.sellOrders.get(order4Id)?.btcSats, 9000n);
    assert.equal(rbfPrev.projectedState.sellOrders.get(order4Id)?.reservedBy, null);
    // Direct applyBlock (bypassing buildCandidateBlock!) MUST reject mismatched price, amount, address, and unbound same-block reserve
    assert.throws(() => applyForgedBlockDirectly(state, miner.pk, [sellRepriced, res4OrigTerms], 237, hashMap, secParams), /terms mismatch/i);
    assert.throws(() => applyForgedBlockDirectly(state, miner.pk, [sellOtherAmt, res4OrigTerms], 237, hashMap, secParams), /terms mismatch/i);
    assert.throws(() => applyForgedBlockDirectly(state, miner.pk, [sellOtherAddr, res4OrigTerms], 237, hashMap, secParams), /terms mismatch/i);
    const unboundSameBlkRes = E.signTx(state.chainId, {
      type: 'ORDER_RESERVE',
      from: buyer2.pk,
      orderId: order4Id,
      powNonce: pow4,
      nonce: 2,
      fee: '0',
    }, buyer2.sk);
    assert.throws(() => applyForgedBlockDirectly(state, miner.pk, [sellOrig, unboundSameBlkRes], 237, hashMap, secParams), /requires expectedAmountI0/i);

    // Order-independent 0-fee dead-reserve replacement in resolvePendingMempool:
    // After seller reprices 1,000 -> 9,000 sats, buyer2's new 0-fee 9,000-sat reserve MUST beat the stale 1,000-sat reserve in BOTH orders!
    const res4RepricedTerms = E.signTx(state.chainId, {
      type: 'ORDER_RESERVE',
      from: buyer2.pk,
      orderId: order4Id,
      expectedAmountI0: (4n * UNIT).toString(),
      expectedBtcSats: '9000',
      expectedBtcAddress: sellerBtc.address,
      powNonce: pow4,
      nonce: 2,
      fee: '0',
    }, buyer2.sk);
    for (const poolOrder of [
      [sellOrig, res4OrigTerms, sellRepriced, res4RepricedTerms],
      [res4RepricedTerms, sellRepriced, res4OrigTerms, sellOrig],
    ]) {
      const retryPrev = E.previewPending(state, poolOrder, 236, secParams);
      assert.deepEqual(retryPrev.accepted.map((t) => t.type), ['ORDER_SELL_I0', 'ORDER_RESERVE']);
      assert.equal(retryPrev.accepted[1].expectedBtcSats, '9000');
      assert.equal(retryPrev.projectedState.sellOrders.get(order4Id)?.reservedBy, buyer2.pk);
    }

    // Consensus activation cutover: before spvTermBoundReserveBtcHeight, legacy 2-field ORDER_RESERVE replays identically
    // and term-bound ORDER_RESERVE is rejected; at/after activation, term-bound applies cleanly.
    const preActParams = Object.freeze({ ...secParams, spvTermBoundReserveBtcHeight: 300 });
    const legacyBlockRes = mineBlock(state, miner.pk, [sellOrig, unboundSameBlkRes], 237, hashMap, preActParams);
    assert.equal(legacyBlockRes.state.sellOrders.get(order4Id)?.reservedBy, buyer2.pk);
    assert.throws(
      () => applyForgedBlockDirectly(state, miner.pk, [sellOrig, res4OrigTerms], 237, hashMap, preActParams),
      /not active before Bitcoin block #300/i,
    );

    // Benign fee-only RBF bump keeping exact economic terms still settles together in 1 EyeZero block
    const feeBumpPrev = E.previewPending(state, [sellOrig, res4OrigTerms, sellFeeBumpOnly], 236, secParams);
    assert.deepEqual(feeBumpPrev.accepted.map((t) => t.type), ['ORDER_SELL_I0', 'ORDER_RESERVE']);
    assert.equal(feeBumpPrev.projectedState.sellOrders.get(order4Id)?.reservedBy, buyer2.pk);
    ({ state } = mineBlock(state, miner.pk, [sellFeeBumpOnly, res4OrigTerms], 237, hashMap, secParams));
    assert.equal(state.sellOrders.get(order4Id)?.reservedBy, buyer2.pk);
    assert.equal(state.sellOrders.get(order4Id)?.btcSats, 1000n);
  });

  it('verifies pure-JS RIPEMD-160 vectors, P2SH-P2WPKH derivation, and BIP-174 buildUnsignedPsbtBase64', () => {
    // Official RIPEMD-160 ISO/IEC 10118-3 test vectors
    const vectors = [
      ['', '9c1185a5c5e9fc54612808977ee8f548b2258d31'],
      ['a', '0bdc9d2d256b3ee9daae347be6f4dc835a467ffe'],
      ['abc', '8eb208f7e05d987a9b044a8e98c6b087f15a0bfc'],
      ['message digest', '5d0689ef49d2fae572b881b123a85ffa21595f36'],
      ['abcdefghijklmnopqrstuvwxyz', 'f71c27109c692c1b56bbdceb5b9d2865b3708dbc'],
      ['1234567890'.repeat(8), '9b752e45573d4b39f4dbd3323cab82bf63326bfb'],
    ];
    for (const [msg, expected] of vectors) {
      assert.equal(E.bytesToHex(E.ripemd160(E.utf8ToBytes(msg))), expected);
    }

    // P2SH-P2WPKH Signet address round-trip + Base58Check network isolation
    const compressedPkHex = '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
    const p2shInfo = E.p2shP2wpkhRedeemScriptFromPubkey(compressedPkHex);
    const signetP2sh = encodeBase58Check(0xc4, p2shInfo.scriptHash);
    const mainnetP2sh = encodeBase58Check(0x05, p2shInfo.scriptHash);
    assert.ok(signetP2sh.startsWith('2'));
    assert.ok(mainnetP2sh.startsWith('3'));
    assert.equal(E.bytesToHex(E.decodeP2shAddress(signetP2sh, 'signet').scriptPubKey), E.bytesToHex(p2shInfo.scriptPubKey));
    assert.throws(() => E.decodeP2shAddress(mainnetP2sh, 'signet'), /Invalid signet P2SH/);

    // BIP-174 unsigned PSBT construction with P2SH-P2WPKH input + seller output + 0-sat OP_RETURN + change
    const seller = makeDeterministicKey('psbt-seller');
    const sellerWallet = E.deriveP2trAddress(seller.skBytes, 'signet');
    const opRet = E.encodeSpvOpReturnScript('ab'.repeat(16));
    const psbt = E.buildUnsignedPsbtBase64({
      inputs: [{
        txid: 'ee'.repeat(32),
        vout: 1,
        value: 20_000,
        scriptPubKey: p2shInfo.scriptPubKey,
        redeemScript: p2shInfo.redeemScript,
      }],
      outputs: [
        { amount: 10_000n, scriptPubKey: sellerWallet.scriptPubKey },
        { amount: 0n, scriptPubKey: opRet },
        { amount: 9_500n, scriptPubKey: p2shInfo.scriptPubKey },
      ],
    });
    assert.equal(psbt.feeSats, 500n);
    assert.ok(psbt.psbtHex.startsWith('70736274ff'), 'Must start with BIP-174 psbt\\xff magic');
    assert.equal(Buffer.from(psbt.psbtBase64, 'base64').toString('hex'), psbt.psbtHex);

    // Guards: non-zero OP_RETURN, multiple OP_RETURNs, duplicate outpoint
    assert.throws(() => E.buildUnsignedPsbtBase64({
      inputs: [{ txid: 'ee'.repeat(32), vout: 0, value: 20_000, scriptPubKey: p2shInfo.scriptPubKey }],
      outputs: [{ amount: 500n, scriptPubKey: opRet }],
    }), /amount 0n/);
    assert.throws(() => E.buildUnsignedPsbtBase64({
      inputs: [{ txid: 'ee'.repeat(32), vout: 0, value: 20_000, scriptPubKey: p2shInfo.scriptPubKey }],
      outputs: [{ amount: 0n, scriptPubKey: opRet }, { amount: 0n, scriptPubKey: opRet }],
    }), /At most one OP_RETURN/);
  });

  it('passes 300-case deterministic seeded property/fuzz suite across Bitcoin tx parser, Merkle verifier, and multi-user SPV state machine', () => {
    let seed = 0x51a7c0de;
    const nextRand = () => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return seed;
    };
    const randInt = (min, max) => min + (nextRand() % (max - min + 1));

    const t0 = performance.now();

    // Part A (250 cases): Fuzz parseBitcoinTx & verifyBitcoinMerkleProof on randomized/corrupted binary inputs
    const baseKey = makeDeterministicKey('fuzz-base-key');
    const baseWallet = E.deriveP2trAddress(baseKey.skBytes, 'signet');
    const validTx = E.buildAndSignP2trKeyPathTx({
      privKey: baseKey.skBytes,
      inputs: [{ txid: '99'.repeat(32), vout: 0, value: 50_000 }],
      outputs: [
        { amount: 20_000n, scriptPubKey: baseWallet.scriptPubKey },
        { amount: 0n, scriptPubKey: E.encodeSpvOpReturnScript('01'.repeat(16)) },
      ],
    });
    const validBytes = E.hexToBytes(validTx.txHex);
    for (let i = 0; i < 250; i++) {
      const mode = i % 5;
      let mutated;
      if (mode === 0) {
        // Truncate at random point
        mutated = validBytes.subarray(0, randInt(0, validBytes.length - 1));
      } else if (mode === 1) {
        // Append random trailing garbage
        const extra = new Uint8Array(randInt(1, 16));
        for (let j = 0; j < extra.length; j++) extra[j] = nextRand() & 0xff;
        mutated = concatBytes(validBytes, extra);
      } else if (mode === 2) {
        // Random garbage bytes
        mutated = new Uint8Array(randInt(0, 180));
        for (let j = 0; j < mutated.length; j++) mutated[j] = nextRand() & 0xff;
      } else if (mode === 3) {
        // Flip 1..3 bytes in valid tx
        mutated = new Uint8Array(validBytes);
        const flips = randInt(1, 3);
        for (let f = 0; f < flips; f++) mutated[randInt(0, mutated.length - 1)] ^= (1 << randInt(0, 7));
      } else {
        // Non-minimal varint / bogus SegWit flag
        mutated = new Uint8Array(validBytes);
        mutated[4] = 0x00;
        mutated[5] = 0x02;
      }
      try {
        const p = E.parseBitcoinTx(E.bytesToHex(mutated));
        assert.match(p.txid, /^[0-9a-f]{64}$/);
        assert.ok(p.outputs.length >= 1);
      } catch (err) {
        assert.ok(err instanceof Error);
      }
    }

    // Part B (50 cases): Randomized multi-user SPV state machine transitions preserving strict I0 conservation (250 + 50 = 300 seeded cases)
    const users = Array.from({ length: 4 }, (_, idx) => {
      const k = makeDeterministicKey(`spv-fuzz-user-${idx}`);
      return { ...k, btc: E.deriveP2trAddress(k.skBytes, 'signet') };
    });
    const hashMap = new Map();
    let state = E.createGenesisState(`${'ef'.repeat(32)}i0`, params, 500);
    let btcH = 502;
    // Fund users[0] and users[1] via mining
    ({ state } = mineBlock(state, users[0].pk, [], btcH++, hashMap, params));
    ({ state } = mineBlock(state, users[1].pk, [], btcH++, hashMap, params));

    let completedClaims = 0;
    let completedCancels = 0;
    let completedUnreserves = 0;
    for (let step = 0; step < 50; step++) {
      const action = randInt(0, 4);
      const txs = [];
      const curRefH = btcH - 1;
      const openOrders = [...state.sellOrders.values()];

      if (action === 0 || openOrders.length < 2) {
        // Create sell order from funded user
        const seller = users[randInt(0, 1)];
        const bal = E.getBalance(state, seller.pk, 0);
        const sellerOpenCount = openOrders.filter((o) => o.seller === seller.pk).length;
        if (bal >= 2n * UNIT && sellerOpenCount < 8) {
          const amt = BigInt(randInt(1, 2)) * UNIT;
          const sats = BigInt(randInt(1_000, 25_000));
          const nonce = (state.accounts.get(seller.pk)?.nonce ?? 0) + 1;
          txs.push(E.signTx(state.chainId, {
            type: 'ORDER_SELL_I0',
            from: seller.pk,
            amountI0: amt.toString(),
            btcSats: sats.toString(),
            btcAddress: seller.btc.address,
            nonce,
            fee: '0',
          }, seller.sk));
        }
      } else if (action === 1) {
        // Reserve an unreserved order by a random non-seller buyer (including 0-I0 users[2]/users[3] and funded users[0]/users[1]!)
        const unreserved = openOrders.filter((o) => !E.isSellOrderLockedByReservation(o, curRefH, params));
        if (unreserved.length > 0) {
          const target = unreserved[randInt(0, unreserved.length - 1)];
          const reqBond = E.computeSpvReserveBondI0(target.amountI0, params);
          const candidates = users.filter((u) => {
            if (u.pk === target.seller) return false;
            const activeCnt = openOrders.filter((o) => o.reservedBy === u.pk && E.isSellOrderLockedByReservation(o, curRefH, params)).length;
            const cap = E.getBalance(state, u.pk, 0) >= reqBond ? params.spvFundedMaxActiveReservationsPerBuyer : params.spvMaxActiveReservationsPerBuyer;
            return activeCnt < cap;
          });
          if (candidates.length > 0) {
            const buyer = candidates[randInt(0, candidates.length - 1)];
            const nonce = (state.accounts.get(buyer.pk)?.nonce ?? 0) + 1;
            const powNonce = E.grindReservePowNonce(state.chainId, buyer.pk, nonce, target.id, params.spvReservePowBits);
            txs.push(E.signTx(state.chainId, {
              type: 'ORDER_RESERVE',
              from: buyer.pk,
              orderId: target.id,
              expectedAmountI0: target.amountI0.toString(),
              expectedBtcSats: target.btcSats.toString(),
              expectedBtcAddress: target.btcAddress,
              powNonce,
              nonce,
              fee: '0',
            }, buyer.sk));
          }
        }
      } else if (action === 2) {
        // Claim a reserved order with a real signed BTC tx + SPV Merkle proof
        const claimable = openOrders.filter((o) => o.reservedBy && curRefH > o.reservedBtcHeight && curRefH <= o.reserveExpiryBtcHeight);
        if (claimable.length > 0) {
          const target = claimable[randInt(0, claimable.length - 1)];
          const buyer = users.find((u) => u.pk === target.reservedBy);
          const seller = users.find((u) => u.pk === target.seller);
          const payTx = E.buildAndSignP2trKeyPathTx({
            privKey: buyer.skBytes,
            inputs: [{ txid: E.sha256Hex(`fuzz-utxo-${step}-${target.id}`), vout: 0, value: Number(target.btcSats) + 5_000 }],
            outputs: [
              { amount: target.btcSats, scriptPubKey: seller.btc.scriptPubKey },
              { amount: 0n, scriptPubKey: E.encodeSpvOpReturnScript(target.reservationId) },
              { amount: 4_400n, scriptPubKey: buyer.btc.scriptPubKey },
            ],
          });
          const payBlock = buildSyntheticRawBitcoinBlock([buildDummyLegacyTx((step & 0xff) || 1), E.hexToBytes(payTx.txHex)], step + 100);
          hashMap.set(curRefH, payBlock.blockHash);
          const proof = E.buildBitcoinMerkleProofFromRawBlock(payBlock.rawBlockHex, payTx.txid);
          const nonce = (state.accounts.get(buyer.pk)?.nonce ?? 0) + 1;
          txs.push(E.signTx(state.chainId, {
            type: 'ORDER_SPV_CLAIM',
            from: buyer.pk,
            orderId: target.id,
            btcBlockHeight: curRefH,
            rawHeaderHex: proof.rawHeaderHex,
            rawTxHex: proof.rawTxHex,
            txIndex: proof.txIndex,
            siblings: proof.siblings,
            coinbaseRawTxHex: proof.coinbaseRawTxHex,
            coinbaseSiblings: proof.coinbaseSiblings,
            payVout: 0,
            nonce,
            fee: '0',
          }, buyer.sk));
          completedClaims++;
        }
      } else if (action === 3) {
        // Buyer releases an active reservation via ORDER_UNRESERVE
        const unreservable = openOrders.filter((o) => o.reservedBy && o.reservationId && E.isSellOrderLockedByReservation(o, curRefH, params));
        if (unreservable.length > 0) {
          const target = unreservable[randInt(0, unreservable.length - 1)];
          const buyer = users.find((u) => u.pk === target.reservedBy);
          const nonce = (state.accounts.get(buyer.pk)?.nonce ?? 0) + 1;
          txs.push(E.signTx(state.chainId, {
            type: 'ORDER_UNRESERVE',
            from: buyer.pk,
            orderId: target.id,
            reservationId: target.reservationId,
            nonce,
            fee: '0',
          }, buyer.sk));
          completedUnreserves++;
        }
      } else {
        // Cancel an unlocked order
        const cancellable = openOrders.filter((o) => !E.isSellOrderLockedByReservation(o, curRefH, params));
        if (cancellable.length > 0) {
          const target = cancellable[randInt(0, cancellable.length - 1)];
          const seller = users.find((u) => u.pk === target.seller);
          const nonce = (state.accounts.get(seller.pk)?.nonce ?? 0) + 1;
          txs.push(E.signTx(state.chainId, {
            type: 'ORDER_CANCEL',
            from: seller.pk,
            orderId: target.id,
            nonce,
            fee: '0',
          }, seller.sk));
          completedCancels++;
        }
      }

      if (txs.length > 0) {
        const miner = users[step % 2];
        ({ state } = mineBlock(state, miner.pk, txs, btcH++, hashMap, params));
      } else {
        btcH++;
      }
    }

    assert.ok(completedClaims > 0, 'Fuzz suite must exercise real SPV claims');
    assert.ok(completedCancels > 0, 'Fuzz suite must exercise real order cancellations');
    assert.ok(completedUnreserves > 0, 'Fuzz suite must exercise real ORDER_UNRESERVE transitions');
    assert.ok(performance.now() - t0 < 20_000, '300-case seeded SPV fuzz suite must stay fast');
  });

  it('enforces tiered SPV reservation deposit (1% min 0.10 I0 -> 25%/50%/100% to seller), 5-slot funded cap, ORDER_UNRESERVE, checkpoint round-trip, and activation cutover', () => {
    const k1 = makeDeterministicKey('spv-bond-party-1');
    const k2 = makeDeterministicKey('spv-bond-party-2');
    // Ensure seller.pk < fundedBuyer.pk to also exercise same-block ORDER_UNRESERVE -> ORDER_CANCEL ordering
    const [seller, fundedBuyer] = k1.pk < k2.pk ? [k1, k2] : [k2, k1];
    assert.ok(seller.pk < fundedBuyer.pk);
    const newcomer = makeDeterministicKey('spv-bond-newcomer');
    const dustBuyer = makeDeterministicKey('spv-bond-dust');
    const buyer3 = makeDeterministicKey('spv-bond-buyer3');
    const miner = makeDeterministicKey('spv-bond-miner');
    const sellerBtc = E.deriveP2trAddress(seller.skBytes, 'signet');
    const buyerBtc = E.deriveP2trAddress(fundedBuyer.skBytes, 'signet');

    // Verify bond math: floor 0.10 I0 for small orders, 1% for large orders
    assert.equal(E.computeSpvReserveBondI0(10n * UNIT, params), 10_000_000n);
    assert.equal(E.computeSpvReserveBondI0(1_000n * UNIT, params), 10n * UNIT);
    assert.deepEqual(E.splitSpvReserveBond(10_000_000n, 2_500n, params), { sellerI0: 2_500_000n, buyerRefundI0: 7_500_000n });
    assert.deepEqual(E.splitSpvReserveBond(10_000_000n, 5_000n, params), { sellerI0: 5_000_000n, buyerRefundI0: 5_000_000n });

    const hashMap = new Map();
    let state = E.createGenesisState(`${'77'.repeat(32)}i0`, params, 300);
    // Fund seller (2,000 I0) and fundedBuyer (1,000 I0), and dustBuyer (0.05 I0 < 0.10 I0 floor)
    ({ state } = mineBlock(state, seller.pk, [], 302, hashMap, params));
    ({ state } = mineBlock(state, seller.pk, [], 303, hashMap, params));
    ({ state } = mineBlock(state, fundedBuyer.pk, [], 304, hashMap, params));
    const dustXfer = E.signTx(state.chainId, {
      type: 'TRANSFER', from: seller.pk, to: dustBuyer.pk, tokenId: 0, amount: '5000000', nonce: 1, fee: '0',
    }, seller.sk);
    ({ state } = mineBlock(state, miner.pk, [dustXfer], 305, hashMap, params));

    // Seller creates 8 sell orders:
    //  o1: 1,000 I0 (bond = 10 I0 -> test complete claim 25%/75%)
    //  o2: 100 I0 (bond = 1 I0 -> test early ORDER_UNRESERVE 50%/50%)
    //  o3: 10 I0 (bond = 0.10 I0 -> test late ORDER_UNRESERVE during grace 100%/0%)
    //  o4: 10 I0 (bond = 0.10 I0 -> test expired ghost forfeited on seller ORDER_CANCEL)
    //  o5: 10 I0 (bond = 0.10 I0 -> test expired ghost forfeited on new buyer ORDER_RESERVE)
    //  o6: 10 I0 (test 6th concurrent funded reserve rejected!)
    //  o7, o8: 10 I0 (test 0-I0 newcomer & dust buyer capped at 1)
    const orderAmounts = [1_000n * UNIT, 100n * UNIT, 10n * UNIT, 10n * UNIT, 10n * UNIT, 10n * UNIT, 10n * UNIT, 10n * UNIT];
    const orderIds = [];
    const createTxs = orderAmounts.map((amt, idx) => {
      const nonce = idx + 2;
      orderIds.push(E.computeSellOrderId(state.chainId, seller.pk, nonce));
      return E.signTx(state.chainId, {
        type: 'ORDER_SELL_I0',
        from: seller.pk,
        amountI0: amt.toString(),
        btcSats: '5000',
        btcAddress: sellerBtc.address,
        nonce,
        fee: '0',
      }, seller.sk);
    });
    ({ state } = mineBlock(state, miner.pk, createTxs, 306, hashMap, params));

    const makeReserve = (who, orderId, nonce) => {
      const o = state.sellOrders.get(orderId);
      const powNonce = E.grindReservePowNonce(state.chainId, who.pk, nonce, orderId, params.spvReservePowBits);
      return E.signTx(state.chainId, {
        type: 'ORDER_RESERVE',
        from: who.pk,
        orderId,
        expectedAmountI0: o.amountI0.toString(),
        expectedBtcSats: o.btcSats.toString(),
        expectedBtcAddress: o.btcAddress,
        powNonce,
        nonce,
        fee: '0',
      }, who.sk);
    };

    // 1. Pre-activation cutover check: before spvReserveBondActivationBtcHeight, ORDER_UNRESERVE is rejected
    //    and fundedBuyer is still capped at 1 with 0 bond.
    const preBondParams = Object.freeze({ ...params, spvReserveBondActivationBtcHeight: 400 });
    const preRes1 = makeReserve(fundedBuyer, orderIds[0], 1);
    const preRes2 = makeReserve(fundedBuyer, orderIds[1], 2);
    const preSingle = mineBlock(state, miner.pk, [preRes1], 307, hashMap, preBondParams);
    assert.equal(preSingle.state.sellOrders.get(orderIds[0]).reserveBondI0, 0n);
    assert.throws(
      () => applyForgedBlockDirectly(preSingle.state, miner.pk, [preRes2], 308, hashMap, preBondParams),
      /max active SPV reservations \(1\)/i,
    );
    const preUnres = E.signTx(state.chainId, {
      type: 'ORDER_UNRESERVE',
      from: fundedBuyer.pk,
      orderId: orderIds[0],
      reservationId: preSingle.state.sellOrders.get(orderIds[0]).reservationId,
      nonce: 2,
      fee: '0',
    }, fundedBuyer.sk);
    assert.throws(
      () => applyForgedBlockDirectly(preSingle.state, miner.pk, [preUnres], 308, hashMap, preBondParams),
      /ORDER_UNRESERVE is not active before Bitcoin block #400/i,
    );

    // 2. Post-activation: fundedBuyer reserves 5 orders IN ONE SINGLE BLOCK (fee='0', proving bonded reserves
    //    unlock 5 concurrent slots and don't consume the 4/block free-newcomer quota!)
    const buyerBalBefore5 = E.getBalance(state, fundedBuyer.pk, 0);
    const funded5 = [0, 1, 2, 3, 4].map((i) => makeReserve(fundedBuyer, orderIds[i], i + 1));
    // Also newcomer (0 I0) and dustBuyer (0.05 I0 < 0.10 I0) reserve 1 order each for 0 bond
    const newRes1 = makeReserve(newcomer, orderIds[6], 1);
    const dustRes1 = makeReserve(dustBuyer, orderIds[7], 1);
    ({ state } = mineBlock(state, miner.pk, [...funded5, newRes1, dustRes1], 307, hashMap, params));

    const expectedTotalBonds = 10n * UNIT + 1n * UNIT + 3n * 10_000_000n;
    assert.equal(E.getBalance(state, fundedBuyer.pk, 0), buyerBalBefore5 - expectedTotalBonds);
    assert.equal(state.sellOrders.get(orderIds[0]).reserveBondI0, 10n * UNIT);
    assert.equal(state.sellOrders.get(orderIds[1]).reserveBondI0, 1n * UNIT);
    assert.equal(state.sellOrders.get(orderIds[2]).reserveBondI0, 10_000_000n);
    assert.equal(state.sellOrders.get(orderIds[6]).reserveBondI0, 0n);
    assert.equal(state.sellOrders.get(orderIds[7]).reserveBondI0, 0n);
    assert.equal(E.getBalance(state, dustBuyer.pk, 0), 5_000_000n, 'Dust buyer (< 0.10 I0) must not lose dust balance');

    // 3. Caps enforced directly in applyBlock:
    //    - fundedBuyer cannot hold a 6th active reservation
    //    - newcomer (0 I0) and dustBuyer (0.05 I0) cannot hold a 2nd active reservation
    const funded6th = makeReserve(fundedBuyer, orderIds[5], 6);
    assert.throws(() => applyForgedBlockDirectly(state, miner.pk, [funded6th], 308, hashMap, params), /max active SPV reservations \(5\)/i);
    const new2nd = makeReserve(newcomer, orderIds[5], 2);
    assert.throws(() => applyForgedBlockDirectly(state, miner.pk, [new2nd], 308, hashMap, params), /max active SPV reservations \(1\)/i);
    const dust2nd = makeReserve(dustBuyer, orderIds[5], 2);
    assert.throws(() => applyForgedBlockDirectly(state, miner.pk, [dust2nd], 308, hashMap, params), /max active SPV reservations \(1\)/i);

    // 4. Checkpoint round-trip preserves non-zero reserveBondI0 and rejects tampered checkpoint bond entries
    // Current height is 6 (checkpointInterval = 6)! Wait: let's mine until height % checkpointInterval === 0
    let cpBlk = null;
    let nextH = 308;
    while (!cpBlk) {
      const r = mineBlock(state, miner.pk, [], nextH++, hashMap, params);
      state = r.state;
      if (r.block.checkpoint) cpBlk = r.block;
    }
    const restored = E.importCheckpoint(cpBlk.checkpoint, {
      tipId: cpBlk.id,
      tipBtcHeight: nextH - 1,
      tipInscriptionNumber: 1000 + state.height,
      expectedStateRoot: cpBlk.stateRoot,
    });
    assert.equal(restored.sellOrders.get(orderIds[0]).reserveBondI0, 10n * UNIT);
    assert.equal(restored.sellOrders.get(orderIds[6]).reserveBondI0, 0n);
    E.assertStateConservation(restored, params);
    // Tampered checkpoint: non-zero bond on unreserved order must throw
    const badCp = JSON.parse(JSON.stringify(cpBlk.checkpoint));
    const oRow = badCp.page0.entries.find((e) => e[0] === 'o' && e[1] === orderIds[5]);
    oRow.push('10000000');
    assert.throws(() => E.importCheckpoint(badCp), /without reservedBy/i);

    // 5. Ending A — Complete swap (ORDER_SPV_CLAIM) on o1 (1,000 I0, 10 I0 deposit):
    //    Seller gets +2.50 I0 (25% of deposit), Buyer gets +1,000 I0 + 7.50 I0 (75% refunded)!
    const o1 = state.sellOrders.get(orderIds[0]);
    const payH = nextH - 1; // strictly > reservedBtcHeight (306) and <= reserveExpiryBtcHeight (318)
    assert.ok(payH > o1.reservedBtcHeight && payH <= o1.reserveExpiryBtcHeight);
    const payTx = E.buildAndSignP2trKeyPathTx({
      privKey: fundedBuyer.skBytes,
      inputs: [{ txid: '66'.repeat(32), vout: 0, value: 50_000 }],
      outputs: [
        { amount: o1.btcSats, scriptPubKey: sellerBtc.scriptPubKey },
        { amount: 0n, scriptPubKey: E.encodeSpvOpReturnScript(o1.reservationId) },
        { amount: 44_400n, scriptPubKey: buyerBtc.scriptPubKey },
      ],
    });
    const payBlock = buildSyntheticRawBitcoinBlock([buildDummyLegacyTx(0x11), E.hexToBytes(payTx.txHex)], 77);
    hashMap.set(payH, payBlock.blockHash);
    const proof = E.buildBitcoinMerkleProofFromRawBlock(payBlock.rawBlockHex, payTx.txid);
    const claimO1 = E.signTx(state.chainId, {
      type: 'ORDER_SPV_CLAIM',
      from: fundedBuyer.pk,
      orderId: o1.id,
      btcBlockHeight: payH,
      rawHeaderHex: proof.rawHeaderHex,
      rawTxHex: proof.rawTxHex,
      txIndex: proof.txIndex,
      siblings: proof.siblings,
      coinbaseRawTxHex: proof.coinbaseRawTxHex,
      coinbaseSiblings: proof.coinbaseSiblings,
      payVout: 0,
      nonce: 6,
      fee: '0',
    }, fundedBuyer.sk);
    const sellerBeforeClaim = E.getBalance(state, seller.pk, 0);
    const buyerBeforeClaim = E.getBalance(state, fundedBuyer.pk, 0);
    ({ state } = mineBlock(state, miner.pk, [claimO1], payH + 1, hashMap, params));
    assert.equal(E.getBalance(state, seller.pk, 0), sellerBeforeClaim + (250_000_000n), 'Seller must earn 25% of 10 I0 bond (2.50 I0) on claim');
    assert.equal(E.getBalance(state, fundedBuyer.pk, 0), buyerBeforeClaim + 1_000n * UNIT + 750_000_000n, 'Buyer must receive 1,000 I0 + 75% bond refund (7.50 I0)');

    // 6. Ending B — Early cancel (ORDER_UNRESERVE before reserveExpiryBtcHeight=318) on o2 (100 I0, 1 I0 deposit):
    //    First verify wrong sender and wrong reservationId fail directly in applyBlock!
    const o2 = state.sellOrders.get(orderIds[1]);
    const wrongHolderUnres = E.signTx(state.chainId, {
      type: 'ORDER_UNRESERVE', from: buyer3.pk, orderId: o2.id, reservationId: o2.reservationId, nonce: 1, fee: '0',
    }, buyer3.sk);
    assert.throws(() => applyForgedBlockDirectly(state, miner.pk, [wrongHolderUnres], payH + 2, hashMap, params), /active reservation holder/i);
    const wrongIdUnres = E.signTx(state.chainId, {
      type: 'ORDER_UNRESERVE', from: fundedBuyer.pk, orderId: o2.id, reservationId: 'ff'.repeat(16), nonce: 7, fee: '0',
    }, fundedBuyer.sk);
    assert.throws(() => applyForgedBlockDirectly(state, miner.pk, [wrongIdUnres], payH + 2, hashMap, params), /reservationId mismatch/i);

    // Valid early ORDER_UNRESERVE on o2 + same-block seller ORDER_CANCEL on o2 (even though seller.pk < fundedBuyer.pk!)
    const unresO2 = E.signTx(state.chainId, {
      type: 'ORDER_UNRESERVE', from: fundedBuyer.pk, orderId: o2.id, reservationId: o2.reservationId, nonce: 7, fee: '0',
    }, fundedBuyer.sk);
    const cancelO2 = E.signTx(state.chainId, {
      type: 'ORDER_CANCEL', from: seller.pk, orderId: o2.id, nonce: 10, fee: '0',
    }, seller.sk);
    const prevUnresCancel = E.previewPending(state, [cancelO2, unresO2], payH + 1, params);
    assert.deepEqual(prevUnresCancel.accepted.map((t) => t.type), ['ORDER_UNRESERVE', 'ORDER_CANCEL']);

    const sellerBeforeUnres = E.getBalance(state, seller.pk, 0);
    const buyerBeforeUnres = E.getBalance(state, fundedBuyer.pk, 0);
    // Also newcomer releases o7 (0 bond) cleanly at fee='0'!
    const o7 = state.sellOrders.get(orderIds[6]);
    const newUnres = E.signTx(state.chainId, {
      type: 'ORDER_UNRESERVE', from: newcomer.pk, orderId: o7.id, reservationId: o7.reservationId, nonce: 2, fee: '0',
    }, newcomer.sk);
    ({ state } = mineBlock(state, miner.pk, [unresO2, newUnres], payH + 2, hashMap, params));
    assert.equal(E.getBalance(state, seller.pk, 0), sellerBeforeUnres + 50_000_000n, 'Seller must receive 50% of 1 I0 bond (0.50 I0) on early cancel');
    assert.equal(E.getBalance(state, fundedBuyer.pk, 0), buyerBeforeUnres + 50_000_000n, 'Buyer must receive 50% refund (0.50 I0) on early cancel');
    assert.equal(state.sellOrders.get(o2.id).reservedBy, null);
    assert.equal(state.sellOrders.get(o2.id).reserveBondI0, 0n);
    assert.equal(state.sellOrders.get(o7.id).reservedBy, null);

    // 7. Ending B2 — Late cancel during grace window (btcRef.h = 320 > reserveExpiryBtcHeight=318, < graceEnd=331) on o3 (0.10 I0 deposit):
    //    Seller gets 100% (0.10 I0), Buyer gets 0 refund!
    const o3 = state.sellOrders.get(orderIds[2]);
    const unresO3Late = E.signTx(state.chainId, {
      type: 'ORDER_UNRESERVE', from: fundedBuyer.pk, orderId: o3.id, reservationId: o3.reservationId, nonce: 8, fee: '0',
    }, fundedBuyer.sk);
    const sellerBeforeLate = E.getBalance(state, seller.pk, 0);
    const buyerBeforeLate = E.getBalance(state, fundedBuyer.pk, 0);
    ({ state } = mineBlock(state, miner.pk, [unresO3Late], 321, hashMap, params));
    assert.equal(E.getBalance(state, seller.pk, 0), sellerBeforeLate + 10_000_000n, 'Seller must receive 100% bond when cancelled after payment deadline');
    assert.equal(E.getBalance(state, fundedBuyer.pk, 0), buyerBeforeLate, 'Buyer gets 0 refund after payment deadline');
    assert.equal(state.sellOrders.get(o3.id).reservedBy, null);
    assert.equal(state.sellOrders.get(o3.id).reserveBondI0, 0n);

    // 8. Ending C — Ghost / Expire past graceEnd (331):
    //    - Direct applyBlock MUST reject ORDER_UNRESERVE after expiry (prevents stealing back 50%!)
    //    - Seller ORDER_CANCEL on o4 settles 100% of ghost's 0.10 I0 deposit + 10 I0 order to Seller
    //    - New buyer ORDER_RESERVE on o5 settles 100% of ghost's 0.10 I0 deposit to Seller before locking new buyer's reservation
    const o4 = state.sellOrders.get(orderIds[3]);
    const o5 = state.sellOrders.get(orderIds[4]);
    const ghostUnresAfterExpiry = E.signTx(state.chainId, {
      type: 'ORDER_UNRESERVE', from: fundedBuyer.pk, orderId: o4.id, reservationId: o4.reservationId, nonce: 9, fee: '0',
    }, fundedBuyer.sk);
    assert.throws(
      () => applyForgedBlockDirectly(state, miner.pk, [ghostUnresAfterExpiry], 332, hashMap, params),
      /already expired/i,
    );
    const cancelO4 = E.signTx(state.chainId, {
      type: 'ORDER_CANCEL', from: seller.pk, orderId: o4.id, nonce: 10, fee: '0',
    }, seller.sk);
    const buyer3ResO5 = makeReserve(buyer3, o5.id, 1);
    const sellerBeforeGhostSettle = E.getBalance(state, seller.pk, 0);
    ({ state } = mineBlock(state, miner.pk, [cancelO4, buyer3ResO5], 332, hashMap, params));
    assert.equal(
      E.getBalance(state, seller.pk, 0),
      sellerBeforeGhostSettle + o4.amountI0 + 10_000_000n + 10_000_000n,
      'Seller must collect 100% of both expired deposits (o4 via ORDER_CANCEL + o5 via new ORDER_RESERVE)',
    );
    assert.equal(state.sellOrders.has(o4.id), false);
    assert.equal(state.sellOrders.get(o5.id).reservedBy, buyer3.pk);
    assert.equal(state.sellOrders.get(o5.id).reserveBondI0, 0n);
  });
});
