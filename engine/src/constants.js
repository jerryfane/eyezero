// Protocol constants and network presets for eyezero (i0) v1.
// All monetary quantities are BigInt integers in base units (10^8 per whole coin, matching Bitcoin satoshis).

export const UNIT = 100_000_000n;
export const I0_TOKEN_ID = 0;

export const DEFAULT_GENESIS_TOKENS = Object.freeze([
  Object.freeze({
    ticker: 'EYE0',
    name: 'EyeZero',
    artId: '',
    desc: 'Zero-sequencer, zero-MEV flagship token inscribed directly on Bitcoin L1.',
    web: 'eyezero.themartian.app',
    x: 'eyezero_btc',
    creator: null,
  }),
]);

export const V1_MAINNET_PARAMS = Object.freeze({
  version: 1,
  // Minimum leading zero bits for dual-bound PoW (payload workHash + display-order reveal_txid).
  powMinBits: 20,
  // Retarget difficulty every 72 eyezero blocks (~12 hours at 1 eyezero block / Bitcoin block).
  retargetInterval: 72,
  // Target Bitcoin blocks per eyezero block (1:1).
  targetBtcBlocksPerBlock: 1n,
  // Retarget clamp bounds: [1/4x, 4x] per epoch.
  retargetClampNum: 4n,
  // Anti-premine anchor max lag in Bitcoin blocks.
  btcRefMaxLag: 6,
  // Native I0 fair-launch emission: 1,000 I0 per block, halving every 21,000 blocks.
  initialBlockReward: 1_000n * UNIT,
  halvingInterval: 21_000,
  maxHalvings: 64,
  // Mandatory checkpoint snapshot interval (every 144 blocks ~ 1 day).
  checkpointInterval: 144,
  // 1.5x block reward on mandatory checkpoint blocks to cover extra inscription bytes.
  checkpointRewardNum: 3n,
  checkpointRewardDen: 2n,
  // Hybrid fee model: 1.25% base trade fee (125 bps) split 0.30% auto-deepening pool LP /
  // 0.35% protocol treasury / 0.35% token creator (routed to pool LP when creator is null) /
  // 0.25% miner (remainder), plus optional signed referrer/frontend fee up to 0.50% (50 bps).
  tradeFeeBps: 125n,
  lpFeeBps: 30n,
  protocolFeeBps: 35n,
  creatorFeeBps: 35n,
  maxReferrerFeeBps: 50n,
  bpsDenom: 10_000n,
  // Flat launch fee paid in I0, split 50/50 between protocol treasury and block miner (100% miner if treasury is unset).
  launchFee: 10n * UNIT,
  launchProtocolFeeBps: 5_000n,
  // Protocol treasury x-only BIP-340 pubkey (64 lowercase hex). Set via build/miner --treasury before launch; null routes share to miner.
  protocolTreasuryPubkey: null,
  // Permanent bonding-curve virtual I0 cushion and total token supply per launched token.
  virtualI0: 30_000n * UNIT,
  initialTokSupply: 1_000_000_000n * UNIT,
  // Flagship genesis-hardcoded tokens seeded at height 0 with 0 premine and realI0 = 0.
  genesisTokens: DEFAULT_GENESIS_TOKENS,
  // Metadata & block bounds.
  maxTickerLen: 12,
  maxNameLen: 32,
  maxArtIdLen: 80,
  maxDescLen: 160,
  maxWebLen: 128,
  maxXLen: 15,
  maxTxsPerBlock: 500,
  maxZeroFeeCancelsPerBlock: 16,
  maxBlockBytes: 350_000,
  maxCheckpointPageBytes: 280_000,
  // Recommended minimum gap between Bitcoin HTLC timeout and eyezero I0 HTLC timeout.
  htlcSafeMarginBtcBlocks: 12,
  // Trustless Bitcoin SPV Direct-Pay Sell Order Escrow parameters.
  spvNetwork: 'mainnet',
  spvMinSats: 1_000n,
  spvReserveBtcBlocks: 12,
  spvClaimGraceBtcBlocks: 12,
  spvReservePowBits: 16,
  spvConfirmations: 2,
  spvMaxClaimTxBytes: 4096,
  spvMaxProofBranches: 24,
  spvMaxOpenOrdersPerSeller: 16,
  spvMaxActiveReservationsPerBuyer: 1,
  spvFundedMaxActiveReservationsPerBuyer: 5,
  spvMaxZeroFeeReservesPerBlock: 4,
  // Escrowed reservation deposit for funded buyers (1% of order I0, min 0.10 I0):
  //   - Complete (ORDER_SPV_CLAIM): 25% of deposit (0.25% of order) -> seller, 75% refunded to buyer.
  //   - Early cancel (ORDER_UNRESERVE before expiry): 50% of deposit -> seller, 50% refunded to buyer.
  //   - Ghost / expire (or cancel after payment deadline): 100% of deposit -> seller.
  // Newcomers with balance < deposit stay free (0 I0) and capped at spvMaxActiveReservationsPerBuyer (1).
  spvReserveBondBps: 100n,
  spvReserveBondMinI0: 10_000_000n,
  spvReserveCompleteSellerBps: 2_500n,
  spvReserveCancelSellerBps: 5_000n,
  // Consensus activation height (btcRef.h) for term-bound ORDER_RESERVE and same-block reservations.
  // Before this height, legacy 2-field ORDER_RESERVE rules apply verbatim for exact historical replay.
  spvTermBoundReserveBtcHeight: 0,
  // Consensus activation height (btcRef.h) for funded-buyer reservation deposit, multi-reserve cap, and ORDER_UNRESERVE.
  spvReserveBondActivationBtcHeight: 0,
});

export const V1_SIGNET_PARAMS = Object.freeze({
  ...V1_MAINNET_PARAMS,
  powMinBits: 16,
  retargetInterval: 18,
  checkpointInterval: 24,
  spvNetwork: 'signet',
  spvReservePowBits: 12,
  spvConfirmations: 1,
  spvTermBoundReserveBtcHeight: 333304,
  spvReserveBondActivationBtcHeight: 333431,
});

export const V1_TEST_PARAMS = Object.freeze({
  ...V1_MAINNET_PARAMS,
  powMinBits: 8,
  retargetInterval: 8,
  checkpointInterval: 6,
  spvNetwork: 'regtest',
  spvReservePowBits: 4,
  spvConfirmations: 1,
});

// Shared preset for the interactive OrdStudio demo & build script.
export const V1_DEMO_PARAMS = V1_TEST_PARAMS;

export function blockRewardForHeight(height, params = V1_MAINNET_PARAMS) {
  if (!Number.isInteger(height) || height < 1) {
    throw new Error(`Invalid block height: ${height}`);
  }
  const halvings = Math.floor((height - 1) / params.halvingInterval);
  if (halvings >= params.maxHalvings) return 0n;
  let reward = params.initialBlockReward >> BigInt(halvings);
  if (height % params.checkpointInterval === 0) {
    reward = (reward * params.checkpointRewardNum) / params.checkpointRewardDen;
  }
  return reward;
}
