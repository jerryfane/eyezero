// Canonical Genesis JSON specification, builder, and fail-closed validator for eyezero (i0) v1.
// Single source of truth for I0 monetary emission, PoW cadence, Hybrid fee schedule, bonding curve,
// and protocol treasury key across engine, miner CLI, inscription packager, and browser UI.

import { UNIT, V1_MAINNET_PARAMS, V1_SIGNET_PARAMS, V1_TEST_PARAMS } from './constants.js';
import { isValidXOnlyPubkey } from './crypto.js';

const CANONICAL_PUBKEY_RE = /^[0-9a-f]{64}$/;
const CANONICAL_UINT_STR_RE = /^(?:0|[1-9]\d*)$/;

export const GENESIS_NETWORKS = Object.freeze(['mainnet', 'signet', 'regtest', 'testnet', 'testnet4', 'demo']);
const GENESIS_NETWORK_SET = new Set(GENESIS_NETWORKS);
export const MAX_GENESIS_REFERRER_FEE_BPS = 1_000;

const TOP_KEYS = Object.freeze([
  'p', 'v', 'op', 'network', 'token', 'consensus', 'fees', 'curve', 'protocolTreasuryPubkey',
]);
const TOKEN_KEYS = Object.freeze([
  'ticker', 'name', 'decimals', 'premine', 'initialBlockReward',
  'halvingInterval', 'maxHalvings', 'checkpointRewardNum', 'checkpointRewardDen',
]);
const CONSENSUS_KEYS = Object.freeze([
  'powMinBits', 'retargetInterval', 'targetBtcBlocksPerBlock',
  'retargetClampNum', 'btcRefMaxLag', 'checkpointInterval',
]);
const FEES_KEYS = Object.freeze([
  'launchFee', 'launchProtocolFeeBps', 'tradeFeeBps',
  'protocolFeeBps', 'creatorFeeBps', 'maxReferrerFeeBps', 'bpsDenom',
]);
const CURVE_KEYS = Object.freeze(['virtualI0', 'initialTokSupply']);

// Canonical lowercase 64-hex x-only secp256k1 pubkey predicate shared across all boundaries.
export function isCanonicalPubkey(pk) {
  return typeof pk === 'string' && CANONICAL_PUBKEY_RE.test(pk) && isValidXOnlyPubkey(pk);
}

// Validate an optional protocolTreasuryPubkey: absent/null -> null; non-null invalid -> throws.
export function resolveCanonicalTreasuryPubkey(rawTreasury, label = 'protocolTreasuryPubkey') {
  if (rawTreasury === null || rawTreasury === undefined) return null;
  if (!isCanonicalPubkey(rawTreasury)) {
    throw new Error(`Invalid canonical lowercase ${label}: ${rawTreasury}`);
  }
  return rawTreasury;
}

function assertExactPlainKeys(obj, expectedKeys, label) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new Error(`Invalid Genesis ${label}: must be a JSON object`);
  }
  const actual = Object.keys(obj);
  if (actual.length !== expectedKeys.length) {
    throw new Error(`Invalid Genesis ${label}: expected exact keys [${expectedKeys.join(', ')}]`);
  }
  for (const k of expectedKeys) {
    if (!Object.prototype.hasOwnProperty.call(obj, k)) {
      throw new Error(`Invalid Genesis ${label}: missing required field "${k}"`);
    }
  }
}

function parseStrictInt(val, field, min, max) {
  if (typeof val !== 'number' || !Number.isSafeInteger(val) || val < min || val > max) {
    throw new Error(`Invalid Genesis ${field}: ${val} (expected integer ${min}..${max})`);
  }
  return val;
}

function parseCanonicalBigIntStr(val, field, { allowZero = false, max = null } = {}) {
  if (typeof val !== 'string' || !CANONICAL_UINT_STR_RE.test(val)) {
    throw new Error(`Invalid Genesis ${field}: must be canonical base-10 integer string`);
  }
  const n = BigInt(val);
  if (allowZero ? n < 0n : n <= 0n) {
    throw new Error(`Invalid Genesis ${field}: out of range (${val})`);
  }
  if (max !== null && n > max) {
    throw new Error(`Invalid Genesis ${field}: exceeds maximum (${val})`);
  }
  return n;
}

export function defaultParamsForNetwork(network) {
  if (network === 'mainnet') return V1_MAINNET_PARAMS;
  if (network === 'signet') return V1_SIGNET_PARAMS;
  return V1_TEST_PARAMS;
}

function requireBigIntParam(val, field) {
  if (typeof val !== 'bigint') {
    throw new Error(`Invalid Genesis param ${field}: expected bigint, got ${typeof val}`);
  }
  return val;
}

function requireSafeIntFromBigIntParam(val, field) {
  const n = requireBigIntParam(val, field);
  if (n < 0n || n > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error(`Invalid Genesis param ${field}: bigint out of safe integer range (${n})`);
  }
  return Number(n);
}

function requireSafeIntParam(val, field) {
  if (typeof val !== 'number' || !Number.isSafeInteger(val)) {
    throw new Error(`Invalid Genesis param ${field}: expected safe integer number, got ${typeof val}`);
  }
  return val;
}

// Build the canonical self-describing Genesis inscription JSON object from consensus parameters.
export function buildGenesisDoc(network, params = defaultParamsForNetwork(network)) {
  if (typeof network !== 'string' || !GENESIS_NETWORK_SET.has(network)) {
    throw new Error(`Unsupported Genesis network: ${network}`);
  }
  if (!params || typeof params !== 'object') {
    throw new Error('Genesis params object is required');
  }
  const treasury = resolveCanonicalTreasuryPubkey(params.protocolTreasuryPubkey, 'protocolTreasuryPubkey');
  const doc = {
    p: 'eyezero',
    v: 1,
    op: 'genesis',
    network,
    token: {
      ticker: 'I0',
      name: 'eyezero',
      decimals: 8,
      premine: '0',
      initialBlockReward: requireBigIntParam(params.initialBlockReward, 'initialBlockReward').toString(),
      halvingInterval: requireSafeIntParam(params.halvingInterval, 'halvingInterval'),
      maxHalvings: requireSafeIntParam(params.maxHalvings, 'maxHalvings'),
      checkpointRewardNum: requireSafeIntFromBigIntParam(params.checkpointRewardNum, 'checkpointRewardNum'),
      checkpointRewardDen: requireSafeIntFromBigIntParam(params.checkpointRewardDen, 'checkpointRewardDen'),
    },
    consensus: {
      powMinBits: requireSafeIntParam(params.powMinBits, 'powMinBits'),
      retargetInterval: requireSafeIntParam(params.retargetInterval, 'retargetInterval'),
      targetBtcBlocksPerBlock: requireSafeIntFromBigIntParam(params.targetBtcBlocksPerBlock, 'targetBtcBlocksPerBlock'),
      retargetClampNum: requireSafeIntFromBigIntParam(params.retargetClampNum, 'retargetClampNum'),
      btcRefMaxLag: requireSafeIntParam(params.btcRefMaxLag, 'btcRefMaxLag'),
      checkpointInterval: requireSafeIntParam(params.checkpointInterval, 'checkpointInterval'),
    },
    fees: {
      launchFee: requireBigIntParam(params.launchFee, 'launchFee').toString(),
      launchProtocolFeeBps: requireSafeIntFromBigIntParam(params.launchProtocolFeeBps, 'launchProtocolFeeBps'),
      tradeFeeBps: requireSafeIntFromBigIntParam(params.tradeFeeBps, 'tradeFeeBps'),
      protocolFeeBps: requireSafeIntFromBigIntParam(params.protocolFeeBps, 'protocolFeeBps'),
      creatorFeeBps: requireSafeIntFromBigIntParam(params.creatorFeeBps, 'creatorFeeBps'),
      maxReferrerFeeBps: requireSafeIntFromBigIntParam(params.maxReferrerFeeBps, 'maxReferrerFeeBps'),
      bpsDenom: requireSafeIntFromBigIntParam(params.bpsDenom, 'bpsDenom'),
    },
    curve: {
      virtualI0: requireBigIntParam(params.virtualI0, 'virtualI0').toString(),
      initialTokSupply: requireBigIntParam(params.initialTokSupply, 'initialTokSupply').toString(),
    },
    protocolTreasuryPubkey: treasury,
  };
  // Self-validate before returning so buildGenesisDoc can never emit an invalid Genesis document.
  parseGenesisDoc(doc, { expectedNetwork: network, baseParams: params });
  return doc;
}

// Strictly validate a Genesis JSON document and derive immutable consensus parameters from it.
export function parseGenesisDoc(doc, { expectedNetwork = null, baseParams = null } = {}) {
  assertExactPlainKeys(doc, TOP_KEYS, 'document');
  if (doc.p !== 'eyezero' || doc.v !== 1 || doc.op !== 'genesis') {
    throw new Error('Invalid Genesis header: expected {p:"eyezero", v:1, op:"genesis"}');
  }
  if (typeof doc.network !== 'string' || !GENESIS_NETWORK_SET.has(doc.network)) {
    throw new Error(`Invalid Genesis network: ${doc.network}`);
  }
  if (expectedNetwork !== null && doc.network !== expectedNetwork) {
    throw new Error(`Genesis network "${doc.network}" does not match expected network "${expectedNetwork}"`);
  }

  assertExactPlainKeys(doc.token, TOKEN_KEYS, 'token');
  if (doc.token.ticker !== 'I0') throw new Error(`Invalid Genesis token.ticker: ${doc.token.ticker}`);
  if (doc.token.name !== 'eyezero') throw new Error(`Invalid Genesis token.name: ${doc.token.name}`);
  if (doc.token.decimals !== 8) throw new Error(`Invalid Genesis token.decimals: ${doc.token.decimals}`);
  const premine = parseCanonicalBigIntStr(doc.token.premine, 'token.premine', { allowZero: true, max: 0n });
  if (premine !== 0n) throw new Error('Genesis token.premine must be "0" (fair launch)');
  const initialBlockReward = parseCanonicalBigIntStr(doc.token.initialBlockReward, 'token.initialBlockReward', {
    max: 1_000_000_000n * UNIT,
  });
  const halvingInterval = parseStrictInt(doc.token.halvingInterval, 'token.halvingInterval', 1, 10_000_000);
  const maxHalvings = parseStrictInt(doc.token.maxHalvings, 'token.maxHalvings', 1, 64);
  const checkpointRewardNum = BigInt(parseStrictInt(doc.token.checkpointRewardNum, 'token.checkpointRewardNum', 1, 100));
  const checkpointRewardDen = BigInt(parseStrictInt(doc.token.checkpointRewardDen, 'token.checkpointRewardDen', 1, 100));
  if (checkpointRewardNum < checkpointRewardDen) {
    throw new Error('Invalid Genesis token checkpoint reward multiplier: must be >= 1x');
  }

  assertExactPlainKeys(doc.consensus, CONSENSUS_KEYS, 'consensus');
  const powMinBits = parseStrictInt(doc.consensus.powMinBits, 'consensus.powMinBits', 1, 255);
  const retargetInterval = parseStrictInt(doc.consensus.retargetInterval, 'consensus.retargetInterval', 1, 100_000);
  const targetBtcBlocksPerBlock = BigInt(
    parseStrictInt(doc.consensus.targetBtcBlocksPerBlock, 'consensus.targetBtcBlocksPerBlock', 1, 1_000),
  );
  const retargetClampNum = BigInt(parseStrictInt(doc.consensus.retargetClampNum, 'consensus.retargetClampNum', 2, 100));
  const btcRefMaxLag = parseStrictInt(doc.consensus.btcRefMaxLag, 'consensus.btcRefMaxLag', 1, 144);
  const checkpointInterval = parseStrictInt(doc.consensus.checkpointInterval, 'consensus.checkpointInterval', 1, 100_000);

  assertExactPlainKeys(doc.fees, FEES_KEYS, 'fees');
  const bpsDenom = BigInt(parseStrictInt(doc.fees.bpsDenom, 'fees.bpsDenom', 10_000, 10_000));
  const launchFee = parseCanonicalBigIntStr(doc.fees.launchFee, 'fees.launchFee', {
    allowZero: true,
    max: 1_000_000_000n * UNIT,
  });
  const launchProtocolFeeBps = BigInt(parseStrictInt(doc.fees.launchProtocolFeeBps, 'fees.launchProtocolFeeBps', 0, 10_000));
  const tradeFeeBps = BigInt(parseStrictInt(doc.fees.tradeFeeBps, 'fees.tradeFeeBps', 0, 10_000));
  const protocolFeeBps = BigInt(parseStrictInt(doc.fees.protocolFeeBps, 'fees.protocolFeeBps', 0, 10_000));
  const creatorFeeBps = BigInt(parseStrictInt(doc.fees.creatorFeeBps, 'fees.creatorFeeBps', 0, 10_000));
  if (protocolFeeBps + creatorFeeBps > tradeFeeBps) {
    throw new Error('Invalid Genesis fees: protocolFeeBps + creatorFeeBps exceeds tradeFeeBps');
  }
  const maxReferrerFeeBps = BigInt(parseStrictInt(doc.fees.maxReferrerFeeBps, 'fees.maxReferrerFeeBps', 0, MAX_GENESIS_REFERRER_FEE_BPS));
  if (tradeFeeBps + maxReferrerFeeBps >= bpsDenom) {
    throw new Error('Invalid Genesis fees: tradeFeeBps + maxReferrerFeeBps must be < bpsDenom');
  }

  assertExactPlainKeys(doc.curve, CURVE_KEYS, 'curve');
  const virtualI0 = parseCanonicalBigIntStr(doc.curve.virtualI0, 'curve.virtualI0', {
    max: 1_000_000_000_000n * UNIT,
  });
  const initialTokSupply = parseCanonicalBigIntStr(doc.curve.initialTokSupply, 'curve.initialTokSupply', {
    max: 1_000_000_000_000_000n * UNIT,
  });

  if (doc.protocolTreasuryPubkey === undefined) {
    throw new Error('Invalid Genesis protocolTreasuryPubkey: must be null or canonical lowercase 64-hex pubkey');
  }
  const protocolTreasuryPubkey = resolveCanonicalTreasuryPubkey(
    doc.protocolTreasuryPubkey,
    'Genesis protocolTreasuryPubkey',
  );

  const base = baseParams ?? defaultParamsForNetwork(doc.network);
  const params = Object.freeze({
    ...base,
    initialBlockReward,
    halvingInterval,
    maxHalvings,
    checkpointRewardNum,
    checkpointRewardDen,
    powMinBits,
    retargetInterval,
    targetBtcBlocksPerBlock,
    retargetClampNum,
    btcRefMaxLag,
    checkpointInterval,
    launchFee,
    launchProtocolFeeBps,
    tradeFeeBps,
    protocolFeeBps,
    creatorFeeBps,
    maxReferrerFeeBps,
    bpsDenom,
    virtualI0,
    initialTokSupply,
    protocolTreasuryPubkey,
  });

  return { doc, params };
}
