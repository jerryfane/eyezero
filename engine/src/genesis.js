// Canonical Genesis JSON specification, builder, and fail-closed validator for eyezero (i0) v1.
// Single source of truth for I0 monetary emission, PoW cadence, Hybrid fee schedule, bonding curve,
// and protocol treasury key across engine, miner CLI, inscription packager, and browser UI.

import { UNIT, V1_MAINNET_PARAMS, V1_SIGNET_PARAMS, V1_TEST_PARAMS } from './constants.js';
import { isValidXOnlyPubkey } from './crypto.js';

const CANONICAL_PUBKEY_RE = /^[0-9a-f]{64}$/;
const CANONICAL_UINT_STR_RE = /^(?:0|[1-9]\d*)$/;
const GENESIS_TICKER_RE = /^[A-Za-z0-9._-]{1,12}$/;
const GENESIS_PRINTABLE_RE = /^[\x20-\x7E]*$/;
const GENESIS_HTML_UNSAFE_RE = /[<>&"'`]/;
const GENESIS_WEB_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+(?:\/[A-Za-z0-9._~:/?#[\]@!$&()*+,;=%-]*)?$/i;
const GENESIS_X_RE = /^[A-Za-z0-9_]{1,15}$/;
const GENESIS_INSCRIPTION_ID_RE = /^[0-9a-f]{64}i(?:0|[1-9]\d*)$/;

export const GENESIS_NETWORKS = Object.freeze(['mainnet', 'signet', 'regtest', 'testnet', 'testnet4', 'demo']);
const GENESIS_NETWORK_SET = new Set(GENESIS_NETWORKS);
export const MAX_GENESIS_REFERRER_FEE_BPS = 1_000;
export const MAX_GENESIS_TOKENS = 8;

const TOP_KEYS_REQUIRED = Object.freeze([
  'p', 'v', 'op', 'network', 'token', 'consensus', 'fees', 'curve', 'protocolTreasuryPubkey',
]);
const TOP_KEYS_OPTIONAL = Object.freeze(['genesisTokens']);
const TOKEN_KEYS = Object.freeze([
  'ticker', 'name', 'decimals', 'premine', 'initialBlockReward',
  'halvingInterval', 'maxHalvings', 'checkpointRewardNum', 'checkpointRewardDen',
]);
const CONSENSUS_KEYS = Object.freeze([
  'powMinBits', 'retargetInterval', 'targetBtcBlocksPerBlock',
  'retargetClampNum', 'btcRefMaxLag', 'checkpointInterval',
]);
const FEES_KEYS_REQUIRED = Object.freeze([
  'launchFee', 'launchProtocolFeeBps', 'tradeFeeBps',
  'protocolFeeBps', 'creatorFeeBps', 'maxReferrerFeeBps', 'bpsDenom',
]);
const FEES_KEYS_OPTIONAL = Object.freeze(['lpFeeBps']);
const CURVE_KEYS = Object.freeze(['virtualI0', 'initialTokSupply']);
const GENESIS_TOKEN_KEYS = Object.freeze(['ticker', 'name', 'artId', 'desc', 'web', 'x', 'creator']);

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

function assertAllowedPlainKeys(obj, requiredKeys, optionalKeys, label) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    throw new Error(`Invalid Genesis ${label}: must be a JSON object`);
  }
  const allowed = new Set([...requiredKeys, ...optionalKeys]);
  for (const k of requiredKeys) {
    if (!Object.prototype.hasOwnProperty.call(obj, k)) {
      throw new Error(`Invalid Genesis ${label}: missing required field "${k}"`);
    }
  }
  for (const k of Object.keys(obj)) {
    if (!allowed.has(k)) {
      throw new Error(`Invalid Genesis ${label}: unexpected field "${k}"`);
    }
  }
}

function parseGenesisTokens(rawTokens, label = 'genesisTokens') {
  if (rawTokens === undefined) return Object.freeze([]);
  if (!Array.isArray(rawTokens) || rawTokens.length > MAX_GENESIS_TOKENS) {
    throw new Error(`Invalid Genesis ${label}: must be an array of at most ${MAX_GENESIS_TOKENS} tokens`);
  }
  const seenTickers = new Set();
  const out = [];
  for (let i = 0; i < rawTokens.length; i++) {
    const t = rawTokens[i];
    const tLabel = `${label}[${i}]`;
    assertExactPlainKeys(t, GENESIS_TOKEN_KEYS, tLabel);
    if (typeof t.ticker !== 'string' || !GENESIS_TICKER_RE.test(t.ticker)) {
      throw new Error(`Invalid Genesis ${tLabel}.ticker: ${t.ticker}`);
    }
    const tickerKey = t.ticker.toUpperCase();
    if (seenTickers.has(tickerKey)) {
      throw new Error(`Duplicate Genesis ${tLabel}.ticker: ${t.ticker}`);
    }
    seenTickers.add(tickerKey);
    if (typeof t.name !== 'string' || t.name.length < 1 || t.name.length > 32 || !GENESIS_PRINTABLE_RE.test(t.name) || GENESIS_HTML_UNSAFE_RE.test(t.name)) {
      throw new Error(`Invalid Genesis ${tLabel}.name`);
    }
    if (typeof t.artId !== 'string' || t.artId.length > 80 || (t.artId !== '' && !GENESIS_INSCRIPTION_ID_RE.test(t.artId))) {
      throw new Error(`Invalid Genesis ${tLabel}.artId`);
    }
    if (typeof t.desc !== 'string' || t.desc.length > 160 || !GENESIS_PRINTABLE_RE.test(t.desc) || GENESIS_HTML_UNSAFE_RE.test(t.desc)) {
      throw new Error(`Invalid Genesis ${tLabel}.desc`);
    }
    if (typeof t.web !== 'string' || t.web.length > 128 || (t.web !== '' && (!GENESIS_WEB_RE.test(t.web) || GENESIS_HTML_UNSAFE_RE.test(t.web)))) {
      throw new Error(`Invalid Genesis ${tLabel}.web`);
    }
    if (typeof t.x !== 'string' || t.x.length > 15 || (t.x !== '' && !GENESIS_X_RE.test(t.x))) {
      throw new Error(`Invalid Genesis ${tLabel}.x`);
    }
    const creator = resolveCanonicalTreasuryPubkey(t.creator, `${tLabel}.creator`);
    out.push(Object.freeze({
      ticker: t.ticker,
      name: t.name,
      artId: t.artId,
      desc: t.desc,
      web: t.web,
      x: t.x,
      creator,
    }));
  }
  return Object.freeze(out);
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
      lpFeeBps: requireSafeIntFromBigIntParam(params.lpFeeBps ?? 0n, 'lpFeeBps'),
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
    genesisTokens: (params.genesisTokens ?? []).map((t) => ({
      ticker: t.ticker,
      name: t.name,
      artId: t.artId ?? '',
      desc: t.desc ?? '',
      web: t.web ?? '',
      x: t.x ?? '',
      creator: resolveCanonicalTreasuryPubkey(t.creator ?? null, 'genesisTokens.creator'),
    })),
  };
  // Self-validate before returning so buildGenesisDoc can never emit an invalid Genesis document.
  parseGenesisDoc(doc, { expectedNetwork: network, baseParams: params });
  return doc;
}

// Strictly validate a Genesis JSON document and derive immutable consensus parameters from it.
export function parseGenesisDoc(doc, { expectedNetwork = null, baseParams = null } = {}) {
  assertAllowedPlainKeys(doc, TOP_KEYS_REQUIRED, TOP_KEYS_OPTIONAL, 'document');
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

  assertAllowedPlainKeys(doc.fees, FEES_KEYS_REQUIRED, FEES_KEYS_OPTIONAL, 'fees');
  const bpsDenom = BigInt(parseStrictInt(doc.fees.bpsDenom, 'fees.bpsDenom', 10_000, 10_000));
  const launchFee = parseCanonicalBigIntStr(doc.fees.launchFee, 'fees.launchFee', {
    allowZero: true,
    max: 1_000_000_000n * UNIT,
  });
  const launchProtocolFeeBps = BigInt(parseStrictInt(doc.fees.launchProtocolFeeBps, 'fees.launchProtocolFeeBps', 0, 10_000));
  const tradeFeeBps = BigInt(parseStrictInt(doc.fees.tradeFeeBps, 'fees.tradeFeeBps', 0, 10_000));
  const lpFeeBps = doc.fees.lpFeeBps === undefined
    ? 0n
    : BigInt(parseStrictInt(doc.fees.lpFeeBps, 'fees.lpFeeBps', 0, 10_000));
  const protocolFeeBps = BigInt(parseStrictInt(doc.fees.protocolFeeBps, 'fees.protocolFeeBps', 0, 10_000));
  const creatorFeeBps = BigInt(parseStrictInt(doc.fees.creatorFeeBps, 'fees.creatorFeeBps', 0, 10_000));
  if (lpFeeBps + protocolFeeBps + creatorFeeBps > tradeFeeBps) {
    throw new Error('Invalid Genesis fees: lpFeeBps + protocolFeeBps + creatorFeeBps exceeds tradeFeeBps');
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
  const genesisTokens = parseGenesisTokens(doc.genesisTokens, 'genesisTokens');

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
    lpFeeBps,
    protocolFeeBps,
    creatorFeeBps,
    maxReferrerFeeBps,
    bpsDenom,
    virtualI0,
    initialTokSupply,
    protocolTreasuryPubkey,
    genesisTokens,
  });

  return { doc, params };
}
