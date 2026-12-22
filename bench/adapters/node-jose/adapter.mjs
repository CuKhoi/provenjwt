// jose (panva) adapter: jwtVerify with an explicit algorithms list (jose docs).
import { createPublicKey } from 'node:crypto';
import { createLocalJWKSet, importSPKI, jwtVerify } from 'jose';
import { AdapterError, asJwk, run } from './common.mjs';

async function verify(token, key, cfg) {
  // jose needs a typed key: public JWK text or PEM becomes a public KeyObject,
  // raw key bytes an HMAC secret.
  const k = typeof key !== 'string' ? new Uint8Array(key)
    : key.trimStart().startsWith('{') ? createPublicKey({ key: JSON.parse(key), format: 'jwk' })
    : createPublicKey(key);
  const opts = {
    algorithms: cfg.allowed_algs,
    currentDate: new Date(cfg.now * 1000),
    clockTolerance: cfg.leeway ?? 0,
  };
  if (cfg.expected_iss != null) opts.issuer = cfg.expected_iss;
  if (cfg.expected_aud != null) opts.audience = cfg.expected_aud;
  if (cfg.require_exp) opts.requiredClaims = ['exp'];
  await jwtVerify(token, k, opts);
}

function paths(texts, cfg) {
  const opts = { algorithms: cfg.allowed_algs, currentDate: new Date(cfg.now * 1000) };
  const jwks = texts.map(asJwk);
  if (texts.length !== 1) {
    if (jwks.every((j) => j.kty === 'oct')) throw new AdapterError('its key sets take public keys only');
    return [['createLocalJWKSet', (token) => jwtVerify(token, createLocalJWKSet({ keys: jwks }), opts)]];
  }
  if (jwks[0] !== null) return [['JWK', (token) => jwtVerify(token, jwks[0], opts)]];
  return [['importSPKI', async (token) => jwtVerify(token, await importSPKI(texts[0], 'RS256'), opts)]];
}

await run(verify, paths);
