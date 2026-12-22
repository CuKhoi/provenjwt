// jose (panva) adapter: jwtVerify with an explicit algorithms list (jose docs).
import { createPublicKey } from 'node:crypto';
import { jwtVerify } from 'jose';
import { run } from './common.mjs';

await run(async (token, key, cfg) => {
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
});
