// jsonwebtoken adapter: jwt.verify with an explicit algorithms list (README of jsonwebtoken).
import { createPublicKey } from 'node:crypto';
import jwt from 'jsonwebtoken';
import { AdapterError, asJwk, run } from './common.mjs';

function verify(token, key, cfg) {
  if (cfg.require_exp) throw new AdapterError('the library has no option to require exp');
  // jsonwebtoken takes a string key as an HMAC secret or a PEM public key
  // (README, jwt.verify). A JWK must be converted first, as an application would.
  // The PEM path stays a plain string so 8.5.1 still shows CVE-2022-23541.
  if (cfg.public_key_jwk) {
    key = createPublicKey({ key: JSON.parse(cfg.public_key_jwk), format: 'jwk' })
      .export({ type: 'spki', format: 'pem' });
  }
  const opts = {
    algorithms: cfg.allowed_algs,
    clockTimestamp: cfg.now,
    clockTolerance: cfg.leeway ?? 0,
  };
  if (cfg.expected_iss != null) opts.issuer = cfg.expected_iss;
  if (cfg.expected_aud != null) opts.audience = cfg.expected_aud;
  const payload = jwt.verify(token, key, opts);
  // verify() returns string, Buffer and array payloads unchecked; claims are
  // validated only for object payloads (README, "payload"). A JWT needs an object.
  if (payload === null || typeof payload !== 'object' || Array.isArray(payload) || Buffer.isBuffer(payload)) {
    throw new Error('payload not a JSON object');
  }
}

// It reads no JWKs and chooses no keys: that is left to the application's callback.
function paths(texts, cfg) {
  if (texts.length !== 1) throw new AdapterError('the library does not choose keys');
  const jwk = asJwk(texts[0]);
  if (jwk === null) return [['text', (token) => verify(token, texts[0], cfg)]];
  if (jwk.kty === 'oct' || jwk.kty === undefined || 'k' in jwk) throw new AdapterError('the library does not read JWKs');
  return [['PEM of the JWK', (token) => verify(token, null, { ...cfg, public_key_jwk: texts[0] })]];
}

await run(verify, paths);
