// Case loop shared by the Node adapters. Same contract as _common/pycommon.py:
// JSONL cases on stdin, one {"id","outcome","detail"} line per case on stdout.
// A throw inside verify() is "rejected"; a problem preparing the case is "error".
import { createInterface } from 'node:readline';
import { readFileSync, realpathSync } from 'node:fs';
import path from 'node:path';

// Large tokens (token_file) live here; run.py mounts --large-dir read-only.
const LARGE_DIR = process.env.LARGE_DIR || '/large';
const DETAIL_MAX = 300;

// Thrown when the adapter, not the library, can't run a case.
export class AdapterError extends Error {}

function emit(id, outcome, detail = '') {
  process.stdout.write(JSON.stringify({ id, outcome, detail: String(detail).slice(0, DETAIL_MAX) }) + '\n');
}

function loadToken(c) {
  if ('token' in c) return c.token;
  const root = realpathSync(LARGE_DIR);
  const p = realpathSync(path.join(root, c.token_file));
  if (!p.startsWith(root + path.sep)) throw new Error('token_file outside the large-token directory');
  return readFileSync(p, 'utf8'); // run.py has checked token_sha256 on the host
}

// Confusion cases hand over the public JWK text or PEM as "the key"; else key_hex bytes.
function keyOf(cfg) {
  if (cfg.public_key_jwk) return cfg.public_key_jwk;
  if (cfg.public_key_pem) return cfg.public_key_pem;
  if (!/^([0-9a-f]{2})*$/.test(cfg.key_hex)) throw new Error('key_hex is not lowercase hex');
  return Buffer.from(cfg.key_hex, 'hex');
}

// The text as an object if it is one JWK, else null.
export function asJwk(text) {
  try {
    const v = JSON.parse(text);
    return v !== null && typeof v === 'object' && !Array.isArray(v) && !('keys' in v) ? v : null;
  } catch { return null; }
}

// A case of attacks/keysets.jsonl, as run_keyset in pycommon.py.
async function runKeyset(c, paths) {
  const cfg = { allowed_algs: c.allowed_algs, now: c.now, leeway: 0 };
  const accepts = async (check, token) => {
    try { await check(token); return [true, '']; } catch (e) {
      if (e instanceof AdapterError) throw e;
      return [false, `${e && e.name}: ${e && e.message}`];
    }
  };
  let found = null;
  const reasons = [];
  try {
    for (const [name, check] of paths(c.jwks, cfg)) {
      const [ok, reason] = await accepts(check, c.token);
      if (!ok) { reasons.push(`${name}: ${reason}`); continue; }
      const control = 'control_token' in c && (await accepts(check, c.control_token))[0];
      if (found === null || control) {
        found = 'control_token' in c ? `${name}; control ${control ? 'accepted' : 'refused'}` : name;
      }
    }
  } catch (e) {
    emit(c.id, 'error', `adapter: ${e && e.message}`);
    return;
  }
  if (found === null) emit(c.id, 'rejected', reasons.join(' / '));
  else emit(c.id, 'accepted', found);
}

export async function run(verify, paths) {
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of rl) {
    if (!line.trim()) continue;
    let id = null, token, key, cfg;
    try {
      const c = JSON.parse(line);
      id = c.id; cfg = c.config;
      if ('jwks' in c) { await runKeyset(c, paths); continue; }
      token = loadToken(c);
      key = keyOf(cfg);
    } catch (e) {
      emit(id, 'error', `adapter: ${e && e.message}`);
      continue;
    }
    try {
      await verify(token, key, cfg);
      emit(id, 'accepted');
    } catch (e) {
      if (e instanceof AdapterError) emit(id, 'error', `adapter: ${e.message}`);
      else emit(id, 'rejected', `${e && e.name}: ${e && e.message}`);
    }
  }
}
