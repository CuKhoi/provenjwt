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

export async function run(verify) {
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of rl) {
    if (!line.trim()) continue;
    let id = null, token, key, cfg;
    try {
      const c = JSON.parse(line);
      id = c.id; cfg = c.config;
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
