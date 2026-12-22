import fs from 'node:fs';
const KEY = Buffer.from('provenjwt semantic pilot key 001');
const lib = process.argv[2];
let read;
if (lib === 'jsonwebtoken') {
  const jwt = (await import('jsonwebtoken')).default;
  read = async (t) => jwt.verify(t, KEY, { algorithms: ['HS256'] });
} else {
  const { jwtVerify } = await import('jose');
  read = async (t) => (await jwtVerify(t, new Uint8Array(KEY), { algorithms: ['HS256'] })).payload;
}
const esc = (v) => JSON.stringify(v).replace(/[\u007f-\uffff]/g, (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'));
const res = {};
for (const [name, t] of Object.entries(JSON.parse(fs.readFileSync('/s/tokens.json', 'utf8')))) {
  try {
    const c = await read(t);
    res[name] = Object.fromEntries(['role', 'uid', 'exp'].map((k) => [k, Object.hasOwn(c, k) ? esc(c[k]) : '-']));
  } catch (e) { res[name] = 'reject: ' + e.name; }
}
console.log(JSON.stringify(res));
