"""Tokens whose payload a reader may understand in more than one way. All HS256 under KEY, test only."""
import base64, hashlib, hmac, json
KEY = b"provenjwt semantic pilot key 001"
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
H = b64(b'{"alg":"HS256","typ":"JWT"}')
def tok(payload: bytes, head=H):
    s = head + "." + b64(payload)
    return s + "." + b64(hmac.new(KEY, s.encode(), hashlib.sha256).digest())
E = '"exp":4102444800'
cases = {
 "dup-role":        '{"sub":"a","role":"user","role":"admin",%s}' % E,
 "dup-role-escaped":'{"sub":"a","role":"user","\\u0072ole":"admin",%s}' % E,
 "dup-sub-nested":  '{"sub":"a","x":{"y":1,"y":2},"role":"user",%s}' % E,
 "dup-exp":         '{"sub":"a","exp":1,"exp":4102444800}',
 "dup-exp-rev":     '{"sub":"a","exp":4102444800,"exp":1}',
 "uid-2^53+1":      '{"sub":"a","uid":9007199254740993,%s}' % E,
 "uid-2^64":        '{"sub":"a","uid":18446744073709551616,%s}' % E,
 "uid-1.0":         '{"sub":"a","uid":1.0,%s}' % E,
 "uid-1e0":         '{"sub":"a","uid":1e0,%s}' % E,
 "uid-minus-0":     '{"sub":"a","uid":-0,%s}' % E,
 "exp-1e400":       '{"sub":"a","exp":1e400}',
 "exp-float":       '{"sub":"a","exp":4102444800.9}',
 "role-lone-surr":  '{"sub":"a","role":"admin\\ud800",%s}' % E,
 "role-nul":        '{"sub":"a","role":"admin\\u0000x",%s}' % E,
 "role-nfd":        '{"sub":"a","role":"adm\\u0069\\u0301n",%s}' % E,
}
raw = {
 "role-bad-utf8":   b'{"sub":"a","role":"adm\xffin","exp":4102444800}',
 "role-overlong":   b'{"sub":"a","role":"\xc1\xa1dmin","exp":4102444800}',
 "bom-payload":     b'\xef\xbb\xbf{"sub":"a","role":"admin","exp":4102444800}',
 "trailing-nul":    b'{"sub":"a","role":"admin","exp":4102444800}\x00',
 "proto-key":       b'{"sub":"a","__proto__":{"role":"admin"},"exp":4102444800}',
}
out = {k: tok(v.encode()) for k, v in cases.items()}
out.update({k: tok(v) for k, v in raw.items()})
# Same signature written two ways: a non-canonical last base64url digit (trailing bits).
t = tok(b'{"sub":"a","role":"user","exp":4102444800}')
alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
i = alpha.index(t[-1]); out["sig-canonical"] = t; out["sig-trailing-bits"] = t[:-1] + alpha[i | 1 if i % 4 == 0 else i ^ 1]
json.dump(out, open("tokens.json", "w"), indent=0)
print(len(out), "tokens")
