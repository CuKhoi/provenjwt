import hashlib, hmac, random, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from spec_model import *

ok = fail = 0
def check(name, got, want):
    global ok, fail
    if bytes(got) == bytes(want): ok += 1
    else: fail += 1; print("FAIL", name, bytes(got).hex(), want.hex())

rng = random.Random(20261221)
B = lambda n: bytes(rng.randrange(256) for _ in range(n))

# 1. K table / IV derived from primes (FIPS 180-4 4.2.2, 5.3.3)
from fractions import Fraction
primes = [p for p in range(2, 320) if all(p % d for d in range(2, int(p**.5)+1))][:64]
def frac_root(p, r):  # first 32 bits of fractional part of p^(1/r), exact integer search
    x = int(round(p ** (1/r) * 2**32))
    while x**r > p * 2**(32*r): x -= 1
    while (x+1)**r <= p * 2**(32*r): x += 1
    return x % 2**32
kc = [frac_root(p, 3) for p in primes]; ivc = [frac_root(p, 2) for p in primes[:8]]
kc_ok = kc == k_table and ivc == iv256
print("K table == cube roots of first 64 primes, IV == square roots of first 8:", kc_ok)
inline = []  # constants inlined in sha256_compress_words_spec must equal k_table
import inspect, re
src = inspect.getsource(sha256_compress_words_spec)
inline = [int(x, 16) for x in re.findall(r'0x[0-9a-f]{8}', src)]
print("inlined round constants == k_table:", inline == k_table)
check("ktable", [int(kc_ok and inline == k_table)], bytes([1]))

# 2. SHA-256
lens = [0, 1, 55, 56, 63, 64, 65, 119, 120, 1000] + [rng.randrange(301) for _ in range(200)]
s0 = ok
for n in lens:
    m = B(n); check(f"sha256 len {n}", sha256_spec(list(m)), hashlib.sha256(m).digest())
check("sha256 abc", sha256_spec(list(b"abc")), hashlib.sha256(b"abc").digest())
print(f"sha256: {ok - s0}/{len(lens)+1} pass")

# 3. HMAC
h0 = ok; nh = 0
for kl in [0, 1, 32, 63, 64, 65, 200]:
    for ml in [0, 1, 55, 64, 65, 200]:
        k, m = B(kl), B(ml); nh += 1
        check(f"hmac k{kl} m{ml}", hmac_sha256_spec(list(k), list(m)), hmac.new(k, m, 'sha256').digest())
for _ in range(50):
    k, m = B(rng.randrange(201)), B(rng.randrange(301)); nh += 1
    check(f"hmac rnd k{len(k)} m{len(m)}", hmac_sha256_spec(list(k), list(m)), hmac.new(k, m, 'sha256').digest())
print(f"hmac random/edge: {ok - h0}/{nh} pass")

# RFC 4231 test cases 1-7 (HMAC-SHA-256 outputs; TC5 truncated to 128 bits)
rfc = [
 (b"\x0b"*20, b"Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
 (b"Jefe", b"what do ya want for nothing?", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
 (b"\xaa"*20, b"\xdd"*50, "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
 (bytes(range(1, 26)), b"\xcd"*50, "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
 (b"\x0c"*20, b"Test With Truncation", "a3b6167473100ee06e0c796c2955552b"),
 (b"\xaa"*131, b"Test Using Larger Than Block-Size Key - Hash Key First", "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
 (b"\xaa"*131, b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.", "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"),
]
r0 = ok
for i, (k, m, want) in enumerate(rfc, 1):
    w = bytes.fromhex(want)
    check(f"rfc4231 tc{i}", hmac_sha256_spec(list(k), list(m))[:len(w)], w)
    check(f"rfc4231 tc{i} vs hmac", hmac.new(k, m, 'sha256').digest()[:len(w)], w)  # sanity on the vector text
print(f"RFC 4231 TC1-7 (spec + hashlib sanity): {ok - r0}/14 pass")

# 4. ct_eq_spec semantics probe
print("ct_eq_spec equal32:", ct_eq_spec([1]*32, [1]*32), " diff32:", ct_eq_spec([1]*32, [1]*31+[2]),
      " []vs[1,2] (prefix):", ct_eq_spec([], [1, 2]))

print(f"TOTAL pass={ok} fail={fail}")
sys.exit(1 if fail else 0)
