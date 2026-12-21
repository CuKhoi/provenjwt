"""Faithful Python transliteration of rattle-seeds sha256/specs/Lib.antt and
hmac/specs/Lib.antt (HMAC part + ct_eq_spec). Natural-number semantics:
`-` truncates at 0, `/` and `%` by 0 give 0, lists are Python lists of ints.
Line refs are to the .antt files. Nothing is "fixed"."""

# --- Prim.Native.Nat semantics ---
def sub(a, b): return a - b if a >= b else 0          # truncating ℕ minus
def div(a, b): return a // b if b else 0
def mod(a, b): return a % b if b else 0  # n % 0 -> 0 is an assumption (AnTT may give n); unreachable: every modulus here is a positive constant
def cond(c, a, b): return a if c else b
def ltb(a, b): return a < b
def eqb(a, b): return a == b
def get_elem(xs, i): return xs[i] if i < len(xs) else None
def get_or(xs, i, d): return xs[i] if i < len(xs) else d
def take(n, xs): return xs[:n]
def drop(n, xs): return xs[n:]

# Rattle.core.specs.Numbers.Bits (rattle-upstream rattle/library/core/specs/Numbers/Bits.antt:53-55)
def rotate_right(width, n, amount):
    a = mod(amount, width)
    return mod(n * 2 ** sub(width, a) + div(n, 2 ** a), 2 ** width)

# ===================== sha256/specs/Lib.antt =====================
def add32(a, b): return mod(a + b, 2 ** 32)                    # :19
def not32(x): return sub(2 ** 32 - 1, x)                        # :22
def idx(xs, i):                                                # :25
    v = get_elem(xs, i); return 0 if v is None else v

k_table = [  # :29-46 (copied verbatim)
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]
def k_spec(i): return get_or(k_table, i, 0)                    # :48

def ch(x, y, z): return (x & y) ^ (not32(x) & z)               # :52
def maj(x, y, z): return ((x & y) ^ (x & z)) ^ (y & z)         # :55
def big_sigma0(x): return rotate_right(32,x,2) ^ rotate_right(32,x,13) ^ rotate_right(32,x,22)
def big_sigma1(x): return rotate_right(32,x,6) ^ rotate_right(32,x,11) ^ rotate_right(32,x,25)
def small_sigma0(x): return rotate_right(32,x,7) ^ rotate_right(32,x,18) ^ div(x, 2 ** 3)
def small_sigma1(x): return rotate_right(32,x,17) ^ rotate_right(32,x,19) ^ div(x, 2 ** 10)

def schedule_word(w16, w15, w7, w2):                           # :75
    return add32(add32(add32(w16, small_sigma0(w15)), w7), small_sigma1(w2))

def compress_round(a, b, c, d, e, f, g, h, ki, wi):            # :80
    t1 = add32(add32(add32(add32(h, big_sigma1(e)), ch(e, f, g)), ki), wi)
    t2 = add32(big_sigma0(a), maj(a, b, c))
    return [add32(t1, t2), a, b, c, add32(d, t1), e, f, g]

def feed_forward(h0,h1,h2,h3,h4,h5,h6,h7,a,b,c,d,e,f,g,hh):    # :87
    return [add32(h0,a),add32(h1,b),add32(h2,c),add32(h3,d),
            add32(h4,e),add32(h5,f),add32(h6,g),add32(h7,hh)]

def be_u32(b0, b1, b2, b3): return b0*2**24 + b1*2**16 + b2*2**8 + b3   # :93
def be_u32_at(bs, off):                                        # :96
    return be_u32(idx(bs,off), idx(bs,off+1), idx(bs,off+2), idx(bs,off+3))
def word_be_bytes(w):                                          # :100
    return [mod(div(w,2**24),256), mod(div(w,2**16),256), mod(div(w,2**8),256), mod(w,256)]
def words8_be_bytes(hs):                                       # :105-109
    if len(hs) != 8: return []
    out = []
    for w in hs: out += word_be_bytes(w)
    return out

iv256 = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]  # :112

def load4_spec(blk, off):                                      # :121
    return [be_u32_at(blk,off), be_u32_at(blk,off+4), be_u32_at(blk,off+8), be_u32_at(blk,off+12)]

def sched4_spec(x0, x1, x2, x3):                               # :125-131
    w0 = schedule_word(idx(x0,0), idx(x0,1), idx(x2,1), idx(x3,2))
    w1 = schedule_word(idx(x0,1), idx(x0,2), idx(x2,2), idx(x3,3))
    w2 = schedule_word(idx(x0,2), idx(x0,3), idx(x2,3), w0)
    w3 = schedule_word(idx(x0,3), idx(x1,0), idx(x3,0), w1)
    return [w0, w1, w2, w3]

def round4_spec(st, w, k0, k1, k2, k3):                        # :133-138
    s1 = compress_round(*[idx(st,i) for i in range(8)], k0, idx(w,0))
    s2 = compress_round(*[idx(s1,i) for i in range(8)], k1, idx(w,1))
    s3 = compress_round(*[idx(s2,i) for i in range(8)], k2, idx(w,2))
    return compress_round(*[idx(s3,i) for i in range(8)], k3, idx(w,3))

def sha256_compress_words_spec(h, x0, x1, x2, x3):             # :140-176 (constants as written)
    s1 = round4_spec(h, x0, 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5)
    x0p = sched4_spec(x0, x1, x2, x3)
    s2 = round4_spec(s1, x1, 0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5)
    x1p = sched4_spec(x1, x2, x3, x0p)
    s3 = round4_spec(s2, x2, 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3)
    x2p = sched4_spec(x2, x3, x0p, x1p)
    s4 = round4_spec(s3, x3, 0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174)
    x3p = sched4_spec(x3, x0p, x1p, x2p)
    s5 = round4_spec(s4, x0p, 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc)
    x0pp = sched4_spec(x0p, x1p, x2p, x3p)
    s6 = round4_spec(s5, x1p, 0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da)
    x1pp = sched4_spec(x1p, x2p, x3p, x0pp)
    s7 = round4_spec(s6, x2p, 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7)
    x2pp = sched4_spec(x2p, x3p, x0pp, x1pp)
    s8 = round4_spec(s7, x3p, 0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967)
    x3pp = sched4_spec(x3p, x0pp, x1pp, x2pp)
    s9 = round4_spec(s8, x0pp, 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13)
    x0ppp = sched4_spec(x0pp, x1pp, x2pp, x3pp)
    s10 = round4_spec(s9, x1pp, 0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85)
    x1ppp = sched4_spec(x1pp, x2pp, x3pp, x0ppp)
    s11 = round4_spec(s10, x2pp, 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3)
    x2ppp = sched4_spec(x2pp, x3pp, x0ppp, x1ppp)
    s12 = round4_spec(s11, x3pp, 0xd192e819,0xd6990624,0xf40e3585,0x106aa070)
    x3ppp = sched4_spec(x3pp, x0ppp, x1ppp, x2ppp)
    s13 = round4_spec(s12, x0ppp, 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5)
    s14 = round4_spec(s13, x1ppp, 0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3)
    s15 = round4_spec(s14, x2ppp, 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208)
    s16 = round4_spec(s15, x3ppp, 0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2)
    return feed_forward(*[idx(h,i) for i in range(8)], *[idx(s16,i) for i in range(8)])

def sha256_compress_spec(h, blk):                              # :178
    return sha256_compress_words_spec(h, load4_spec(blk,0), load4_spec(blk,16),
                                      load4_spec(blk,32), load4_spec(blk,48))

def sha256_pad_byte(rem, bit_len, len_pos, pos):               # :183-190
    return cond(ltb(pos, len(rem)), idx(rem, pos),
           cond(eqb(pos, len(rem)), 128,
           cond(ltb(pos, len_pos), 0,
           cond(ltb(pos, len_pos + 8),
                mod(div(bit_len, 2 ** (8 * sub(7, sub(pos, len_pos)))), 256),
                0))))

def sha256_pad_u32(rem, bl, lp, off):                          # :192
    return be_u32(*[sha256_pad_byte(rem, bl, lp, off + j) for j in range(4)])
def sha256_pad_load4(rem, bl, lp, off):                        # :200
    return [sha256_pad_u32(rem, bl, lp, off + 4*j) for j in range(4)]
def sha256_compress_pad_spec(h, rem, bl, lp, base):            # :207
    return sha256_compress_words_spec(h, *[sha256_pad_load4(rem, bl, lp, base + 16*j) for j in range(4)])

def sha256_finalize_rem(h, rem, total_bytes):                  # :215-222
    bit_len = mod(total_bytes * 8, 2 ** 64)
    return cond(ltb(len(rem), 56),
        words8_be_bytes(sha256_compress_pad_spec(h, rem, bit_len, 56, 0)),
        words8_be_bytes(sha256_compress_pad_spec(
            sha256_compress_pad_spec(h, rem, bit_len, 120, 0), rem, bit_len, 120, 64)))
    # NB Python evaluates both branches eagerly; harmless (pure, total).

def sha256_loop_fuel(fuel, h, rem, total_bytes):               # :224-229 (iterative form of the recursion)
    while True:
        if fuel == 0: return sha256_finalize_rem(h, rem, total_bytes)
        if ltb(len(rem), 64): return sha256_finalize_rem(h, rem, total_bytes)
        h, rem, fuel = sha256_compress_spec(h, take(64, rem)), drop(64, rem), fuel - 1

def sha256_spec(msg):                                          # :232
    return sha256_loop_fuel(len(msg), iv256, msg, mod(len(msg), 2 ** 64))

def min_nat(a, b): return cond(ltb(a, b), a, b)                # :236
def sha256_finalize_spec(h, buf, buflen, total_len):           # :239
    return sha256_finalize_rem(h, take(min_nat(min_nat(buflen, 63), len(buf)), buf), total_len)

# ===================== hmac/specs/Lib.antt =====================
IPAD, OPAD = 0x36, 0x5c                                        # :45-49
def ct_diff_fold(acc, xs, ys):                                 # :30-32
    for x, y in zip(xs, ys): acc = acc | (x ^ y)               # stops at the shorter list, as written
    return acc
def ct_eq_spec(a, b): return eqb(ct_diff_fold(0, a, b), 0)     # :34
def xor_pad_block(mask, k, i, n):                              # :61-63
    return [idx(k, i + j) ^ mask for j in range(n)]
def hmac_key_norm(key):                                        # :65
    return cond(ltb(64, len(key)), sha256_spec(key), key)
def hmac_sha256_spec(key, msg):                                # :69-74
    kn = hmac_key_norm(key)
    ipad = xor_pad_block(IPAD, kn, 0, 64)
    opad = xor_pad_block(OPAD, kn, 0, 64)
    return sha256_spec(opad + sha256_spec(ipad + msg))
