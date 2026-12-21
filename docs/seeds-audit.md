# Audit: rattle-seeds `sha256` and `hmac` specs (and a skim of `jwt`)

Date: 2026-12-21
Source: a read-only clone of github.com/apenugon/rattle-seeds at commit `93962b78623c50eece71e7803cc2682968bd0d36`
(github.com/apenugon/rattle-seeds, Apache-2.0, seed versions sha256 0.4.0, hmac 0.4.0, jwt 0.2.0),
commit `93962b78623c50eece71e7803cc2682968bd0d36`.
`rotate_right` / `get_or` definitions were read from rattle-upstream at commit
`3237c1496bb7566637d2bacf51c67d8c984d4e56` (current HEAD, not a tree pinned to toolchain 0.1.0).
All `file:line` references below are relative to that clone unless stated otherwise.

Question: do the AnTT specs really describe FIPS 180-4 SHA-256 and RFC 2104 HMAC-SHA256, and do
the public `ensures` contracts tie the code to those specs for every real input?

Scope and limits:
- Nothing from the clone was run or built. The proofs in `proofs/*.antt` were **not** checked by a
  Rattle compiler (none is available yet). This audit checks the *specs* and the *contract
  statements*, not whether the proofs go through.
- The spec was checked by transliterating it into Python and comparing against `hashlib` / `hmac`.

## 1. Verdict

| Library | Spec matches the standard? | Public contract ties code to spec for all inputs? |
|---|---|---|
| `sha256` | **Yes** for one-shot `sha256_spec` (318/318 checks, see §3) | **Yes** for `digest` and `digest_hex`; **No** for the streaming API (`Sha256::update`) |
| `hmac` (HMAC-SHA256 part) | **Yes**: `hmac_sha256_spec` matches RFC 2104 / RFC 4231 | **Yes** for `hmac_sha256`, no `requires` anywhere on its call path |

HKDF / TLS 1.3 parts of `hmac/specs/Lib.antt` (lines 76-166) were read but not tested; they are out of
scope for HMAC-SHA256.

## 2. Spec review (by reading)

### sha256/specs/Lib.antt

- Round constants `k_table` (lines 29-46) and IV `iv256` (lines 112-115): recomputed from the
  cube / square roots of the first primes in the test harness; equal to FIPS 180-4 §4.2.2 / §5.3.3.
  The compression spec does **not** use `k_table`; it inlines the 64 constants again at lines
  143-173. The harness checks the inlined list equals `k_table` (true).
- `ch`, `maj`, `Σ0`, `Σ1`, `σ0`, `σ1` (lines 52-72) use the FIPS 180-4 §4.1.2 rotation/shift amounts
  (2/13/22, 6/11/25, 7/18/>>3, 17/19/>>10). `rotate_right` comes from
  `rattle-upstream/rattle/library/core/specs/Numbers/Bits.antt:53-55`:
  `(n * 2^(w - a%w) + n / 2^(a%w)) % 2^w`, a correct rotate for `n < 2^32`.
- `not32 x = (2^32 - 1) - x` (line 23) uses truncating ℕ subtraction; correct for `x < 2^32`, which
  always holds for `u32` inputs.
- Message schedule `sched4_spec` (lines 125-131): checked by hand that `w0..w3` are
  `W[t] = σ1(W[t-2]) + W[t-7] + σ0(W[t-15]) + W[t-16]` for 4 consecutive `t`; the rolling window
  `x0' .. x3'''` at lines 144-168 produces `W[16..63]`.
- Padding `sha256_pad_byte` (lines 183-190) and `sha256_finalize_rem` (lines 215-222): `0x80`, zeros,
  then a 64-bit big-endian bit length at byte 56 (one block) or byte 120 (two blocks when
  remainder ≥ 56). Matches FIPS 180-4 §5.1.1. The bit length is `(total_bytes * 8) % 2^64` (line 217).
- `sha256_spec msg = sha256_loop_fuel (length msg) iv256 msg (length msg % 2^64)` (line 233): fuel
  equals the message length, which is always enough. No length restriction.
- Odd but harmless: `sha256_finalize_spec` (lines 239-241) clamps `buflen` to 63 and to `length buf`.

### hmac/specs/Lib.antt

- `hmac_key_norm key = cond (ltb 64 (length key)) (sha256_spec key) key` (lines 65-66): keys longer
  than 64 bytes are hashed, keys of exactly 64 are used as is. Matches RFC 2104 §2 (B = 64).
- `xor_pad_block` (lines 61-63) reads `idx k i`, which returns 0 past the end (line 18-19), so the
  key is zero-padded to 64 bytes. `IPAD = 0x36`, `OPAD = 0x5c` (lines 45-49).
- `hmac_sha256_spec key msg = sha256_spec (opad ++ sha256_spec (ipad ++ msg))` (lines 69-74): the
  RFC 2104 formula, built on `sha256_spec` imported from `Rattle.sha256.specs` (line 10).
- `ct_eq_spec a b = eqb (ct_diff_fold 0 a b) 0` (lines 34-35) with `ct_diff_fold` (lines 30-32)
  stopping at the shorter list. So `ct_eq_spec` is **equality only for equal-length lists**; on
  unequal lengths it is prefix-equality (harness: `ct_eq_spec [] [1,2]` = True). `ct_eq_32` takes
  `&[u8; 32]` twice (hmac/src/lib.rt:122), so there it is plain equality. The spec says nothing
  about timing: "constant time" is a code property only (no early exit in
  hmac/src/lib.rt:109-119), not proved.

## 3. Python model and test results

Model: [`tools/seeds-audit/spec_model.py`](../tools/seeds-audit/spec_model.py)
(line-by-line transliteration, ℕ semantics: `-` truncates at 0, `/` by 0 is 0, `cond` = if/else,
`idx` returns 0 out of range; nothing fixed. `n % 0` is modelled as 0, an assumption that is never
reached because every modulus in these specs is a positive constant).
Harness: [`tools/seeds-audit/check.py`](../tools/seeds-audit/check.py)
(random seed 20261221).

Command:

```
cd tools/seeds-audit && python3 -I check.py
```

Output (final run):

```
K table == cube roots of first 64 primes, IV == square roots of first 8: True
inlined round constants == k_table: True
sha256: 211/211 pass
hmac random/edge: 92/92 pass
RFC 4231 TC1-7 (spec + hashlib sanity): 14/14 pass
ct_eq_spec equal32: True  diff32: False  []vs[1,2] (prefix): True
TOTAL pass=318 fail=0
exit=0
```

What was covered:
- SHA-256 (`sha256_spec` vs `hashlib.sha256`): lengths 0, 1, 55, 56, 63, 64, 65, 119, 120, 1000,
  200 random lengths in 0-300, plus `"abc"` = 211 checks.
- HMAC (`hmac_sha256_spec` vs `hmac.new(k, m, 'sha256')`): key lengths 0, 1, 32, 63, 64, 65, 200 ×
  message lengths 0, 1, 55, 64, 65, 200 (42), plus 50 random key/message pairs = 92 checks.
- RFC 4231 test cases 1-7: 7 checks of the spec against the RFC output (TC5 compared on the
  first 128 bits as the RFC specifies), plus 7 checks that `hashlib` agrees with the vector text.
- 1 check that the constants are right. Total 318, 0 failures.

Notes on the run:
- The first two runs had harness bugs on my side (comparing a list to `bytes`; I mistyped the RFC
  4231 TC6 expected value). Both were fixed in the harness; the spec model was not changed.
- Harness sanity: two hand-made mutants (`σ0` shift 3→4; key hashing at `≥ 64` instead of `> 64`)
  were both caught:
  `python3 -I -c '...'` → `mutant sigma0 detected: True`, `mutant keynorm(>=64) detected on 64-byte key: True`.

## 4. Contracts

### Entry points

- `sha256::digest` (sha256/src/lib.rt:504-506): `ensures { result ≡ sha256_spec data.now }`, no `requires`.
  Body passes `data.len() as u64` as `total_len` (line 512), consistent with `length msg % 2^64` in the spec.
- `sha256::digest_hex` (sha256/src/lib.rt:606-607): `ensures { result ≡ to_hex_bytes_spec (sha256_spec data.now) }`, no `requires`.
- `hmac::hmac_sha256` (hmac/src/lib.rt:149-151): `ensures { result ≡ hmac_sha256_spec key.now data.now }`, no `requires`.

### Every `requires` on the HMAC/SHA-256 path

All are on private helpers and are met by their callers for every input; none excludes a real input.

| Location | `requires` | Called from | Why it holds |
|---|---|---|---|
| sha256/src/lib.rt:225 `load_u32_be` | `off + 4 ≤ length blk` | `load4` | blocks are 64 bytes |
| sha256/src/lib.rt:234 `load4` | `off + 16 ≤ length blk` | `compress_block` (offsets 0..48) | blocks are 64 bytes |
| sha256/src/lib.rt:326 `compress_block` | `64 ≤ length block` | `digest` loop `while rest.len() >= 64` (lines 513-516), `update` | loop guard |
| sha256/src/lib.rt:341-342 `pad_byte` | `len_pos ≤ 120`, `pos < 128` | `pad_u32` | constants 56/120, offsets < 128 |
| sha256/src/lib.rt:360-361 `pad_u32` | `len_pos ≤ 120`, `off + 4 ≤ 128` | `pad_load4` | same |
| sha256/src/lib.rt:375-376 `pad_load4` | `len_pos ≤ 120`, `off + 16 ≤ 128` | `compress_pad` | `base ≤ 64` |
| sha256/src/lib.rt:390-391 `compress_pad` | `len_pos ≤ 120`, `base ≤ 64` | `finalize_rem` (56/0, 120/0, 120/64) | constants |
| sha256/src/lib.rt:406 `finalize_rem` | `length rem < 64` | `digest` after the loop, `finalize` (≤ 63) | loop exit / clamp |

`hmac_with_norm_key` (hmac/src/lib.rt:128-144), `build_pad_block` (:51-63) and `push_slice`
(:37-46) have no `requires`.

The only `requires` in `hmac/src/lib.rt` is `hkdf_label_len` (line 92: `label_len + ctx_len < 1000000000`),
not on the HMAC path.

### Red-flag search

Command (read-only):
`grep -n -E 'axiom|postulate|unproved|proved *=|sorry|admit|trust|unconfined|extern' {sha256,hmac,jwt}/{proofs/*.antt,src/lib.rt,specs/Lib.antt}`
plus `grep -rn unconfined sha256 hmac jwt`.

- No `axiom`, `postulate`, `extern`, `proved = false`, `unproved`, `sorry`, `admit` in specs, proofs or src.
  The only hits were the README-style "zero axioms" comments (sha256/src/lib.rt:12, hmac/src/lib.rt:12, jwt/src/lib.rt:11).
- No `?` proof holes in sha256/proofs/Lib.antt (154 lines), hmac/proofs/Lib.antt (120 lines),
  sha256/proofs/Invariants.antt or hmac/proofs/Invariants.antt. This rests on reading all four files
  in full (the grep above would not catch a hole written as a bare `?`). jwt proofs were not read. Most proofs are `grind default_tactic` (e.g. hmac/proofs/Lib.antt:105-107
  for `hmac_sha256-returns`); whether they actually close is unknown until a compiler runs them.
- `#[unconfined]` appears only in `benches/bench.rt` (all three seeds) and on the `#[test]` function
  at jwt/src/lib.rt:347-348. None on library code.
- maraca.toml: all three set `[policy] level = "full_spec"`; only jwt adds `require_proved = true`
  under `[toolchain]` (jwt/maraca.toml). **Unknown** whether that matters: neither `require_proved`
  nor `full_spec` is documented anywhere in rattle-upstream (searched `.md`, `.toml`, `.rs`; no hits
  outside unrelated mathlib names), so its default and meaning are not established.

### Gaps (not "wrong spec", but not covered by any contract)

1. **Streaming SHA-256 is not tied to `sha256_spec`.** `Sha256::update` only ensures
   `self.new.total_len ≡ (self.old.total_len + length data.now) % 2 ^ 64` (sha256/src/lib.rt:449-450);
   its loop invariants are all `⊤` (sha256/proofs/Invariants.antt:22-28). `finalize` is proved
   against `sha256_finalize_spec self.h self.buf self.buflen self.total_len` (sha256/src/lib.rt:490-492),
   i.e. relative to whatever state it is given. Nothing proves `new(); update(a); update(b); finalize()`
   equals `sha256_spec (a ++ b)`. Only the unit test `test_incremental_equals_oneshot` (at
   sha256/src/lib.rt:641) checks one case. `hmac` does not use the streaming API (it calls `digest`,
   hmac/src/lib.rt:17, 139, 143, 154), so HMAC is unaffected.
2. **Constant time is not proved.** README claims (e.g. hmac/README.md:35 "constant-time",
   jwt/README.md:3 "constant-time verifier") are about code shape only; the spec `ct_eq_spec` is a
   functional equality.
3. **Proofs unchecked by us.** The verdict "contract ties code to spec" assumes the Rattle toolchain
   accepts the proofs.

## 5. jwt seed skim: what it lacks

Read: jwt/specs/Lib.antt (230 lines), jwt/src/lib.rt (384 lines).

| Feature | Present? | Evidence |
|---|---|---|
| `alg` check against an allowed list | **No** | `verify_hs256_spec` (jwt/specs/Lib.antt:194-223) checks framing, MAC, then base64url-decodes header and payload and returns them; header bytes are never inspected. Same in jwt/src/lib.rt:285-319. |
| `alg: none` rejection | **Only incidental** | An unsigned token `xxx.yyy.` is rejected because `split_jwt_spec` requires a non-empty third segment (jwt/specs/Lib.antt:174, test at jwt/src/lib.rt:368-370). There is no header-based check. |
| Empty-key rejection | **No** | `sign_hs256` / `verify_hs256` accept any `secret` (jwt/src/lib.rt:247, 285); no length check in spec or code. HMAC with an empty key is valid input. |
| JSON parsing of `exp` / `nbf` with type checks | **No** | `check_time_claims` takes already-parsed `Option<u64>` values (jwt/src/lib.rt:325-330). There is no JSON parser in the seed; the caller must extract and type-check claims. |
| `iss` / `aud` checks | **No** | No mention in spec or src. |
| No `requires` on verify | **No — has one** | `verify_hs256` `requires { length token.now < 1000000000 }` (jwt/src/lib.rt:286). Callers must prove the bound (or check it) before calling. |

Other `requires` in jwt/src/lib.rt that limit inputs:
- `b64url_encode_sextet`: `s < 64` (line 62).
- `b64url_encode`: `length bs.now < 1000000000` (line 103); `b64url_decode`: same (line 143).
- `sign_hs256`: `length header_json.now < 1000000000`, `length payload_json.now < 1000000000` (lines 248-249).
- `check_time_claims`: `now_sec < 1000000000000`, `leeway_sec < 1000000000`,
  `exp < 1000000000000` when present (lines 331-333). `nbf` has no bound.
- Private: `copy_range` (line 46), `find_dot` (line 193), `to_array_32` (line 268).

Time-claim semantics in the spec (jwt/specs/Lib.antt:226-230): valid iff `now < exp + leeway` and
`nbf ≤ now + leeway`; this matches RFC 7519 §4.1.4/§4.1.5 with leeway.

## 6. Bottom line for provenjwt

- `sha256::digest` and `hmac::hmac_sha256` have the right specs and unconditional contracts. They
  are fit to reuse, provided the Rattle toolchain accepts their proofs once it builds.
- Pin or vendor exactly this commit (`93962b7…`), not the caret range: hmac depends on
  `sha256 = "^0.4.0"` (hmac/maraca.toml), so a later 0.4.x with a different `sha256_spec` would change
  what `hmac_sha256` is proved against.
- Do not rely on `Sha256::update`/`finalize` as "verified SHA-256": that link is not proved.
- Treat `ct_eq_32` as functionally correct equality; do not cite it as proved constant time.
- The `jwt` seed is a signature checker, not a JWT validator: `alg`, `typ`, empty key, JSON claim
  parsing, `iss`/`aud` must be added by us, and its `verify_hs256` carries a length `requires`.
