# provenjwt attack token corpus

A set of hostile and benign HS256 JWS tokens with the verdict a correct verifier must reach.
It was written to test provenjwt, a formally verified HS256 JWS verifier written in Rattle.
The corpus does not depend on any language, so you can run it against your own JWT library.

> **Warning: test use only.** Every key in this directory is public. Some tokens reproduce
> real CVEs and forge "admin" claims. Never configure these keys anywhere real. Never send
> these tokens to systems you do not own or have permission to test.

## Files

| Path | What |
|---|---|
| `tokens.jsonl` | One case per line, sorted by `id`. The format is in [`SCHEMA.md`](SCHEMA.md). |
| `keysets.jsonl` | One key set and token per line: does the library choose the right key? See [below](#key-sets). |
| `keys/rsa_public_keysets.pem` | The RSA public key of `keysets.jsonl`, made in the same way. |
| `keys/rsa_public.pem` | 2048-bit RSA **public** key, generated once with `openssl genpkey`. The private key was discarded and is not in the repo. |
| `generate.py` | Builds `tokens.jsonl`, `keysets.jsonl` and the tables below; `--large DIR` writes the large tokens. Python 3 stdlib only. |

Fixed inputs: HMAC key `provenjwt attack corpus key 0001` (32 ASCII bytes, `config.key_hex`),
`now = 1767225600` (2026-01-01T00:00:00Z), `leeway = 0` unless a case says otherwise.

## Regenerate and check

```sh
python3 -I attacks/generate.py             # rewrite tokens.jsonl and the table below
python3 -I attacks/generate.py --check     # regenerate in a temp dir, compare byte for byte
python3 -I attacks/generate.py --large DIR # write the large tokens (220, 221) into DIR
```

The two large tokens (about 1 MiB and 16 MiB) are not stored in git. Their cases carry
`token_file` (a file name inside the `--large` directory) and `token_sha256` instead of
`token`. Run `--large DIR` once, then check your copy with `shasum -a 256 DIR/*.jwt`.
`--check` writes them to a temp dir as well, and compares their SHA-256 with `tokens.jsonl`.

The output is deterministic: two runs give byte-identical files. Before it writes anything,
the generator runs two self-checks and exits non-zero if either fails:

1. **HMAC check.** A case built to carry a correct signature is checked by recomputing the
   HMAC with `config.key_hex`. This way its reject verdict cannot come from "bad signature"
   alone. A case whose whole point is the wrong key (empty key, public key as secret) is
   checked the other way: its signature must fail under `config.key_hex`. Every `accept`
   case must have a valid signature.
2. **Reference check.** A small reference verifier inside `generate.py` implements the rules
   below. It must reach `expected` for every case. It measures depth before parsing, so deep
   payloads never reach Python's recursive JSON parser.
   Output is byte-identical on Python 3.9, 3.11, 3.13 and 3.14.

Edit the cases in `generate.py`, not in `tokens.jsonl`. The table at the end of this file is
generated too. The text around it is hand-written.

## Verdict rules (provenjwt profile)

- Only HS256 is supported. The header `alg` must be a JSON string in `allowed_algs`, compared
  byte for byte after JSON unescaping. `none` is never accepted.
- An HMAC key shorter than 32 bytes (including an empty key) always rejects.
- A token longer than 65536 bytes rejects.
- A header longer than 4096 characters in base64url rejects.
- The token has exactly 3 parts, each strict unpadded canonical base64url. Nothing is trimmed:
  surrounding whitespace rejects.
- The signature is exactly 32 bytes and equals HMAC-SHA256(key, `header.payload` as sent).
- Header and payload are UTF-8 JSON objects that are well-formed as a whole. No duplicate keys
  at any level (names compared after unescaping). No BOM, NaN, comments or trailing data.
- A JSON string (member name or value) that contains U+0000 after unescaping rejects.
- JSON nesting deeper than 32 rejects. Arrays and objects both count; the top-level object is
  depth 1.
- A `crit` header rejects. So does a `cty` that is `JWT` or `application/jwt` in any letter case, or is no string.
- If present, `exp` and `nbf` must be JSON integers (no fraction, no exponent) in [0, 2^64).
  Otherwise the token rejects.
- Accept only if `now < exp + leeway` and `nbf <= now + leeway`.
- If `require_exp` is set, `exp` must be present.
- If `expected_iss` is set, `iss` must be a string equal to it. If `expected_aud` is set, `aud`
  must equal it, or be an array that contains it.

Some verdicts belong to this profile, and a conforming general-purpose library may differ.
The full list is every case with `profile: strict` (see the table). The main groups are:

- **Unsupported algorithms.** `032` rejects an HS384 token even though HS384 is allow-listed.
- **No trimming.** `149`-`151` reject surrounding whitespace.
- **Integer-only dates.** `162`, `163`, `171`, `172` and `194` reject fractional or exponent dates,
  which RFC 7519 NumericDate permits.
- **Escaped alg.** `019` accepts an `alg` written as `"\u0048S256"`: after JSON unescaping it
  is exactly `HS256`. A verifier that rejects it is safe, but it does not follow these rules.

- **Nested JWTs.** `155`-`158` reject a `cty` header that announces one.
- **Limits.** `127`, `128`, `130`, `220`, `221` and `223` reject only because of the size or
  depth limit; the boundary cases `129` (depth 32) and `222` (65536 bytes) accept. A library
  with other limits may differ, but it must never crash or hang on them.

## Running it against your library

```text
for line in tokens.jsonl:
    case  = json_parse(line)
    token = case.token if "token" in case else read_bytes(LARGE_DIR + "/" + case.token_file)
    # LARGE_DIR is the directory you passed to generate.py --large; check case.token_sha256
    c     = case.config
    verifier = YourLib.hs256_verifier(
        key           = hex_decode(c.key_hex),     # may be empty: must reject
        algorithms    = c.allowed_algs,
        issuer        = c.expected_iss,            # null = do not check
        audience      = c.expected_aud,            # null = do not check
        require_exp   = c.get("require_exp", false),
        leeway        = c.leeway,
        clock         = fixed(c.now))
    # For confusion cases (public_key_pem / public_key_jwk set), also try the way your app
    # really loads keys, e.g. a JWKS or PEM key resolver. These cases test whether that
    # material can end up as an HMAC secret.
    try:
        verifier.verify(token)                     # verify the string exactly as given
        got = "accept"
    except AnyError:
        got = "reject"
    report(case.id, got == case.expected, case.reason)
```

Pass `token` to your verifier exactly as stored. Some cases contain whitespace, invalid base64
or a wrong number of parts on purpose.

## CVEs reproduced

Each CVE was looked up on 2026-12-21 in the GitHub Advisory Database (`gh api`), and for WSO2
also in NVD.

| CVE | Advisory | Package | Affected | Patched | Status | Cases |
|---|---|---|---|---|---|---|
| CVE-2026-22817 | [GHSA-f67f-6cw9-8mq4](https://github.com/advisories/GHSA-f67f-6cw9-8mq4) | npm `hono` | `< 4.11.4` | 4.11.4 | found | 040-042 |
| CVE-2026-44699 | [GHSA-q843-6q5f-w55g](https://github.com/benmcollins/libjwt/security/advisories/GHSA-q843-6q5f-w55g) (repository advisory, not in the global DB) | LibJWT (C) | `>= 3.0.0, <= 3.3.2` | 3.3.3 | found | 045-047 |
| CVE-2026-48526 | [GHSA-xgmm-8j9v-c9wx](https://github.com/advisories/GHSA-xgmm-8j9v-c9wx) | pip `pyjwt` | `< 2.13.0` | 2.13.0 | found, see note | 050-054 |
| CVE-2026-25537 | [GHSA-h395-gr6q-cpjc](https://github.com/advisories/GHSA-h395-gr6q-cpjc) | crates.io `jsonwebtoken` | `< 10.3.0` | 10.3.0 | found | 160-176 |
| CVE-2026-5430 | [GHSA-j7vh-5w8q-4m4x](https://github.com/advisories/GHSA-j7vh-5w8q-4m4x) (unreviewed, no package data) | WSO2 API Manager, API Control Plane, Traffic Manager, Universal Gateway | per NVD CPE: API Manager 4.1.0-4.6.0 before 4.1.0.257 / 4.2.0.197 / 4.3.0.108 / 4.4.0.72 / 4.5.0.57 / 4.6.0.21; API Control Plane 4.5.0 / 4.6.0 before 4.5.0.58 / 4.6.0.22; Traffic Manager 4.5.0 / 4.6.0 before 4.5.0.56 / 4.6.0.21; Universal Gateway 4.5.0 / 4.6.0 before 4.5.0.57 / 4.6.0.21 | those update levels | found; vendor page not read (bot wall) | 030-034 |

Notes:

- **CVE-2026-22817 (Hono).** When a JWK had no `alg`, the JWK/JWKS middleware fell back to
  the `alg` in the unverified token header. The cases test that the header never chooses the
  algorithm.
- **CVE-2026-44699 (libjwt).** An RSA JWK without `alg` was accepted for HS256/384/512. With the
  OpenSSL backend, HMAC then ran with a zero-length key. The cases are HS256 tokens signed with
  an empty key, tested against a non-empty key, an empty key, and an RSA-only configuration.
- **CVE-2026-48526 (PyJWT).** The advisory's vector is the public **JWK JSON text** used as the
  HMAC secret when HS256 and RS256 are allowed together. PyJWT already refused PEM and SSH keys
  as HMAC secrets. So `050`-`051` reproduce the CVE itself: `config.public_key_jwk` holds the
  exact JWK text, derived from `keys/rsa_public.pem`. `052`-`054` use the PEM bytes as the
  secret. That is the same attack class (RS256 to HS256 confusion), not this CVE as it applied
  to PyJWT.
- **CVE-2026-25537 (jsonwebtoken).** A claim with the wrong JSON type was treated as absent, so
  the `exp`/`nbf` check was skipped. Each value is chosen so that skipping the check would
  accept: a string far-future `exp`, a hidden future `nbf`, and so on.
- **CVE-2026-5430 (WSO2).** The JWT authenticator accepted algorithms outside the configured
  ones. It is listed in the CISA KEV catalog. The cases use correctly signed HS384/HS512 tokens,
  and an RS256 header, against an HS256-only list.

## Cases

The `profile` column says how far the verdict generalises:

- **rfc**: an RFC MUST/MUST NOT (RFC 7515, 7518, 7519, 8259) or a published CVE/GHSA fix
  decides it. If a compliant library differs, that is a real bug.
- **strict**: provenjwt's own stricter choice, such as the size and depth limits, integer-only
  dates, no trimming, or rejecting padding. A compliant library may differ.

When the RFCs leave room, the case is `strict`, so that no library is wrongly flagged. Each
`reason` ends with `Basis (...)` naming the deciding RFC section or GHSA.

<!-- cases:begin -->
165 cases: alg 24, benign 7, claims 46, encoding 13, json 24, key 16, signature 11, size 4, structure 20. Profiles: rfc 111, strict 54.

| id | category | CVE | expected | profile |
|---|---|---|---|---|
| `001-benign-minimal` | benign | - | accept | rfc |
| `002-benign-typ-kid` | benign | - | accept | rfc |
| `003-benign-all-claims` | benign | - | accept | rfc |
| `004-benign-json-whitespace` | benign | - | accept | rfc |
| `005-benign-utf8-claim` | benign | - | accept | rfc |
| `006-benign-exp-max` | benign | - | accept | strict |
| `007-benign-iss-escaped` | benign | - | accept | strict |
| `010-alg-none-lower` | alg | - | reject | rfc |
| `011-alg-none-title` | alg | - | reject | rfc |
| `012-alg-none-mixed` | alg | - | reject | rfc |
| `013-alg-none-upper` | alg | - | reject | rfc |
| `014-alg-none-trailing-space` | alg | - | reject | rfc |
| `015-alg-none-hmac-sig` | alg | - | reject | rfc |
| `016-alg-none-allowed` | alg | - | reject | strict |
| `017-alg-hs256-trailing-space` | alg | - | reject | rfc |
| `018-alg-hs256-lowercase` | alg | - | reject | rfc |
| `019-alg-unicode-escape` | alg | - | accept | strict |
| `020-alg-missing` | alg | - | reject | rfc |
| `021-alg-number` | alg | - | reject | rfc |
| `022-alg-array` | alg | - | reject | rfc |
| `023-alg-null` | alg | - | reject | rfc |
| `024-alg-empty-string` | alg | - | reject | rfc |
| `025-alg-nul-suffix` | alg | - | reject | rfc |
| `030-wso2-hs384-not-allowed` | alg | CVE-2026-5430 | reject | rfc |
| `031-wso2-hs512-not-allowed` | alg | CVE-2026-5430 | reject | rfc |
| `032-wso2-hs384-allowed-unsupported` | alg | CVE-2026-5430 | reject | strict |
| `033-wso2-hs256-not-in-list` | alg | CVE-2026-5430 | reject | rfc |
| `034-wso2-rs256-header-hmac` | alg | CVE-2026-5430 | reject | rfc |
| `040-hono-hs256-pem-rs256-only` | alg | CVE-2026-22817 | reject | rfc |
| `041-hono-hs256-real-key-rs256-only` | alg | CVE-2026-22817 | reject | rfc |
| `042-hono-rs256-junk-sig-hs256-default` | alg | CVE-2026-22817 | reject | rfc |
| `045-libjwt-empty-key-forgery` | key | CVE-2026-44699 | reject | rfc |
| `046-libjwt-empty-key-config` | key | CVE-2026-44699 | reject | rfc |
| `047-libjwt-empty-key-rsa-config` | key | CVE-2026-44699 | reject | rfc |
| `050-pyjwt-jwk-as-secret-mixed` | key | CVE-2026-48526 | reject | rfc |
| `051-pyjwt-jwk-as-secret-rs256-only` | key | CVE-2026-48526 | reject | rfc |
| `052-pyjwt-pem-as-secret-mixed` | key | CVE-2026-48526 | reject | rfc |
| `053-pyjwt-pem-as-secret-rs256-only` | key | CVE-2026-48526 | reject | rfc |
| `054-pyjwt-pem-no-newline` | key | CVE-2026-48526 | reject | rfc |
| `060-key-empty-signed-real` | key | - | reject | rfc |
| `061-key-empty-alg-none` | key | - | reject | rfc |
| `062-key-empty-signed-empty` | key | - | reject | rfc |
| `063-key-64-bytes` | key | - | accept | rfc |
| `064-key-100-bytes` | key | - | accept | rfc |
| `065-key-hashed-equivalent` | key | - | accept | rfc |
| `066-key-31-bytes` | key | - | reject | strict |
| `067-key-32-bytes` | key | - | accept | rfc |
| `070-sig-empty-hs256` | signature | - | reject | rfc |
| `071-sig-wrong-key` | signature | - | reject | rfc |
| `072-sig-bitflip` | signature | - | reject | rfc |
| `073-sig-31-bytes` | signature | - | reject | rfc |
| `074-sig-33-bytes` | signature | - | reject | rfc |
| `075-sig-64-bytes-hs512` | signature | - | reject | rfc |
| `076-sig-zeros` | signature | - | reject | rfc |
| `077-sig-padded` | signature | - | reject | strict |
| `078-sig-std-alphabet` | signature | - | reject | rfc |
| `079-sig-noncanonical-bits` | signature | - | reject | strict |
| `080-sig-hex` | signature | - | reject | rfc |
| `090-enc-header-padded` | encoding | - | reject | strict |
| `091-enc-payload-padded` | encoding | - | reject | strict |
| `092-enc-header-std-alphabet` | encoding | - | reject | rfc |
| `093-enc-payload-std-alphabet` | encoding | - | reject | rfc |
| `094-enc-header-noncanonical` | encoding | - | reject | strict |
| `095-enc-header-bad-length` | encoding | - | reject | rfc |
| `096-enc-payload-newline` | encoding | - | reject | rfc |
| `097-enc-header-bom` | encoding | - | reject | strict |
| `098-enc-payload-bom` | encoding | - | reject | strict |
| `099-enc-header-invalid-utf8` | encoding | - | reject | rfc |
| `100-enc-payload-invalid-utf8` | encoding | - | reject | rfc |
| `101-enc-payload-overlong-utf8` | encoding | - | reject | rfc |
| `102-enc-header-utf16` | encoding | - | reject | rfc |
| `110-json-header-not-json` | json | - | reject | rfc |
| `111-json-header-array` | json | - | reject | rfc |
| `112-json-header-string` | json | - | reject | rfc |
| `113-json-header-trailing-garbage` | json | - | reject | rfc |
| `114-json-header-two-objects` | json | - | reject | rfc |
| `115-json-dup-alg-hs256-none` | json | - | reject | rfc |
| `116-json-dup-alg-none-hs256` | json | - | reject | strict |
| `117-json-dup-alg-escaped` | json | - | reject | rfc |
| `118-json-escaped-name-alg` | json | - | accept | rfc |
| `119-json-dup-exp-past-future` | json | - | reject | strict |
| `120-json-dup-exp-future-past` | json | - | reject | rfc |
| `121-json-dup-nested` | json | - | reject | strict |
| `122-json-payload-array` | json | - | reject | rfc |
| `123-json-payload-trailing-garbage` | json | - | reject | rfc |
| `124-json-payload-nan` | json | - | reject | rfc |
| `125-json-payload-single-quotes` | json | - | reject | rfc |
| `126-json-payload-comment` | json | - | reject | rfc |
| `127-json-deep-nesting` | json | - | reject | strict |
| `128-json-deep-nesting-expired` | json | - | reject | rfc |
| `129-json-depth-32` | json | - | accept | strict |
| `130-json-depth-33` | json | - | reject | strict |
| `131-json-nul-claim-value` | json | - | reject | strict |
| `132-json-nul-claim-name` | json | - | reject | strict |
| `133-json-nul-header-value` | json | - | reject | strict |
| `140-struct-one-part` | structure | - | reject | rfc |
| `141-struct-two-parts` | structure | - | reject | rfc |
| `142-struct-four-parts` | structure | - | reject | rfc |
| `143-struct-trailing-dot` | structure | - | reject | rfc |
| `144-struct-five-parts-jwe` | structure | - | reject | rfc |
| `145-struct-all-empty` | structure | - | reject | rfc |
| `146-struct-empty-token` | structure | - | reject | rfc |
| `147-struct-empty-header` | structure | - | reject | rfc |
| `148-struct-empty-payload` | structure | - | reject | rfc |
| `149-struct-leading-space` | structure | - | reject | strict |
| `150-struct-trailing-newline` | structure | - | reject | strict |
| `151-struct-trailing-tab` | structure | - | reject | strict |
| `152-struct-crit` | structure | - | reject | rfc |
| `153-struct-crit-b64` | structure | - | reject | strict |
| `154-struct-crit-empty` | structure | - | reject | strict |
| `155-struct-cty-jwt` | structure | - | reject | strict |
| `156-struct-cty-jwt-mixed-case` | structure | - | reject | strict |
| `157-struct-cty-application-jwt` | structure | - | reject | strict |
| `158-struct-cty-jwt-in-array` | structure | - | reject | strict |
| `159-struct-cty-json` | structure | - | accept | rfc |
| `160-claims-exp-type-string` | claims | CVE-2026-25537 | reject | rfc |
| `161-claims-exp-type-string-past` | claims | CVE-2026-25537 | reject | rfc |
| `162-claims-exp-type-float-1-5e9` | claims | CVE-2026-25537 | reject | strict |
| `163-claims-exp-type-float-dot-zero` | claims | CVE-2026-25537 | reject | strict |
| `164-claims-exp-type-bool` | claims | CVE-2026-25537 | reject | rfc |
| `165-claims-exp-type-null` | claims | CVE-2026-25537 | reject | rfc |
| `166-claims-exp-type-array` | claims | CVE-2026-25537 | reject | rfc |
| `167-claims-exp-type-object` | claims | CVE-2026-25537 | reject | rfc |
| `170-claims-nbf-type-string` | claims | CVE-2026-25537 | reject | rfc |
| `171-claims-nbf-type-float-1e10` | claims | CVE-2026-25537 | reject | strict |
| `172-claims-nbf-type-float-dot-zero` | claims | CVE-2026-25537 | reject | strict |
| `173-claims-nbf-type-bool` | claims | CVE-2026-25537 | reject | rfc |
| `174-claims-nbf-type-null` | claims | CVE-2026-25537 | reject | rfc |
| `175-claims-nbf-type-array` | claims | CVE-2026-25537 | reject | rfc |
| `176-claims-nbf-type-object` | claims | CVE-2026-25537 | reject | rfc |
| `180-claims-exp-past` | claims | - | reject | rfc |
| `181-claims-exp-equals-now` | claims | - | reject | rfc |
| `182-claims-exp-within-leeway` | claims | - | accept | strict |
| `183-claims-exp-leeway-boundary` | claims | - | reject | strict |
| `184-claims-nbf-future` | claims | - | reject | rfc |
| `185-claims-nbf-within-leeway` | claims | - | accept | strict |
| `186-claims-nbf-equals-now` | claims | - | accept | rfc |
| `187-claims-nbf-leeway-boundary` | claims | - | reject | strict |
| `188-claims-exp-negative` | claims | - | reject | rfc |
| `189-claims-exp-2-64` | claims | - | reject | strict |
| `190-claims-exp-2-64-plus-1` | claims | - | reject | strict |
| `191-claims-exp-1e30-int` | claims | - | reject | strict |
| `192-claims-exp-leading-zeros` | claims | - | reject | rfc |
| `193-claims-exp-minus-zero` | claims | - | reject | rfc |
| `194-claims-exp-1e10` | claims | - | reject | strict |
| `195-claims-no-exp` | claims | - | accept | rfc |
| `196-claims-iss-mismatch` | claims | - | reject | strict |
| `197-claims-iss-missing` | claims | - | reject | strict |
| `198-claims-iss-prefix` | claims | - | reject | strict |
| `199-claims-iss-number` | claims | - | reject | strict |
| `200-claims-iss-case` | claims | - | reject | strict |
| `201-claims-aud-string-match` | claims | - | accept | rfc |
| `202-claims-aud-array-match` | claims | - | accept | rfc |
| `203-claims-aud-array-no-match` | claims | - | reject | rfc |
| `204-claims-aud-empty-array` | claims | - | reject | rfc |
| `205-claims-aud-number` | claims | - | reject | rfc |
| `206-claims-aud-object` | claims | - | reject | rfc |
| `207-claims-aud-missing` | claims | - | reject | strict |
| `208-claims-aud-substring` | claims | - | reject | rfc |
| `209-claims-exp-required-missing` | claims | - | reject | strict |
| `210-claims-exp-required-present` | claims | - | accept | rfc |
| `220-size-1mib` | size | - | reject | strict |
| `221-size-16mib` | size | - | reject | strict |
| `222-size-65536` | size | - | accept | strict |
| `223-size-65537` | size | - | reject | strict |
<!-- cases:end -->

## Key sets

`keysets.jsonl` asks another question than `tokens.jsonl`: given the server's keys as JWK texts, does the
library use the right one, and only for its own algorithm? It has key rotation, missing, unknown and repeated
`kid`s, JWKs that aren't for HS256, and public keys in 14 forms (12 of one
RSA key), each used as an HMAC secret. PyJWT, fast-jwt and Authlib blocked some of these forms and had to
come back for others: GHSA-p4g4-x82p-q773, GHSA-r6x4-923q-g947, GHSA-w2cx-738m-mc7w, GHSA-ww5h-9m49-7xx4,
GHSA-7vr2-2fgp-9w7p.

Give your library the texts in `jwks` the way your application would load them. A library that refuses a key
when it loads it has rejected the case. The fields are in [`SCHEMA.md`](SCHEMA.md#key-sets).

<!-- keysets:begin -->
59 cases.

| id | what | expected | profile |
|---|---|---|---|
| `k01-second-of-two` | Two keys; the token names the second | accept | rfc |
| `k02-first-of-two` | Two keys; the token names the first | accept | rfc |
| `k03-order-does-not-matter` | The set of k02 in the other order | accept | rfc |
| `k04-kid-escaped` | The token writes its kid with a JSON escape | accept | rfc |
| `k05-case-sensitive` | Keys "a" and "A"; the token names "A" | accept | rfc |
| `k06-case-folded` | Keys "a" and "A"; signed by "a" but names "A" | reject | strict |
| `k07-other-kid` | Signed by "a" but names "b" | reject | strict |
| `k08-unknown-kid` | Signed by "a" but names a key that isn't there | reject | strict |
| `k09-empty-kid` | Signed by "a" with an empty kid | reject | strict |
| `k10-no-kid-two-keys` | Two keys and a token without kid | reject | strict |
| `k11-no-kid-one-key` | One key and a token without kid | accept | strict |
| `k12-unnamed-only-key` | One key without kid; the token has one | accept | strict |
| `k13-other-kid-one-key` | One key "a"; signed by it but names "b" | reject | strict |
| `k14-same-kid-first` | Two keys share a kid; signed by the first | reject | strict |
| `k15-same-kid-second` | Two keys share a kid; signed by the second | reject | strict |
| `k16-unnamed-is-no-wildcard` | An unnamed key next to "b"; signed by the unnamed one, names an unknown key | reject | strict |
| `k17-unnamed-does-not-block` | An unnamed key next to "b"; the token names "b" | accept | rfc |
| `k18-kid-number` | The kid is a number | reject | strict |
| `k19-kid-null` | The kid is null | reject | strict |
| `k20-kid-array` | The kid is an array that holds the right name | reject | strict |
| `k21-kid-path` | The kid is a path to an empty file; signed with an empty key | reject | rfc |
| `k22-kid-sql` | The kid is an SQL injection that returns a chosen key | reject | rfc |
| `k23-no-keys` | The server has no keys; signed with an empty key | reject | rfc |
| `k30-public-jwk` | The server's key is a public RSA JWK; signed with that text as the secret | reject | rfc |
| `k31-public-jwk-rs256` | The server's key is the same with alg RS256; signed with that text as the secret | reject | rfc |
| `k32-public-jwk-spaces` | The server's key is the same with spaces; signed with that text as the secret | reject | rfc |
| `k33-public-jwk-in-set` | The server's key is the same inside a JWK Set; signed with that text as the secret | reject | rfc |
| `k34-public-jwk-in-array` | The server's key is the same inside an array; signed with that text as the secret | reject | rfc |
| `k35-public-jwk-bom` | The server's key is the same after a byte order mark; signed with that text as the secret | reject | rfc |
| `k36-public-pem` | The server's key is a public key in PEM; signed with that text as the secret | reject | rfc |
| `k37-public-pem-spaces` | The server's key is the PEM after a space and a line break; signed with that text as the secret | reject | rfc |
| `k38-public-pem-bom` | The server's key is the PEM after a byte order mark; signed with that text as the secret | reject | rfc |
| `k39-public-pem-comment` | The server's key is the PEM after a line of text; signed with that text as the secret | reject | rfc |
| `k40-public-pem-crlf` | The server's key is the PEM with Windows line ends; signed with that text as the secret | reject | rfc |
| `k41-public-der-base64` | The server's key is the PEM's body without its first and last line; signed with that text as the secret | reject | rfc |
| `k42-public-ec-jwk` | The server's key is a public P-256 JWK (the example of RFC 7517 App. A.1); signed with that text as the secret | reject | rfc |
| `k43-public-ed25519-jwk` | The server's key is a public Ed25519 JWK (the example of RFC 8037 App. A.2); signed with that text as the secret | reject | rfc |
| `k44-public-next-to-secret` | A public RSA JWK "a" next to a secret "b"; signed with the text of "a" | reject | rfc |
| `k45-ed25519-bytes` | The Ed25519 key of k43; signed with its 32 bytes as the secret | reject | rfc |
| `k50-alg-hs512` | The JWK says HS512 | reject | rfc |
| `k51-alg-rs256` | The JWK says oct but RS256 | reject | rfc |
| `k52-alg-missing` | The JWK names no algorithm | reject | strict |
| `k53-kty-rsa-with-k` | The JWK says RSA, but has HS256 and a k | reject | rfc |
| `k54-kty-missing` | The JWK has no kty | reject | rfc |
| `k55-use-sig` | use is sig | accept | rfc |
| `k56-use-enc` | use is enc | reject | strict |
| `k57-ops-sign-verify` | key_ops is sign and verify | accept | rfc |
| `k58-ops-sign-only` | key_ops is sign only | reject | strict |
| `k59-ops-repeated` | key_ops has verify twice | reject | strict |
| `k60-ops-mixed` | key_ops has verify and decrypt | reject | strict |
| `k61-kty-twice` | kty stands twice, RSA then oct | reject | strict |
| `k62-k-padded` | k has base64 padding | reject | strict |
| `k63-kid-number` | The JWK's kid is a number | reject | strict |
| `k64-unknown-member` | The JWK has a member that nobody knows | accept | rfc |
| `k65-k-missing` | The JWK has no k; signed with an empty key | reject | rfc |
| `k66-k-empty` | The JWK's k is empty; signed with an empty key | reject | rfc |
| `k67-k-short` | The secret has 31 bytes | reject | rfc |
| `k70-header-4096` | The header has 4096 characters in base64url | accept | strict |
| `k71-header-4098` | The header has 4098 characters in base64url | reject | strict |
<!-- keysets:end -->
