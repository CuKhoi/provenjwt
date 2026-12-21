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
| `keys/rsa_public.pem` | 2048-bit RSA **public** key, generated once with `openssl genpkey`. The private key was discarded and is not in the repo. |
| `generate.py` | Builds `tokens.jsonl` and the case table below; `--large DIR` writes the large tokens. Python 3 stdlib only. |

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
- An empty HMAC key always rejects.
- A token longer than 65536 bytes rejects.
- The token has exactly 3 parts, each strict unpadded canonical base64url. Nothing is trimmed:
  surrounding whitespace rejects.
- The signature is exactly 32 bytes and equals HMAC-SHA256(key, `header.payload` as sent).
- Header and payload are UTF-8 JSON objects that are well-formed as a whole. No duplicate keys
  at any level (names compared after unescaping). No BOM, NaN, comments or trailing data.
- JSON nesting deeper than 32 rejects. Arrays and objects both count; the top-level object is
  depth 1.
- A `crit` header rejects.
- If present, `exp` and `nbf` must be JSON integers (no fraction, no exponent) in [0, 2^64).
  Otherwise the token rejects.
- Accept only if `now < exp + leeway` and `nbf <= now + leeway`.
- If `expected_iss` is set, `iss` must be a string equal to it. If `expected_aud` is set, `aud`
  must equal it, or be an array that contains it.

Some verdicts belong to this profile, and a conforming general-purpose library may differ:

- **Unsupported algorithms.** `032` rejects an HS384 token even though HS384 is allow-listed.
- **No trimming.** `149`-`151` reject surrounding whitespace.
- **Integer-only dates.** `162`, `163`, `171`, `172` and `194` reject fractional or exponent dates,
  which RFC 7519 NumericDate permits.
- **Escaped alg.** `019` accepts an `alg` written as `"\u0048S256"`: after JSON unescaping it
  is exactly `HS256`. A verifier that rejects it is safe, but it does not follow these rules.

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

<!-- cases:begin -->
153 cases: alg 24, benign 7, claims 44, encoding 13, json 21, key 14, signature 11, size 4, structure 15

| id | category | CVE | expected |
|---|---|---|---|
| `001-benign-minimal` | benign | - | accept |
| `002-benign-typ-kid` | benign | - | accept |
| `003-benign-all-claims` | benign | - | accept |
| `004-benign-json-whitespace` | benign | - | accept |
| `005-benign-utf8-claim` | benign | - | accept |
| `006-benign-exp-max` | benign | - | accept |
| `007-benign-iss-escaped` | benign | - | accept |
| `010-alg-none-lower` | alg | - | reject |
| `011-alg-none-title` | alg | - | reject |
| `012-alg-none-mixed` | alg | - | reject |
| `013-alg-none-upper` | alg | - | reject |
| `014-alg-none-trailing-space` | alg | - | reject |
| `015-alg-none-hmac-sig` | alg | - | reject |
| `016-alg-none-allowed` | alg | - | reject |
| `017-alg-hs256-trailing-space` | alg | - | reject |
| `018-alg-hs256-lowercase` | alg | - | reject |
| `019-alg-unicode-escape` | alg | - | accept |
| `020-alg-missing` | alg | - | reject |
| `021-alg-number` | alg | - | reject |
| `022-alg-array` | alg | - | reject |
| `023-alg-null` | alg | - | reject |
| `024-alg-empty-string` | alg | - | reject |
| `025-alg-nul-suffix` | alg | - | reject |
| `030-wso2-hs384-not-allowed` | alg | CVE-2026-5430 | reject |
| `031-wso2-hs512-not-allowed` | alg | CVE-2026-5430 | reject |
| `032-wso2-hs384-allowed-unsupported` | alg | CVE-2026-5430 | reject |
| `033-wso2-hs256-not-in-list` | alg | CVE-2026-5430 | reject |
| `034-wso2-rs256-header-hmac` | alg | CVE-2026-5430 | reject |
| `040-hono-hs256-pem-rs256-only` | alg | CVE-2026-22817 | reject |
| `041-hono-hs256-real-key-rs256-only` | alg | CVE-2026-22817 | reject |
| `042-hono-rs256-junk-sig-hs256-default` | alg | CVE-2026-22817 | reject |
| `045-libjwt-empty-key-forgery` | key | CVE-2026-44699 | reject |
| `046-libjwt-empty-key-config` | key | CVE-2026-44699 | reject |
| `047-libjwt-empty-key-rsa-config` | key | CVE-2026-44699 | reject |
| `050-pyjwt-jwk-as-secret-mixed` | key | CVE-2026-48526 | reject |
| `051-pyjwt-jwk-as-secret-rs256-only` | key | CVE-2026-48526 | reject |
| `052-pyjwt-pem-as-secret-mixed` | key | CVE-2026-48526 | reject |
| `053-pyjwt-pem-as-secret-rs256-only` | key | CVE-2026-48526 | reject |
| `054-pyjwt-pem-no-newline` | key | CVE-2026-48526 | reject |
| `060-key-empty-signed-real` | key | - | reject |
| `061-key-empty-alg-none` | key | - | reject |
| `062-key-empty-signed-empty` | key | - | reject |
| `063-key-64-bytes` | key | - | accept |
| `064-key-100-bytes` | key | - | accept |
| `065-key-hashed-equivalent` | key | - | accept |
| `070-sig-empty-hs256` | signature | - | reject |
| `071-sig-wrong-key` | signature | - | reject |
| `072-sig-bitflip` | signature | - | reject |
| `073-sig-31-bytes` | signature | - | reject |
| `074-sig-33-bytes` | signature | - | reject |
| `075-sig-64-bytes-hs512` | signature | - | reject |
| `076-sig-zeros` | signature | - | reject |
| `077-sig-padded` | signature | - | reject |
| `078-sig-std-alphabet` | signature | - | reject |
| `079-sig-noncanonical-bits` | signature | - | reject |
| `080-sig-hex` | signature | - | reject |
| `090-enc-header-padded` | encoding | - | reject |
| `091-enc-payload-padded` | encoding | - | reject |
| `092-enc-header-std-alphabet` | encoding | - | reject |
| `093-enc-payload-std-alphabet` | encoding | - | reject |
| `094-enc-header-noncanonical` | encoding | - | reject |
| `095-enc-header-bad-length` | encoding | - | reject |
| `096-enc-payload-newline` | encoding | - | reject |
| `097-enc-header-bom` | encoding | - | reject |
| `098-enc-payload-bom` | encoding | - | reject |
| `099-enc-header-invalid-utf8` | encoding | - | reject |
| `100-enc-payload-invalid-utf8` | encoding | - | reject |
| `101-enc-payload-overlong-utf8` | encoding | - | reject |
| `102-enc-header-utf16` | encoding | - | reject |
| `110-json-header-not-json` | json | - | reject |
| `111-json-header-array` | json | - | reject |
| `112-json-header-string` | json | - | reject |
| `113-json-header-trailing-garbage` | json | - | reject |
| `114-json-header-two-objects` | json | - | reject |
| `115-json-dup-alg-hs256-none` | json | - | reject |
| `116-json-dup-alg-none-hs256` | json | - | reject |
| `117-json-dup-alg-escaped` | json | - | reject |
| `118-json-escaped-name-alg` | json | - | accept |
| `119-json-dup-exp-past-future` | json | - | reject |
| `120-json-dup-exp-future-past` | json | - | reject |
| `121-json-dup-nested` | json | - | reject |
| `122-json-payload-array` | json | - | reject |
| `123-json-payload-trailing-garbage` | json | - | reject |
| `124-json-payload-nan` | json | - | reject |
| `125-json-payload-single-quotes` | json | - | reject |
| `126-json-payload-comment` | json | - | reject |
| `127-json-deep-nesting` | json | - | reject |
| `128-json-deep-nesting-expired` | json | - | reject |
| `129-json-depth-32` | json | - | accept |
| `130-json-depth-33` | json | - | reject |
| `140-struct-one-part` | structure | - | reject |
| `141-struct-two-parts` | structure | - | reject |
| `142-struct-four-parts` | structure | - | reject |
| `143-struct-trailing-dot` | structure | - | reject |
| `144-struct-five-parts-jwe` | structure | - | reject |
| `145-struct-all-empty` | structure | - | reject |
| `146-struct-empty-token` | structure | - | reject |
| `147-struct-empty-header` | structure | - | reject |
| `148-struct-empty-payload` | structure | - | reject |
| `149-struct-leading-space` | structure | - | reject |
| `150-struct-trailing-newline` | structure | - | reject |
| `151-struct-trailing-tab` | structure | - | reject |
| `152-struct-crit` | structure | - | reject |
| `153-struct-crit-b64` | structure | - | reject |
| `154-struct-crit-empty` | structure | - | reject |
| `160-claims-exp-type-string` | claims | CVE-2026-25537 | reject |
| `161-claims-exp-type-string-past` | claims | CVE-2026-25537 | reject |
| `162-claims-exp-type-float-1-5e9` | claims | CVE-2026-25537 | reject |
| `163-claims-exp-type-float-dot-zero` | claims | CVE-2026-25537 | reject |
| `164-claims-exp-type-bool` | claims | CVE-2026-25537 | reject |
| `165-claims-exp-type-null` | claims | CVE-2026-25537 | reject |
| `166-claims-exp-type-array` | claims | CVE-2026-25537 | reject |
| `167-claims-exp-type-object` | claims | CVE-2026-25537 | reject |
| `170-claims-nbf-type-string` | claims | CVE-2026-25537 | reject |
| `171-claims-nbf-type-float-1e10` | claims | CVE-2026-25537 | reject |
| `172-claims-nbf-type-float-dot-zero` | claims | CVE-2026-25537 | reject |
| `173-claims-nbf-type-bool` | claims | CVE-2026-25537 | reject |
| `174-claims-nbf-type-null` | claims | CVE-2026-25537 | reject |
| `175-claims-nbf-type-array` | claims | CVE-2026-25537 | reject |
| `176-claims-nbf-type-object` | claims | CVE-2026-25537 | reject |
| `180-claims-exp-past` | claims | - | reject |
| `181-claims-exp-equals-now` | claims | - | reject |
| `182-claims-exp-within-leeway` | claims | - | accept |
| `183-claims-exp-leeway-boundary` | claims | - | reject |
| `184-claims-nbf-future` | claims | - | reject |
| `185-claims-nbf-within-leeway` | claims | - | accept |
| `186-claims-nbf-equals-now` | claims | - | accept |
| `187-claims-nbf-leeway-boundary` | claims | - | reject |
| `188-claims-exp-negative` | claims | - | reject |
| `189-claims-exp-2-64` | claims | - | reject |
| `190-claims-exp-2-64-plus-1` | claims | - | reject |
| `191-claims-exp-1e30-int` | claims | - | reject |
| `192-claims-exp-leading-zeros` | claims | - | reject |
| `193-claims-exp-minus-zero` | claims | - | reject |
| `194-claims-exp-1e10` | claims | - | reject |
| `195-claims-no-exp` | claims | - | accept |
| `196-claims-iss-mismatch` | claims | - | reject |
| `197-claims-iss-missing` | claims | - | reject |
| `198-claims-iss-prefix` | claims | - | reject |
| `199-claims-iss-number` | claims | - | reject |
| `200-claims-iss-case` | claims | - | reject |
| `201-claims-aud-string-match` | claims | - | accept |
| `202-claims-aud-array-match` | claims | - | accept |
| `203-claims-aud-array-no-match` | claims | - | reject |
| `204-claims-aud-empty-array` | claims | - | reject |
| `205-claims-aud-number` | claims | - | reject |
| `206-claims-aud-object` | claims | - | reject |
| `207-claims-aud-missing` | claims | - | reject |
| `208-claims-aud-substring` | claims | - | reject |
| `220-size-1mib` | size | - | reject |
| `221-size-16mib` | size | - | reject |
| `222-size-65536` | size | - | accept |
| `223-size-65537` | size | - | reject |
<!-- cases:end -->
