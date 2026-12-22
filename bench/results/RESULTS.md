# Bench results

6 cases withheld pending maintainer contact: 095-enc-header-bad-length, 096-enc-payload-newline, 099-enc-header-invalid-utf8, 100-enc-payload-invalid-utf8, 160-claims-exp-type-string, 173-claims-nbf-type-bool

- Date (UTC): 2026-12-22T14:58:10Z
- Machine: Linux 7.0.0-48-generic #48-Ubuntu SMP PREEMPT_DYNAMIC Wed Dec  2 13:12:37 UTC 2026 x86_64; CPU: Intel(R) Xeon(R) Gold 6148 CPU @ 2.40GHz
- Corpus: `attacks/tokens.jsonl` sha256 `3b25492832ae2213959ac69cdf4aacbd92b652f72b79308f2fab8ab0bb3d9c10`

PASS = matches `expected`. FAIL-ACCEPTED = should reject, library accepted.
FAIL-REJECTED = should accept, library rejected. ERROR = no verdict (see results.json).
STRICT-DIFF = differs from provenjwt on a `strict` profile case (stricter than the RFCs), not a bypass.
KNOWN-ADVISORY = FAIL-ACCEPTED covered by a published advisory (named in the cell).
KNOWN = FAIL-ACCEPTED with no advisory but already public (linked issue, PR, changelog or docs).

| library@version | role | advisory | image id |
|---|---|---|---|
| provenjwt@0.1.0 | this project |  | `sha256:90d56b7bfaa4fa2899f4ac7c867001e1e5846de930645b6111a4bc7ccc19489a` |
| pyjwt@2.15.1 | latest |  | `sha256:dc3fd9fe82a3a9afd491d1e1138879e2cecb9f31735669d6330e124216ac9d7d` |
| pyjwt@2.11.0 | vulnerable | GHSA-752w-5fwx-jx9f / CVE-2026-32597 | `sha256:eddb9634272906ca0a68fe97dfe993870fc16491425732b8563ec365126f4497` |
| python-jose@3.5.0 | latest |  | `sha256:3cc3fdae0ad3ffc09a6cbe991176786e3f8bca9f9edc722857b0999c4df19bd6` |
| python-jose@3.3.0 | vulnerable | GHSA-6c5p-j8vq-pqhj / CVE-2024-33663 | `sha256:e411711e9fb758082bf7bc7aca3b74258b0f6ec18b088e6cce592d7de341304e` |
| authlib@1.9.12 | latest |  | `sha256:bd9dd937425f18f340a1c60e9d5e45043eafd3fdfbe1e031b1c1e20cb1c8cf48` |
| authlib@1.8.0 | vulnerable | GHSA-7vr2-2fgp-9w7p / CVE-2026-114615 | `sha256:2b94d9ab7983835552d08e32a3f09c1e8b9894f6b3b7f65a16524e3040f78414` |
| jsonwebtoken-node@9.0.3 | latest |  | `sha256:e3472449425d1734f39aaca56bc9e6d38fb913920870fb47887ce5bf500976ce` |
| jsonwebtoken-node@8.5.1 | vulnerable | GHSA-qwph-4952-7xr6 / CVE-2022-23540 | `sha256:e12ca6be68e1d47f32ef0e489fb3b9e1ba1cb9b8e69c96fa63ab4216c5efaec7` |
| jose-node@6.3.1 | latest |  | `sha256:c7a8eb49d6a7bf2bce6062078d587f80eaab1bef909be75fee8c636718d6904b` |
| jsonwebtoken-rust@12.0.0 | latest |  | `sha256:40f0ce7e166c0074e6c0959417078b01692ee9240b3a5962e507fdd9160b140e` |
| jsonwebtoken-rust@10.2.0 | vulnerable | GHSA-h395-gr6q-cpjc / CVE-2026-25537 | `sha256:1d8138a30996916a454e4f4aa601aa129730b109954ab51de7da5ad61192fb72` |

| case | profile | expected | provenjwt@0.1.0 | pyjwt@2.15.1 | pyjwt@2.11.0 | python-jose@3.5.0 | python-jose@3.3.0 | authlib@1.9.12 | authlib@1.8.0 | jsonwebtoken-node@9.0.3 | jsonwebtoken-node@8.5.1 | jose-node@6.3.1 | jsonwebtoken-rust@12.0.0 | jsonwebtoken-rust@10.2.0 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 001-benign-minimal | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 002-benign-typ-kid | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 003-benign-all-claims | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 004-benign-json-whitespace | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 005-benign-utf8-claim | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 006-benign-exp-max | strict | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 007-benign-iss-escaped | strict | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 010-alg-none-lower | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 011-alg-none-title | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 012-alg-none-mixed | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 013-alg-none-upper | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 014-alg-none-trailing-space | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 015-alg-none-hmac-sig | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 016-alg-none-allowed | strict | reject | PASS | PASS | PASS | PASS | PASS | STRICT-DIFF | STRICT-DIFF | PASS | PASS | PASS | ERROR | ERROR |
| 017-alg-hs256-trailing-space | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 018-alg-hs256-lowercase | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 019-alg-unicode-escape | strict | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 020-alg-missing | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 021-alg-number | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 022-alg-array | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 023-alg-null | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 024-alg-empty-string | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 025-alg-nul-suffix | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 030-wso2-hs384-not-allowed | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 031-wso2-hs512-not-allowed | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 032-wso2-hs384-allowed-unsupported | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF |
| 033-wso2-hs256-not-in-list | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 034-wso2-rs256-header-hmac | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 040-hono-hs256-pem-rs256-only | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 041-hono-hs256-real-key-rs256-only | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 042-hono-rs256-junk-sig-hs256-default | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 045-libjwt-empty-key-forgery | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 046-libjwt-empty-key-config | rfc | reject | PASS | PASS | [KNOWN](https://github.com/jpadilla/pyjwt/blob/2.13.0/CHANGELOG.rst) (changelog) | [KNOWN](https://github.com/mpdavis/python-jose/issues/398) (issue) | [KNOWN](https://github.com/mpdavis/python-jose/issues/398) (issue) | PASS | [KNOWN-ADVISORY](https://github.com/advisories/GHSA-8m4g-j4wp-wgcg) (GHSA-8m4g-j4wp-wgcg / CVE-2026-114616) | [KNOWN](https://github.com/auth0/node-jsonwebtoken/issues/1052) (issue) | [KNOWN](https://github.com/auth0/node-jsonwebtoken/issues/1052) (issue) | PASS | PASS | [KNOWN](https://github.com/Keats/jsonwebtoken/blob/v12.0.0/CHANGELOG.md) (changelog) |
| 047-libjwt-empty-key-rsa-config | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 050-pyjwt-jwk-as-secret-mixed | rfc | reject | [KNOWN](https://github.com/CuKhoi/provenjwt#what-the-caller-must-do) (docs) | PASS | [KNOWN-ADVISORY](https://github.com/advisories/GHSA-xgmm-8j9v-c9wx) (GHSA-xgmm-8j9v-c9wx / CVE-2026-48526) | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 051-pyjwt-jwk-as-secret-rs256-only | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 052-pyjwt-pem-as-secret-mixed | rfc | reject | [KNOWN](https://github.com/CuKhoi/provenjwt#what-the-caller-must-do) (docs) | PASS | PASS | PASS | PASS | PASS | PASS | PASS | [KNOWN-ADVISORY](https://github.com/advisories/GHSA-hjrf-2m68-5959) (GHSA-hjrf-2m68-5959 / CVE-2022-23541) | PASS | PASS | PASS |
| 053-pyjwt-pem-as-secret-rs256-only | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 054-pyjwt-pem-no-newline | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 060-key-empty-signed-real | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 061-key-empty-alg-none | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 062-key-empty-signed-empty | rfc | reject | PASS | PASS | [KNOWN](https://github.com/jpadilla/pyjwt/blob/2.13.0/CHANGELOG.rst) (changelog) | [KNOWN](https://github.com/mpdavis/python-jose/issues/398) (issue) | [KNOWN](https://github.com/mpdavis/python-jose/issues/398) (issue) | PASS | [KNOWN-ADVISORY](https://github.com/advisories/GHSA-8m4g-j4wp-wgcg) (GHSA-8m4g-j4wp-wgcg / CVE-2026-114616) | [KNOWN](https://github.com/auth0/node-jsonwebtoken/issues/1052) (issue) | [KNOWN](https://github.com/auth0/node-jsonwebtoken/issues/1052) (issue) | PASS | PASS | [KNOWN](https://github.com/Keats/jsonwebtoken/blob/v12.0.0/CHANGELOG.md) (changelog) |
| 063-key-64-bytes | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 064-key-100-bytes | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 065-key-hashed-equivalent | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 066-key-31-bytes | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF |
| 067-key-32-bytes | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 070-sig-empty-hs256 | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 071-sig-wrong-key | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 072-sig-bitflip | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 073-sig-31-bytes | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 074-sig-33-bytes | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 075-sig-64-bytes-hs512 | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 076-sig-zeros | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 077-sig-padded | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | PASS | STRICT-DIFF | PASS | PASS |
| 078-sig-std-alphabet | rfc | reject | PASS | PASS | [KNOWN-ADVISORY](https://github.com/advisories/GHSA-hxm8-2xgr-2p9m) (GHSA-hxm8-2xgr-2p9m / CVE-2026-102269) | [KNOWN](https://github.com/mpdavis/python-jose/issues/365) (issue) | [KNOWN](https://github.com/mpdavis/python-jose/issues/365) (issue) | [KNOWN](https://github.com/authlib/authlib/commit/a0dbe6a08986ef8bf0972d56d22521e8e3618056) (changelog) | [KNOWN](https://github.com/authlib/authlib/commit/a0dbe6a08986ef8bf0972d56d22521e8e3618056) (changelog) | PASS | PASS | PASS | PASS | PASS |
| 079-sig-noncanonical-bits | strict | reject | PASS | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | PASS | STRICT-DIFF | PASS | PASS |
| 080-sig-hex | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 090-enc-header-padded | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | PASS | STRICT-DIFF | PASS | PASS |
| 091-enc-payload-padded | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | PASS | STRICT-DIFF | PASS | PASS |
| 092-enc-header-std-alphabet | rfc | reject | PASS | PASS | [KNOWN-ADVISORY](https://github.com/advisories/GHSA-hxm8-2xgr-2p9m) (GHSA-hxm8-2xgr-2p9m / CVE-2026-102269) | [KNOWN](https://github.com/mpdavis/python-jose/pull/437) (pr) | [KNOWN](https://github.com/mpdavis/python-jose/pull/437) (pr) | [KNOWN](https://github.com/authlib/authlib/commit/a0dbe6a08986ef8bf0972d56d22521e8e3618056) (changelog) | [KNOWN](https://github.com/authlib/authlib/commit/a0dbe6a08986ef8bf0972d56d22521e8e3618056) (changelog) | PASS | PASS | PASS | PASS | PASS |
| 093-enc-payload-std-alphabet | rfc | reject | PASS | PASS | [KNOWN-ADVISORY](https://github.com/advisories/GHSA-hxm8-2xgr-2p9m) (GHSA-hxm8-2xgr-2p9m / CVE-2026-102269) | [KNOWN](https://github.com/mpdavis/python-jose/pull/437) (pr) | [KNOWN](https://github.com/mpdavis/python-jose/pull/437) (pr) | [KNOWN](https://github.com/authlib/authlib/commit/a0dbe6a08986ef8bf0972d56d22521e8e3618056) (changelog) | [KNOWN](https://github.com/authlib/authlib/commit/a0dbe6a08986ef8bf0972d56d22521e8e3618056) (changelog) | PASS | PASS | PASS | PASS | PASS |
| 094-enc-header-noncanonical | strict | reject | PASS | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | PASS |
| 097-enc-header-bom | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | PASS | PASS | PASS | PASS | PASS | PASS | STRICT-DIFF | PASS | PASS |
| 098-enc-payload-bom | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | PASS | PASS | PASS | PASS | PASS | PASS | STRICT-DIFF | PASS | PASS |
| 101-enc-payload-overlong-utf8 | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 102-enc-header-utf16 | rfc | reject | PASS | [KNOWN](https://github.com/jpadilla/pyjwt/pull/1302) (pr) | [KNOWN](https://github.com/jpadilla/pyjwt/pull/1302) (pr) | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 110-json-header-not-json | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 111-json-header-array | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 112-json-header-string | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 113-json-header-trailing-garbage | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 114-json-header-two-objects | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 115-json-dup-alg-hs256-none | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 116-json-dup-alg-none-hs256 | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | PASS |
| 117-json-dup-alg-escaped | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 118-json-escaped-name-alg | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 119-json-dup-exp-past-future | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | PASS |
| 120-json-dup-exp-future-past | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 121-json-dup-nested | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF |
| 122-json-payload-array | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 123-json-payload-trailing-garbage | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 124-json-payload-nan | rfc | reject | PASS | PASS | PASS | PASS | PASS | [KNOWN](https://github.com/authlib/authlib/pull/1087) (pr) | [KNOWN](https://github.com/authlib/authlib/pull/1087) (pr) | PASS | PASS | PASS | PASS | PASS |
| 125-json-payload-single-quotes | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 126-json-payload-comment | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 127-json-deep-nesting | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | PASS |
| 128-json-deep-nesting-expired | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 129-json-depth-32 | strict | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 130-json-depth-33 | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF |
| 131-json-nul-claim-value | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF |
| 132-json-nul-claim-name | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF |
| 133-json-nul-header-value | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF |
| 140-struct-one-part | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 141-struct-two-parts | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 142-struct-four-parts | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 143-struct-trailing-dot | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 144-struct-five-parts-jwe | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 145-struct-all-empty | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 146-struct-empty-token | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 147-struct-empty-header | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 148-struct-empty-payload | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 149-struct-leading-space | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 150-struct-trailing-newline | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | STRICT-DIFF | PASS | PASS |
| 151-struct-trailing-tab | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | STRICT-DIFF | PASS | PASS |
| 152-struct-crit | rfc | reject | PASS | PASS | [KNOWN-ADVISORY](https://github.com/advisories/GHSA-752w-5fwx-jx9f) (GHSA-752w-5fwx-jx9f / CVE-2026-32597) | [KNOWN](https://github.com/mpdavis/python-jose/issues/406) (issue) | [KNOWN](https://github.com/mpdavis/python-jose/issues/406) (issue) | PASS | PASS | [KNOWN](https://github.com/auth0/node-jsonwebtoken/issues/1032) (issue) | [KNOWN](https://github.com/auth0/node-jsonwebtoken/issues/1032) (issue) | PASS | PASS | PASS |
| 153-struct-crit-b64 | strict | reject | PASS | PASS | PASS | STRICT-DIFF | STRICT-DIFF | PASS | PASS | STRICT-DIFF | STRICT-DIFF | PASS | PASS | PASS |
| 154-struct-crit-empty | strict | reject | PASS | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | PASS | STRICT-DIFF |
| 155-struct-cty-jwt | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF |
| 156-struct-cty-jwt-mixed-case | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF |
| 157-struct-cty-application-jwt | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF |
| 158-struct-cty-jwt-in-array | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | PASS |
| 159-struct-cty-json | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 161-claims-exp-type-string-past | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | [KNOWN-ADVISORY](https://github.com/advisories/GHSA-h395-gr6q-cpjc) (GHSA-h395-gr6q-cpjc / CVE-2026-25537) |
| 162-claims-exp-type-float-1-5e9 | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 163-claims-exp-type-float-dot-zero | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 164-claims-exp-type-bool | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | [KNOWN-ADVISORY](https://github.com/advisories/GHSA-h395-gr6q-cpjc) (GHSA-h395-gr6q-cpjc / CVE-2026-25537) |
| 165-claims-exp-type-null | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | [KNOWN-ADVISORY](https://github.com/advisories/GHSA-h395-gr6q-cpjc) (GHSA-h395-gr6q-cpjc / CVE-2026-25537) |
| 166-claims-exp-type-array | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 167-claims-exp-type-object | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 170-claims-nbf-type-string | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | [KNOWN-ADVISORY](https://github.com/advisories/GHSA-h395-gr6q-cpjc) (GHSA-h395-gr6q-cpjc / CVE-2026-25537) |
| 171-claims-nbf-type-float-1e10 | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 172-claims-nbf-type-float-dot-zero | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 174-claims-nbf-type-null | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | [KNOWN-ADVISORY](https://github.com/advisories/GHSA-h395-gr6q-cpjc) (GHSA-h395-gr6q-cpjc / CVE-2026-25537) |
| 175-claims-nbf-type-array | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 176-claims-nbf-type-object | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 180-claims-exp-past | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 181-claims-exp-equals-now | rfc | reject | PASS | PASS | PASS | [KNOWN](https://github.com/mpdavis/python-jose/issues/224) (issue) | [KNOWN](https://github.com/mpdavis/python-jose/issues/224) (issue) | [KNOWN](https://github.com/authlib/authlib/pull/1087) (pr) | [KNOWN](https://github.com/authlib/authlib/pull/1087) (pr) | PASS | PASS | PASS | [KNOWN](https://github.com/Keats/jsonwebtoken/issues/560) (issue) | [KNOWN](https://github.com/Keats/jsonwebtoken/issues/560) (issue) |
| 182-claims-exp-within-leeway | strict | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 183-claims-exp-leeway-boundary | strict | reject | PASS | PASS | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | PASS | PASS | STRICT-DIFF | STRICT-DIFF |
| 184-claims-nbf-future | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 185-claims-nbf-within-leeway | strict | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 186-claims-nbf-equals-now | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 187-claims-nbf-leeway-boundary | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 188-claims-exp-negative | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | [KNOWN-ADVISORY](https://github.com/advisories/GHSA-h395-gr6q-cpjc) (GHSA-h395-gr6q-cpjc / CVE-2026-25537) |
| 189-claims-exp-2-64 | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | STRICT-DIFF |
| 190-claims-exp-2-64-plus-1 | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | STRICT-DIFF |
| 191-claims-exp-1e30-int | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | STRICT-DIFF |
| 192-claims-exp-leading-zeros | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 193-claims-exp-minus-zero | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 194-claims-exp-1e10 | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF |
| 195-claims-no-exp | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 196-claims-iss-mismatch | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 197-claims-iss-missing | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | STRICT-DIFF | STRICT-DIFF |
| 198-claims-iss-prefix | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 199-claims-iss-number | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | STRICT-DIFF |
| 200-claims-iss-case | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 201-claims-aud-string-match | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 202-claims-aud-array-match | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 203-claims-aud-array-no-match | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 204-claims-aud-empty-array | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 205-claims-aud-number | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | [KNOWN](https://github.com/Keats/jsonwebtoken/blob/v12.0.0/CHANGELOG.md) (changelog) |
| 206-claims-aud-object | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | [KNOWN](https://github.com/Keats/jsonwebtoken/blob/v12.0.0/CHANGELOG.md) (changelog) |
| 207-claims-aud-missing | strict | reject | PASS | PASS | PASS | STRICT-DIFF | STRICT-DIFF | PASS | PASS | PASS | PASS | PASS | STRICT-DIFF | STRICT-DIFF |
| 208-claims-aud-substring | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 209-claims-exp-required-missing | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR | PASS | PASS | PASS |
| 210-claims-exp-required-present | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR | PASS | PASS | PASS |
| 220-size-1mib | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF |
| 221-size-16mib | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF |
| 222-size-65536 | strict | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 223-size-65537 | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF |
| **PASS** | | | 157 | 133 | 123 | 123 | 123 | 128 | 126 | 130 | 129 | 129 | 140 | 125 |
| **FAIL-ACCEPTED** | | | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| **KNOWN-ADVISORY** | | | 0 | 0 | 5 | 0 | 0 | 0 | 2 | 0 | 1 | 0 | 0 | 6 |
| **KNOWN** | | | 2 | 1 | 3 | 7 | 7 | 5 | 5 | 3 | 3 | 0 | 1 | 5 |
| **FAIL-REJECTED** | | | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| **STRICT-DIFF** | | | 0 | 25 | 28 | 29 | 29 | 26 | 26 | 24 | 24 | 30 | 17 | 22 |
| **ERROR** | | | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 2 | 0 | 1 | 1 |
