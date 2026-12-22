# Bench results

6 cases withheld pending maintainer contact: 095-enc-header-bad-length, 096-enc-payload-newline, 099-enc-header-invalid-utf8, 100-enc-payload-invalid-utf8, 160-claims-exp-type-string, 173-claims-nbf-type-bool

- Date (UTC): 2026-12-22T15:36:18Z
- Machine: Linux 7.0.0-48-generic #48-Ubuntu SMP PREEMPT_DYNAMIC Wed Dec  2 13:12:37 UTC 2026 x86_64; CPU: Intel(R) Xeon(R) Gold 6148 CPU @ 2.40GHz
- Corpus: `attacks/tokens.jsonl` sha256 `3b25492832ae2213959ac69cdf4aacbd92b652f72b79308f2fab8ab0bb3d9c10`

PASS = matches `expected`. FAIL-ACCEPTED = should reject, library accepted.
FAIL-REJECTED = should accept, library rejected. ERROR = no verdict (see results.json).
STRICT-DIFF = differs from provenjwt on a `strict` profile case (stricter than the RFCs), not a bypass.
KNOWN-ADVISORY = FAIL-ACCEPTED covered by a published advisory (named in the cell).
KNOWN = FAIL-ACCEPTED with no advisory but already public (linked issue, PR, changelog or docs).

| library@version | role | advisory | image id |
|---|---|---|---|
| provenjwt@0.2.0-dev | this project |  | `sha256:0d99d91d415e5131056e32181534d35945f499253f5d89a75c926e9f6de3bf32` |
| pyjwt@2.15.1 | latest |  | `sha256:422e3d807eedb1ebc37af68d6e6f806bb2b96a7f7b6b9ec80a429913f86e8f56` |
| pyjwt@2.11.0 | vulnerable | GHSA-752w-5fwx-jx9f / CVE-2026-32597 | `sha256:abb61f4c9352bdcb49850dba6b8b14af40024d3244b505977c4f7fbcbab9d748` |
| python-jose@3.5.0 | latest |  | `sha256:e668285947a36e06dca14c3b1bab03a3787a91fc48ecc10780dad783e6162231` |
| python-jose@3.3.0 | vulnerable | GHSA-6c5p-j8vq-pqhj / CVE-2024-33663 | `sha256:3b6ca89e7a53059a92811e2fbb2b6d9d747868c09614c510cb1f4486eb0aed8b` |
| authlib@1.9.12 | latest |  | `sha256:f4cbbf727df9f9be1dbbf78df14fa57305d3b73d55677ed36b172710671c4dfa` |
| authlib@1.8.0 | vulnerable | GHSA-7vr2-2fgp-9w7p / CVE-2026-114615 | `sha256:d63a583f0c156aa8ea3b5586e3b377a2aaab284321f0056509381b841c6b1803` |
| jsonwebtoken-node@9.0.3 | latest |  | `sha256:e4105a786bd55291600fe2733b5bc14f8262a0f30609eee63859df1f1e38330e` |
| jsonwebtoken-node@8.5.1 | vulnerable | GHSA-qwph-4952-7xr6 / CVE-2022-23540 | `sha256:fc5f0e895de1bc6cbbf9248f37c25037706be164501f340108816b7dafd15777` |
| jose-node@6.3.1 | latest |  | `sha256:b4ef585863331927ea4dba1ce5f9878d1f1fbf30960ce1dd6137c5bac0d06588` |
| jsonwebtoken-rust@12.0.0 | latest |  | `sha256:dc38312a3b1f57a40f9a3cf29e2da8f6e880ff49bbb14acec37abad7f1cd2d54` |
| jsonwebtoken-rust@10.2.0 | vulnerable | GHSA-h395-gr6q-cpjc / CVE-2026-25537 | `sha256:de8157abbe9e63b0ea027ff0c8ecf0a4278ed693107a46859cca1331369664e2` |

| case | profile | expected | provenjwt@0.2.0-dev | pyjwt@2.15.1 | pyjwt@2.11.0 | python-jose@3.5.0 | python-jose@3.3.0 | authlib@1.9.12 | authlib@1.8.0 | jsonwebtoken-node@9.0.3 | jsonwebtoken-node@8.5.1 | jose-node@6.3.1 | jsonwebtoken-rust@12.0.0 | jsonwebtoken-rust@10.2.0 |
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
| 050-pyjwt-jwk-as-secret-mixed | rfc | reject | PASS | PASS | [KNOWN-ADVISORY](https://github.com/advisories/GHSA-xgmm-8j9v-c9wx) (GHSA-xgmm-8j9v-c9wx / CVE-2026-48526) | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 051-pyjwt-jwk-as-secret-rs256-only | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 052-pyjwt-pem-as-secret-mixed | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | [KNOWN-ADVISORY](https://github.com/advisories/GHSA-hjrf-2m68-5959) (GHSA-hjrf-2m68-5959 / CVE-2022-23541) | PASS | PASS | PASS |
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
| **PASS** | | | 159 | 133 | 123 | 123 | 123 | 128 | 126 | 130 | 129 | 129 | 140 | 125 |
| **FAIL-ACCEPTED** | | | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| **KNOWN-ADVISORY** | | | 0 | 0 | 5 | 0 | 0 | 0 | 2 | 0 | 1 | 0 | 0 | 6 |
| **KNOWN** | | | 0 | 1 | 3 | 7 | 7 | 5 | 5 | 3 | 3 | 0 | 1 | 5 |
| **FAIL-REJECTED** | | | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| **STRICT-DIFF** | | | 0 | 25 | 28 | 29 | 29 | 26 | 26 | 24 | 24 | 30 | 17 | 22 |
| **ERROR** | | | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 2 | 0 | 1 | 1 |
