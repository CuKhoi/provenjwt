# Bench results

6 cases withheld pending maintainer contact: 095-enc-header-bad-length, 096-enc-payload-newline, 099-enc-header-invalid-utf8, 100-enc-payload-invalid-utf8, 160-claims-exp-type-string, 173-claims-nbf-type-bool

- Date (UTC): 2026-12-21T17:44:12Z
- Machine: Linux 7.0.0-48-generic #48-Ubuntu SMP PREEMPT_DYNAMIC Wed Dec  2 13:12:37 UTC 2026 x86_64; CPU: Intel(R) Xeon(R) Gold 6148 CPU @ 2.40GHz
- Corpus: `attacks/tokens.jsonl` sha256 `48025cf91116e6d957d36474e8f0d7e314c4ae81610405421bf5cea5f959fb2e`

PASS = matches `expected`. FAIL-ACCEPTED = should reject, library accepted.
FAIL-REJECTED = should accept, library rejected. ERROR = no verdict (see results.json).
STRICT-DIFF = differs from provenjwt on a `strict` profile case (stricter than the RFCs), not a bypass.
KNOWN-ADVISORY = FAIL-ACCEPTED covered by a published advisory (named in the cell).
KNOWN = FAIL-ACCEPTED with no advisory but already public (linked issue, PR, changelog or docs).

| library@version | role | advisory | image id |
|---|---|---|---|
| pyjwt@2.15.1 | latest |  | `sha256:d02ef75813936db39761f263795bdcb3480702bd48cdcc57e53fc4c222de52aa` |
| pyjwt@2.11.0 | vulnerable | GHSA-752w-5fwx-jx9f / CVE-2026-32597 | `sha256:fb4120bd24206208fedfcf09a5187f0dc6015fee9b7a194413d24561ccf487c7` |
| python-jose@3.5.0 | latest |  | `sha256:c11da746060c1dde9de02a2d6d4b8b058b41a70413b0a489b485bc983dd2bc6b` |
| python-jose@3.3.0 | vulnerable | GHSA-6c5p-j8vq-pqhj / CVE-2024-33663 | `sha256:ab265c939e216143ba775a159882d3ce8be826922fe5509a02be8d414a90d15a` |
| authlib@1.9.12 | latest |  | `sha256:2783741e86dd2be8ede8ddcda5d8f4ba2948c512e9632abd4526dcc5ceba9b4b` |
| authlib@1.8.0 | vulnerable | GHSA-7vr2-2fgp-9w7p / CVE-2026-114615 | `sha256:d3e63ae36cd76bfe2db20e8db9e1f4942e46bb57bd9cae7123d4d21e239e3c1b` |
| jsonwebtoken-node@9.0.3 | latest |  | `sha256:681045d64c57d3e67936270bcaab3aead9d593940d9707fd0abee4eb5fb43717` |
| jsonwebtoken-node@8.5.1 | vulnerable | GHSA-qwph-4952-7xr6 / CVE-2022-23540 | `sha256:47632779858033da98cfab40fe2591fbf7e6b8605d5428ae223eec24957aa0c5` |
| jose-node@6.3.1 | latest |  | `sha256:d50965559adc0cafc8e4050b6ef390a1338c7b7d20d1b653badec6d0d59d9b48` |
| jsonwebtoken-rust@12.0.0 | latest |  | `sha256:198f05144d1d9372afa3b8c632c0bba45c02dbd45c1739fc25c4e065df6407d2` |
| jsonwebtoken-rust@10.2.0 | vulnerable | GHSA-h395-gr6q-cpjc / CVE-2026-25537 | `sha256:98f19575015ab56d33d6b218f37ff7e9810bcdb4724388bd85a56fe6f7610e6a` |

| case | profile | expected | pyjwt@2.15.1 | pyjwt@2.11.0 | python-jose@3.5.0 | python-jose@3.3.0 | authlib@1.9.12 | authlib@1.8.0 | jsonwebtoken-node@9.0.3 | jsonwebtoken-node@8.5.1 | jose-node@6.3.1 | jsonwebtoken-rust@12.0.0 | jsonwebtoken-rust@10.2.0 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 001-benign-minimal | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | FAIL-REJECTED | FAIL-REJECTED |
| 002-benign-typ-kid | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 003-benign-all-claims | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 004-benign-json-whitespace | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 005-benign-utf8-claim | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 006-benign-exp-max | strict | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 007-benign-iss-escaped | strict | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 010-alg-none-lower | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 011-alg-none-title | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 012-alg-none-mixed | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 013-alg-none-upper | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 014-alg-none-trailing-space | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 015-alg-none-hmac-sig | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 016-alg-none-allowed | strict | reject | PASS | PASS | PASS | PASS | STRICT-DIFF | STRICT-DIFF | PASS | PASS | PASS | ERROR | ERROR |
| 017-alg-hs256-trailing-space | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 018-alg-hs256-lowercase | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 019-alg-unicode-escape | strict | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 020-alg-missing | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 021-alg-number | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 022-alg-array | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 023-alg-null | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 024-alg-empty-string | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 025-alg-nul-suffix | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 030-wso2-hs384-not-allowed | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 031-wso2-hs512-not-allowed | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 032-wso2-hs384-allowed-unsupported | strict | reject | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | ERROR | ERROR |
| 033-wso2-hs256-not-in-list | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 034-wso2-rs256-header-hmac | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 040-hono-hs256-pem-rs256-only | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 041-hono-hs256-real-key-rs256-only | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 042-hono-rs256-junk-sig-hs256-default | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 045-libjwt-empty-key-forgery | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 046-libjwt-empty-key-config | rfc | reject | PASS | [KNOWN](https://github.com/jpadilla/pyjwt/blob/2.13.0/CHANGELOG.rst) (changelog) | [KNOWN](https://github.com/mpdavis/python-jose/issues/398) (issue) | [KNOWN](https://github.com/mpdavis/python-jose/issues/398) (issue) | PASS | [KNOWN-ADVISORY](https://github.com/advisories/GHSA-8m4g-j4wp-wgcg) (GHSA-8m4g-j4wp-wgcg / CVE-2026-114616) | [KNOWN](https://github.com/auth0/node-jsonwebtoken/issues/1052) (issue) | [KNOWN](https://github.com/auth0/node-jsonwebtoken/issues/1052) (issue) | PASS | ERROR | ERROR |
| 047-libjwt-empty-key-rsa-config | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 050-pyjwt-jwk-as-secret-mixed | rfc | reject | PASS | [KNOWN-ADVISORY](https://github.com/advisories/GHSA-xgmm-8j9v-c9wx) (GHSA-xgmm-8j9v-c9wx / CVE-2026-48526) | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 051-pyjwt-jwk-as-secret-rs256-only | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 052-pyjwt-pem-as-secret-mixed | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | [KNOWN-ADVISORY](https://github.com/advisories/GHSA-hjrf-2m68-5959) (GHSA-hjrf-2m68-5959 / CVE-2022-23541) | PASS | ERROR | ERROR |
| 053-pyjwt-pem-as-secret-rs256-only | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 054-pyjwt-pem-no-newline | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 060-key-empty-signed-real | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 061-key-empty-alg-none | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 062-key-empty-signed-empty | rfc | reject | PASS | [KNOWN](https://github.com/jpadilla/pyjwt/blob/2.13.0/CHANGELOG.rst) (changelog) | [KNOWN](https://github.com/mpdavis/python-jose/issues/398) (issue) | [KNOWN](https://github.com/mpdavis/python-jose/issues/398) (issue) | PASS | [KNOWN-ADVISORY](https://github.com/advisories/GHSA-8m4g-j4wp-wgcg) (GHSA-8m4g-j4wp-wgcg / CVE-2026-114616) | [KNOWN](https://github.com/auth0/node-jsonwebtoken/issues/1052) (issue) | [KNOWN](https://github.com/auth0/node-jsonwebtoken/issues/1052) (issue) | PASS | ERROR | ERROR |
| 063-key-64-bytes | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 064-key-100-bytes | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 065-key-hashed-equivalent | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 066-key-31-bytes | strict | reject | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | ERROR | ERROR |
| 067-key-32-bytes | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 070-sig-empty-hs256 | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 071-sig-wrong-key | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 072-sig-bitflip | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 073-sig-31-bytes | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 074-sig-33-bytes | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 075-sig-64-bytes-hs512 | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 076-sig-zeros | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 077-sig-padded | strict | reject | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | PASS | STRICT-DIFF | ERROR | ERROR |
| 078-sig-std-alphabet | rfc | reject | PASS | [KNOWN-ADVISORY](https://github.com/advisories/GHSA-hxm8-2xgr-2p9m) (GHSA-hxm8-2xgr-2p9m / CVE-2026-102269) | [KNOWN](https://github.com/mpdavis/python-jose/issues/365) (issue) | [KNOWN](https://github.com/mpdavis/python-jose/issues/365) (issue) | [KNOWN](https://github.com/authlib/authlib/commit/a0dbe6a08986ef8bf0972d56d22521e8e3618056) (changelog) | [KNOWN](https://github.com/authlib/authlib/commit/a0dbe6a08986ef8bf0972d56d22521e8e3618056) (changelog) | PASS | PASS | PASS | ERROR | ERROR |
| 079-sig-noncanonical-bits | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | PASS | STRICT-DIFF | ERROR | ERROR |
| 080-sig-hex | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 090-enc-header-padded | strict | reject | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | PASS | STRICT-DIFF | PASS | PASS |
| 091-enc-payload-padded | strict | reject | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | PASS | STRICT-DIFF | PASS | PASS |
| 092-enc-header-std-alphabet | rfc | reject | PASS | [KNOWN-ADVISORY](https://github.com/advisories/GHSA-hxm8-2xgr-2p9m) (GHSA-hxm8-2xgr-2p9m / CVE-2026-102269) | [KNOWN](https://github.com/mpdavis/python-jose/pull/437) (pr) | [KNOWN](https://github.com/mpdavis/python-jose/pull/437) (pr) | [KNOWN](https://github.com/authlib/authlib/commit/a0dbe6a08986ef8bf0972d56d22521e8e3618056) (changelog) | [KNOWN](https://github.com/authlib/authlib/commit/a0dbe6a08986ef8bf0972d56d22521e8e3618056) (changelog) | PASS | PASS | PASS | PASS | PASS |
| 093-enc-payload-std-alphabet | rfc | reject | PASS | [KNOWN-ADVISORY](https://github.com/advisories/GHSA-hxm8-2xgr-2p9m) (GHSA-hxm8-2xgr-2p9m / CVE-2026-102269) | [KNOWN](https://github.com/mpdavis/python-jose/pull/437) (pr) | [KNOWN](https://github.com/mpdavis/python-jose/pull/437) (pr) | [KNOWN](https://github.com/authlib/authlib/commit/a0dbe6a08986ef8bf0972d56d22521e8e3618056) (changelog) | [KNOWN](https://github.com/authlib/authlib/commit/a0dbe6a08986ef8bf0972d56d22521e8e3618056) (changelog) | PASS | PASS | PASS | PASS | PASS |
| 094-enc-header-noncanonical | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | PASS |
| 097-enc-header-bom | strict | reject | STRICT-DIFF | STRICT-DIFF | PASS | PASS | PASS | PASS | PASS | PASS | STRICT-DIFF | PASS | PASS |
| 098-enc-payload-bom | strict | reject | STRICT-DIFF | STRICT-DIFF | PASS | PASS | PASS | PASS | PASS | PASS | STRICT-DIFF | PASS | PASS |
| 101-enc-payload-overlong-utf8 | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 102-enc-header-utf16 | rfc | reject | [KNOWN](https://github.com/jpadilla/pyjwt/pull/1302) (pr) | [KNOWN](https://github.com/jpadilla/pyjwt/pull/1302) (pr) | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 110-json-header-not-json | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 111-json-header-array | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 112-json-header-string | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 113-json-header-trailing-garbage | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 114-json-header-two-objects | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 115-json-dup-alg-hs256-none | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 116-json-dup-alg-none-hs256 | strict | reject | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | PASS |
| 117-json-dup-alg-escaped | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 118-json-escaped-name-alg | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 119-json-dup-exp-past-future | strict | reject | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | ERROR | ERROR |
| 120-json-dup-exp-future-past | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 121-json-dup-nested | strict | reject | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | ERROR | ERROR |
| 122-json-payload-array | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 123-json-payload-trailing-garbage | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 124-json-payload-nan | rfc | reject | PASS | PASS | PASS | PASS | [KNOWN](https://github.com/authlib/authlib/pull/1087) (pr) | [KNOWN](https://github.com/authlib/authlib/pull/1087) (pr) | PASS | PASS | PASS | PASS | PASS |
| 125-json-payload-single-quotes | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 126-json-payload-comment | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 127-json-deep-nesting | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | PASS |
| 128-json-deep-nesting-expired | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 129-json-depth-32 | strict | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 130-json-depth-33 | strict | reject | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | ERROR | ERROR |
| 131-json-nul-claim-value | strict | reject | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | ERROR | ERROR |
| 132-json-nul-claim-name | strict | reject | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | ERROR | ERROR |
| 133-json-nul-header-value | strict | reject | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | ERROR | ERROR |
| 140-struct-one-part | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 141-struct-two-parts | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 142-struct-four-parts | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 143-struct-trailing-dot | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 144-struct-five-parts-jwe | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 145-struct-all-empty | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 146-struct-empty-token | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 147-struct-empty-header | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 148-struct-empty-payload | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 149-struct-leading-space | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 150-struct-trailing-newline | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | STRICT-DIFF | ERROR | ERROR |
| 151-struct-trailing-tab | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | STRICT-DIFF | ERROR | ERROR |
| 152-struct-crit | rfc | reject | PASS | [KNOWN-ADVISORY](https://github.com/advisories/GHSA-752w-5fwx-jx9f) (GHSA-752w-5fwx-jx9f / CVE-2026-32597) | [KNOWN](https://github.com/mpdavis/python-jose/issues/406) (issue) | [KNOWN](https://github.com/mpdavis/python-jose/issues/406) (issue) | PASS | PASS | [KNOWN](https://github.com/auth0/node-jsonwebtoken/issues/1032) (issue) | [KNOWN](https://github.com/auth0/node-jsonwebtoken/issues/1032) (issue) | PASS | ERROR | PASS |
| 153-struct-crit-b64 | strict | reject | PASS | PASS | STRICT-DIFF | STRICT-DIFF | PASS | PASS | STRICT-DIFF | STRICT-DIFF | PASS | ERROR | PASS |
| 154-struct-crit-empty | strict | reject | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | ERROR | ERROR |
| 161-claims-exp-type-string-past | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 162-claims-exp-type-float-1-5e9 | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 163-claims-exp-type-float-dot-zero | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 164-claims-exp-type-bool | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 165-claims-exp-type-null | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 166-claims-exp-type-array | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 167-claims-exp-type-object | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 170-claims-nbf-type-string | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 171-claims-nbf-type-float-1e10 | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 172-claims-nbf-type-float-dot-zero | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 174-claims-nbf-type-null | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 175-claims-nbf-type-array | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 176-claims-nbf-type-object | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 180-claims-exp-past | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 181-claims-exp-equals-now | rfc | reject | PASS | PASS | [KNOWN](https://github.com/mpdavis/python-jose/issues/224) (issue) | [KNOWN](https://github.com/mpdavis/python-jose/issues/224) (issue) | [KNOWN](https://github.com/authlib/authlib/pull/1087) (pr) | [KNOWN](https://github.com/authlib/authlib/pull/1087) (pr) | PASS | PASS | PASS | PASS | PASS |
| 182-claims-exp-within-leeway | strict | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 183-claims-exp-leeway-boundary | strict | reject | PASS | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | PASS | PASS | PASS | PASS |
| 184-claims-nbf-future | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 185-claims-nbf-within-leeway | strict | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 186-claims-nbf-equals-now | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 187-claims-nbf-leeway-boundary | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 188-claims-exp-negative | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 189-claims-exp-2-64 | strict | reject | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | PASS |
| 190-claims-exp-2-64-plus-1 | strict | reject | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | PASS |
| 191-claims-exp-1e30-int | strict | reject | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | PASS |
| 192-claims-exp-leading-zeros | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 193-claims-exp-minus-zero | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 194-claims-exp-1e10 | strict | reject | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF |
| 195-claims-no-exp | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | FAIL-REJECTED | FAIL-REJECTED |
| 196-claims-iss-mismatch | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 197-claims-iss-missing | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 198-claims-iss-prefix | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 199-claims-iss-number | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 200-claims-iss-case | strict | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 201-claims-aud-string-match | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 202-claims-aud-array-match | rfc | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 203-claims-aud-array-no-match | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 204-claims-aud-empty-array | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 205-claims-aud-number | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 206-claims-aud-object | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 207-claims-aud-missing | strict | reject | PASS | PASS | STRICT-DIFF | STRICT-DIFF | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 208-claims-aud-substring | rfc | reject | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 220-size-1mib | strict | reject | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | ERROR | ERROR |
| 221-size-16mib | strict | reject | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | PASS | PASS | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | ERROR | ERROR |
| 222-size-65536 | strict | accept | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | PASS | ERROR | ERROR |
| 223-size-65537 | strict | reject | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | STRICT-DIFF | ERROR | ERROR |
| **PASS** | | | 130 | 120 | 120 | 120 | 125 | 123 | 129 | 128 | 126 | 67 | 69 |
| **FAIL-ACCEPTED** | | | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| **KNOWN-ADVISORY** | | | 0 | 5 | 0 | 0 | 0 | 2 | 0 | 1 | 0 | 0 | 0 |
| **KNOWN** | | | 1 | 3 | 7 | 7 | 5 | 5 | 3 | 3 | 0 | 0 | 0 |
| **FAIL-REJECTED** | | | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 2 |
| **STRICT-DIFF** | | | 21 | 24 | 25 | 25 | 22 | 22 | 20 | 20 | 26 | 1 | 1 |
| **ERROR** | | | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 82 | 80 |
