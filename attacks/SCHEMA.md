# Attack corpus format (v1)

Stable from v0.1.0: later versions may add cases and optional fields.

`attacks/tokens.jsonl`: one JSON object per line, UTF-8, sorted by `id`.

| Field | Type | Meaning |
|---|---|---|
| `id` | string | Stable id, `NNN-short-name`, e.g. `001-alg-none-lower` |
| `title` | string | One line |
| `category` | string | `alg`, `signature`, `key`, `encoding`, `structure`, `json`, `claims`, `size`, `benign` |
| `cve` | list of strings | CVE ids this reproduces; empty when it is a generic variant |
| `references` | list of strings | URLs (GHSA advisory, RFC section) |
| `idea` | string | What the attacker tries |
| `token` | string | The compact JWS exactly as sent (may be malformed on purpose) |
| `config` | object | Verifier configuration, see below |
| `expected` | `"reject"` or `"accept"` | What a correct verifier must do |
| `profile` | `"rfc"` or `"strict"` | `rfc`: `expected` follows from an RFC 7515/7518/7519/8259 MUST or MUST NOT, or from a published CVE/GHSA fix, so a compliant library that differs has a real bug. `strict`: provenjwt's own stricter choice, and a compliant library may differ |
| `reason` | string | Which rule decides `expected`, ending with `Basis (<profile>): ...` naming the RFC section or GHSA |

`config`:

| Field | Type | Meaning |
|---|---|---|
| `allowed_algs` | list of strings | Server-side allow list, e.g. `["HS256"]` |
| `key_hex` | string | HMAC key bytes, lowercase hex (may be empty for the empty-key case) |
| `public_key_pem` | string or null | Only for confusion cases: the public key a confused library might be handed as "the key" |
| `public_key_jwk` | string or null | Only for confusion cases: the exact public JWK JSON text a confused library might be handed as "the key" (CVE-2026-48526) |
| `expected_iss` | string or null | Required issuer, null = not checked |
| `expected_aud` | string or null | Required audience, null = not checked |
| `require_exp` | boolean, optional | Whether a token without `exp` must be refused; absent = false |
| `leeway` | integer | Seconds of clock skew allowed |
| `now` | integer | Unix time to verify at |

Large tokens (`size` category) are not stored in the repo. Such a case has no `token` and instead carries:

| Field | Type | Meaning |
|---|---|---|
| `token_file` | string | File name inside the directory written by `python3 -I attacks/generate.py --large DIR` |
| `token_sha256` | string | Lowercase hex SHA-256 of that file's bytes, to confirm a local copy |

## Key sets

`attacks/keysets.jsonl`: one JSON object per line, UTF-8, sorted by `id`.

| Field | Type | Meaning |
|---|---|---|
| `id` | string | Stable id, `kNN-short-name` |
| `title` | string | One line |
| `jwks` | list of strings | The server's keys, each the exact text it has. Most are JWKs; some are PEM or other text that must not become an HMAC secret |
| `token` | string | The compact JWS |
| `control_token` | string, optional | With a public key only: a token that its private key signed. If your library accepts `token`, check this one the same way. Accepting both is algorithm confusion. Accepting only `token` means that the library never took the text for a public key, so a server set up like this would not have worked in the first place |
| `allowed_algs`, `now` | | As in `config` above. No issuer or audience is expected, and `leeway` is 0 |
| `expected` | `"reject"` or `"accept"` | `reject` also covers a library that refuses to load a key |
| `profile`, `reason`, `references` | | As above |
