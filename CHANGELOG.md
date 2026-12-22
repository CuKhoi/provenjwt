# Changelog

## Unreleased

- `examples/check`, a program that checks one token, with a test.

## 0.1.0

First release, as a research preview. Do not use it in production: no one outside the project has
reviewed the specification or the code, and Rattle itself is a research preview.

**The verifier**

- `verify` checks a compact JWS signed with HS256, and the claims `exp`, `nbf`, `iss` and `aud`.
- It is proved equal to its specification, `verify_spec`, for every input. The proofs use no axiom,
  and every function terminates. The README lists the theorems and what they rest on.
- `require_exp` refuses tokens that never expire.
- A header with `crit`, or with a `cty` that announces a nested JWT, is refused.

**The attack corpus**

- 165 tokens as JSON Lines, for testing any JWT library. They cover five CVEs of 2026.
- The format in `attacks/SCHEMA.md` is stable from this release on.

**The bench**

- provenjwt and 11 versions of 6 other libraries, on the same tokens.
- 6 cases are withheld from the results until the maintainers have been contacted.

**Limits to know about**

- provenjwt can't tell a secret from a public key. In cases 050 and 052 the server is configured with
  a public key as its HMAC secret, and provenjwt accepts the forged token. Only the key's length is checked.
- Constant-time comparison is measured on one CPU model, not proved.
- It builds from source with Rattle commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`, on x86-64 Linux.
  There is no binary to download, and no binding for other languages.
