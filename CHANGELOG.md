# Changelog

## Unreleased

- `Config.one_reading`, off by default. On, `verify` also refuses a payload with a number that is not an
  integer of magnitude below 2^53, such as `9007199254740993`, `1.0` or `1e400`, with `BadPayload`.
- New theorem `ReadOneWay`: with `one_reading`, the strict reader of docs/one-reading.md accepts the payload
  of every accepted token, so every RFC 8259 reader that allows 32 levels of nesting reads the same claims.
- **Breaking:** `Config` has the new field, so code that builds one must set it.

## 0.2.0

Still a research preview. Do not use it in production.

- **Breaking:** `Config.key`, raw bytes, is now `Config.keys`, a list of `Key`. Only `read_key` makes one,
  from the text of a JWK that says `"kty":"oct"` and `"alg":"HS256"`.
- **Breaking:** `Error::KeyTooShort` is gone, since `read_key` refuses such a key. `Error::UnknownKey` is new.
- `verify` chooses the key by the header's `kid`. With several keys, exactly one must have that name.
- The header is now read before the signature is checked, and may have at most 4 KiB in base64url.
- New theorems: the key is the only one that the token names, and no JWK of another type can become an HMAC
  key. Cases 050 and 052 of the corpus, a public key used as the secret, are now refused.
- 59 key sets in `attacks/keysets.jsonl`, for testing how any JWT library chooses its key,
  with control tokens for the public keys. The bench runs them on every library.
- `examples/check`, a program that checks one token, with a test.

**Limits to know about**

- `read_key` believes what a JWK says. A public key or a password that somebody writes into the `k` of an
  `oct` JWK becomes a key.
- It reads one JWK at a time: no JWK Set documents, and no fetching.
- Error kinds are not specified, and `UnknownKey` tells which `kid`s the server has. Don't show it to the sender.
- The limits of 0.1.0 on timing, building and bindings still hold.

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
