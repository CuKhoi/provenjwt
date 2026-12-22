# Phase 2: crates and contracts

`verify` is split into small crates, because a Rattle build reproves the whole of an edited crate.
All claims are stated against `crates/spec/specs/`, which was approved in phase 1 and must not change.

| Crate | Folder | Contents |
|---|---|---|
| `jwt_spec` | `crates/spec` | the specification, no code |
| `jwt_bytes` | `crates/bytes` | `same_bytes`, `same_secret` ≡ `same` |
| `jwt_base64url` | `crates/base64url` | `decode` ≡ `b64_decode` |
| `jwt_scan` | `crates/scan` | JSON lexing: UTF-8, whitespace, strings, numbers, literals |
| `jwt_view` | `crates/view` | `View`, a JSON value as claims see it, with a `Model` onto the spec's `View` |
| `jwt_json` | `crates/json` | `parse_object` ≡ `json_object` |
| `jwt_policy` | `crates/policy` | token splitting, header, claim reading and claim checks |
| `jwt_theorems` | `crates/theorems` | theorems 1-7 as lemmas about `verify_spec` |
| `provenjwt` | root | `verify` ≡ `verify_spec` |

Conventions:

- Every function is `#[total]` and has no `requires` that a caller of `verify` could break.
- Contracts are equalities with a spec function, never one-way implications.
- A scanner takes the rest of the input as `&[u8]` and returns the rest that it leaves:
  `fn text_at(s: &[u8]) -> Option<(Vec<u8>, &[u8])>` with
  `elim result [ None ↦ text_at s.now ≡ None | Some r ↦ text_at s.now ≡ Some (r.0, r.1.now) ]`.
- `View` is `Str(Vec<u8>)`, `Strs(Vec<Vec<u8>>)`, `Nat(Vec<u8>)`, `Other`. `Nat` keeps the decimal digits, so its
  model `json_nat (decimal 0 digits)` is exact for any size, and `as_time` decides later whether it fits a `u64`.
