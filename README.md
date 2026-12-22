<div align="center">

# provenjwt

**A JWT verifier whose security rules are theorems, not tests.**

HS256 · compact JWS · written in [Rattle](https://github.com/anthropics/rattle), with proofs checked by AnTT

![status](https://img.shields.io/badge/status-research%20preview-orange)
![proofs](https://img.shields.io/badge/proofs-machine%20checked-success)
![corpus](https://img.shields.io/badge/attack%20corpus-165%20cases-success)
![license](https://img.shields.io/badge/license-Apache--2.0-blue)
![platform](https://img.shields.io/badge/platform-x86--64%20Linux-informational)

[Why](#why) · [What is proved](#what-is-proved) · [Trusted base](#what-is-not-proved-trusted-base) · [Status](#status) · [Attack corpus](#attack-corpus) · [Tiếng Việt](README.vi.md)

</div>

> [!WARNING]
> **Research preview. Do not use in production.** The proofs are machine-checked, but no one outside the project has reviewed the specification or the code. Rattle itself is a research preview with [known holes](https://github.com/anthropics/rattle/blob/main/rattle/docs/THREAT_MODEL.md).

---

## Why

In 2026, many JWT CVEs shared one root cause: the library let the **attacker-controlled header** decide how the signature is checked.

| CVE | Library | What went wrong | Advisory |
|---|---|---|---|
| CVE-2026-22817 | Hono | Algorithm confusion through an unsafe default | [GHSA-f67f-6cw9-8mq4](https://github.com/advisories/GHSA-f67f-6cw9-8mq4) |
| CVE-2026-44699 | libjwt | RSA JWK without `alg` → HMAC with a 0-byte key → forged tokens | [GHSA-q843-6q5f-w55g](https://github.com/benmcollins/libjwt/security/advisories/GHSA-q843-6q5f-w55g) |
| CVE-2026-48526 | PyJWT | A public JWK accepted as the HMAC secret | [GHSA-xgmm-8j9v-c9wx](https://github.com/advisories/GHSA-xgmm-8j9v-c9wx) |
| CVE-2026-25537 | jsonwebtoken (Rust) | `exp`/`nbf` with the wrong JSON type → the check is skipped | [GHSA-h395-gr6q-cpjc](https://github.com/advisories/GHSA-h395-gr6q-cpjc) |
| CVE-2026-5430 | WSO2 | An algorithm outside the configured list is accepted | [GHSA-j7vh-5w8q-4m4x](https://github.com/advisories/GHSA-j7vh-5w8q-4m4x) |

There are also the classic `"alg": "nOnE"` / `"NONE"` variants, which slip past case-sensitive filters.

Each of these was fixed by a patch and a regression test. provenjwt takes another route. The rules are stated once as a small specification, and the compiler **proves** that the code obeys them for **every** possible input string.

## How a token is checked

```mermaid
flowchart LR
    T["token bytes"] --> L{"≤ 64 KiB?"}
    L -- no --> R(["Err"])
    L -- yes --> S{"exactly 3 parts,<br/>strict base64url?"}
    S -- no --> R
    S -- yes --> K{"key ≥ 32 bytes?"}
    K -- no --> R
    K -- yes --> M{"HMAC-SHA256(config.key,<br/>header.payload) = signature?"}
    M -- no --> R
    M -- yes --> H{"header: valid JSON, no duplicate keys,<br/>alg = HS256 and allowed, no crit?"}
    H -- no --> R
    H -- yes --> C{"claims: exp/nbf are integers,<br/>time window, iss, aud?"}
    C -- no --> R
    C -- yes --> OK(["Ok(claims)"])
```

The MAC is **always** HMAC-SHA256 with `config.key`. The header's `alg` is checked against the server's allow list, but it never chooses the algorithm.

## What is proved

`verify(token, config, now) -> Result<Claims, Error>` is proved equal to a short specification, [`verify_spec`](crates/spec/specs/Lib.antt), for every token, configuration and time. The theorems below follow from it. Their exact statements are in [`Statements.antt`](crates/theorems/specs/Statements.antt). In plain words:

| # | Theorem |
|---|---|
| 1 | **The server picks the algorithm.** `Ok` ⇒ the header's `alg` is byte-for-byte in `config.allowed_algs`, and the header never changes the algorithm actually used. |
| 2 | **`none` is never accepted.** No case variant of `none` is accepted, and neither is any token with an empty signature. |
| 3 | **The key is long enough.** `Ok` ⇒ the HMAC key is at least 32 bytes (RFC 7518 §3.2) and is exactly `config.key`. |
| 4 | **The signature is correct.** `Ok` ⇒ signature = HMAC-SHA256(`config.key`, `header_b64 "." payload_b64`), over the token's own bytes. |
| 5 | **Claims fail closed.** If `exp`/`nbf` is present but is not a JSON integer ⇒ `Err`, never "skip". With `require_exp`, a token without `exp` ⇒ `Err`. `Ok` ⇒ `now < exp + leeway` and `nbf ≤ now + leeway`. |
| 6 | **Exactly the spec.** `Ok` ⇔ every rule above holds. This is an equality with a short, readable specification, not a list of one-way checks. |
| 7 | **Total.** `verify` is `#[total]`: it never panics and always terminates, for **every** byte string, with no `requires`. It can still abort if the machine runs out of memory or stack. |

The specification itself, not a theorem about it, fixes what counts as base64url and JSON: canonical base64url only, strict UTF-8, no duplicate keys at any depth, at most 32 levels, at most 64 KiB for a token. That no accepted object has a duplicate key, at any depth, is a theorem too. A header with `cty: "JWT"` (a nested JWT) is refused.

v0.1 scope: verification only, compact JWS, HS256, and the claims `exp`, `nbf`, `iss`, `aud`. EdDSA comes later. RSA and JWE are out of scope.

## What the caller must do

`Ok` means that the rules above hold, and no more than that.

- **Set `require_exp: true`** unless you want tokens that never expire. RFC 7519 makes `exp` optional.
- **Name the issuer.** With `expected_iss: None`, any `iss` passes and is returned as it stands.
- **Check your own claims.** `claims.payload` is one valid JSON object, but the types of `sub`, `iat` and the rest are not checked.
- **Use one key for one kind of token.** `typ` is not read or returned.
- **Use a random, secret key.** Only its length is checked. A public key or a password configured as `config.key` lets others sign. The [bench](bench/results/RESULTS.md) shows this: cases 050 and 052 give provenjwt a public key as its secret, and it accepts the forged token.
- **Pass the right time, and a small `leeway`.** Both are in seconds, and neither has a limit.

## What is NOT proved (trusted base)

A proof is only as good as what it rests on. We trust:

- **AnTT**, the proof checker (its kernel, elaborator and cache).
- **Rattle's front end**, which lowers source code to MIR. Proofs are about MIR.
- **The model of x86-64 and Linux** that the proofs end at. Its match with real hardware is tested, not proved.
- **The `rattle` executable and its bootstrap**, plus Bazel and the build rules.
- **Third-party crates `sha256` and `hmac`** from [apenugon/rattle-seeds](https://github.com/apenugon/rattle-seeds) (Apache-2.0, pinned to commit `93962b78`). We use their proofs and do not rewrite them. Our [audit of their specifications](docs/seeds-audit.md) ran a Python transliteration against `hashlib`/`hmac` and RFC 4231: 318 of 318 checks passed. Their proofs build on our machine with no axioms reported, RFC 4231 test cases 1-7 pass, and a one-byte change to the HMAC pad makes the proof fail.
- **HMAC-SHA256 itself.** We prove that the signature is the MAC. That nobody can make one without the key is a cryptographic assumption.
- **Constant-time comparison.** Rattle cannot prove timing properties. The comparison reads every byte whatever the outcome, and [a timing test](tests/timing/run.py) in the manner of dudect found no leak on one machine (Xeon Gold 6148), in the default and the `o3` build: neither the place of a wrong byte nor the bits of the key changed the time measurably. The same test does find the leak of a comparison that stops early. That is evidence, not proof.

No axioms are used, and no module is built with `--unproved`.

The contract of `verify` is a statement about Rattle's MIR. A program that uses it gets its own verdict about its machine code, and that verdict promises only what the program's `main` promises. Our corpus runner promises memory safety there, not which tokens it accepts. Error kinds are not specified: only acceptance and the returned claims are.

## Status

| Phase | What | State |
|---|---|---|
| 0 | Environment: build Rattle from source, survey reusable primitives | 🟢 Rattle built (stages 4 and 5 byte-identical); `sha256` and `hmac` build with proofs |
| 1 | Specification in AnTT and its plain-language review | 🟢 Approved |
| 2 | Implementation and proofs | 🟢 `verify` ≡ `verify_spec`, all functions total, no axioms |
| 3 | Attack corpus, and an optional bench against popular libraries | 🟢 Corpus: 165 cases · 🟢 bench: [results](bench/results/RESULTS.md) |
| 4 | Documentation | 🟢 This page |

| Crate | Proved |
|---|---|
| [`provenjwt`](src/lib.rt) | `verify` ≡ `verify_spec` |
| [`jwt_theorems`](crates/theorems) | theorems 1-6 from `verify_spec`, and that no two accepted base64url texts stand for the same bytes |
| [`jwt_policy`](crates/policy) | token splitting, header rules, claim reading and claim checks |
| [`jwt_json`](crates/json), [`jwt_scan`](crates/scan), [`jwt_view`](crates/view) | the strict JSON parser |
| [`jwt_base64url`](crates/base64url), [`jwt_bytes`](crates/bytes) | strict decoding, byte comparison |
| `hmac`, `sha256` | third party, see above |

Theorem 7 is `#[total]` on every function. To test that the proofs bind, we planted 21 bugs (a skipped check, an off-by-one in `exp`, a depth limit of 33, a weakened theorem and so on), and the build refused each one. `verify` also gives the expected answer on all 165 tokens of the corpus.

```sh
bazel build //...                                                        # checks every proof
bazel build //tests/corpus && python3 -I tests/corpus/run.py bazel-bin/tests/corpus/corpus
```

## Attack corpus

[`attacks/`](attacks/) is a language-independent set of tokens, as JSON Lines, so anyone can test **their own** JWT library. Each line holds:
- a token;
- the verifier configuration;
- the expected result, `accept` or `reject`;
- the CVE or RFC rule behind it.

The format is described in [`attacks/SCHEMA.md`](attacks/SCHEMA.md).

| Category | Cases | Examples |
|---|---:|---|
| claims | 46 | `exp` as a string, a float, negative, ≥ 2⁶⁴; time window edges; `iss`/`aud` |
| alg | 24 | `none`, `nOnE`, `hs256`, `HS256 `, a missing `alg`, a non-string `alg`, `HS384` outside the list |
| json | 24 | duplicate keys, trailing garbage, invalid UTF-8, `\u0000`, depth 32 / 33 |
| structure | 20 | 1, 2, 4 or 5 parts, empty parts, whitespace, `crit`, `cty` |
| key | 16 | an empty key, a 31-byte key, a public JWK or PEM used as the HMAC secret |
| encoding | 13 | padding, the `+`/`/` alphabet, non-canonical trailing bits |
| signature | 11 | an empty signature, 31 or 33 bytes, a wrong MAC |
| benign | 7 | valid tokens that **must** be accepted |
| size | 4 | 64 KiB edge, 1 MiB, 16 MiB (large ones generated on demand) |

```sh
python3 -I attacks/generate.py --check        # regenerate and compare byte for byte
python3 -I attacks/generate.py --large /tmp/t # write the 1 MiB / 16 MiB tokens
```

Some verdicts are provenjwt's own choices and are stricter than some RFC-compliant libraries. For example, `exp: 1.7e9` is rejected. [`attacks/README.md`](attacks/README.md) flags each of these choices.

## Building

Rattle only runs on x86-64 Linux with AVX2. It needs 16 GiB of memory (32 GiB to bootstrap the compiler). There is no official prebuilt Rattle binary: build it from [anthropics/rattle](https://github.com/anthropics/rattle) only, and avoid look-alike repositories. [`tools/rattle-build/`](tools/rattle-build/) is a container recipe that bootstraps the toolchain at a pinned commit, without root and without network access to the host.

## Contributing and security

Issues and ideas are welcome. Please don't open a public issue for a security problem: use GitHub's private vulnerability reporting.

If the corpus reveals a **new** bypass in someone else's JWT library, do not publish it. Report it privately to that library's maintainers first.

## License and affiliation

[Apache-2.0](LICENSE). This is an independent community project. It is **not** affiliated with, endorsed by or sponsored by Anthropic. "Rattle" refers to Anthropic's open-source research language, which this project uses.
