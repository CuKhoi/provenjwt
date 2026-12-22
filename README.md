<div align="center">

<img src="docs/hero.svg" alt="provenjwt: verify is proved equal to verify_spec for every token, configuration and time" width="900">

**A JWT verifier whose security rules are theorems, not tests.**

![status](https://img.shields.io/badge/status-research%20preview-orange)
[![release](https://img.shields.io/github/v/release/CuKhoi/provenjwt?include_prereleases)](https://github.com/CuKhoi/provenjwt/releases)
![proofs](https://img.shields.io/badge/proofs-machine%20checked-success)
![corpus](https://img.shields.io/badge/attack%20corpus-224%20cases-success)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

[See it work](#see-it-work) · [Test your own library](#test-your-own-jwt-library) · [What is proved](#what-is-proved) · [What is not](#what-is-not-proved-trusted-base) · [Building](#building) · [Tiếng Việt](README.vi.md)

</div>

A test shows that a verifier refuses the forged tokens someone thought of. provenjwt comes with a proof, checked by a machine, that it accepts a token **exactly when** a short, readable specification says so. That covers every possible token, including the ones nobody has thought of yet.

- **Proved, with no axioms.** HS256 tokens and the claims `exp`, `nbf`, `iss` and `aud`, written in [Rattle](https://github.com/anthropics/rattle), Anthropic's research language for verified programs.
- **From the key's text to the signature.** A key enters only as a JWK that says it is an HS256 secret. The proof covers that text, the choice by `kid` and the MAC in one theorem, so a public key in a JWK or PEM can't end up as an HMAC secret.
- **The proofs bite.** We planted 39 bugs in the code and the theorems, and the build refused each one.
- **Useful without Rattle.** The [165 attack tokens and 59 key sets](#test-your-own-jwt-library) are plain JSON Lines, for a JWT library in any language.

> [!WARNING]
> **Research preview. Do not use in production.** The proofs are machine-checked, but no one outside the project has reviewed the specification or the code. Rattle itself is a research preview with [known holes](https://github.com/anthropics/rattle/blob/main/rattle/docs/THREAT_MODEL.md).

## See it work

[`examples/check`](examples/check/src/main.rt) checks one token at the current time:

```rust
// {"kty":"oct","alg":"HS256","kid":"2026-12","k":"..."}
let key = read_key(jwk.as_bytes()).expect("not a JWK of an HS256 key");
let config = Config {
    allowed_algs: vec![b"HS256".to_vec()],
    keys: vec![key],
    expected_iss: Some(b"https://issuer.example".to_vec()),
    expected_aud: None,
    require_exp: true,
    leeway: 30,
    one_reading: false,
};
match verify(token.as_bytes(), &config, now) {
    Ok(claims) => ...
    Err(error) => ...
}
```

Its [test](examples/check/test.py) gives it a good token, eight bad ones, and a public key in place of the secret. It prints:

```text
a good token               accepted: {"iss": "https://issuer.example", "sub": "alice", "exp": 4102444800}
alg nOnE, no signature     refused: BadHeader
alg none, right signature  refused: BadHeader
signed with another key    refused: BadSignature
another kid                refused: UnknownKey
exp is a string            refused: BadPayload
no exp                     refused: ClaimsRejected
expired                    refused: ClaimsRejected
another issuer             refused: ClaimsRejected
a public key as the key    the server doesn't start
```

To run it, [build the toolchain](#building) first, then:

```sh
bazel build //examples/check && python3 -I examples/check/test.py bazel-bin/examples/check/check
```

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
    S -- yes --> H{"header: ≤ 4 KiB, valid JSON,<br/>no duplicate keys, alg = HS256<br/>and allowed, no crit?"}
    H -- no --> R
    H -- yes --> K{"kid names exactly<br/>one server key?"}
    K -- no --> R
    K -- yes --> M{"HMAC-SHA256(key,<br/>header.payload) = signature?"}
    M -- no --> R
    M -- yes --> C{"claims: exp/nbf are integers,<br/>time window, iss, aud?"}
    C -- no --> R
    C -- yes --> OK(["Ok(claims)"])
```

The MAC is **always** HMAC-SHA256. The header's `alg` is checked against the server's allow list, but it never chooses the algorithm. Its `kid` chooses among the server's own keys, and nothing else.

### Keys

`read_key` is the only way to make a key. It takes the text of one JWK and refuses it unless it says `"kty":"oct"` and `"alg":"HS256"`, may verify signatures (`use`, `key_ops`), and holds a secret of at least 32 bytes.

With **several keys**, the token's `kid` must be that of exactly one. A missing, unknown or repeated `kid` refuses the token: no key is tried because it might fit. With a **single key**, a `kid` missing on either side is fine, and two different ones are not.

## What is proved

`verify(token, config, now) -> Result<Claims, Error>` is proved equal to a short specification, [`verify_spec`](crates/spec/specs/Lib.antt), for every token, configuration and time. The theorems below follow from it. Their exact statements are in [`Statements.antt`](crates/theorems/specs/Statements.antt). In plain words:

| # | Theorem |
|---|---|
| 1 | **The server picks the algorithm.** `Ok` ⇒ the header's `alg` is byte-for-byte in `config.allowed_algs`, and the header never changes the algorithm actually used. |
| 2 | **`none` is never accepted.** No case variant of `none` is accepted, and neither is any token with an empty signature. |
| 3 | **One key, and the right one.** `Ok` ⇒ the key is the only one the token's `kid` names, or the server's only key, and its secret has at least 32 bytes (RFC 7518 §3.2). |
| 4 | **The signature is correct.** `Ok` ⇒ signature = HMAC-SHA256(that key's secret, `header_b64 "." payload_b64`), over the token's own bytes. |
| 4b | **No key confusion.** If every server key was read by `read_key`, then `Ok` ⇒ that secret is the decoded `k` of a JWK that says `oct` and `HS256`. A JWK of another type, such as a public RSA key, never becomes a key. |
| 5 | **Claims fail closed.** If `exp`/`nbf` is present but is not a JSON integer ⇒ `Err`, never "skip". With `require_exp`, a token without `exp` ⇒ `Err`. `Ok` ⇒ `now < exp + leeway` and `nbf ≤ now + leeway`. |
| 6 | **Exactly the spec.** `Ok` ⇔ every rule above holds. This is an equality with a short, readable specification, not a list of one-way checks. |
| 7 | **Total.** `verify` is `#[total]`: it never panics and always terminates, for **every** byte string, with no `requires`. It can still abort if the machine runs out of memory or stack. |
| 8 | **One reading (opt-in).** With `one_reading: true`, `Ok` ⇒ every JSON reader that makes any of the choices RFC 8259 leaves open, and allows 32 levels of nesting, reads the payload as the same claims. The model of a reader and what it assumes are in [docs/one-reading.md](docs/one-reading.md). It refuses any number that is not an integer of magnitude below 2^53. |

The specification is meant to be read. This is all of its rule for `alg`: it must be a string, it must be `HS256`, and the server must allow it. Everything else is refused, and that includes a missing `alg`.

```haskell
alg_ok allowed (Some (json_string alg)) = same alg hs256 && contains allowed alg
alg_ok _ _ = false
```

The specification itself, not a theorem about it, fixes what counts as base64url and JSON: canonical base64url only, strict UTF-8, no duplicate keys at any depth, at most 32 levels, at most 64 KiB for a token and 4 KiB for its header. That no accepted object has a duplicate key, at any depth, is a theorem too. A header with `cty: "JWT"` (a nested JWT) is refused.

Scope: verification only, compact JWS, HS256, one JWK per key (no JWK Set documents, no fetching), and the claims `exp`, `nbf`, `iss`, `aud`. EdDSA comes later. RSA and JWE are out of scope.

## Test your own JWT library

You need neither Rattle nor a build. Clone the repository and fill in one function:

```python
import json

def accepts(token, key, config):
    """Call your library here. Return True if it accepts the token."""
    raise NotImplementedError

for line in open("attacks/tokens.jsonl"):
    case = json.loads(line)
    config = case["config"]
    if "token" not in case:  # the two large ones, see attacks/README.md
        continue
    key = config["public_key_jwk"] or config["public_key_pem"] or bytes.fromhex(config["key_hex"])
    verdict = "accept" if accepts(case["token"], key, config) else "reject"
    if verdict != case["expected"]:
        print(case["profile"], case["id"], case["reason"])
```

Set your library's clock to `config["now"]`, since the tokens have fixed dates. Then read the output by its first word:

- `rfc`: a standard or a published security fix decides the answer, so a difference is worth a close look.
- `strict`: provenjwt is stricter than the standard here, and your library may well be right to differ.

If you find a **new** bypass in someone else's library, report it privately to its maintainers first.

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

**Key sets.** [`attacks/keysets.jsonl`](attacks/README.md#key-sets) has 59 more cases that give the library a set of keys instead of one: rotation, missing, unknown and repeated `kid`s, JWKs meant for something else, and public keys in 14 forms used as an HMAC secret. PyJWT ([DER](https://github.com/advisories/GHSA-p4g4-x82p-q773), [BOM](https://github.com/advisories/GHSA-r6x4-923q-g947), [JWK containers](https://github.com/advisories/GHSA-w2cx-738m-mc7w)), [fast-jwt](https://github.com/advisories/GHSA-ww5h-9m49-7xx4) and [Authlib](https://github.com/advisories/GHSA-7vr2-2fgp-9w7p) each blocked that attack for some forms and had to come back for others. Each public key comes with a control token that its private key signed, which separates real algorithm confusion from a text that the library never took for a public key. [Authlib's security policy](https://docs.authlib.org/en/latest/community/security.html#not-a-vulnerability) draws the line in the same place. The [bench](bench/README.md) can run these cases on all its libraries; we haven't published a table of results.

The format is described in [`attacks/SCHEMA.md`](attacks/SCHEMA.md), and each case in [`attacks/README.md`](attacks/README.md). We ran the 165 tokens on provenjwt and on 11 versions of 6 popular libraries: see the [results](bench/results/RESULTS.md).

## What the caller must do

`Ok` means that the rules above hold, and no more than that.

- **Set `require_exp: true`** unless you want tokens that never expire. RFC 7519 makes `exp` optional.
- **Name the issuer.** With `expected_iss: None`, any `iss` passes and is returned as it stands.
- **Check your own claims.** `claims.payload` is one valid JSON object, but the types of `sub`, `iat` and the rest are not checked.
- **Use one key for one kind of token.** `typ` is not read or returned.
- **Use a random, secret key.** `read_key` refuses a public key in its own format, but it believes what the JWK says. If someone writes the bytes of a public key or a password into the `k` of an `oct` JWK, it can't tell.
- **Give each key its own `kid`** if you have several, and put it in your tokens.
- **Don't show the `Error` to the sender.** `UnknownKey` tells which `kid`s you have.
- **Pass the right time, and a small `leeway`.** Both are in seconds, and neither has a limit.

## What is NOT proved (trusted base)

A proof is only as good as what it rests on. We trust:

- **AnTT**, the proof checker (its kernel, elaborator and cache).
- **Rattle's front end**, which lowers source code to MIR. Proofs are about MIR.
- **The model of x86-64 and Linux** that the proofs end at. Its match with real hardware is tested, not proved.
- **The `rattle` executable and its bootstrap**, plus Bazel and the build rules.
- **Third-party crates `sha256` and `hmac`** from [apenugon/rattle-seeds](https://github.com/apenugon/rattle-seeds) (Apache-2.0, pinned to commit `93962b78`). We use their proofs and do not rewrite them. Our [audit of their specifications](docs/seeds-audit.md) ran a Python transliteration against `hashlib`/`hmac` and RFC 4231: 318 of 318 checks passed. Their proofs build on our machine with no axioms reported, RFC 4231 test cases 1-7 pass, and a one-byte change to the HMAC pad makes the proof fail.
- **HMAC-SHA256 itself.** We prove that the signature is the MAC. That nobody can make one without the key is a cryptographic assumption.
- **Constant-time comparison.** Rattle cannot prove timing properties. The comparison reads every byte whatever the outcome, and [a timing test](tests/timing/run.py) in the manner of dudect found no leak on one machine (Xeon Gold 6148), in the default and the `o3` build: neither the place of a wrong byte nor the bits of the key changed the time measurably. Reading a JWK does take time that depends on its text, so do it at start-up, not per request. The same test does find the leak of a comparison that stops early. That is evidence, not proof.

No axioms are used, and no module is built with `--unproved`.

The contract of `verify` is a statement about Rattle's MIR. A program that uses it gets its own verdict about its machine code, and that verdict promises only what the program's `main` promises. Our corpus runner promises memory safety there, not which tokens it accepts. Error kinds are not specified: only acceptance and the returned claims are.

## How far the proofs reach

| Crate | Proved |
|---|---|
| [`provenjwt`](src/lib.rt) | `verify` ≡ `verify_spec` |
| [`jwt_theorems`](crates/theorems) | theorems 1-6 and 8 from the specification, and that no two accepted base64url texts stand for the same bytes |
| [`jwt_policy`](crates/policy) | token splitting, header rules, reading a JWK, choosing the key, claim reading and claim checks |
| [`jwt_json`](crates/json), [`jwt_scan`](crates/scan), [`jwt_view`](crates/view) | the strict JSON parser |
| [`jwt_base64url`](crates/base64url), [`jwt_bytes`](crates/bytes) | strict decoding, byte comparison |
| `hmac`, `sha256` | third party, see above |

Theorem 7 is `#[total]` on every function. To test that the proofs bind, we planted 39 bugs (a skipped check, a `kty` that isn't looked at, a repeated `kid` that is accepted, an off-by-one in `exp`, a depth limit of 33, a weakened theorem and so on), and the build refused each one. `verify` also gives the expected answer on all 165 tokens and 59 key sets of the corpus. A theorem about keys rests on one more thing: that `read_key` made every key. Its fields are private, so other code has no way to make one, but that is a rule of the language and not part of the theorem.

```sh
bazel build //...                                                        # checks every proof
python3 -I tests/corpus/run.py bazel-bin/tests/corpus/corpus          # the attack corpus
```

## Related work

provenjwt is not the first verified JWT verifier. These are the closest ones we found in December 2026. We read their sources and did not build their proofs.

- [EthLib](https://github.com/ethereum/EthLib/blob/master/EthLib/Engine/Proofs/Jwt.lean) (Lean) proves that an accepted Engine API token carries the right HMAC, with its JSON reader. [exunique](https://github.com/quinneydavid/exunique) (Rattle) proves an HS256 verifier equal to its model, JSON included. Both take one raw key.
- [lean-auth](https://github.com/pb64-lean/lean-auth) and [lanes](https://github.com/tacitresearch/lanes) (Lean) prove key selection by `kid` for public-key algorithms, and take the signature check as given.
- [aegaeon](https://github.com/codetakt/aegaeon) (F*) and [rattle-jose](https://github.com/mikekelly/rattle-jose) (Rattle) cover other parts of JOSE.

What we did not find elsewhere is one theorem that goes from the text of a JWK, through the choice by `kid`, to HMAC-SHA256 with nothing assumed in between. If you know of one, please open an issue.

## What comes next


- EdDSA signatures.
- A way to call `verify` from Python, Node or Go.
- A review of the specification by someone outside the project. **If you know JWT or formal methods, this is the most useful thing you can do**: start with [`Policy.antt`](crates/spec/specs/Policy.antt).

## Building

Rattle only runs on x86-64 Linux with AVX2. It needs 16 GiB of memory (32 GiB to bootstrap the compiler). There is no official prebuilt Rattle binary: build it from [anthropics/rattle](https://github.com/anthropics/rattle) only, and avoid look-alike repositories. [`tools/rattle-build/`](tools/rattle-build/) is a container recipe that bootstraps the toolchain at a pinned commit, without root and without network access to the host.

## Contributing and security

Issues and ideas are welcome. Please don't open a public issue for a security problem: use GitHub's private vulnerability reporting.

## License and affiliation

[Apache-2.0](LICENSE). This is an independent community project. It is **not** affiliated with, endorsed by or sponsored by Anthropic. "Rattle" refers to Anthropic's open-source research language, which this project uses.
