# Library bench

This bench runs the provenjwt attack corpus (`attacks/tokens.jsonl`, format in
`attacks/SCHEMA.md`) against widely used JWT libraries. Each library is
configured the way its own docs recommend. Most libraries run at two pinned
versions: the latest release, and the last release before a published fix.
The point is to show, per corpus case, which versions include the published
fixes. It works like Wycheproof: the corpus is the test, the libraries are the
subjects.

Nothing here judges a library by provenjwt's own design choices without
saying so. Some cases encode provenjwt's strict profile (for example, HS256
only, or canonical base64url only), so a FAIL there means "behaves differently
from provenjwt" and not automatically "vulnerable". Triage decides which is
which (see the disclosure gate below).

## Running it

You need Linux with Docker and Python 3.9+. The runner uses the stdlib only.

```sh
python3 bench/run.py --list          # print the plan (images, docker args); runs nothing
python3 bench/run.py --smoke         # first adapter only, on bench/fixtures/sample.jsonl
python3 bench/run.py                 # every adapter and version, on attacks/tokens.jsonl
python3 bench/run.py --jobs 4        # up to 4 containers at once (default 2, max 4)

# provenjwt itself is built with the Rattle toolchain (see the root README), not by Docker:
bazel build //tests/corpus && cp bazel-bin/tests/corpus/corpus bench/adapters/provenjwt/verify-one

python3 -I attacks/generate.py --large /tmp/pj-large   # large `size` tokens are not in the repo
python3 bench/run.py --large-dir /tmp/pj-large         # without it, token_file cases are ERROR
```

`--corpus attacks/keysets.jsonl --results-dir DIR` runs the key sets instead. Each adapter hands the keys to its
library in every way that the library documents, and a case counts as accepted if any of them accepts. For a
public key, the detail says whether the library also accepted the control token (see `attacks/SCHEMA.md`).

Other options: `--corpus PATH`, `--versions PATH`, `--known PATH`, `--results-dir DIR`.
With `--large-dir`, the runner checks every `token_file` against its `token_sha256`
before it starts.

What a run does:

1. It builds one image per adapter and version: `docker build --build-arg VERSION=<v>`,
   tagged `pj-bench-<adapter>:<v>`. The build is the only step with network
   access, because it downloads the pinned package. Each Dockerfile checks
   that the installed version is exactly the pinned one.
2. It starts one container per image (`docker run --interactive --rm`). The
   container gets the whole corpus on stdin and prints one JSON line per case:
   `{"id", "outcome": "accepted"|"rejected"|"error", "detail"}`.
3. It sorts each case into one of these verdicts:

   | Verdict | Meaning |
   |---|---|
   | `PASS` | The outcome matches `expected`. |
   | `FAIL-ACCEPTED` | Expected reject, but the library accepted. |
   | `FAIL-REJECTED` | Expected accept, but the library rejected. |
   | `KNOWN-ADVISORY` | A FAIL-ACCEPTED that a published advisory covers (`known_advisories.json`). The cell links the advisory. |
   | `KNOWN` | A FAIL-ACCEPTED with no advisory that is already public as an issue, PR, changelog entry or documented behavior (`known_public.json`). The cell links it. |
   | `STRICT-DIFF` | A FAIL-ACCEPTED or FAIL-REJECTED on a case with `profile: "strict"`: the library differs from provenjwt's stricter-than-RFC profile. Reported publicly, not treated as a bypass. |
   | `ERROR` | No verdict. Causes: the adapter could not run the case, the case is missing from the output (crash, OOM, timeout), or the clock could not be injected. |

4. It applies the disclosure gate, then writes `bench/results/RESULTS.md` (a
   table of cases × library@version) and `bench/results/results.json`. The
   JSON holds every outcome and detail, plus the library versions, the image
   IDs, the date in UTC, and the machine (uname, CPU model).

Progress lines go to stderr. Container names start with `pj-bench-` and are
unique per run. On exit, and on SIGINT or SIGTERM, the runner removes the
containers it started (tracked by name) and any other container whose name
starts with `pj-bench-`.

## Isolation

The corpus is hostile input by design, and the libraries under test are
third-party code. Every container runs with these flags (see `ISOLATION` in
`run.py`; `test_run.py` checks each one):

| Flag | Why |
|---|---|
| `--network none` | No outbound traffic. A library cannot fetch a JWKS or `jku`/`x5u` URL, and nothing can leak data. |
| `--read-only` | The root filesystem cannot be changed, so a run cannot alter the image or leave state for the next case. |
| `--tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m` | Gives libraries that need scratch space a small, non-executable, size-capped `/tmp`. |
| `--cap-drop ALL` | Drops every Linux capability. A JWT verifier needs none. |
| `--security-opt no-new-privileges` | Blocks privilege gain through setuid binaries. |
| `--user 10001:10001` | Runs as an unprivileged user that owns no host files, not as root. |
| `--pids-limit 128` | Stops a fork bomb. |
| `--memory 512m --memory-swap 512m` | Caps memory with no swap, so oversized-token cases fail fast as OOM instead of swapping the host. |
| `--cpus 1` | One CPU per container, so `--jobs` sets the host load. |
| `--mount ...,target=/corpus/tokens.jsonl,readonly` | The corpus file, read-only. The adapter reads the cases from stdin; the mount is there for inspection. |
| `--mount ...,target=/large,readonly` | Only with `--large-dir`: the generated large tokens, read-only. These two are the only host paths inside the container. |
| 120 s timeout | A hung container is killed (`docker rm -f`). Its unfinished cases become `ERROR`. |

Never added: `--privileged`, `/var/run/docker.sock`, any `-v` or other `--mount`,
`--cap-add`, or host namespaces (`--pid`, `--ipc`, `--network host`). Note that
`docker build` still has network access; that is how the pinned packages are
installed.

## Libraries and versions

`versions.json` lists each pin, where its version came from (registry API or
`gh api /advisories`), and the advisory it predates. Pins are exact (`==`,
exact npm version, `=` in Cargo). Vulnerable pins come only from advisories
that a compact HS256 JWS can reach, with an explicit algorithm allow list and
a key passed in directly. Advisories about JWE, JWKS clients, DoS, or OAuth
flows are not used.

Transitive dependencies and base images (`python:3.12-slim-bookworm`,
`node:22-bookworm-slim`, `rust:1.88-slim-bookworm`) are resolved at build
time. `results.json` records the image ID of each run, so a published table
can be traced to the exact image.

## How each adapter is configured

All adapters follow the same rules:

- `config.allowed_algs` is the algorithm allow list.
- The key is `public_key_jwk` (the JWK JSON text) or `public_key_pem` when
  one of them is non-empty (the confusion cases); otherwise it is the bytes of
  `key_hex`. Libraries that take any string as a key (PyJWT, python-jose,
  Authlib, jsonwebtoken, provenjwt) get the text as-is, as a confused app would pass it.
  Libraries that need a typed key load it their documented way: jose uses
  `createPublicKey` (PEM or `format: 'jwk'`), and the Rust crate uses
  `DecodingKey::from_rsa_pem`/`from_ec_pem`/`from_ed_pem` or `from_jwk`.
- `config.leeway` is passed as the library's leeway or clock tolerance.
- `expected_iss` and `expected_aud` are checked only when they are not null.

Any exception thrown by the library is `rejected` (fail closed). `error` is
used only for problems on the adapter side.

| Adapter | Call | How `config.now` reaches the library |
|---|---|---|
| `pyjwt` | `jwt.decode(token, key, algorithms=..., leeway=..., issuer=..., audience=...)` | PyJWT has no `now` parameter. The adapter replaces the module-level `datetime` in `jwt.api_jwt` with a frozen subclass. |
| `python-jose` | `jose.jwt.decode(..., options={"leeway": ...})` | Same approach, applied to `jose.jwt`. |
| `authlib` | `JsonWebToken(algs).decode(...)`, then `claims.validate(now=..., leeway=...)` | `validate(now=...)`. `decode()` alone does not check claims. |
| `node-jsonwebtoken` | `jwt.verify(token, key, {algorithms, clockTimestamp, clockTolerance})` | `clockTimestamp` |
| `node-jose` | `jwtVerify(token, key, {algorithms, currentDate, clockTolerance})`; a PEM is passed as a `KeyObject` | `currentDate` |
| `rust-jsonwebtoken` | `decode::<Value>(token, &key, &Validation)` with `validate_nbf = true` | No parameter. The adapter has its own `clock_gettime`, which std's `SystemTime::now` then calls instead of libc's. |
| `provenjwt` | `verify(token, &config, now)`, in the proved `//tests/corpus` binary | The `now` argument |

If the frozen-clock patch point is missing in some future version, the Python
adapters report `error` / `clock not injectable` for a case whose verdict depends on it. Known side effects of following each
library's docs:

- The Rust crate requires `exp` and ignores `nbf` by default. The adapter sets both as the case asks,
  because the corpus says whether `exp` is required and expects `nbf` to be checked.
- jsonwebtoken (Node) has no option to require `exp`, so cases 209 and 210 are `ERROR` there.
- python-jose skips the audience check when the token has no `aud`.

The bench reports both behaviours as-is.

## Adding an adapter

1. Create `bench/adapters/<name>/` with a `Dockerfile`.
   - The build context is `bench/adapters`, so the Dockerfile can copy
     `_common/pycommon.py` or `_common/common.mjs`.
   - It must take `ARG VERSION`, install exactly that version, and fail the
     build if the installed version differs.
   - It must run as `USER 10001:10001`.
2. Read JSONL cases on stdin and print one result line per case. In Python or
   Node, reuse `run()` from `_common`; you only write `verify(token, key, cfg)`,
   which raises to reject.
3. Configure the library as its docs recommend, and inject `config.now` if the
   API allows it.
4. Add the library to `versions.json`. Look the versions up (registry API,
   `gh api '/advisories?ecosystem=...&affects=...'`); never guess them.
5. Run `python3 bench/run.py --list`, then check the adapter outside Docker
   against `bench/fixtures/sample.jsonl`. The valid fixture token expires one
   hour after `config.now`, which is in 2023. A library that ignores the
   injected clock therefore rejects it, and you can see that clock injection
   works.

## Disclosure gate

A `FAIL-ACCEPTED` means a library accepted a token that it should have
rejected. If no public advisory already covers it, it may be an undisclosed
vulnerability, and publishing the table would disclose it.

`known_advisories.json` lists the `{library, version, case_id, advisory}`
entries that a public advisory covers. An entry is added only after checking
three things:

- the pinned version falls inside the advisory's affected range;
- the case reproduces what the advisory describes;
- the patched release behaves differently.

If anything is uncertain, the entry stays out, and the gate stays closed.

`known_public.json` lists `{library, version, case_id, url, kind}` entries
for behavior that has no advisory but is already public: an issue, a pull
request, a changelog entry or documented behavior (`kind` is `issue`, `pr`,
`changelog` or `docs`). Only rows whose URL was checked go in. Publishing
them discloses nothing new.

Matching rows are shown as `KNOWN-ADVISORY` or `KNOWN` in `RESULTS.md`, each
with its link. After every run, including `--smoke`, any `FAIL-ACCEPTED` on an
`rfc` case that is in neither list is untriaged. A case without `profile` counts as
`rfc`. Misses on `strict` cases are `STRICT-DIFF`: they are not gated and
appear in `RESULTS.md`, which has a `profile` column. If there is at least one:

- The runner writes only `bench/results/UNTRIAGED.md`. That file is private
  and is listed in `bench/.gitignore`.
- It writes neither `RESULTS.md` nor `results.json`.
- It prints only `N untriaged results, see UNTRIAGED.md`, without naming any
  library.
- It exits with code 3.

### Withheld cases

`--withhold FILE` (default `bench/private/withheld.json`, used if present) is
a private JSON list of `{library, version, case_id}` rows that are not public
yet and await maintainer contact. The file names libraries, so `bench/private/`
is git-ignored. If any row in a run matches an entry, the whole case (every
library's cell) is dropped from `RESULTS.md` and `results.json`. A single line
at the top of `RESULTS.md` says `N cases withheld pending maintainer contact:
<case ids>`, without naming a library. Withheld rows do not trigger the gate;
any other untriaged row on the same case still does. Without the file (for
example on a fresh clone), nothing is withheld and those rows trip the gate.

Triage each row. If it is a real vulnerability, report it privately to the
maintainers and wait for their advisory. If it comes from provenjwt's stricter
profile, fix the corpus case or record the decision. Publish only once the
gate passes.

## Tests

```sh
python3 -I -m unittest discover -s bench -p 'test_*.py'
```

The tests mock `subprocess`, so they need no Docker. They cover
classification, the gate (exit code 3, no public files written), and the
docker argument list (every isolation flag present; no `docker.sock`, no
`--privileged`, only the read-only corpus mounts).

`python3 -I -m unittest bench/test_run.py` does not work. With `-I`, Python
never puts the current directory on `sys.path` (on 3.11+, `-I` implies `-P`),
so unittest cannot import `bench.test_run`. Use the `discover` command above.
