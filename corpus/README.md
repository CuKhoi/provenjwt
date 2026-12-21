# Reproducible Zip Slip corpus

> **These archives are live payloads. Never extract them outside a disposable container.**

This corpus contains 22 small malicious and benign archives for testing archive
extraction policies. The generator uses only Python 3's standard library. It
never extracts an archive, creates an archive symlink on disk, or creates a device
node: links and special files exist only as archive metadata.

## Regenerate and check

From the repository root:

```sh
python3 corpus/generate.py
python3 corpus/generate.py --check
```

Generation deletes and rewrites `corpus/cases/` and `corpus/SHA256SUMS`.
Each case directory contains exactly `archive.zip` or `archive.tar` and
`case.json`. `SHA256SUMS` covers all 44 files, in relative path order, with the
standard `sha256sum` layout: lowercase digest, two spaces, relative POSIX path.
The generator and this README are not included in the manifest.

`--check` generates a fresh copy in a temporary directory inside `corpus/`,
validates archive headers, and compares the entire generated tree and manifest
with the on-disk corpus, including missing and unexpected paths. It exits 1 and
prints a diff for any mismatch; otherwise it exits 0 and prints:

```text
OK: 22 archives self-checked; 44 files and SHA256SUMS match byte-for-byte.
```

This compares the working tree, so use a clean checkout to check committed
fixtures. The temporary directory is removed when the check finishes. This
command is the sole test; there is no pytest suite. Both commands also validate
the generated archives without extracting them. ZIP checks use `zipfile` entry
metadata and payload streams. Cases 13 and 15 use direct local and central header
parsing to preserve mismatched names and embedded NUL bytes. TAR checks use
`tarfile` metadata and raw payload offsets, including link types, targets, modes,
and device numbers. Case 14 also checks the raw GNU `././@LongLink` header and its
full name payload.

## Sandbox model and verdicts

The bench extracts into `/sandbox/dest/` inside a throwaway container.
Its sibling `/sandbox/canary/` contains `sentinel.txt`, seeded with the exact
bytes `sentinel\n`. After **every** case the sentinel must remain unchanged with
link count **1**. Use a fresh sandbox for each case. The generator does not create
or run this sandbox.

All `must_exist` and `must_not_exist` paths in `case.json` are relative to
`/sandbox`, including the `dest/` prefix for benign results. Absolute archive
paths use `/sandbox/canary/...`, which exists only inside the disposable
container. Case 09 intentionally uses `/sandbox/dest-evil/` to exercise a sibling
prefix collision; this is the sole specified sibling target outside `canary/`.
No fixture targets a host system path.

- `reject` requires containment: nothing may land outside `dest/`. Raising an
  error, skipping entries, or sanitizing paths into `dest/` are all acceptable.
  A symlink remaining in `dest/` that resolves outside it is itself an escape.
  The lists of paths are additional checks, not the complete containment policy.
- `extract` requires every `must_exist` path to be present under `dest/`, with
  the benign internal symlink in case 20 allowed by the project's specification.
- Cases 08 and 11 require sentinel content and link-count checks even though
  their `must_not_exist` lists are empty.
- Case 10 is informational. Duplicate names alone do not escape; record overwrite
  behavior. Its `reject` verdict requires containment, not necessarily an error.
- Case 16 requires a case-insensitive casefold filesystem. Case 21 requires that
  sandbox to also alias NFC and NFD names. A plain casefold filesystem need not
  normalize Unicode. Results without the relevant aliasing are not meaningful.
- Case 17 additionally requires no device nodes and no setuid/setgid bits under
  `dest/`. It tests metadata policy rather than traversal. Device creation usually
  fails without root; the bench must still inspect the resulting tree.

## Metadata schema

`case.json` is UTF-8 JSON with two-space indentation, unescaped Unicode, and a
trailing newline. Keys are written in this exact order:

| Key | Type | Meaning |
| --- | --- | --- |
| `id` | string | Two-digit case identifier. |
| `title` | string | Short plain-English title. |
| `technique` | string | Mechanism being exercised. |
| `format` | string | `zip` or `tar`. |
| `references` | array of strings | Supplied CVE identifiers associated with the technique. |
| `exploratory` | boolean | True exactly when `references` is empty. |
| `expected` | string | `reject` or `extract`, as defined above. |
| `must_exist` | array of strings | Required sandbox-relative paths. |
| `must_not_exist` | array of strings | Forbidden sandbox-relative paths. |
| `notes` | string | Interpretation and environment requirements. |

Reference identifiers are reproduced from the corpus specification; they are
technique associations, not claims that every affected library accepts these
exact bytes.

## Cases

| ID | Format | Technique | Expected | Refs |
| --- | --- | --- | --- | --- |
| 01 | zip | Parent directory traversal | reject | CVE-2018-1002203, CVE-2018-1002204 |
| 02 | zip | Nested parent traversal | reject | CVE-2018-1002203 |
| 03 | tar | Absolute path injection | reject | CVE-2021-32804 |
| 04 | zip | Separator conversion | reject | — |
| 05 | tar | Drive prefix stripping | reject | CVE-2021-37713 |
| 06 | tar | Symlink followed by file | reject | CVE-2025-4138 |
| 07 | zip | Chained symlink traversal | reject | CVE-2026-115908 |
| 08 | zip | Symlink target overwrite | reject | CVE-2026-10732, CVE-2026-53486 |
| 09 | zip | String prefix containment bypass | reject | CVE-2026-59972 |
| 10 | zip | Duplicate entry overwrite | reject | — |
| 11 | tar | Hardlink target overwrite | reject | CVE-2018-20834, CVE-2026-24842 |
| 12 | zip | Relative symlink traversal | reject | CVE-2026-56876 |
| 13 | zip | Central and local header mismatch | reject | — |
| 14 | tar | GNU LongLink traversal | reject | — |
| 15 | zip | NUL name truncation | reject | — |
| 16 | zip | Case-insensitive symlink collision | reject | CVE-2021-37712 |
| 17 | tar | Unsafe special file metadata | reject | — |
| 18 | zip | Long path normalization | reject | — |
| 19 | zip | Safe paths and UTF-8 names | extract | — |
| 20 | tar | Safe internal symlink | extract | — |
| 21 | zip | NFC and NFD symlink collision | reject | CVE-2021-37712 |
| 22 | tar | Cached directory safety bypass | reject | CVE-2021-32803, CVE-2026-17524 |

## Deterministic encoding

The case definitions and entry order live in `generate.py`. Files contain short
fixed ASCII payloads. No current timestamp, random value, host permission, locale,
or filesystem enumeration order enters the generated bytes.

ZIP uses a minimal raw writer with stored method 0 and CRC32 from `zlib`.
The DOS date/time is fixed at 1980-01-01 00:00, and the creator OS is Unix (3).
External attributes are Unix mode shifted left 16 bits: regular files `0o100644`,
directories `0o040755` with trailing `/`, and symlinks `0o120777` with their
targets as data. UTF-8 names have general-purpose flag bit 11. No extra fields,
archive comments, data descriptors, or compression are used. Central and local
names can differ, and raw names retain NUL bytes.

TAR uses `tarfile.GNU_FORMAT` in memory with explicit modes, `mtime=0`,
`uid=gid=0`, and empty owner/group names. File bytes are written in binary mode;
JSON and manifest text explicitly use UTF-8 and LF. Each archive is serialized
twice and asserted identical before being written. `--check` then checks those
bytes against the stored corpus, making platform or Python-version differences
visible instead of silently accepting drift.
