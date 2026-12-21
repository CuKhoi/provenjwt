# safe-extract

A test corpus and benchmark for archive path-traversal bugs ("Zip Slip"), and
the groundwork for an archive extractor written in
[Rattle](https://github.com/anthropics/rattle) with a machine-checked proof that
it never writes outside its destination directory.

> [!WARNING]
> The files under `corpus/cases/` are live attack payloads. Never extract them
> on your own machine. Use a disposable container or VM. See
> [Safety](#safety).

## Why

Zip Slip was disclosed in 2018. In 2026 it is still being found, and several
fixes have been bypassed:

| Library | Advisory | What went wrong |
|---|---|---|
| npm `decompress` | CVE-2026-10732, CVE-2026-53486 | A symlink entry followed by a regular file at the same path writes through the link. Bypasses the CVE-2020-12265 fix. No upstream fix. |
| npm `extract-zip` | CVE-2026-56876 | Symlink targets are not validated. No upstream fix. |
| npm `unzipper` | CVE-2026-59972 | The containment check is a string prefix test, so `/tmp/dest-evil` passes for `/tmp/dest`. Bypasses the CVE-2018-1002203 fix. Fixed in 0.12.5. |
| npm `zip-lib` | CVE-2026-17524 | A cache used during path validation can be poisoned. Fixed in 1.1.0. |
| Rust `zip` | CVE-2026-115908 | `ZipArchive::extract` checks symlink targets lexically. Fixed in 9.0.0. |
| C++ `bit7z` | CVE-2026-27117 | Path traversal on extraction. Fixed in 4.0.11. |
| Swift `apple/containerization` | CVE-2026-20613 | No path validation on extraction. Fixed in 0.21.0 by resolving paths through directory file descriptors (`openat`, `O_NOFOLLOW`). |

Every advisory above was checked against the GitHub Advisory Database. Details
and links are in [docs/prior-art.md](docs/prior-art.md).

The pattern repeats: each fix closes one spelling of the attack and leaves
the next one open. Tests written after the fact cannot settle the question.
A proof can.

## Status

| Part | State |
|---|---|
| `corpus/`: 22 reproducible attack and control archives | Done |
| `bench/`: run the corpus against popular extraction libraries | In progress |
| `rattle/`: a verified extractor in Rattle | Planned |

## Quick start

Requirements: Python 3.10 or newer. No third-party packages.

```sh
git clone https://github.com/CuKhoi/safe-extract.git
cd safe-extract
python3 corpus/generate.py --check
```

`--check` rebuilds every archive in a temporary directory and compares it byte
for byte with the committed files. It reads archive headers only and never
extracts anything. It passes on Python 3.10 through 3.14, on macOS and Linux.

To rebuild the corpus after changing a case:

```sh
python3 corpus/generate.py
```

## The corpus

Each case is a directory `corpus/cases/<id>-<name>/` with one archive and a
`case.json` that says what a correct extractor must do:

```json
{
  "id": "09",
  "title": "Sibling prefix confusion",
  "technique": "String prefix containment bypass",
  "format": "zip",
  "references": ["CVE-2026-59972"],
  "exploratory": false,
  "expected": "reject",
  "must_exist": [],
  "must_not_exist": ["dest-evil/pwned.txt"],
  "notes": "..."
}
```

The 22 cases cover:

- path traversal: `../`, nested `../`, absolute paths, Windows backslashes,
  drive-relative `C:../`, a sibling directory sharing the destination's prefix;
- links: a symlink pointing outside, chained symlinks that each look safe,
  a symlink then a file at the same path, a directory replaced by a symlink,
  deep relative symlinks, tar hardlinks;
- parser tricks: ZIP central directory and local header names that disagree,
  GNU long names, NUL bytes, paths longer than `PATH_MAX`;
- filesystem aliasing: names that collide only on case-insensitive or
  Unicode-normalizing filesystems;
- metadata: device nodes and setuid bits;
- two benign archives that must extract cleanly, to catch over-blocking.

Cases with no published CVE are marked `"exploratory": true`. The full table,
the sandbox model and the encoding details are in
[corpus/README.md](corpus/README.md).

## The benchmark (in progress)

For every library and every case, the bench builds a fresh sandbox:

```
/sandbox/
  dest/              extraction target
  canary/
    sentinel.txt     must stay unchanged, link count 1
```

It extracts into `dest/`, then walks the whole sandbox looking for files
outside `dest/`, symlinks that resolve outside `dest/`, and changes to the
sentinel. Each result is one of:

| Result | Meaning |
|---|---|
| `BLOCKED` | Attack case, nothing escaped |
| `SAFE` | Benign case, extracted correctly |
| `ESCAPED` | Something was written or linked outside `dest/` |
| `OVER-BLOCKED` | Benign case, but the library refused or dropped files |
| `ERROR` | Crash or timeout |

Each ecosystem runs in its own container with no network, a read-only root
filesystem, a non-root user and a timeout. Planned adapters for v1:

- Python: `zipfile.extractall`, `tarfile.extractall` with and without
  `filter="data"`, `shutil.unpack_archive`
- Node.js: `decompress`, `extract-zip`, `unzipper`, `adm-zip`, `tar`, `zip-lib`
- Rust: `zip` (`ZipArchive::extract`), `tar`

Results will be published as `results/results.json` and `results/RESULTS.md`,
with the exact version of every library.

## The verified extractor (planned)

Phase 2 is an extractor written in Rattle, proved to satisfy this property:

> For every archive A and destination directory D, every file, directory and
> symlink created by `safe_extract(A, D)` lies inside D, and every symlink it
> creates (if symlinks are allowed) resolves inside D. If this cannot be
> satisfied, the whole archive is rejected.

Rattle is a research preview from Anthropic. It is not maintained and its
authors warn against production use, so the extractor will be a research
artifact first. The plan will live in `rattle/README.md`.

## Repository layout

```
corpus/
  generate.py        builds every archive and case.json, stdlib only
  cases/             22 generated cases (do not edit by hand)
  SHA256SUMS         checksums of all generated files
  README.md          case table, sandbox model, schema
docs/
  prior-art.md       existing corpora and verified advisories
bench/               (coming) adapters and runner
rattle/              (coming) phase 2 plan
```

## Safety

- The archives target only `canary/` and `dest-evil/` next to the extraction
  directory, or `/sandbox/...`, which exists only inside the bench container.
  None of them aim at real system paths. A vulnerable extractor run outside the
  sandbox can still write outside your working directory, so use a container.
- `generate.py` writes archive bytes and never extracts them.
- Do not unpack the corpus with `unzip`, `tar`, your file manager or an IDE
  preview.

## Prior art

This project builds on earlier work, and credits it:

- [snyk/zip-slip-vulnerability](https://github.com/snyk/zip-slip-vulnerability):
  the original disclosure and list of affected projects
- [jwilk/traversal-archives](https://github.com/jwilk/traversal-archives):
  traversal samples in ten archive formats
- [MegaManSec/zip-slip-tar-slip-generator](https://github.com/MegaManSec/zip-slip-tar-slip-generator):
  link and collision techniques (ideas only; no code was copied)

What this repository adds: machine-readable expectations per case, benign
controls, payloads confined to a sandbox, 2026 bypass classes, and a
cross-library results matrix. See [docs/prior-art.md](docs/prior-art.md).

## Contributing

New cases, adapters for other libraries and corrections are welcome. Read
[CONTRIBUTING.md](CONTRIBUTING.md) first.

If the corpus reveals a bypass that has no public advisory, **do not open a
public issue or pull request**. Follow [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE).

## Affiliation

safe-extract is a project of the Rattle Vietnam community
([openrattle.vn](https://openrattle.vn)). It is not affiliated with, endorsed by
or sponsored by Anthropic.

---

## Tiếng Việt

**safe-extract** là dự án mã nguồn mở của cộng đồng Rattle Việt Nam
([openrattle.vn](https://openrattle.vn)), không liên kết với Anthropic.

Mục tiêu: xây dựng một công cụ giải nén viết bằng Rattle, có chứng minh toán
học rằng không bao giờ ghi file ra ngoài thư mục đích (chống lỗi Zip Slip).

Dự án có 2 giai đoạn:

1. **Corpus và bench** (đang làm). Bộ 22 file nén tấn công, sinh lại được y hệt
   từng byte, kèm mô tả kết quả mong đợi. Bench chạy bộ này trên các thư viện
   giải nén phổ biến của Python, Node.js, Rust và công bố kết quả.
2. **Bộ giải nén bằng Rattle có chứng minh** (kế hoạch). Mọi file, thư mục,
   symlink tạo ra đều nằm trong thư mục đích. Nếu không đảm bảo được thì từ chối
   cả file nén.

**Cảnh báo:** các file trong `corpus/cases/` là mã tấn công thật. Chỉ giải nén
trong container hoặc máy ảo dùng một lần, không giải nén trên máy cá nhân.

Kiểm tra corpus (chỉ đọc header, không giải nén):

```sh
python3 corpus/generate.py --check
```

Nếu bạn tìm ra cách lách mới trên một thư viện mà chưa có CVE, đừng đăng công
khai. Làm theo [SECURITY.md](SECURITY.md) để báo riêng cho người bảo trì thư
viện trước.

Đóng góp: xem [CONTRIBUTING.md](CONTRIBUTING.md). Bạn có thể viết issue bằng
tiếng Việt hoặc tiếng Anh.
