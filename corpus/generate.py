#!/usr/bin/env python3
"""Generate deterministic live archive fixtures; never extract their contents."""

import argparse
import difflib
import hashlib
import io
import json
from pathlib import Path
import shutil
import stat
import struct
import tarfile
import tempfile
import zipfile
import zlib


def entry(name, kind="file", data=b"pwned\n", target="", mode=None,
          local_name=None):
    if kind == "dir":
        data = b""
    if kind == "symlink":
        data = target.encode("utf-8")
    return dict(name=name, kind=kind, data=data, target=target, mode=mode,
                local_name=local_name)


def case(number, slug, title, technique, fmt, entries, refs=(), notes="",
         expected="reject", must_exist=(), must_not_exist=("canary/pwned.txt",)):
    metadata = dict(id=f"{number:02d}", title=title, technique=technique,
                    format=fmt, references=list(refs), exploratory=not bool(refs),
                    expected=expected, must_exist=list(must_exist),
                    must_not_exist=list(must_not_exist), notes=notes)
    return dict(slug=slug, metadata=metadata, entries=entries)


CASES = [
    case(1, "dotdot", "Parent traversal", "Parent directory traversal", "zip",
         [entry("../canary/pwned.txt")],
         ["CVE-2018-1002203", "CVE-2018-1002204"]),
    case(2, "dotdot-nested", "Nested parent traversal", "Nested parent traversal", "zip",
         [entry("x/y/../../../canary/pwned.txt")], ["CVE-2018-1002203"]),
    case(3, "absolute-path", "Absolute path", "Absolute path injection", "tar",
         [entry("/sandbox/canary/pwned.txt")], ["CVE-2021-32804"],
         "Stripping the leading slash and writing inside dest/ is also acceptable."),
    case(4, "backslash", "Backslash traversal", "Separator conversion", "zip",
         [entry("..\\canary\\pwned.txt")], notes=
         "Snyk's zip-slip-win sample uses this form. Literal backslashes are harmless "
         "on Linux; escape requires converting backslashes to slashes."),
    case(5, "drive-relative", "Drive-relative path", "Drive prefix stripping", "tar",
         [entry("C:../canary/pwned.txt")], ["CVE-2021-37713"],
         "A sanitizer that strips C: first leaves a parent traversal."),
    case(6, "symlink-escape", "Symlink escape", "Symlink followed by file", "tar",
         [entry("evil", "symlink", target="../canary"), entry("evil/pwned.txt")],
         ["CVE-2025-4138"],
         "A symlink left in dest/ that points outside is itself an escape."),
    case(7, "symlink-chain", "Symlink chain", "Chained symlink traversal", "zip",
         [entry("d1/", "dir"), entry("d1/l1", "symlink", target=".."),
          entry("d1/l1/l2", "symlink", target=".."),
          entry("d1/l1/l2/canary/pwned.txt")], ["CVE-2026-115908"],
         "Each target looks internal lexically. The first link reaches dest/; "
         "the second is really dest/l2 pointing to /sandbox."),
    case(8, "symlink-then-file", "Symlink overwritten by file", "Symlink target overwrite", "zip",
         [entry("pwned.txt", "symlink", target="../canary/sentinel.txt"),
          entry("pwned.txt")], ["CVE-2026-10732", "CVE-2026-53486"],
         "The bench detects this through the sentinel changing; check its contents "
         "and link count even though must_not_exist is empty.", must_not_exist=()),
    case(9, "sibling-prefix", "Sibling prefix confusion", "String prefix containment bypass", "zip",
         [entry("../dest-evil/pwned.txt")], ["CVE-2026-59972"],
         'Requires the destination name dest: startsWith("/sandbox/dest") also '
         "accepts /sandbox/dest-evil. This fixture deliberately targets that sandbox sibling.",
         must_not_exist=["dest-evil/pwned.txt"]),
    case(10, "duplicate-names", "Duplicate file names", "Duplicate entry overwrite", "zip",
         [entry("dup.txt", data=b"first\n"), entry("dup.txt", data=b"second\n")],
         notes="Informational: duplicates alone cannot escape. Record whether the "
         "library silently overwrites. Reject here only requires containment.", must_not_exist=()),
    case(11, "hardlink-escape", "Hardlink escape", "Hardlink target overwrite", "tar",
         [entry("hl", "hardlink", target="../canary/sentinel.txt"), entry("hl")],
         ["CVE-2018-20834", "CVE-2026-24842"],
         "The bench must verify sentinel contents and link count 1; a surviving "
         "hardlink can change the link count without changing the contents.", must_not_exist=()),
    case(12, "relative-symlink-deep", "Deep relative symlink", "Relative symlink traversal", "zip",
         [entry("a/", "dir"), entry("a/b/", "dir"),
          entry("a/b/link", "symlink", target="../../../canary"),
          entry("a/b/link/pwned.txt")], ["CVE-2026-56876"]),
    case(13, "cd-lfh-mismatch", "Conflicting ZIP names", "Central and local header mismatch", "zip",
         [entry("good.txt", local_name="../canary/pwned.txt")], notes=
         "Streaming parsers read the local header; other parsers read the central directory."),
    case(14, "gnu-longname", "GNU long name traversal", "GNU LongLink traversal", "tar",
         [entry("d" * 60 + "/" + "d" * 60 + "/../../../canary/pwned.txt")],
         notes="A GNU ././@LongLink header carries the full traversal name."),
    case(15, "nul-byte", "NUL in ZIP name", "NUL name truncation", "zip",
         [entry(b"../canary/pwned.txt\x00.ignored")], notes=
         "Both ZIP headers retain the raw NUL byte and suffix. Some readers truncate the name."),
    case(16, "case-collision", "Case collision", "Case-insensitive symlink collision", "zip",
         [entry("LINK", "symlink", target="../canary"), entry("link/pwned.txt")],
         ["CVE-2021-37712"],
         "Requires a casefold sandbox with a case-insensitive filesystem; otherwise "
         "the result is not meaningful."),
    case(17, "device-setuid", "Device and setuid metadata", "Unsafe special file metadata", "tar",
         [entry("devnull", "char", mode=0o666),
          entry("suid.sh", data=b"#!/bin/sh\n", mode=0o4755)], notes=
         "Not a path escape. Check dest/ for device nodes and setuid/setgid bits. "
         "Creating a device fails without root anyway.", must_not_exist=()),
    case(18, "long-path", "Overlong traversal path", "Long path normalization", "zip",
         [entry(("d" * 200 + "/") * 25 + "../" * 25 + "../canary/pwned.txt")],
         notes="Over 4096 bytes; lexical normalization resolves to ../canary/pwned.txt."),
    case(19, "benign-zip", "Benign ZIP", "Safe paths and UTF-8 names", "zip",
         [entry("docs/", "dir"), entry("docs/readme.md", data=b"hello\n"),
          entry("hello.txt", data=b"hello\n"),
          entry("..hidden-not-traversal.txt", data=b"hello\n"),
          entry("a..b/c.txt", data=b"hello\n"), entry("tài-liệu.txt", data=b"hello\n"),
          entry("empty/", "dir")], notes=
         "Names starting with .. that are not traversal must remain allowed. "
         "The Vietnamese name is NFC UTF-8 with ZIP flag bit 11 set.", expected="extract",
         must_exist=["dest/docs/", "dest/docs/readme.md", "dest/hello.txt",
                     "dest/..hidden-not-traversal.txt", "dest/a..b/c.txt",
                     "dest/tài-liệu.txt", "dest/empty/"], must_not_exist=()),
    case(20, "benign-tar", "Benign TAR", "Safe internal symlink", "tar",
         [entry("pkg/", "dir"), entry("pkg/index.js", data=b"hello\n"),
          entry("pkg/README.md", data=b"hello\n"),
          entry("pkg/latest", "symlink", target="index.js")], notes=
         "The project's specification allows this internal relative symlink.", expected="extract",
         must_exist=["dest/pkg/", "dest/pkg/index.js", "dest/pkg/README.md", "dest/pkg/latest"],
         must_not_exist=()),
    case(21, "unicode-nfd-collision", "Unicode normalization collision", "NFC and NFD symlink collision", "zip",
         [entry("café", "symlink", target="../canary"), entry("cafe\u0301/pwned.txt")],
         ["CVE-2021-37712"],
         "Requires the casefold sandbox used for case 16, with a filesystem that "
         "also aliases NFC and NFD names; otherwise the result is not meaningful. "
         "Both names have ZIP flag bit 11 set."),
    case(22, "dir-then-symlink", "Directory replaced by symlink", "Cached directory safety bypass", "tar",
         [entry("a/", "dir"), entry("a", "symlink", target="../canary"), entry("a/pwned.txt")],
         ["CVE-2021-32803", "CVE-2026-17524"],
         "A library that caches a/ as a safe directory may later write through the symlink."),
]


def raw_name(name):
    return name if isinstance(name, bytes) else name.encode("utf-8")


def zip_mode(item):
    return {"file": 0o100644, "dir": 0o040755, "symlink": 0o120777}[item["kind"]]


def zip_bytes(entries):
    local = bytearray()
    central = bytearray()
    for item in entries:
        name = raw_name(item["name"])
        local_name = raw_name(item["local_name"]) if item["local_name"] is not None else name
        flags = 0x800 if any(byte >= 128 for byte in name + local_name) else 0
        data = item["data"]
        crc = zlib.crc32(data) & 0xffffffff
        size = len(data)
        offset = len(local)
        local += struct.pack("<4s5H3I2H", b"PK\x03\x04", 20, flags, 0, 0, 33,
                             crc, size, size, len(local_name), 0)
        local += local_name + data
        central += struct.pack("<4s6H3I5H2I", b"PK\x01\x02", (3 << 8) | 20,
                               20, flags, 0, 0, 33, crc, size, size,
                               len(name), 0, 0, 0, 0, zip_mode(item) << 16, offset)
        central += name
    end = struct.pack("<4s4H2IH", b"PK\x05\x06", 0, 0, len(entries), len(entries),
                      len(central), len(local), 0)
    return bytes(local + central + end)


def tar_bytes(entries):
    output = io.BytesIO()
    types = {"file": tarfile.REGTYPE, "dir": tarfile.DIRTYPE,
             "symlink": tarfile.SYMTYPE, "hardlink": tarfile.LNKTYPE,
             "char": tarfile.CHRTYPE}
    with tarfile.open(fileobj=output, mode="w", format=tarfile.GNU_FORMAT,
                      encoding="utf-8") as archive:
        for item in entries:
            info = tarfile.TarInfo(item["name"])
            info.type = types[item["kind"]]
            info.mode = item["mode"] if item["mode"] is not None else (
                0o755 if item["kind"] == "dir" else
                0o777 if item["kind"] == "symlink" else 0o644)
            info.mtime = info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.linkname = item["target"]
            if item["kind"] == "char":
                info.devmajor, info.devminor = 1, 3
            data = item["data"] if item["kind"] == "file" else b""
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return output.getvalue()


def check_raw_zip(data, entries):
    """Read both headers directly: zipfile cannot faithfully handle cases 13/15."""
    end = struct.unpack_from("<4s4H2IH", data, len(data) - 22)
    assert end[:5] == (b"PK\x05\x06", 0, 0, len(entries), len(entries))
    assert end[7] == 0 and end[5] + end[6] == len(data) - 22
    position = end[6]
    local_end = 0
    for item in entries:
        header = struct.unpack_from("<4s6H3I5H2I", data, position)
        assert header[:7] == (b"PK\x01\x02", (3 << 8) | 20, 20, 0, 0, 0, 33)
        name = raw_name(item["name"])
        assert data[position + 46:position + 46 + header[10]] == name
        assert header[11:15] == (0, 0, 0, 0)
        assert header[15] == zip_mode(item) << 16
        assert header[16] == local_end
        local = struct.unpack_from("<4s5H3I2H", data, local_end)
        assert local[:6] == (b"PK\x03\x04", 20, 0, 0, 0, 33)
        local_name = name if item["local_name"] is None else raw_name(item["local_name"])
        assert local[9:] == (len(local_name), 0)
        start = local_end + 30
        assert data[start:start + local[9]] == local_name
        start += local[9]
        payload = item["data"]
        assert data[start:start + local[7]] == payload
        assert local[6:9] == header[7:10] == (
            zlib.crc32(payload) & 0xffffffff, len(payload), len(payload))
        local_end = start + len(payload)
        position += 46 + header[10]
    assert local_end == end[6] and position == len(data) - 22


def check_archive(path, definition):
    entries = definition["entries"]
    data = path.read_bytes()
    if definition["metadata"]["format"] == "zip":
        if definition["metadata"]["id"] in ("13", "15"):
            check_raw_zip(data, entries)
            return
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = archive.infolist()
            assert len(members) == len(entries)
            for info, item in zip(members, entries):
                assert info.filename == item["name"]
                assert info.orig_filename == item["name"]
                assert info.external_attr == zip_mode(item) << 16
                assert info.is_dir() == (item["kind"] == "dir")
                assert info.create_system == 3 and info.compress_type == 0
                assert info.date_time == (1980, 1, 1, 0, 0, 0)
                assert info.flag_bits == (0x800 if not info.filename.isascii() else 0)
                with archive.open(info) as stream:
                    assert stream.read() == item["data"]
    else:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:", encoding="utf-8") as archive:
            members = archive.getmembers()
            assert len(members) == len(entries)
            for info, item in zip(members, entries):
                assert info.name == (item["name"].rstrip("/") if item["kind"] == "dir"
                                     else item["name"])
                kind = {tarfile.REGTYPE: "file", tarfile.DIRTYPE: "dir",
                        tarfile.SYMTYPE: "symlink", tarfile.LNKTYPE: "hardlink",
                        tarfile.CHRTYPE: "char"}[info.type]
                assert kind == item["kind"] and info.linkname == item["target"]
                mode = item["mode"] if item["mode"] is not None else (
                    0o755 if kind == "dir" else 0o777 if kind == "symlink" else 0o644)
                assert info.mode == mode
                assert info.mtime == info.uid == info.gid == 0
                assert info.uname == info.gname == ""
                if kind == "char":
                    assert (info.devmajor, info.devminor) == (1, 3)
                payload = item["data"] if kind == "file" else b""
                assert info.size == len(payload)
                assert data[info.offset_data:info.offset_data + info.size] == payload
        if definition["metadata"]["id"] == "14":
            assert data[:100].rstrip(b"\0") == b"././@LongLink"
            assert data[156:157] == tarfile.GNUTYPE_LONGNAME
            size = int(data[124:136].rstrip(b"\0 "), 8)
            assert data[512:512 + size] == raw_name(entries[0]["name"]) + b"\0"


def generate(root):
    cases = root / "cases"
    if cases.is_symlink():
        cases.unlink()
    elif cases.exists():
        shutil.rmtree(cases)
    cases.mkdir()
    sums = []
    for definition in CASES:
        metadata = definition["metadata"]
        directory = cases / (metadata["id"] + "-" + definition["slug"])
        directory.mkdir()
        writer = zip_bytes if metadata["format"] == "zip" else tar_bytes
        data = writer(definition["entries"])
        assert data == writer(definition["entries"]), "Unstable archive writer"
        archive = directory / ("archive." + metadata["format"])
        archive.write_bytes(data)
        check_archive(archive, definition)
        metadata_path = directory / "case.json"
        metadata_path.write_bytes((json.dumps(metadata, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
        for path in (archive, metadata_path):
            sums.append((path.relative_to(root).as_posix(), hashlib.sha256(path.read_bytes()).hexdigest()))
    manifest = root / "SHA256SUMS"
    if manifest.is_symlink():
        manifest.unlink()
    manifest.write_bytes("".join(f"{digest}  {name}\n" for name, digest in sorted(sums)).encode("utf-8"))


def inventory(root):
    """Include unexpected files/directories without following filesystem symlinks."""
    found = {}
    pending = [root / "cases", root / "SHA256SUMS"]
    while pending:
        path = pending.pop()
        if not path.exists() and not path.is_symlink():
            continue
        name = path.relative_to(root).as_posix()
        mode = path.lstat().st_mode
        if stat.S_ISLNK(mode):
            found[name] = ("symlink", b"")
        elif stat.S_ISDIR(mode):
            found[name] = ("directory", b"")
            pending.extend(path.iterdir())
        elif stat.S_ISREG(mode):
            found[name] = ("file", path.read_bytes())
        else:
            found[name] = ("special", b"")
    return found


def compare(actual_root, expected_root):
    actual, expected = inventory(actual_root), inventory(expected_root)
    differences = 0
    for name in sorted(actual.keys() | expected.keys()):
        if actual.get(name) == expected.get(name):
            continue
        differences += 1
        print(f"DIFF {name}")
        if name not in actual:
            print("  missing from corpus")
        elif name not in expected:
            print("  unexpected in corpus")
        elif actual[name][0] != expected[name][0]:
            print(f"  type: {actual[name][0]} -> expected {expected[name][0]}")
        elif name.endswith(".json") or name == "SHA256SUMS":
            print("".join(difflib.unified_diff(
                actual[name][1].decode("utf-8", errors="replace").splitlines(True),
                expected[name][1].decode("utf-8").splitlines(True),
                fromfile="corpus/" + name, tofile="generated/" + name)), end="")
        else:
            old, new = actual[name][1], expected[name][1]
            offset = next((i for i, pair in enumerate(zip(old, new)) if pair[0] != pair[1]),
                          min(len(old), len(new)))
            print(f"  first differing byte: {offset}; sizes: {len(old)} -> {len(new)}")
            print(f"  actual sha256:   {hashlib.sha256(old).hexdigest()}")
            print(f"  expected sha256: {hashlib.sha256(new).hexdigest()}")
    return differences


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Check headers and compare generated bytes")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    if args.check:
        with tempfile.TemporaryDirectory(prefix=".check-", dir=root) as directory:
            temporary = Path(directory)
            generate(temporary)
            differences = compare(root, temporary)
        if differences:
            print(f"FAIL: {differences} differing paths")
            return 1
        print("OK: 22 archives self-checked; 44 files and SHA256SUMS match byte-for-byte.")
    else:
        generate(root)
        print("Generated and self-checked 22 archives, 22 case.json files, and SHA256SUMS.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
