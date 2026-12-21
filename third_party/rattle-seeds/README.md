# Vendored rattle-seeds crates

**Built with proofs** on Rattle 3237c1496bb7 (2026-12-22): `sha256` and `hmac` pass with no
axioms reported, RFC 4231 TC1-7 pass (`//tests/rfc4231`), and changing the HMAC inner pad
from 0x36 to 0x37 makes the proof fail. Their BUILD files keep `proved` at its default
(`True`) and list no axioms.

- Upstream: https://github.com/apenugon/rattle-seeds
- Commit: `93962b78623c50eece71e7803cc2682968bd0d36`
- License: Apache-2.0 (each crate's `LICENSE`, copied unchanged)

## What was copied

From each of `sha256/` and `hmac/`: `src/`, `specs/`, `proofs/` and `LICENSE`, byte-identical.
We left out `benches/`, `README.md` and `maraca.toml`. Only `BUILD.bazel` in each folder is ours.

`hmac` names `sha256` as a crate (`use sha256::digest`, `from Rattle.sha256.specs`). So the
`sha256` target has to keep that name.

SHA-256 of each copied file (`shasum -a 256`, from this folder):

```
a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2  hmac/LICENSE
77a2d815f499251b0485c3997fc2c44cd1f33566f95942b696e0edadd1c8b6ee  hmac/proofs/Invariants.antt
94a9249c873cf85105ab4623fe03d805b616ab6dd747234f18765cf7303a86cc  hmac/proofs/Lib.antt
adf5eef0496ca4638a5311f4ffbdaef03f31db5f7c4f27251fb859e3e29aa7e5  hmac/specs/Lib.antt
6253a3d70b19ae506232e320d8f3f68a4d894fb97af2998ac687036b6f4312b8  hmac/src/lib.rt
a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2  sha256/LICENSE
aabde3df18061c40201f3ac7570e4bbf81299ce22e8b890a221aa24d1522c061  sha256/proofs/Invariants.antt
1d0501d61b399e6267f3078cca343a30de2dad3484d011ab696d763905a5d3c0  sha256/proofs/Lib.antt
9b28472527af53ec5e733a88870c88b55e25c89559dd22da9f838493d6cd695f  sha256/specs/Lib.antt
3985776d467998be61a0868b99b29a1af4238bc6b30604e4f42a6460d10bc6f1  sha256/src/lib.rt
```

To check: `cd third_party/rattle-seeds && shasum -a 256 -c` with the lines above.
