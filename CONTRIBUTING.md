# Contributing

Thanks for helping. Issues and pull requests are welcome in English or
Vietnamese.

## Before you start

- Found a bypass that has no public advisory? Stop here and read
  [SECURITY.md](SECURITY.md). Do not put it in an issue, a pull request or a
  new corpus case until the maintainer of the affected library has been told
  and has had time to respond.
- For anything larger than a small fix, open an issue first so we can agree
  on the approach.

## Adding or changing a corpus case

All cases are defined in the `CASES` list in `corpus/generate.py`. The files in
`corpus/cases/` are generated output: never edit them by hand.

1. Add a `case(...)` entry with the next free id.
2. Payload rules:
   - Attack paths may only target `canary/` (or a sibling of `dest/` when the
     technique needs one, as in case 09) or `/sandbox/...`. Never a real
     system path such as `/etc`, `/tmp` or `~`.
   - Keep payload contents short and harmless (`pwned\n`).
   - Set `must_not_exist` / `must_exist` so the bench can decide the result
     without reading the notes.
3. References: list a CVE only after checking it on the
   [GitHub Advisory Database](https://github.com/advisories) or
   [NVD](https://nvd.nist.gov/), and only when it describes the same technique.
   A case with no reference is automatically marked `"exploratory": true`.
4. Regenerate and check:

   ```sh
   python3 corpus/generate.py
   python3 corpus/generate.py --check
   ```

5. Commit `generate.py`, the new case directory and `SHA256SUMS` together.
   Add the case to the table in `corpus/README.md`.

The generator must stay standard-library only and deterministic: no
timestamps, random values or host-dependent metadata in the output.

## Adding a library adapter

The bench is still being built. Once `bench/` lands, this section will describe
the adapter interface. Until then, open an issue naming the library and
ecosystem you want covered.

## Running anything that extracts the corpus

Only inside a disposable container or VM. Never on your own machine or in CI
runners that hold secrets.

## Pull request checklist

- [ ] `python3 corpus/generate.py --check` passes
- [ ] No payload targets a real system path
- [ ] Every CVE reference was checked against GHSA or NVD
- [ ] Documentation updated (`corpus/README.md`, `README.md` if needed)
- [ ] Small, focused commits with clear messages
  (e.g. `corpus: add case 23 for ...`)

## License

By contributing, you agree that your contributions are licensed under the
[Apache License 2.0](LICENSE).
