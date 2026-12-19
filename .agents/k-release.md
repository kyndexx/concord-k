# K Linux Release Promotion

`.github/scripts/k-release-linux.py` validates an existing CI-built Linux amd64 archive and plans its
manual promotion to a GitHub Release in `kyndexx/concord-k`. It never builds, repacks, tags, pushes or
publishes. The CI archive from the `.github/workflows/k-linux.yml` workflow is the only artifact promoted.

## Inputs

All identity inputs are explicit; none has a default:

- `--archive`: path to the existing CI archive. Its basename must be
  `concord-k-linux-amd64.tar.gz`, which is the fixed release asset name.
- `--commit`: 40 lowercase hex source commit; it must equal the archive's `source.txt`.
- `--version`: explicit release version of the form `v<manifest-version>-k.<N>`, for example
  `v0.1.0-k.1` for a `dist.json` version of `0.1.0`.
- `--target`: must be `x86_64-unknown-linux-gnu`.
- `--sha256`: expected SHA-256 of the archive, 64 lowercase hex characters. It must match the file.
- `--existing-k-tag TAG`: dry-run only, repeatable. Supplies simulated existing K tags for offline
  revision checks; it is rejected together with `--create-draft`.

## Validation

Before any plan or remote action the tool checks:

- The archive SHA-256 against `--sha256`.
- The archive contains exactly the regular files `concord`, `libconcord_tsnet.so`, `dist.json` and
  `source.txt`, with no extra, missing, duplicate, directory or link members; the archive is inspected in
  memory and never extracted.
- `source.txt` is exactly the explicit commit plus a newline.
- `dist.json` has exactly the keys `schema`, `target`, `version`, `core` and `tsnet`, with no `inputs`;
  `schema` is `1`; `target` matches; `version` matches the release version's core part; `core.file` is
  `concord`; `tsnet.file` is `libconcord_tsnet.so`; `tsnet.pinned` is `true`.
- SHA-256 of both `concord` and `libconcord_tsnet.so` matches the manifest.
- The K revision `N` is strictly greater than every existing K tag's revision in the repository, compared
  numerically, regardless of the upstream core version. `K.N` is independent per repository and never
  resets when the core version changes: for example, after `v0.1.0-k.2` the next release on upstream
  `0.2.0` is `v0.2.0-k.3`. Reusing or decreasing `N` is rejected.

The release notes include the source commit and link, CI provenance without rebuilding, the archive and
component SHA-256 values, the pinned library, `GPL-3.0-or-later`, and pointers to `LICENSE` and
`THIRD_PARTY_NOTICES.md` in the source repository.

## Modes

The default is an offline dry-run: it validates local files, prints the release plan and notes, and
performs no `gh` or network operation; `gh` need not be installed. Cross-version offline rehearsals use
simulated history:

```sh
python3 .github/scripts/k-release-linux.py \
  --archive concord-k-linux-amd64.tar.gz \
  --commit <source-commit> \
  --version v0.2.0-k.3 \
  --target x86_64-unknown-linux-gnu \
  --sha256 <archive-sha256> \
  --existing-k-tag v0.1.0-k.2
```

`--create-draft` is the explicit approval for one remote operation: creating a new unpublished draft
prerelease in `kyndexx/concord-k`. Before writing, read-only `gh api` preflight checks that the commit
exists on `kyndexx/concord-k`, that no tag or release for the version exists, and that the revision is
greater than all existing K tags and release tags in the repository. It refuses to overwrite an existing
tag or release. The single write is `gh release create ... --draft --prerelease` with the unchanged
archive; it never edits, publishes, tags separately, pushes or retries by publishing. Draft publication
remains a separate manual action on GitHub. The repository is fixed; there is no repository override.

## Tests

```sh
python3 .github/scripts/k-release-linux.test.py
```

The tests use synthetic archives and simulated remote responses, including cross-version K revision
history, refusal of reuse or regression, refusing existing tags and releases, and ensuring dry-run and
failed validation never call `gh`.
