#!/usr/bin/env python3
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("k-release-linux.py")
SPEC = importlib.util.spec_from_file_location("k_release_linux", SCRIPT)
release = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = release
SPEC.loader.exec_module(release)

COMMIT = "a" * 40
TARGET = "x86_64-unknown-linux-gnu"
VERSION = "v0.1.0-k.1"
ASSET = "concord-k-linux-amd64.tar.gz"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def make_entries(
    *,
    commit: str = COMMIT,
    manifest_version: str = "0.1.0",
    target: str = TARGET,
    core: bytes = b"synthetic-concord-binary",
    tsnet: bytes = b"synthetic-tsnet-library",
    schema: object = 1,
    pinned: object = True,
    core_file: str = "concord",
    tsnet_file: str = "libconcord_tsnet.so",
    core_sha: str | None = None,
    tsnet_sha: str | None = None,
    manifest: object = None,
    manifest_raw: bytes | None = None,
    source_raw: bytes | None = None,
) -> dict[str, tuple[bytes, int]]:
    if manifest is None:
        manifest = {
            "schema": schema,
            "target": target,
            "version": manifest_version,
            "core": {"file": core_file, "sha256": core_sha or sha256_bytes(core)},
            "tsnet": {
                "file": tsnet_file,
                "sha256": tsnet_sha or sha256_bytes(tsnet),
                "pinned": pinned,
            },
        }
    if manifest_raw is None:
        manifest_raw = (json.dumps(manifest, indent=2) + "\n").encode()
    if source_raw is None:
        source_raw = (commit + "\n").encode()
    return {
        "concord": (core, 0o755),
        "libconcord_tsnet.so": (tsnet, 0o644),
        "dist.json": (manifest_raw, 0o644),
        "source.txt": (source_raw, 0o644),
    }


def write_archive(path: Path, entries: dict[str, tuple[bytes, int]]) -> None:
    with tarfile.open(path, "w:gz") as tar:
        for name, (data, mode) in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = mode
            info.mtime = 0
            tar.addfile(info, io.BytesIO(data))


def cli_args(
    archive: Path,
    digest: str,
    *,
    commit: str = COMMIT,
    version: str = VERSION,
    target: str = TARGET,
    sha256: str | None = None,
    extra: list[str] | None = None,
) -> list[str]:
    args = [
        "--archive",
        str(archive),
        "--commit",
        commit,
        "--version",
        version,
        "--target",
        target,
        "--sha256",
        digest if sha256 is None else sha256,
    ]
    if extra:
        args.extend(extra)
    return args


class FakeGh:
    def __init__(
        self,
        *,
        commit: str = COMMIT,
        tags: tuple[str, ...] = (),
        releases: tuple[str, ...] = (),
        commit_rc: int = 0,
        tags_rc: int = 0,
        releases_rc: int = 0,
        create_rc: int = 0,
        create_stdout: str = "https://github.com/kyndexx/concord-k/releases/tag/draft\n",
        create_stderr: str = "",
        missing: bool = False,
    ) -> None:
        self.commit = commit
        self.tags = tags
        self.releases = releases
        self.commit_rc = commit_rc
        self.tags_rc = tags_rc
        self.releases_rc = releases_rc
        self.create_rc = create_rc
        self.create_stdout = create_stdout
        self.create_stderr = create_stderr
        self.missing = missing
        self.calls: list[list[str]] = []
        self.kwargs: list[dict[str, object]] = []

    def __call__(self, command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(command))
        self.kwargs.append(dict(kwargs))
        if self.missing:
            raise FileNotFoundError("gh")
        if command[1] == "api":
            endpoint = next(arg for arg in command[2:] if arg.startswith("repos/"))
            if "/commits/" in endpoint:
                return subprocess.CompletedProcess(
                    command,
                    self.commit_rc,
                    self.commit + "\n" if self.commit_rc == 0 else "",
                    "" if self.commit_rc == 0 else "commit lookup failed\n",
                )
            if "/tags?" in endpoint:
                return subprocess.CompletedProcess(
                    command,
                    self.tags_rc,
                    "".join(f"{tag}\n" for tag in self.tags) if self.tags_rc == 0 else "",
                    "" if self.tags_rc == 0 else "tag lookup failed\n",
                )
            if "/releases?" in endpoint:
                return subprocess.CompletedProcess(
                    command,
                    self.releases_rc,
                    "".join(f"{tag}\n" for tag in self.releases) if self.releases_rc == 0 else "",
                    "" if self.releases_rc == 0 else "release lookup failed\n",
                )
        if command[1:3] == ["release", "create"]:
            return subprocess.CompletedProcess(
                command,
                self.create_rc,
                self.create_stdout if self.create_rc == 0 else "",
                self.create_stderr,
            )
        raise AssertionError(f"unexpected gh command: {command}")


class ReleaseTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def build(
        self,
        name: str = ASSET,
        *,
        entries: dict[str, tuple[bytes, int]] | None = None,
        extra_entries: dict[str, tuple[bytes, int]] | None = None,
        omit: tuple[str, ...] = (),
        **entry_options: object,
    ) -> tuple[Path, str]:
        if entries is None:
            entries = make_entries(**entry_options)
        for key in omit:
            entries.pop(key, None)
        if extra_entries:
            entries.update(extra_entries)
        path = self.tmp / name
        write_archive(path, entries)
        return path, sha256_file(path)

    def invoke(self, args: list[str], runner: FakeGh | None = None) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()

        def forbidden(*_: object, **__: object) -> subprocess.CompletedProcess[str]:
            raise AssertionError("gh must not be called")

        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = release.run_cli(args, run=runner or forbidden)
        return code, out.getvalue(), err.getvalue()

    def assert_fails(self, args: list[str], needle: str, *, runner: FakeGh | None = None) -> None:
        code, stdout, stderr = self.invoke(args, runner)
        self.assertEqual(code, 1, stdout + stderr)
        self.assertIn(needle, stderr)
        if runner is not None:
            self.assertEqual([c for c in runner.calls if c[1:3] == ["release", "create"]], [])


class DryRunTests(ReleaseTestCase):
    def test_valid_dry_run_is_offline_and_prints_provenance_and_license(self) -> None:
        archive, digest = self.build()
        code, stdout, stderr = self.invoke(cli_args(archive, digest))
        self.assertEqual(code, 0, stderr)
        self.assertIn("mode: dry-run (offline; no remote operations)", stdout)
        self.assertIn("repository: kyndexx/concord-k", stdout)
        self.assertIn(f"release: {VERSION} (draft prerelease)", stdout)
        self.assertIn("manifest version: 0.1.0", stdout)
        self.assertIn(f"target: {TARGET}", stdout)
        self.assertIn(f"commit: {COMMIT}", stdout)
        self.assertIn(f"archive sha256: {digest}", stdout)
        self.assertIn(f"asset: {ASSET}", stdout)
        self.assertIn("pinned=true", stdout)
        self.assertIn("existing K tags: none simulated", stdout)
        self.assertIn("Source: https://github.com/kyndexx/concord-k/commit/" + COMMIT, stdout)
        self.assertIn("promoted without rebuilding", stdout)
        self.assertIn("GPL-3.0-or-later", stdout)
        self.assertIn("THIRD_PARTY_NOTICES.md", stdout)
        self.assertIn("dry-run: no remote operations were performed.", stdout)
        self.assertNotIn("gh release create", stdout)
        self.assertEqual(sha256_file(archive), digest)

    def test_dry_run_subprocess_succeeds_without_gh_on_path(self) -> None:
        archive, digest = self.build()
        empty = self.tmp / "empty-bin"
        empty.mkdir()
        env = os.environ.copy()
        env["PATH"] = str(empty)
        result = subprocess.run(
            [sys.executable, str(SCRIPT), *cli_args(archive, digest)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=env,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("dry-run: no remote operations were performed.", result.stdout)


class ValidationTests(ReleaseTestCase):
    def test_requires_explicit_arguments(self) -> None:
        archive, digest = self.build()
        base = cli_args(archive, digest)
        for flag, index in [
            ("--commit", 2),
            ("--version", 4),
            ("--target", 6),
            ("--sha256", 8),
        ]:
            args = base[:]
            del args[index : index + 2]
            with self.subTest(flag=flag), self.assertRaises(SystemExit) as caught:
                with contextlib.redirect_stderr(io.StringIO()):
                    release.run_cli(args)
            self.assertEqual(caught.exception.code, 2)

    def test_rejects_bad_commit_and_version_and_target(self) -> None:
        archive, digest = self.build()
        cases = [
            (cli_args(archive, digest, commit="A" * 40), "--commit must be 40 lowercase"),
            (cli_args(archive, digest, commit="a" * 39), "--commit must be 40 lowercase"),
            (cli_args(archive, digest, sha256="B" * 64), "--sha256 must be 64 lowercase"),
            (cli_args(archive, digest, target="aarch64-unknown-linux-gnu"), "only x86_64"),
        ]
        for args, needle in cases:
            with self.subTest(needle=needle):
                self.assert_fails(args, needle)

    def test_rejects_invalid_release_version_shapes(self) -> None:
        archive, digest = self.build()
        for version in [
            "0.1.0-k.1",
            "v0.1.0",
            "v0.1.0-k.0",
            "v0.1.0-k.01",
            "v0.1.0-k",
            "v0.1.0-k.1+build",
            "v0.1.0-pre.1",
        ]:
            with self.subTest(version=version):
                self.assert_fails(cli_args(archive, digest, version=version), "must look like v")

    def test_rejects_archive_digest_mismatch_and_bad_basename_and_missing_file(self) -> None:
        archive, digest = self.build()
        self.assert_fails(cli_args(archive, digest, sha256="0" * 64), "does not match explicit --sha256")
        wrong_name, wrong_digest = self.build("renamed.tar.gz")
        self.assert_fails(cli_args(wrong_name, wrong_digest), "archive basename must be")
        missing = self.tmp / "no-such-dir" / ASSET
        self.assert_fails(cli_args(missing, digest), "archive not found")

    def test_rejects_manifest_and_source_mismatches(self) -> None:
        cases = [
            ({"manifest_version": "0.1.1"}, "does not match release version"),
            ({"target": "aarch64-unknown-linux-gnu"}, "does not match explicit target"),
            ({"schema": 2}, "schema must be 1"),
            ({"schema": True}, "schema must be 1"),
            ({"pinned": False}, "tsnet.pinned must be true"),
            ({"core_file": "other"}, "core.file must be"),
            ({"tsnet_file": "other.so"}, "tsnet.file must be"),
            ({"core_sha": "0" * 64}, "concord SHA-256"),
            ({"tsnet_sha": "0" * 64}, "libconcord_tsnet.so SHA-256"),
            ({"commit": "b" * 40}, "source.txt commit"),
            ({"source_raw": COMMIT.encode() + b"\r\n"}, "source.txt commit"),
        ]
        for options, needle in cases:
            with self.subTest(needle=needle, options=options):
                archive, digest = self.build(**options)
                self.assert_fails(cli_args(archive, digest), needle)

    def test_rejects_manifest_with_extra_keys_or_bad_json_or_duplicates(self) -> None:
        archive, digest = self.build(manifest={"schema": 1, "inputs": []})
        self.assert_fails(cli_args(archive, digest), "must have exactly the keys")

        archive, digest = self.build(manifest={"schema": 1, "target": TARGET, "version": "0.1.0",
                                               "core": {"file": "concord", "sha256": "0" * 64, "x": 1},
                                               "tsnet": {"file": "libconcord_tsnet.so", "sha256": "0" * 64,
                                                         "pinned": True}})
        self.assert_fails(cli_args(archive, digest), "dist.json core must have exactly the keys")

        archive, digest = self.build(manifest_raw=b"{not json")
        self.assert_fails(cli_args(archive, digest), "not valid JSON")

        archive, digest = self.build(
            manifest_raw=b'{"schema":1,"schema":1,"target":"x86_64-unknown-linux-gnu",'
            b'"version":"0.1.0","core":{},"tsnet":{}}'
        )
        self.assert_fails(cli_args(archive, digest), "duplicate key")

    def test_rejects_extra_or_missing_archive_members(self) -> None:
        archive, digest = self.build(extra_entries={"extra.txt": (b"x", 0o644)})
        self.assert_fails(cli_args(archive, digest), "unexpected archive member")

        archive, digest = self.build(omit=("source.txt",))
        self.assert_fails(cli_args(archive, digest), "archive is missing members")

    def test_rejects_symlink_member(self) -> None:
        archive, digest = self.build()
        with tarfile.open(archive, "w:gz") as tar:
            for name, (data, mode) in make_entries().items():
                info = tarfile.TarInfo(name)
                if name == "concord":
                    info.type = tarfile.SYMTYPE
                    info.linkname = "libconcord_tsnet.so"
                    tar.addfile(info)
                    continue
                info.size = len(data)
                info.mode = mode
                tar.addfile(info, io.BytesIO(data))
        self.assert_fails(cli_args(archive, sha256_file(archive)), "must be a regular file")

    def test_validation_failure_never_calls_gh_even_with_create_draft(self) -> None:
        archive, digest = self.build()
        runner = FakeGh()
        code, _, stderr = self.invoke(
            [*cli_args(archive, digest, sha256="0" * 64), "--create-draft"], runner
        )
        self.assertEqual(code, 1)
        self.assertIn("does not match explicit --sha256", stderr)
        self.assertEqual(runner.calls, [])


class KRevisionTests(ReleaseTestCase):
    def test_revision_must_increase_numerically_across_upstream_versions(self) -> None:
        cases = [
            (VERSION, [], True),
            (VERSION, ["v0.1.0-pre.1"], True),
            ("v0.1.0-k.2", ["v0.1.0-k.1"], True),
            ("v0.2.0-k.3", ["v0.1.0-k.2"], True),
            ("v0.2.0-k.2", ["v0.1.0-k.2"], False),
            ("v0.2.0-k.1", ["v0.1.0-k.2"], False),
            ("v0.1.0-k.1", ["v0.1.0-k.2"], False),
            ("v0.2.0-k.10", ["v0.1.0-k.9"], True),
            ("v0.2.0-k.9", ["v0.1.0-k.10"], False),
            ("v0.2.0-k.4", ["v0.1.0-k.2", "v0.1.0-k.3"], True),
            ("v0.2.0-k.3", ["v0.1.0-k.2", "v0.1.0-k.3"], False),
            ("v0.2.0-k.2", ["v0.1.0-k.02"], False),
        ]
        for version, existing, ok in cases:
            with self.subTest(version=version, existing=existing):
                if ok:
                    release.validate_k_revision(version, existing)
                else:
                    with self.assertRaises(release.ReleaseError):
                        release.validate_k_revision(version, existing)

    def test_dry_run_simulates_history_and_blocks_reuse_or_regression(self) -> None:
        archive, digest = self.build(manifest_version="0.2.0")
        args = cli_args(
            archive,
            digest,
            version="v0.2.0-k.3",
            extra=["--existing-k-tag", "v0.1.0-k.2", "--existing-k-tag", "v0.1.0-pre.1"],
        )
        code, stdout, stderr = self.invoke(args)
        self.assertEqual(code, 0, stderr)
        self.assertIn("existing K tags: v0.1.0-k.2, v0.1.0-pre.1", stdout)

        reused = cli_args(
            archive,
            digest,
            version="v0.2.0-k.2",
            extra=["--existing-k-tag", "v0.1.0-k.2"],
        )
        self.assert_fails(reused, "must be greater than existing K tag v0.1.0-k.2")

        regressed = cli_args(
            archive,
            digest,
            version="v0.2.0-k.1",
            extra=["--existing-k-tag", "v0.1.0-k.2"],
        )
        self.assert_fails(regressed, "must be greater than existing K tag v0.1.0-k.2")

    def test_existing_k_tag_is_rejected_with_create_draft(self) -> None:
        archive, digest = self.build()
        args = [
            *cli_args(archive, digest),
            "--existing-k-tag",
            "v0.1.0-k.1",
            "--create-draft",
        ]
        with self.assertRaises(SystemExit) as caught:
            with contextlib.redirect_stderr(io.StringIO()):
                release.run_cli(args, run=FakeGh())
        self.assertEqual(caught.exception.code, 2)


class DraftTests(ReleaseTestCase):
    def test_create_draft_runs_read_only_preflight_then_one_draft_create(self) -> None:
        archive, digest = self.build()
        runner = FakeGh(tags=("v0.1.0-pre.1",), releases=())
        code, stdout, stderr = self.invoke([*cli_args(archive, digest), "--create-draft"], runner)
        self.assertEqual(code, 0, stdout + stderr)
        self.assertIn("draft created; the release remains unpublished", stdout)
        self.assertEqual(len(runner.calls), 4)
        self.assertTrue(all(call[0] == "gh" for call in runner.calls))
        for call in runner.calls[:3]:
            self.assertEqual(call[1], "api")
            self.assertNotIn("--method", call)
            self.assertNotIn("-X", call)
            self.assertNotIn("--input", call)
            self.assertIn(call, runner.calls)
        self.assertIn("repos/kyndexx/concord-k/commits/" + COMMIT, runner.calls[0])
        tags_call = runner.calls[1]
        self.assertIn("--paginate", tags_call)
        self.assertIn("repos/kyndexx/concord-k/tags?per_page=100", tags_call)
        releases_call = runner.calls[2]
        self.assertIn("--paginate", releases_call)
        self.assertIn("repos/kyndexx/concord-k/releases?per_page=100", releases_call)
        create = runner.calls[3]
        self.assertEqual(create[:3], ["gh", "release", "create"])
        self.assertEqual(create[3], VERSION)
        self.assertEqual(create[4], str(archive))
        self.assertIn("--draft", create)
        self.assertIn("--prerelease", create)
        self.assertEqual(create[create.index("--repo") + 1], "kyndexx/concord-k")
        self.assertEqual(create[create.index("--target") + 1], COMMIT)
        self.assertIn("GPL-3.0-or-later", create[create.index("--notes") + 1])
        self.assertNotIn("--latest", create)
        self.assertNotIn("--verify-tag", create)
        self.assertNotIn("publish", " ".join(create).lower())
        self.assertEqual(runner.kwargs[0]["env"]["GH_HOST"], "github.com")
        self.assertEqual(sha256_file(archive), digest)

    def test_create_draft_accepts_next_revision_after_upstream_upgrade(self) -> None:
        archive, digest = self.build(manifest_version="0.2.0")
        runner = FakeGh(tags=("v0.1.0-k.2", "v0.1.0-pre.1"), releases=("v0.1.0-k.2",))
        args = [*cli_args(archive, digest, version="v0.2.0-k.3"), "--create-draft"]
        code, stdout, stderr = self.invoke(args, runner)
        self.assertEqual(code, 0, stdout + stderr)
        create = [call for call in runner.calls if call[1:3] == ["release", "create"]]
        self.assertEqual(len(create), 1)
        self.assertEqual(create[0][3], "v0.2.0-k.3")

    def test_create_draft_refuses_reused_or_regressed_revision(self) -> None:
        archive, digest = self.build(manifest_version="0.2.0")
        for version in ["v0.2.0-k.2", "v0.2.0-k.1"]:
            with self.subTest(version=version):
                runner = FakeGh(tags=("v0.1.0-k.2",), releases=("v0.1.0-k.2",))
                code, _, stderr = self.invoke(
                    [*cli_args(archive, digest, version=version), "--create-draft"], runner
                )
                self.assertEqual(code, 1)
                self.assertIn("must be greater than existing K tag", stderr)
                self.assertFalse(any(call[1:3] == ["release", "create"] for call in runner.calls))

    def test_create_draft_refuses_existing_tag_or_release(self) -> None:
        archive, digest = self.build()
        runner = FakeGh(tags=(VERSION,))
        code, _, stderr = self.invoke([*cli_args(archive, digest), "--create-draft"], runner)
        self.assertEqual(code, 1)
        self.assertIn("already exists", stderr)
        self.assertFalse(any(call[1:3] == ["release", "create"] for call in runner.calls))

        runner = FakeGh(releases=(VERSION,))
        code, _, stderr = self.invoke([*cli_args(archive, digest), "--create-draft"], runner)
        self.assertEqual(code, 1)
        self.assertIn("release for v0.1.0-k.1 already exists", stderr)
        self.assertFalse(any(call[1:3] == ["release", "create"] for call in runner.calls))

    def test_create_draft_fails_closed_on_remote_errors(self) -> None:
        archive, digest = self.build()
        cases = [
            (FakeGh(commit="b" * 40), "does not match explicit --commit"),
            (FakeGh(commit_rc=1), "remote commit check failed"),
            (FakeGh(tags_rc=1), "remote tag list failed"),
            (FakeGh(releases_rc=1), "remote release list failed"),
            (FakeGh(create_rc=1, create_stderr="upload failed"), "draft release creation failed"),
            (FakeGh(missing=True), "gh CLI was not found"),
        ]
        for runner, needle in cases:
            with self.subTest(needle=needle):
                code, _, stderr = self.invoke([*cli_args(archive, digest), "--create-draft"], runner)
                self.assertEqual(code, 1, stderr)
                self.assertIn(needle, stderr)
                self.assertLessEqual(
                    len([call for call in runner.calls if call[1:3] == ["release", "create"]]), 1
                )


class CliTests(ReleaseTestCase):
    def test_help_describes_default_dry_run_and_draft_flag(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as caught:
            release.run_cli(["--help"])
        self.assertEqual(caught.exception.code, 0)
        self.assertIn("--create-draft", out.getvalue())
        self.assertIn("dry-run", out.getvalue())

    def test_unknown_argument_fails_usage(self) -> None:
        with self.assertRaises(SystemExit) as caught:
            with contextlib.redirect_stderr(io.StringIO()):
                release.run_cli(["--publish-all"])
        self.assertEqual(caught.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
