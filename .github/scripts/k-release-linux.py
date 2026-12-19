#!/usr/bin/env python3
"""Validate a CI-built concord-k Linux amd64 archive and optionally create a draft release."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Sequence

REPOSITORY = "kyndexx/concord-k"
TARGET = "x86_64-unknown-linux-gnu"
ASSET_NAME = "concord-k-linux-amd64.tar.gz"
RELEASE_VERSION_RE = re.compile(r"^v(?P<core>[0-9]+\.[0-9]+\.[0-9]+)-k\.(?P<build>[1-9][0-9]*)$")
EXISTING_K_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+-k\.(?P<build>[0-9]+)$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
EXPECTED_MEMBERS = frozenset({"concord", "libconcord_tsnet.so", "dist.json", "source.txt"})
CHUNK_SIZE = 1024 * 1024
MAX_TEXT_MEMBER = 64 * 1024


class ReleaseError(Exception):
    pass


@dataclass(frozen=True)
class ReleaseInfo:
    archive: Path
    commit: str
    version: str
    manifest_version: str
    target: str
    archive_sha256: str
    core_sha256: str
    tsnet_sha256: str


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ReleaseError(f"dist.json has duplicate key {key!r}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> Any:
    raise ReleaseError(f"dist.json has invalid constant {value}")


def _parse_manifest(raw: bytes) -> dict[str, Any]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ReleaseError("dist.json is not valid UTF-8") from exc
    try:
        manifest = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
        )
    except json.JSONDecodeError as exc:
        raise ReleaseError(f"dist.json is not valid JSON: {exc}") from exc
    if not isinstance(manifest, dict):
        raise ReleaseError("dist.json must be a JSON object")
    return manifest


def _expect_keys(mapping: Any, keys: set[str], label: str) -> dict[str, Any]:
    if not isinstance(mapping, dict):
        raise ReleaseError(f"{label} must be a JSON object")
    if set(mapping) != keys:
        raise ReleaseError(f"{label} must have exactly the keys {sorted(keys)}")
    return mapping


def _read_text_member(tar: tarfile.TarFile, member: tarfile.TarInfo, name: str) -> bytes:
    if member.size > MAX_TEXT_MEMBER:
        raise ReleaseError(f"{name} is unexpectedly large ({member.size} bytes)")
    stream = tar.extractfile(member)
    if stream is None:
        raise ReleaseError(f"could not read {name} from the archive")
    data = stream.read(MAX_TEXT_MEMBER + 1)
    if len(data) > MAX_TEXT_MEMBER:
        raise ReleaseError(f"{name} is unexpectedly large")
    return data


def _hash_member(tar: tarfile.TarFile, member: tarfile.TarInfo, name: str) -> str:
    stream = tar.extractfile(member)
    if stream is None:
        raise ReleaseError(f"could not read {name} from the archive")
    digest = hashlib.sha256()
    while True:
        chunk = stream.read(CHUNK_SIZE)
        if not chunk:
            break
        digest.update(chunk)
    return digest.hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def validate_k_revision(version: str, existing_tags: Sequence[str]) -> None:
    candidate = RELEASE_VERSION_RE.fullmatch(version)
    if candidate is None:
        raise ReleaseError(
            f"--version must look like v<core-version>-k.<number>, got {version!r}"
        )
    candidate_revision = int(candidate.group("build"))
    highest_tag = ""
    highest_revision = -1
    for tag in existing_tags:
        existing = EXISTING_K_TAG_RE.fullmatch(tag)
        if existing is None:
            continue
        revision = int(existing.group("build"))
        if revision > highest_revision:
            highest_tag = tag
            highest_revision = revision
    if candidate_revision <= highest_revision:
        raise ReleaseError(
            f"K revision {candidate_revision} in {version} must be greater than existing K tag "
            f"{highest_tag} (revision {highest_revision}); K.N advances per repository across "
            "upstream versions"
        )


def _validate_manifest(
    manifest: dict[str, Any], *, version: str, target: str, core_sha: str, tsnet_sha: str
) -> str:
    manifest = _expect_keys(manifest, {"schema", "target", "version", "core", "tsnet"}, "dist.json")
    if type(manifest["schema"]) is not int or manifest["schema"] != 1:
        raise ReleaseError("dist.json schema must be 1")
    if manifest["target"] != target:
        raise ReleaseError(
            f"dist.json target {manifest['target']!r} does not match explicit target {target!r}"
        )
    manifest_version = manifest["version"]
    if not isinstance(manifest_version, str):
        raise ReleaseError("dist.json version must be a string")
    match = RELEASE_VERSION_RE.fullmatch(version)
    assert match is not None
    if manifest_version != match.group("core"):
        raise ReleaseError(
            f"dist.json version {manifest_version!r} does not match release version {version!r}"
        )

    core = _expect_keys(manifest["core"], {"file", "sha256"}, "dist.json core")
    tsnet = _expect_keys(manifest["tsnet"], {"file", "sha256", "pinned"}, "dist.json tsnet")
    if core["file"] != "concord":
        raise ReleaseError(f"dist.json core.file must be 'concord', got {core['file']!r}")
    if tsnet["file"] != "libconcord_tsnet.so":
        raise ReleaseError(
            f"dist.json tsnet.file must be 'libconcord_tsnet.so', got {tsnet['file']!r}"
        )
    if tsnet["pinned"] is not True:
        raise ReleaseError("dist.json tsnet.pinned must be true")
    for component, entry in (("core", core), ("tsnet", tsnet)):
        value = entry["sha256"]
        if not isinstance(value, str) or SHA256_RE.fullmatch(value) is None:
            raise ReleaseError(f"dist.json {component}.sha256 must be 64 lowercase hex characters")
    if core["sha256"] != core_sha:
        raise ReleaseError(
            f"concord SHA-256 {core_sha} does not match dist.json core.sha256 {core['sha256']}"
        )
    if tsnet["sha256"] != tsnet_sha:
        raise ReleaseError(
            "libconcord_tsnet.so SHA-256 "
            f"{tsnet_sha} does not match dist.json tsnet.sha256 {tsnet['sha256']}"
        )
    return manifest_version


def verify_release(
    archive: Path,
    *,
    commit: str,
    version: str,
    target: str,
    expected_sha256: str,
    existing_k_tags: Sequence[str] = (),
) -> ReleaseInfo:
    if COMMIT_RE.fullmatch(commit) is None:
        raise ReleaseError("--commit must be 40 lowercase hexadecimal characters")
    if SHA256_RE.fullmatch(expected_sha256) is None:
        raise ReleaseError("--sha256 must be 64 lowercase hexadecimal characters")
    validate_k_revision(version, existing_k_tags)
    if target != TARGET:
        raise ReleaseError(f"only {TARGET} is supported, got --target {target!r}")
    if archive.name != ASSET_NAME:
        raise ReleaseError(f"archive basename must be {ASSET_NAME}, got {archive.name!r}")
    if not archive.is_file():
        raise ReleaseError(f"archive not found: {archive}")

    archive_sha256 = _sha256_file(archive)
    if archive_sha256 != expected_sha256:
        raise ReleaseError(
            f"archive SHA-256 {archive_sha256} does not match explicit --sha256 {expected_sha256}"
        )

    try:
        with tarfile.open(archive, mode="r:gz") as tar:
            members = tar.getmembers()
            by_name: dict[str, tarfile.TarInfo] = {}
            for member in members:
                if member.name not in EXPECTED_MEMBERS:
                    raise ReleaseError(f"unexpected archive member {member.name!r}")
                if member.name in by_name:
                    raise ReleaseError(f"duplicate archive member {member.name!r}")
                if not member.isfile():
                    raise ReleaseError(f"archive member {member.name!r} must be a regular file")
                by_name[member.name] = member
            missing = EXPECTED_MEMBERS - set(by_name)
            if missing:
                raise ReleaseError(f"archive is missing members: {sorted(missing)}")

            source_raw = _read_text_member(tar, by_name["source.txt"], "source.txt")
            dist_raw = _read_text_member(tar, by_name["dist.json"], "dist.json")
            core_sha = _hash_member(tar, by_name["concord"], "concord")
            tsnet_sha = _hash_member(tar, by_name["libconcord_tsnet.so"], "libconcord_tsnet.so")
    except ReleaseError:
        raise
    except (tarfile.TarError, OSError) as exc:
        raise ReleaseError(f"could not read archive {archive}: {exc}") from exc

    try:
        source_text = source_raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ReleaseError("source.txt is not ASCII") from exc
    if source_text != commit + "\n":
        raise ReleaseError(
            f"source.txt commit {source_text.strip()!r} does not match explicit --commit {commit!r}"
        )

    manifest = _parse_manifest(dist_raw)
    manifest_version = _validate_manifest(
        manifest,
        version=version,
        target=target,
        core_sha=core_sha,
        tsnet_sha=tsnet_sha,
    )
    return ReleaseInfo(
        archive=archive,
        commit=commit,
        version=version,
        manifest_version=manifest_version,
        target=target,
        archive_sha256=archive_sha256,
        core_sha256=core_sha,
        tsnet_sha256=tsnet_sha,
    )


def build_notes(info: ReleaseInfo) -> str:
    return "\n".join(
        [
            f"Concord K Linux amd64 release {info.version}.",
            "",
            f"- Source commit: `{info.commit}` in `{REPOSITORY}`",
            f"- Source: https://github.com/{REPOSITORY}/commit/{info.commit}",
            f"- Target: `{info.target}`",
            f"- Core manifest version: `{info.manifest_version}`",
            "- Provenance: built and verified by the k-linux CI workflow for the source commit and "
            "promoted without rebuilding; `source.txt` in the archive records that commit.",
            "- License: GPL-3.0-or-later. See `LICENSE` and `THIRD_PARTY_NOTICES.md` in the source "
            "repository at the source commit.",
            "",
            f"Asset: `{ASSET_NAME}`",
            f"SHA-256: `{info.archive_sha256}`",
            "",
            "Archive contents:",
            f"- `concord` SHA-256 `{info.core_sha256}`",
            f"- `libconcord_tsnet.so` SHA-256 `{info.tsnet_sha256}` (pinned in `dist.json`)",
            "- `dist.json` (schema 1)",
            "- `source.txt`",
        ]
    )


def format_plan(
    info: ReleaseInfo,
    notes: str,
    *,
    create_draft: bool,
    simulated_k_tags: Sequence[str] = (),
) -> str:
    mode = "create-draft" if create_draft else "dry-run (offline; no remote operations)"
    history = (
        "remote tags and releases checked during preflight"
        if create_draft
        else ", ".join(simulated_k_tags) if simulated_k_tags else "none simulated"
    )
    return "\n".join(
        [
            f"mode: {mode}",
            f"repository: {REPOSITORY}",
            f"release: {info.version} (draft prerelease)",
            f"title: Concord K {info.version}",
            f"manifest version: {info.manifest_version}",
            f"target: {info.target}",
            f"commit: {info.commit}",
            f"archive: {info.archive}",
            f"archive sha256: {info.archive_sha256}",
            f"asset: {ASSET_NAME}",
            f"core: concord sha256={info.core_sha256}",
            f"tsnet: libconcord_tsnet.so sha256={info.tsnet_sha256} pinned=true",
            f"existing K tags: {history}",
            "release notes:",
            notes,
        ]
    )


def _run_gh(args: Sequence[str], run: Callable[..., subprocess.CompletedProcess[str]]) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["GH_HOST"] = "github.com"
    try:
        return run(
            ["gh", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
            env=env,
        )
    except FileNotFoundError as exc:
        raise ReleaseError("gh CLI was not found on PATH; dry-run needs no gh") from exc
    except OSError as exc:
        raise ReleaseError(f"could not run gh: {exc}") from exc


def _gh_output(
    args: Sequence[str],
    action: str,
    run: Callable[..., subprocess.CompletedProcess[str]],
) -> str:
    result = _run_gh(args, run)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        if detail:
            raise ReleaseError(f"{action} failed: {detail}")
        raise ReleaseError(f"{action} failed with exit code {result.returncode}")
    return result.stdout or ""


def preflight(info: ReleaseInfo, run: Callable[..., subprocess.CompletedProcess[str]]) -> None:
    commit_out = _gh_output(
        [
            "api",
            f"repos/{REPOSITORY}/commits/{info.commit}",
            "--jq",
            ".sha",
        ],
        "remote commit check",
        run,
    )
    if commit_out.strip() != info.commit:
        raise ReleaseError(
            f"remote commit {commit_out.strip()!r} does not match explicit --commit {info.commit!r}"
        )

    tags_out = _gh_output(
        [
            "api",
            "--paginate",
            f"repos/{REPOSITORY}/tags?per_page=100",
            "--jq",
            ".[].name",
        ],
        "remote tag list",
        run,
    )
    tags = {line.strip() for line in tags_out.splitlines() if line.strip()}
    if info.version in tags:
        raise ReleaseError(f"tag {info.version} already exists in {REPOSITORY}; refusing to overwrite")

    releases_out = _gh_output(
        [
            "api",
            "--paginate",
            f"repos/{REPOSITORY}/releases?per_page=100",
            "--jq",
            ".[].tag_name",
        ],
        "remote release list",
        run,
    )
    release_tags = {line.strip() for line in releases_out.splitlines() if line.strip()}
    if info.version in release_tags:
        raise ReleaseError(
            f"release for {info.version} already exists in {REPOSITORY}; refusing to overwrite"
        )
    validate_k_revision(info.version, sorted(tags | release_tags))


def create_draft(
    info: ReleaseInfo,
    notes: str,
    run: Callable[..., subprocess.CompletedProcess[str]],
) -> str:
    preflight(info, run)
    result = _run_gh(
        [
            "release",
            "create",
            info.version,
            str(info.archive),
            "--repo",
            REPOSITORY,
            "--target",
            info.commit,
            "--title",
            f"Concord K {info.version}",
            "--notes",
            notes,
            "--draft",
            "--prerelease",
        ],
        run,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        if detail:
            raise ReleaseError(f"draft release creation failed: {detail}")
        raise ReleaseError(f"draft release creation failed with exit code {result.returncode}")
    return (result.stdout or "").strip()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="k-release-linux.py",
        description=(
            "Validate an existing CI-built concord-k Linux amd64 archive and print the planned "
            "manual draft release. Remote operations are disabled unless --create-draft is given."
        ),
    )
    parser.add_argument("--archive", required=True, type=Path, help="path to the CI tar.gz")
    parser.add_argument("--commit", required=True, help="explicit 40-hex source commit")
    parser.add_argument("--version", required=True, help="explicit release version, e.g. v0.1.0-k.1")
    parser.add_argument("--target", required=True, help="explicit Rust target triple")
    parser.add_argument("--sha256", required=True, help="explicit expected archive SHA-256")
    parser.add_argument(
        "--existing-k-tag",
        action="append",
        default=[],
        metavar="TAG",
        help=(
            "simulate an existing K tag in this repository for offline dry-run history checks "
            "(repeatable; dry-run only, --create-draft checks remote history)"
        ),
    )
    parser.add_argument(
        "--create-draft",
        action="store_true",
        help=(
            f"after read-only preflight, create a new unpublished draft prerelease in {REPOSITORY}; "
            "never overwrites or publishes"
        ),
    )
    return parser


def run_cli(
    argv: Sequence[str] | None = None,
    *,
    run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.create_draft and args.existing_k_tag:
        parser.error("--existing-k-tag is only for offline dry-run; --create-draft checks remote tags")
    try:
        info = verify_release(
            args.archive,
            commit=args.commit,
            version=args.version,
            target=args.target,
            expected_sha256=args.sha256,
            existing_k_tags=args.existing_k_tag,
        )
        notes = build_notes(info)
        print(
            format_plan(
                info,
                notes,
                create_draft=args.create_draft,
                simulated_k_tags=args.existing_k_tag,
            )
        )
        if args.create_draft:
            output = create_draft(info, notes, run)
            if output:
                print(output)
            print("draft created; the release remains unpublished and must be published manually.")
        else:
            print("dry-run: no remote operations were performed.")
        return 0
    except ReleaseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(run_cli())
