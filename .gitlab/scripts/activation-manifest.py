#!/usr/bin/env python3
"""创建并验证 ADMS 不可变 Release 的 ActivationManifest。"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import stat
import sys
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path


MANIFEST_NAME = "activation-manifest.env"
FILE_MANIFEST_NAME = "release-files.sha256"
MANIFEST_KEYS = (
    "MANIFEST_VERSION",
    "ARTIFACT_VERSION",
    "COMMIT_SHA",
    "PIPELINE_ID",
    "REF_NAME",
    "RELEASE_NAME",
    "CREATED_AT",
    "FILE_COUNT",
    "RELEASE_DIGEST",
    "ACTIVATION_POLICY",
)
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
COMMIT_PATTERN = re.compile(r"^[0-9a-f]{40}$")
PIPELINE_PATTERN = re.compile(r"^[0-9]+$")
REF_PATTERN = re.compile(r"^[A-Za-z0-9._/-]{1,120}$")
CREATED_AT_PATTERN = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[+-][0-9]{2}:[0-9]{2}$"
)
FILE_ENTRY_PATTERN = re.compile(r"^([0-9a-f]{64})  \./(.+)$")
CONTROL_FILES = {MANIFEST_NAME, FILE_MANIFEST_NAME}
HASH_CHUNK_BYTES = 1024 * 1024


class ManifestError(RuntimeError):
    """表示 Release 或 ActivationManifest 不满足完整性合同。"""


@dataclass(frozen=True)
class ActivationManifest:
    artifact_version: str
    commit_sha: str
    pipeline_id: str
    ref_name: str
    release_name: str
    created_at: str
    file_count: int
    release_digest: str


def hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(HASH_CHUNK_BYTES):
            digest.update(chunk)
    return digest.hexdigest()


def require_canonical_release_dir(raw_path: str) -> Path:
    requested = Path(raw_path)
    if not requested.is_absolute():
        raise ManifestError("Release 路径必须是绝对路径")
    try:
        resolved = requested.resolve(strict=True)
    except OSError as error:
        raise ManifestError(f"Release 路径不存在：{requested}") from error
    if requested != resolved or not resolved.is_dir():
        raise ManifestError(f"Release 路径必须是无符号链接的实体目录：{requested}")
    return resolved


def inspect_tree(release_dir: Path, require_root_owned: bool) -> list[Path]:
    files: list[Path] = []
    for current_root, directory_names, file_names in os.walk(release_dir, followlinks=False):
        current = Path(current_root)
        for name in [".", *directory_names, *file_names]:
            path = current if name == "." else current / name
            metadata = path.lstat()
            relative = path.relative_to(release_dir).as_posix() if path != release_dir else "."
            if "\n" in relative or "\r" in relative:
                raise ManifestError(f"Release 节点名称包含换行：{relative!r}")
            if stat.S_ISLNK(metadata.st_mode):
                raise ManifestError(f"Release 不允许符号链接：{relative}")
            if path != release_dir and not (stat.S_ISDIR(metadata.st_mode) or stat.S_ISREG(metadata.st_mode)):
                raise ManifestError(f"Release 不允许特殊文件：{relative}")
            if require_root_owned and metadata.st_uid != 0:
                raise ManifestError(f"Release 节点不是 root-owned：{relative}")
            if require_root_owned and metadata.st_mode & 0o022:
                raise ManifestError(f"Release 节点允许组或其他用户写入：{relative}")
            if path != release_dir and stat.S_ISREG(metadata.st_mode):
                files.append(path)
    return sorted(files, key=lambda path: path.relative_to(release_dir).as_posix())


def payload_files(release_dir: Path, files: list[Path]) -> list[Path]:
    return [
        path
        for path in files
        if path.relative_to(release_dir).as_posix() not in CONTROL_FILES
    ]


def parse_manifest(path: Path) -> ActivationManifest:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as error:
        raise ManifestError("ActivationManifest 不是可读的 UTF-8 文件") from error
    values: dict[str, str] = {}
    for line in lines:
        if "=" not in line:
            raise ManifestError("ActivationManifest 含非法行")
        key, value = line.split("=", 1)
        if key not in MANIFEST_KEYS:
            raise ManifestError(f"ActivationManifest 含未知字段：{key}")
        if key in values:
            raise ManifestError(f"ActivationManifest 字段重复：{key}")
        values[key] = value
    if set(values) != set(MANIFEST_KEYS):
        missing = sorted(set(MANIFEST_KEYS) - set(values))
        raise ManifestError(f"ActivationManifest 字段集合不完整：{','.join(missing)}")
    if values["MANIFEST_VERSION"] != "1":
        raise ManifestError("ActivationManifest 版本不受支持")
    if not COMMIT_PATTERN.fullmatch(values["COMMIT_SHA"]):
        raise ManifestError("ActivationManifest COMMIT_SHA 非法")
    if not PIPELINE_PATTERN.fullmatch(values["PIPELINE_ID"]):
        raise ManifestError("ActivationManifest PIPELINE_ID 非法")
    if not REF_PATTERN.fullmatch(values["REF_NAME"]):
        raise ManifestError("ActivationManifest REF_NAME 非法")
    expected_name = f'{values["COMMIT_SHA"]}-{values["PIPELINE_ID"]}'
    if values["ARTIFACT_VERSION"] != expected_name:
        raise ManifestError("ActivationManifest ARTIFACT_VERSION 非法")
    if values["RELEASE_NAME"] != expected_name:
        raise ManifestError("ActivationManifest Release 名称与提交不一致")
    if not CREATED_AT_PATTERN.fullmatch(values["CREATED_AT"]):
        raise ManifestError("ActivationManifest CREATED_AT 非法")
    if not values["FILE_COUNT"].isdigit() or int(values["FILE_COUNT"]) < 1:
        raise ManifestError("ActivationManifest FILE_COUNT 非法")
    if not SHA256_PATTERN.fullmatch(values["RELEASE_DIGEST"]):
        raise ManifestError("ActivationManifest RELEASE_DIGEST 非法")
    if values["ACTIVATION_POLICY"] != "fixed-units-v1":
        raise ManifestError("ActivationManifest ACTIVATION_POLICY 非法")
    return ActivationManifest(
        artifact_version=values["ARTIFACT_VERSION"],
        commit_sha=values["COMMIT_SHA"],
        pipeline_id=values["PIPELINE_ID"],
        ref_name=values["REF_NAME"],
        release_name=values["RELEASE_NAME"],
        created_at=values["CREATED_AT"],
        file_count=int(values["FILE_COUNT"]),
        release_digest=values["RELEASE_DIGEST"],
    )


def validate_release(raw_path: str, require_root_owned: bool = False) -> ActivationManifest:
    release_dir = require_canonical_release_dir(raw_path)
    files = inspect_tree(release_dir, require_root_owned)
    manifest_path = release_dir / MANIFEST_NAME
    file_manifest_path = release_dir / FILE_MANIFEST_NAME
    if manifest_path not in files or file_manifest_path not in files:
        raise ManifestError("Release 缺少 ActivationManifest 或文件清单")
    manifest = parse_manifest(manifest_path)
    if release_dir.name != manifest.release_name:
        raise ManifestError("Release 目录名与 ActivationManifest 不一致")
    if hash_file(file_manifest_path) != manifest.release_digest:
        raise ManifestError("Release 文件清单摘要不匹配")

    expected_files = payload_files(release_dir, files)
    try:
        entries = file_manifest_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as error:
        raise ManifestError("Release 文件清单不是可读的 UTF-8 文件") from error
    if len(entries) != manifest.file_count or len(expected_files) != manifest.file_count:
        raise ManifestError("Release 文件数量与清单不一致")
    for index, expected_path in enumerate(expected_files):
        entry = entries[index]
        match = FILE_ENTRY_PATTERN.fullmatch(entry)
        relative = expected_path.relative_to(release_dir).as_posix()
        if not match or match.group(2) != relative:
            raise ManifestError(f"Release 文件清单路径或顺序非法：{relative}")
        if hash_file(expected_path) != match.group(1):
            raise ManifestError(f"Release 文件摘要不匹配：{relative}")
    return manifest


def seal_release(raw_path: str, commit_sha: str, pipeline_id: str, ref_name: str) -> ActivationManifest:
    if not COMMIT_PATTERN.fullmatch(commit_sha):
        raise ManifestError("seal 的 COMMIT_SHA 非法")
    if not PIPELINE_PATTERN.fullmatch(pipeline_id):
        raise ManifestError("seal 的 PIPELINE_ID 非法")
    if not REF_PATTERN.fullmatch(ref_name):
        raise ManifestError("seal 的 REF_NAME 非法")
    release_dir = require_canonical_release_dir(raw_path)
    if release_dir.name != f"{commit_sha}-{pipeline_id}":
        raise ManifestError("seal 的 Release 目录名与提交不一致")
    for control_name in CONTROL_FILES:
        control_path = release_dir / control_name
        if control_path.exists() or control_path.is_symlink():
            raise ManifestError(f"seal 前不得存在控制文件：{control_name}")
    files = payload_files(release_dir, inspect_tree(release_dir, False))
    if not files:
        raise ManifestError("Release 没有可封存文件")

    file_manifest_path = release_dir / FILE_MANIFEST_NAME
    entries = [
        f"{hash_file(path)}  ./{path.relative_to(release_dir).as_posix()}"
        for path in files
    ]
    file_manifest_path.write_text("\n".join(entries) + "\n", encoding="utf-8")
    created_at = datetime.now(timezone(timedelta(hours=8))).isoformat(timespec="seconds")
    values = {
        "MANIFEST_VERSION": "1",
        "ARTIFACT_VERSION": f"{commit_sha}-{pipeline_id}",
        "COMMIT_SHA": commit_sha,
        "PIPELINE_ID": pipeline_id,
        "REF_NAME": ref_name,
        "RELEASE_NAME": f"{commit_sha}-{pipeline_id}",
        "CREATED_AT": created_at,
        "FILE_COUNT": str(len(files)),
        "RELEASE_DIGEST": hash_file(file_manifest_path),
        "ACTIVATION_POLICY": "fixed-units-v1",
    }
    manifest_path = release_dir / MANIFEST_NAME
    manifest_path.write_text(
        "".join(f"{key}={values[key]}\n" for key in MANIFEST_KEYS),
        encoding="utf-8",
    )
    return validate_release(str(release_dir))


def expect_validation_failure(release_dir: Path, label: str) -> None:
    try:
        validate_release(str(release_dir))
    except ManifestError:
        return
    raise ManifestError(f"自测未拒绝非法场景：{label}")


def self_test() -> None:
    commit_sha = "a" * 40
    pipeline_id = "123"
    with tempfile.TemporaryDirectory(prefix="adms-activation-manifest-") as temp_root:
        release_dir = Path(temp_root) / f"{commit_sha}-{pipeline_id}"
        release_dir.mkdir()
        payload = release_dir / "payload.txt"
        payload.write_text("ok\n", encoding="utf-8")
        seal_release(str(release_dir), commit_sha, pipeline_id, "main")
        validate_release(str(release_dir))

        payload.write_text("tampered\n", encoding="utf-8")
        expect_validation_failure(release_dir, "文件篡改")
        payload.write_text("ok\n", encoding="utf-8")

        extra = release_dir / "extra.txt"
        extra.write_text("extra\n", encoding="utf-8")
        expect_validation_failure(release_dir, "未登记文件")
        extra.unlink()

        nested_control = release_dir / "nested"
        nested_control.mkdir()
        (nested_control / FILE_MANIFEST_NAME).write_text("nested\n", encoding="utf-8")
        expect_validation_failure(release_dir, "嵌套控制文件")
        (nested_control / FILE_MANIFEST_NAME).unlink()
        nested_control.rmdir()

        manifest_path = release_dir / MANIFEST_NAME
        original_manifest = manifest_path.read_text(encoding="utf-8")
        manifest_path.write_text(original_manifest + "COMMIT_SHA=" + commit_sha + "\n", encoding="utf-8")
        expect_validation_failure(release_dir, "重复字段")
        manifest_path.write_text(original_manifest, encoding="utf-8")

        manifest_path.write_text(
            "\n".join(
                line for line in original_manifest.splitlines()
                if not line.startswith("ACTIVATION_POLICY=")
            ) + "\n",
            encoding="utf-8",
        )
        expect_validation_failure(release_dir, "缺失字段")
        manifest_path.write_text(original_manifest, encoding="utf-8")

        link = release_dir / "escape-link"
        link.symlink_to(Path(temp_root) / "outside")
        expect_validation_failure(release_dir, "符号链接")
        link.unlink()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    seal = subparsers.add_parser("seal", help="创建文件清单和 ActivationManifest")
    seal.add_argument("--release-dir", required=True)
    seal.add_argument("--commit", required=True)
    seal.add_argument("--pipeline-id", required=True)
    seal.add_argument("--ref-name", required=True)
    validate = subparsers.add_parser("validate", help="验证 Release 与 ActivationManifest")
    validate.add_argument("--release-dir", required=True)
    validate.add_argument("--require-root-owned", action="store_true")
    subparsers.add_parser("self-test", help="执行完整性负向自测")
    return parser


def main() -> int:
    arguments = build_parser().parse_args()
    try:
        if arguments.command == "seal":
            seal_release(arguments.release_dir, arguments.commit, arguments.pipeline_id, arguments.ref_name)
        elif arguments.command == "validate":
            validate_release(arguments.release_dir, arguments.require_root_owned)
        else:
            self_test()
    except (ManifestError, OSError) as error:
        print(f"[activation-manifest][error] {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
