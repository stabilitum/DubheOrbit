#!/usr/bin/env bash
set -euo pipefail

# Contract:
# - Reads the immutable deployment selected by ADMS_DEPLOY_ROOT/current and never rebuilds it.
# - Packages exactly SourceCode.zip, Fronted.zip, Plugins.zip, and RDaemon.zip, plus SHA256SUMS.
# - Publishes files to GitLab Generic Packages and creates a GitLab Release with CI_JOB_TOKEN.
# - Never requires local Git author identity and never changes GitLab project/Runner settings.
# - Network side effects are limited to the pinned CA source and the current project's GitLab APIs.
# - Failed uploads are retryable: existing package files are reused only when SHA-256 matches.
# - Complexity: O(n + c), where n is artifact size and c is commits since the previous release.

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"
load_pipeline_inputs

readonly MODE="${1:-}"
require_enum "$MODE" "release mode" inspect publish
[[ "$PIPELINE_MODE" == "release" ]] || die "发版脚本只允许自动发版流程调用"
require_ci_context
require_exact_checkout

readonly ROOT="${ADMS_DEPLOY_ROOT%/}"
readonly CURRENT_LINK="$ROOT/current"
readonly RELEASE_STAGE="$(release_stage_dir)"
readonly ARTIFACT_DIR="$RELEASE_STAGE/artifacts"
readonly STATE_FILE="$RELEASE_STAGE/release-state.env"
readonly PACKAGE_NAME="${ADMS_RELEASE_PACKAGE_NAME:-adms-release}"
readonly RELEASE_BUMP_VALUE="${RELEASE_BUMP:-patch}"
readonly RELEASE_CHANNEL_VALUE="${RELEASE_CHANNEL:-base}"
readonly RELEASE_ALLOW_SAME_COMMIT_VALUE="${RELEASE_ALLOW_SAME_COMMIT:-false}"
readonly RELEASE_UPLOAD_RETRIES="${ADMS_RELEASE_UPLOAD_RETRIES}"
readonly GITLAB_CA_SHA256="f8622492f643bdc367b78d267c1f89e71acc18b57591855499d6e80fa8755048"
readonly GITLAB_CA_FILE="/etc/adms/certs/gitlab-ca.crt"

require_enum "$RELEASE_BUMP_VALUE" "RELEASE_BUMP" patch minor major none
require_enum "$RELEASE_CHANNEL_VALUE" "RELEASE_CHANNEL" base alpha beta RC release
require_enum "$RELEASE_ALLOW_SAME_COMMIT_VALUE" "RELEASE_ALLOW_SAME_COMMIT" false true
[[ "$PACKAGE_NAME" =~ ^[a-z0-9][a-z0-9._-]{0,127}$ ]] || die "ADMS_RELEASE_PACKAGE_NAME 格式非法"

ACTIVE_DIR=""
DEPLOYED_COMMIT=""
DEPLOYED_PIPELINE_ID=""
DEPLOYED_AT=""
PREVIOUS_TAG=""
RELEASE_VERSION=""
CURL_CA_ARGS=()
RELEASE_ALREADY_COMPLETE=0
REMOTE_PACKAGE_SHA=""

load_active_deployment() {
  [[ -L "$CURRENT_LINK" ]] || die "当前没有 CI 激活的部署"
  ACTIVE_DIR="$(readlink -f "$CURRENT_LINK")"
  case "$ACTIVE_DIR" in
    "$ROOT/releases/"*) ;;
    *) die "current 指向部署根目录外，拒绝发版：$ACTIVE_DIR" ;;
  esac
  require_canonical_directory "$ACTIVE_DIR" "当前部署目录"

  local manifest="$ACTIVE_DIR/activation-manifest.env"
  [[ -f "$manifest" ]] || die "当前部署缺少清单：$manifest"
  python3 "$SCRIPT_DIR/activation-manifest.py" validate --release-dir "$ACTIVE_DIR" ||
    die "当前部署 ActivationManifest 验证失败"
  DEPLOYED_COMMIT="$(read_manifest_value "$manifest" COMMIT_SHA)"
  DEPLOYED_PIPELINE_ID="$(read_manifest_value "$manifest" PIPELINE_ID)"
  DEPLOYED_AT="$(read_manifest_value "$manifest" CREATED_AT)"
  local release_name
  release_name="$(read_manifest_value "$manifest" RELEASE_NAME)"
  [[ "$DEPLOYED_COMMIT" =~ ^[0-9a-f]{40}$ ]] || die "部署清单提交格式非法"
  [[ "$DEPLOYED_COMMIT" != "0000000000000000000000000000000000000000" ]] ||
    die "旧布局接管版本不能直接发版，请先完成一次正式 deploy 流程"
  [[ "$DEPLOYED_PIPELINE_ID" =~ ^[0-9]+$ ]] || die "部署清单流水线编号非法"
  [[ "$release_name" == "$DEPLOYED_COMMIT-$DEPLOYED_PIPELINE_ID" ]] || die "部署清单 Release 名称非法"
  [[ "$ACTIVE_DIR" == "$ROOT/releases/$release_name" ]] || die "current 与部署清单 Release 名称不一致"
  [[ -d "$ACTIVE_DIR/source" ]] || die "当前部署缺少源代码"
  [[ -f "$ACTIVE_DIR/web/index.html" ]] || die "当前部署缺少前端成果"
  [[ -x "$ACTIVE_DIR/daemon/ADMS_RDaemon" ]] || die "当前部署缺少 RDaemon 成果"
  [[ -x "$ACTIVE_DIR/Plugins/baseConnection/bin/guacd" ]] || die "当前部署缺少 Base-Connection 成果"
  [[ -x "$ACTIVE_DIR/Plugins/snmpWatcher/bin/snmp-watcher-worker" ]] ||
    die "当前部署缺少 SNMP-Watcher 成果"
}

configure_gitlab_ca() {
  : "${CI_SERVER_URL:?CI_SERVER_URL is required}"
  [[ "$CI_SERVER_URL" == "https://192.168.40.210" ]] || die "CI_SERVER_URL 必须是固定 GitLab 地址"
  local actual_sha tls_status
  [[ -f "$GITLAB_CA_FILE" && ! -L "$GITLAB_CA_FILE" ]] || die "GitLab CA 不是安全的普通文件"
  [[ "$(stat -c '%u' "$GITLAB_CA_FILE")" == "0" ]] || die "GitLab CA 必须由 root 拥有"
  [[ $((8#$(stat -c '%a' "$GITLAB_CA_FILE") & 8#022)) -eq 0 ]] || die "GitLab CA 不得被组或其他用户写入"
  actual_sha="$(openssl x509 -in "$GITLAB_CA_FILE" -outform DER | sha256sum | awk '{print $1}')"
  [[ "$actual_sha" == "$GITLAB_CA_SHA256" ]] || die "GitLab CA X.509 SHA-256 指纹不匹配"

  CURL_CA_ARGS=(--cacert "$GITLAB_CA_FILE")
  export GIT_SSL_CAINFO="$GITLAB_CA_FILE"
  tls_status="$(curl "${CURL_CA_ARGS[@]}" --silent --show-error --head \
    --proto '=https' --connect-timeout 10 --max-time 60 \
    --output /dev/null --write-out '%{http_code}' "$CI_SERVER_URL" || true)"
  [[ "$tls_status" =~ ^[1-5][0-9]{2}$ ]] ||
    die "下载的 GitLab CA 无法验证 $CI_SERVER_URL 的 TLS 连接"
  log "root-owned GitLab CA 指纹和 TLS 实连验证通过：$GITLAB_CA_FILE"
}

inspect_release_source() {
  load_active_deployment
  log "当前部署目录：$ACTIVE_DIR"
  log "指定 Git 提交：$DEPLOYED_COMMIT"
  log "来源部署流水线：$DEPLOYED_PIPELINE_ID"
  log "部署时间：$DEPLOYED_AT"
  log "数字版本策略：$RELEASE_BUMP_VALUE"
  log "版本阶段：$RELEASE_CHANNEL_VALUE"
}

fetch_release_history() {
  git -C "$CI_PROJECT_DIR" fetch --force --tags origin
  git -C "$CI_PROJECT_DIR" cat-file -e "${DEPLOYED_COMMIT}^{commit}" ||
    die "主仓历史中找不到已部署提交：$DEPLOYED_COMMIT"
}

resolve_version() {
  local candidate
  while IFS= read -r candidate; do
    if [[ "$candidate" =~ ^V[0-9]+\.[0-9]+\.[0-9]+\.[0-9]{8}_(base|alpha|beta|RC|release)$ ]]; then
      PREVIOUS_TAG="$candidate"
      break
    fi
  done < <(git -C "$CI_PROJECT_DIR" tag --merged "$DEPLOYED_COMMIT" --list 'V*' --sort=-version:refname)

  local existing_for_commit
  existing_for_commit="$(git -C "$CI_PROJECT_DIR" tag --points-at "$DEPLOYED_COMMIT" --list 'V*' | grep -E '^V[0-9]+\.[0-9]+\.[0-9]+\.[0-9]{8}_(base|alpha|beta|RC|release)$' || true)"
  if [[ -n "$existing_for_commit" && "$RELEASE_ALLOW_SAME_COMMIT_VALUE" != "true" ]]; then
    die "指定部署提交已经发布为版本：$existing_for_commit；阶段晋级需由项目经理设置输入 allow_same_commit=true"
  fi

  local major=1 minor=0 patch=0
  if [[ -n "$PREVIOUS_TAG" ]]; then
    [[ "$PREVIOUS_TAG" =~ ^V([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]{8})_(base|alpha|beta|RC|release)$ ]] ||
      die "上一版本格式非法：$PREVIOUS_TAG"
    major="${BASH_REMATCH[1]}"
    minor="${BASH_REMATCH[2]}"
    patch="${BASH_REMATCH[3]}"
    case "$RELEASE_BUMP_VALUE" in
      major) major=$((major + 1)); minor=0; patch=0 ;;
      minor) minor=$((minor + 1)); patch=0 ;;
      patch) patch=$((patch + 1)) ;;
      none) ;;
    esac
  fi

  local date_version
  date_version="$(TZ=Asia/Shanghai date +%Y%m%d)"
  RELEASE_VERSION="V${major}.${minor}.${patch}.${date_version}_${RELEASE_CHANNEL_VALUE}"
  log "上一版本：${PREVIOUS_TAG:-无}"
  log "新版本：$RELEASE_VERSION"
}

prepare_release_stage() {
  require_canonical_directory "$ROOT/.adms-ci" "CI 状态目录"
  if [[ ! -e "$ROOT/.adms-ci/releases" ]]; then
    mkdir "$ROOT/.adms-ci/releases"
  fi
  require_canonical_directory "$ROOT/.adms-ci/releases" "发版 staging 根目录"
  if [[ ! -e "$RELEASE_STAGE" ]]; then
    mkdir "$RELEASE_STAGE"
  fi
  require_canonical_directory "$RELEASE_STAGE" "本流水线发版 staging"
}

write_release_state() {
  local temp_file="${STATE_FILE}.tmp.${CI_JOB_ID:-$$}"
  rm -f "$temp_file"
  umask 077
  {
    printf 'SCHEMA_VERSION=1\n'
    printf 'PIPELINE_ID=%s\n' "$CI_PIPELINE_ID"
    printf 'DEPLOYED_COMMIT=%s\n' "$DEPLOYED_COMMIT"
    printf 'RELEASE_VERSION=%s\n' "$RELEASE_VERSION"
    printf 'PREVIOUS_TAG=%s\n' "$PREVIOUS_TAG"
    printf 'RELEASE_BUMP=%s\n' "$RELEASE_BUMP_VALUE"
    printf 'RELEASE_CHANNEL=%s\n' "$RELEASE_CHANNEL_VALUE"
    printf 'PACKAGE_NAME=%s\n' "$PACKAGE_NAME"
  } >"$temp_file"
  chmod 0600 "$temp_file"
  mv -f "$temp_file" "$STATE_FILE"
}

load_release_state() {
  [[ -e "$STATE_FILE" ]] || return 1
  require_private_data_file "$STATE_FILE" "发版恢复状态"
  require_exact_kv_keys "$STATE_FILE" "发版恢复状态" \
    SCHEMA_VERSION PIPELINE_ID DEPLOYED_COMMIT RELEASE_VERSION PREVIOUS_TAG RELEASE_BUMP RELEASE_CHANNEL PACKAGE_NAME
  local schema pipeline commit version previous bump channel package
  schema="$(read_manifest_value "$STATE_FILE" SCHEMA_VERSION)"
  pipeline="$(read_manifest_value "$STATE_FILE" PIPELINE_ID)"
  commit="$(read_manifest_value "$STATE_FILE" DEPLOYED_COMMIT)"
  version="$(read_manifest_value "$STATE_FILE" RELEASE_VERSION)"
  previous="$(read_manifest_value "$STATE_FILE" PREVIOUS_TAG)"
  bump="$(read_manifest_value "$STATE_FILE" RELEASE_BUMP)"
  channel="$(read_manifest_value "$STATE_FILE" RELEASE_CHANNEL)"
  package="$(read_manifest_value "$STATE_FILE" PACKAGE_NAME)"
  [[ "$schema" == "1" && "$pipeline" == "$CI_PIPELINE_ID" && "$commit" == "$DEPLOYED_COMMIT" ]] ||
    die "发版恢复状态与当前流水线或部署提交不一致"
  [[ "$version" =~ ^V[0-9]+\.[0-9]+\.[0-9]+\.[0-9]{8}_(base|alpha|beta|RC|release)$ ]] ||
    die "发版恢复状态中的版本号非法"
  [[ -z "$previous" || "$previous" =~ ^V[0-9]+\.[0-9]+\.[0-9]+\.[0-9]{8}_(base|alpha|beta|RC|release)$ ]] ||
    die "发版恢复状态中的上一版本非法"
  [[ "$bump" == "$RELEASE_BUMP_VALUE" && "$channel" == "$RELEASE_CHANNEL_VALUE" && "$package" == "$PACKAGE_NAME" ]] ||
    die "同一流水线重试时不得改变版本或包输入"
  RELEASE_VERSION="$version"
  PREVIOUS_TAG="$previous"
  log "复用本流水线已锁定的发版版本：$RELEASE_VERSION"
}

resolve_or_restore_version() {
  if load_release_state; then
    return 0
  fi
  resolve_version
  write_release_state
}

package_release() {
  local release_root="$RELEASE_STAGE/package-root"
  local rdaemon_root="$release_root/RDaemon"
  safe_reset_dir "$ARTIFACT_DIR" "$RELEASE_STAGE"
  safe_reset_dir "$release_root" "$RELEASE_STAGE"
  mkdir -p "$ARTIFACT_DIR" "$rdaemon_root"

  (
    cd "$ACTIVE_DIR/source"
    zip -q -r "$ARTIFACT_DIR/SourceCode.zip" .
  )
  (
    cd "$ACTIVE_DIR/web"
    zip -q -r "$ARTIFACT_DIR/Fronted.zip" .
  )
  (
    cd "$ACTIVE_DIR/Plugins"
    zip -q -r "$ARTIFACT_DIR/Plugins.zip" .
  )
  install -m 0755 "$ACTIVE_DIR/daemon/ADMS_RDaemon" "$rdaemon_root/ADMS_RDaemon"
  {
    printf 'ADMS_RDaemon release package\n'
    printf 'Version: %s\n' "$RELEASE_VERSION"
    printf 'Commit: %s\n' "$DEPLOYED_COMMIT"
    printf 'Deployment pipeline: %s\n' "$DEPLOYED_PIPELINE_ID"
  } >"$rdaemon_root/RELEASE.txt"
  (
    cd "$rdaemon_root"
    zip -q -r "$ARTIFACT_DIR/RDaemon.zip" .
  )

  (
    cd "$ARTIFACT_DIR"
    sha256sum SourceCode.zip Fronted.zip Plugins.zip RDaemon.zip >SHA256SUMS
  )
  ls -lh "$ARTIFACT_DIR"
  cat "$ARTIFACT_DIR/SHA256SUMS"
}

generate_notes() {
  (
    cd "$CI_PROJECT_DIR"
    python3 "$SCRIPT_DIR/generate-release-notes.py" \
      --version "$RELEASE_VERSION" \
      --channel "$RELEASE_CHANNEL_VALUE" \
      --commit "$DEPLOYED_COMMIT" \
      --previous-tag "$PREVIOUS_TAG" \
      --deployed-at "$DEPLOYED_AT" \
      --output "$RELEASE_STAGE/RELEASE_NOTES.md"
  )
  cat "$RELEASE_STAGE/RELEASE_NOTES.md"
}

package_url() {
  local file_name="$1"
  printf '%s/projects/%s/packages/generic/%s/%s/%s' \
    "$CI_API_V4_URL" "$CI_PROJECT_ID" "$PACKAGE_NAME" "$RELEASE_VERSION" "$file_name"
}

download_remote_package_file() {
  local file_name="$1"
  local output="$2"
  local status
  [[ "$file_name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "远端包文件名非法：$file_name"
  rm -f "$output"
  status="$(curl "${CURL_CA_ARGS[@]}" --silent --show-error --location \
    --retry "$RELEASE_UPLOAD_RETRIES" --retry-all-errors --connect-timeout 10 --max-time 1800 \
    --header "JOB-TOKEN: $CI_JOB_TOKEN" --output "$output" --write-out '%{http_code}' \
    "$(package_url "$file_name")" || true)"
  if [[ "$status" == "404" ]]; then
    rm -f "$output"
    return 1
  fi
  [[ "$status" == "200" || "$status" == "206" ]] || {
    rm -f "$output"
    die "下载远端包文件失败：$file_name HTTP $status"
  }
}

probe_remote_package_file() {
  local file_name="$1"
  local headers="$RELEASE_STAGE/${file_name}.headers"
  local range_probe="$RELEASE_STAGE/${file_name}.range-probe"
  local checksum_download="$RELEASE_STAGE/${file_name}.checksum-download"
  local status remote_sha
  [[ "$file_name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "远端包文件名非法：$file_name"
  REMOTE_PACKAGE_SHA=""
  rm -f "$headers" "$range_probe" "$checksum_download"

  status="$(curl "${CURL_CA_ARGS[@]}" --silent --show-error --location \
    --retry "$RELEASE_UPLOAD_RETRIES" --retry-all-errors --connect-timeout 10 --max-time 120 \
    --head --header "JOB-TOKEN: $CI_JOB_TOKEN" \
    --dump-header "$headers" --output /dev/null --write-out '%{http_code}' \
    "$(package_url "$file_name")" || true)"
  if [[ "$status" == "404" ]]; then
    return 1
  fi
  if [[ "$status" != "200" && "$status" != "206" ]]; then
    rm -f "$headers" "$range_probe"
    status="$(curl "${CURL_CA_ARGS[@]}" --silent --show-error --location \
      --retry "$RELEASE_UPLOAD_RETRIES" --retry-all-errors --connect-timeout 10 --max-time 120 \
      --range 0-0 --header "JOB-TOKEN: $CI_JOB_TOKEN" \
      --dump-header "$headers" --output "$range_probe" --write-out '%{http_code}' \
      "$(package_url "$file_name")" || true)"
    rm -f "$range_probe"
    if [[ "$status" == "404" ]]; then
      return 1
    fi
    [[ "$status" == "200" || "$status" == "206" ]] ||
      die "检查远端包文件失败：$file_name HTTP $status"
  fi

  remote_sha="$(awk 'tolower($1) == "x-checksum-sha256:" {gsub("\\r", "", $2); print tolower($2); exit}' "$headers")"
  if [[ -z "$remote_sha" ]]; then
    warn "远端未返回 $file_name 的 SHA-256 响应头，改为受控下载后本地校验"
    download_remote_package_file "$file_name" "$checksum_download" ||
      die "远端包文件在校验期间消失：$file_name"
    remote_sha="$(sha256sum "$checksum_download" | awk '{print $1}')"
    rm -f "$checksum_download"
  fi
  [[ "$remote_sha" =~ ^[0-9a-f]{64}$ ]] || die "远端包文件 SHA-256 格式非法：$file_name"
  REMOTE_PACKAGE_SHA="$remote_sha"
}

verify_remote_package_file() {
  local file_path="$1"
  local file_name local_sha
  file_name="$(basename "$file_path")"
  [[ -f "$file_path" ]] || die "本地待校验文件不存在：$file_path"
  local_sha="$(sha256sum "$file_path" | awk '{print $1}')"
  probe_remote_package_file "$file_name" || return 1
  [[ "$REMOTE_PACKAGE_SHA" == "$local_sha" ]] ||
    die "同版本远端文件已存在但 SHA-256 不一致：$file_name"
}

upload_or_reuse_file() {
  local file_path="$1"
  local file_name
  local url
  local response="$RELEASE_STAGE/${file_path##*/}.response"
  local status
  file_name="$(basename "$file_path")"
  url="$(package_url "$file_name")"
  if verify_remote_package_file "$file_path"; then
    log "复用已上传且校验一致的文件：$file_name"
    return 0
  fi

  status="$(curl "${CURL_CA_ARGS[@]}" --silent --show-error --location \
    --retry "$RELEASE_UPLOAD_RETRIES" --retry-all-errors --connect-timeout 10 --max-time 1800 \
    --header "JOB-TOKEN: $CI_JOB_TOKEN" \
    --upload-file "$file_path" --output "$response" --write-out '%{http_code}' "$url" || true)"
  if [[ "$status" != "201" ]]; then
    if verify_remote_package_file "$file_path"; then
      warn "上传响应不确定，但远端文件已存在且 SHA-256 一致：$file_name HTTP $status"
      return 0
    fi
    sed -n '1,80p' "$response" >&2 || true
    die "上传失败：$file_name HTTP $status"
  fi
  verify_remote_package_file "$file_path" || die "上传后无法回读远端包文件：$file_name"
  log "已上传并通过远端 SHA-256 回读：$file_name"
}

publish_packages() {
  local file_name
  for file_name in SourceCode.zip Fronted.zip Plugins.zip RDaemon.zip SHA256SUMS; do
    upload_or_reuse_file "$ARTIFACT_DIR/$file_name"
  done
}

inspect_release_state() {
  local status
  local response="$RELEASE_STAGE/existing-release.json"
  RELEASE_ALREADY_COMPLETE=0
  status="$(curl "${CURL_CA_ARGS[@]}" --silent --show-error --location \
    --retry "$RELEASE_UPLOAD_RETRIES" --retry-all-errors --connect-timeout 10 --max-time 120 \
    --header "JOB-TOKEN: $CI_JOB_TOKEN" --output "$response" --write-out '%{http_code}' \
    "$CI_API_V4_URL/projects/$CI_PROJECT_ID/releases/$RELEASE_VERSION" || true)"
  if [[ "$status" == "404" ]]; then
    return 0
  fi
  [[ "$status" == "200" ]] || die "检查 GitLab Release 失败：HTTP $status"
  python3 - \
    "$response" "$RELEASE_VERSION" "$DEPLOYED_COMMIT" \
    "$CI_API_V4_URL" "$CI_PROJECT_ID" "$PACKAGE_NAME" <<'PY'
import json
from pathlib import Path
import sys

path, version, commit, api_url, project_id, package_name = sys.argv[1:]
data = json.loads(Path(path).read_text(encoding="utf-8"))
if data.get("tag_name") != version:
    raise SystemExit("既有 Release 的 Tag 与恢复状态不一致")
if data.get("commit", {}).get("id") != commit:
    raise SystemExit("既有 Release 指向其他提交，拒绝覆盖")
expected = {"SourceCode.zip", "Fronted.zip", "Plugins.zip", "RDaemon.zip", "SHA256SUMS"}
links = data.get("assets", {}).get("links", [])
actual = {item.get("name") for item in links}
missing = sorted(expected - actual)
if missing:
    raise SystemExit(f"既有 Release 缺少资产链接，拒绝假定成功：{', '.join(missing)}")
base_url = f"{api_url}/projects/{project_id}/packages/generic/{package_name}/{version}"
for name in expected:
    matches = [item for item in links if item.get("name") == name]
    if len(matches) != 1:
        raise SystemExit(f"既有 Release 的资产链接不唯一：{name}")
    if matches[0].get("url") != f"{base_url}/{name}":
        raise SystemExit(f"既有 Release 的资产链接目标不正确：{name}")
PY
  local file_name local_artifacts_complete=1
  for file_name in SourceCode.zip Fronted.zip Plugins.zip RDaemon.zip SHA256SUMS; do
    [[ -f "$ARTIFACT_DIR/$file_name" ]] || local_artifacts_complete=0
  done
  if (( local_artifacts_complete == 1 )); then
    for file_name in SourceCode.zip Fronted.zip Plugins.zip RDaemon.zip SHA256SUMS; do
      verify_remote_package_file "$ARTIFACT_DIR/$file_name" ||
        die "既有 Release 的远端资产不可用：$file_name"
    done
  else
    local remote_manifest="$RELEASE_STAGE/existing-SHA256SUMS"
    local checksum asset_name extra
    local -A expected_shas=()
    download_remote_package_file SHA256SUMS "$remote_manifest" ||
      die "既有 Release 缺少远端 SHA256SUMS"
    while read -r checksum asset_name extra || [[ -n "$checksum" ]]; do
      [[ -z "$extra" && "$checksum" =~ ^[0-9a-f]{64}$ ]] ||
        die "既有 Release 的 SHA256SUMS 格式非法"
      require_enum "$asset_name" "既有 Release 校验清单文件名" \
        SourceCode.zip Fronted.zip Plugins.zip RDaemon.zip
      [[ -z "${expected_shas[$asset_name]+x}" ]] ||
        die "既有 Release 的 SHA256SUMS 文件名重复：$asset_name"
      expected_shas[$asset_name]="$checksum"
    done <"$remote_manifest"
    for file_name in SourceCode.zip Fronted.zip Plugins.zip RDaemon.zip; do
      [[ -n "${expected_shas[$file_name]+x}" ]] ||
        die "既有 Release 的 SHA256SUMS 缺少：$file_name"
      probe_remote_package_file "$file_name" ||
        die "既有 Release 的远端资产不可用：$file_name"
      [[ "$REMOTE_PACKAGE_SHA" == "${expected_shas[$file_name]}" ]] ||
        die "既有 Release 的远端资产与 SHA256SUMS 不一致：$file_name"
    done
  fi
  RELEASE_ALREADY_COMPLETE=1
  log "检测到锁定版本已完整创建 Release，按幂等恢复判定成功"
}

create_release() {
  local payload="$RELEASE_STAGE/release-payload.json"
  local response="$RELEASE_STAGE/release-response.json"
  local status
  python3 - \
    "$RELEASE_VERSION" "$DEPLOYED_COMMIT" "$RELEASE_STAGE/RELEASE_NOTES.md" \
    "$CI_API_V4_URL" "$CI_PROJECT_ID" "$PACKAGE_NAME" "$payload" <<'PY'
import json
from pathlib import Path
import sys

version, commit, notes_path, api_url, project_id, package_name, output = sys.argv[1:]
base_url = f"{api_url}/projects/{project_id}/packages/generic/{package_name}/{version}"
files = ("SourceCode.zip", "Fronted.zip", "Plugins.zip", "RDaemon.zip", "SHA256SUMS")
payload = {
    "name": f"ADMS-V1 {version}",
    "tag_name": version,
    "tag_message": f"ADMS-V1 automated release {version}",
    "ref": commit,
    "description": Path(notes_path).read_text(encoding="utf-8"),
    "assets": {
        "links": [
            {
                "name": file_name,
                "url": f"{base_url}/{file_name}",
                "link_type": "package",
                "direct_asset_path": f"/{file_name}",
            }
            for file_name in files
        ]
    },
}
Path(output).write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
PY

  status="$(curl "${CURL_CA_ARGS[@]}" --silent --show-error --location \
    --request POST --header "JOB-TOKEN: $CI_JOB_TOKEN" \
    --header 'Content-Type: application/json' \
    --data-binary "@$payload" --output "$response" --write-out '%{http_code}' \
    "$CI_API_V4_URL/projects/$CI_PROJECT_ID/releases" || true)"
  if [[ "$status" != "201" ]]; then
    inspect_release_state
    if (( RELEASE_ALREADY_COMPLETE == 1 )); then
      warn "Release 创建响应不确定，但回读确认版本已完整发布：$RELEASE_VERSION HTTP $status"
      return 0
    fi
    sed -n '1,120p' "$response" >&2 || true
    die "创建 GitLab Release 失败：HTTP $status；已上传包会保留供同版本安全重试"
  fi
  python3 - "$response" <<'PY'
import json
from pathlib import Path
import sys

data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
print(f"已创建 GitLab Release：{data.get('name', 'unknown')}")
print(f"Tag：{data.get('tag_name', 'unknown')}")
print(f"URL：{data.get('_links', {}).get('self', 'unknown')}")
PY
}

publish_release() {
  : "${CI_JOB_TOKEN:?CI_JOB_TOKEN is required}"
  : "${CI_API_V4_URL:?CI_API_V4_URL is required}"
  : "${CI_PROJECT_ID:?CI_PROJECT_ID is required}"
  run_section gitlab_ca "下载固定 CA 并验证 GitLab TLS" configure_gitlab_ca
  run_section deployed_source "重新确认目标机器当前部署成果" inspect_release_source
  run_section git_history "获取完整 Tag 历史并确认部署提交" fetch_release_history
  run_section release_staging "准备可跨重试复用的发版状态目录" prepare_release_stage
  run_section versioning "恢复或锁定本流水线唯一版本号" resolve_or_restore_version
  run_section release_guard "确认 Release 未被占用或已完整发布" inspect_release_state
  if (( RELEASE_ALREADY_COMPLETE == 1 )); then
    log "自动发版已在此前尝试中完成：$RELEASE_VERSION"
    return 0
  fi
  run_section packaging "从当前部署成果生成四个 ZIP 与 SHA-256" package_release
  run_section release_notes "按提交说明归纳功能、删除项、Bug 与稳定性" generate_notes
  run_section package_upload "上传 GitLab Generic Package 发布资产" publish_packages
  run_section release_create "创建 GitLab Release、Tag 与资产链接" create_release
  run_section release_verify "回读验证 Release、提交和全部远端资产" inspect_release_state
  (( RELEASE_ALREADY_COMPLETE == 1 )) || die "GitLab Release 创建后未通过回读验证"
  log "自动发版成功：$RELEASE_VERSION"
}

case "$MODE" in
  inspect)
    run_section gitlab_ca "下载固定 CA 并验证 GitLab TLS" configure_gitlab_ca
    run_section deployed_source "读取目标机器当前部署成果" inspect_release_source
    ;;
  publish)
    publish_release
    ;;
esac
