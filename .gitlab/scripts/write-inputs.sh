#!/usr/bin/env bash
set -euo pipefail

# Contract:
# - Receives only compile-time validated GitLab Pipeline Inputs from .gitlab-ci.yml.
# - Maps Chinese UI values to the stable internal contract consumed by CI scripts.
# - Writes an atomic, mode-0600 data file and never executes input text as shell code.
# - Exported pipeline variables with ADMS_/RELEASE_ prefixes are rejected to prevent precedence bypass.
# - Complexity: O(a), where a is the fixed argument count.

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

while IFS= read -r legacy_variable; do
  case "$legacy_variable" in
    ADMS_BOOTSTRAP_ADMIN_PASSWORD_FILE)
      # GitLab File 变量：值是**文件路径**（口令本身在文件内），不是流水线输入，
      # 无法覆盖任何 Input。只有 preflight 的 validate_auth_bootstrap_password 读取它，
      # 且 sudoers 只 env_keep 该名称、不保留其它 ADMS_* 变量。
      ;;
    ADMS_BOOTSTRAP_ADMIN_PASSWORD_FILE)
      # GitLab File 变量：值是**文件路径**（口令本身在文件内），不是流水线输入，
      # 无法覆盖任何 Input。只有 preflight 的 validate_auth_bootstrap_password 读取它，
      # 且 sudoers 只 env_keep 该名称、不保留其它 ADMS_* 变量。
      ;;
    ADMS_*|RELEASE_*)
      die "禁止使用旧流水线变量 $legacy_variable；请改用 Run Pipeline 页面中的 Inputs"
      ;;
  esac
done < <(compgen -e)

declare workflow=""
declare expected_deploy_sha=""
declare version_bump=""
declare release_channel=""
declare allow_same_commit=""
declare deploy_root=""
declare config_file=""
declare backend_port=""
declare require_ready=""
declare health_attempts=""
declare health_interval=""
declare service_start_attempts=""
declare release_upload_retries=""
declare release_package_name=""

while [[ "$#" -gt 0 ]]; do
  [[ "$#" -ge 2 ]] || die "输入参数缺少值：$1"
  case "$1" in
    --workflow) workflow="$2" ;;
    --expected-deploy-sha) expected_deploy_sha="$2" ;;
    --version-bump) version_bump="$2" ;;
    --release-channel) release_channel="$2" ;;
    --allow-same-commit) allow_same_commit="$2" ;;
    --deploy-root) deploy_root="$2" ;;
    --config-file) config_file="$2" ;;
    --backend-port) backend_port="$2" ;;
    --require-ready) require_ready="$2" ;;
    --health-attempts) health_attempts="$2" ;;
    --health-interval) health_interval="$2" ;;
    --service-start-attempts) service_start_attempts="$2" ;;
    --release-upload-retries) release_upload_retries="$2" ;;
    --release-package-name) release_package_name="$2" ;;
    *) die "未知输入参数：$1" ;;
  esac
  shift 2
done

case "$workflow" in
  全量部署) pipeline_mode="deploy" ;;
  自动发版) pipeline_mode="release" ;;
  *) die "执行流程输入非法：$workflow" ;;
esac

if [[ "$pipeline_mode" == "deploy" && ( "${CI_PIPELINE_SOURCE:-}" == "api" || -n "$expected_deploy_sha" ) ]]; then
  [[ "$expected_deploy_sha" =~ ^[0-9a-f]{40}$ && "$expected_deploy_sha" == "${CI_COMMIT_SHA:-}" ]] ||
    die "部署 SHA 缺失或与已验收版本不一致，未执行重置"
elif [[ "$pipeline_mode" != "deploy" && -n "$expected_deploy_sha" ]]; then
  die "expected_deploy_sha 仅用于全量部署"
fi

if [[ "$pipeline_mode" == "deploy" ]]; then
  [[ "$version_bump" == "不适用" && "$release_channel" == "不适用" ]] ||
    die "部署流程的版本输入必须为不适用"
  [[ "$config_file" == "$deploy_root/shared/conf.yml" ]] ||
    die "全量部署必须使用部署根目录内的受管配置路径 $deploy_root/shared/conf.yml"
  release_bump_internal="patch"
  release_channel_internal="base"
  # 不再在此处用常量覆盖 allow_same_commit：输入即合同（CLAUDE.md 规则 18）。
  # 部署模式下的「必须为 false」由下方语义校验显式拒绝并给出可读错误，
  # 同时由 .gitlab/scripts/lib.sh 的消费侧复核兜底，而不是静默改写输入。
  if [[ "$allow_same_commit" == "true" ]]; then
    die "全量部署不接受 allow_same_commit=true：该输入只对自动发版生效（阶段晋级时请改用「自动发版」流程）"
  fi
else
  case "$version_bump" in
    修订版本) release_bump_internal="patch" ;;
    副版本) release_bump_internal="minor" ;;
    主版本) release_bump_internal="major" ;;
    仅更新日期和阶段) release_bump_internal="none" ;;
    *) die "版本递增输入非法：$version_bump" ;;
  esac
  case "$release_channel" in
    '基础版 Base') release_channel_internal="base" ;;
    '内部测试版 Alpha') release_channel_internal="alpha" ;;
    '公开测试版 Beta') release_channel_internal="beta" ;;
    '候选版 RC') release_channel_internal="RC" ;;
    '正式版 Release') release_channel_internal="release" ;;
    *) die "版本阶段输入非法：$release_channel" ;;
  esac
fi

require_enum "$allow_same_commit" "允许同提交再发版" true false
require_enum "$require_ready" "依赖就绪检查" true false
require_deploy_root_input_path "$deploy_root" "部署根目录"
require_external_runtime_path "$config_file" "运行配置文件" "$deploy_root"
[[ "$backend_port" =~ ^[0-9]+$ ]] && (( backend_port >= 1 && backend_port <= 65535 )) || die "后端健康端口非法"
require_enum "$health_attempts" "健康检查次数" 6 12 24
require_enum "$health_interval" "健康检查间隔" 2 5 10
require_enum "$service_start_attempts" "服务启动尝试次数" 1 2 3
require_enum "$release_upload_retries" "发版上传重试次数" 1 3 5
[[ "$release_package_name" =~ ^[a-z0-9][a-z0-9._-]{0,127}$ ]] || die "发版包名称非法"

readonly input_file="${CI_PROJECT_DIR:?CI_PROJECT_DIR is required}/.adms-pipeline-inputs"
readonly temp_file="${input_file}.tmp.${CI_JOB_ID:-$$}"
trap 'rm -f "$temp_file"' EXIT
rm -f "$temp_file"
umask 077
{
  printf 'SCHEMA_VERSION=4\n'
  printf 'PIPELINE_MODE=%s\n' "$pipeline_mode"
  printf 'ADMS_DEPLOY_ROOT=%s\n' "$deploy_root"
  printf 'ADMS_CONFIG_FILE=%s\n' "$config_file"
  printf 'ADMS_BACKEND_PORT=%s\n' "$backend_port"
  printf 'ADMS_REQUIRE_READY=%s\n' "$require_ready"
  printf 'ADMS_HEALTH_ATTEMPTS=%s\n' "$health_attempts"
  printf 'ADMS_HEALTH_INTERVAL_SECONDS=%s\n' "$health_interval"
  printf 'ADMS_SERVICE_START_ATTEMPTS=%s\n' "$service_start_attempts"
  printf 'ADMS_RELEASE_UPLOAD_RETRIES=%s\n' "$release_upload_retries"
  printf 'ADMS_RELEASE_PACKAGE_NAME=%s\n' "$release_package_name"
  printf 'RELEASE_BUMP=%s\n' "$release_bump_internal"
  printf 'RELEASE_CHANNEL=%s\n' "$release_channel_internal"
  printf 'RELEASE_ALLOW_SAME_COMMIT=%s\n' "$allow_same_commit"
} >"$temp_file"
chmod 0600 "$temp_file"
mv -f "$temp_file" "$input_file"
trap - EXIT

log "已锁定 GitLab Pipeline Inputs：mode=$pipeline_mode root=$deploy_root ready=$require_ready"
