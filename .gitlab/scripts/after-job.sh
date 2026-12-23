#!/usr/bin/env bash
set +e

# Contract:
# - Runs from GitLab after_script and never changes services, deployments, packages, or releases.
# - Captures bounded diagnostics without reading configuration contents or secret variables.
# - Always exits successfully so diagnostics cannot mask the original job result.
# - Complexity: O(f), bounded by a maximum depth and line count.

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

readonly JOB_STATUS="${1:-unknown}"
readonly JOB_NAME="${2:-unknown}"

section_start after_job_diagnostics "作业结束诊断与失败现场备案"
log "job=$JOB_NAME status=$JOB_STATUS pipeline=${CI_PIPELINE_ID:-unknown} runner=${CI_RUNNER_ID:-unknown}"
log "commit=${CI_COMMIT_SHA:-unknown} host=$(hostname) time=$(TZ=Asia/Shanghai date --iso-8601=seconds)"

git -C "${CI_PROJECT_DIR:-.}" rev-parse HEAD 2>/dev/null || true
git -C "${CI_PROJECT_DIR:-.}" status --short 2>/dev/null || true
df -h "${CI_PROJECT_DIR:-.}" 2>/dev/null || true

if [[ "$JOB_STATUS" == "failed" && "$JOB_NAME" == "deploy:full" ]]; then
  log "构建工具路径诊断"
  for command_name in node npm rustc cargo gcc make pkg-config; do
    command_path="$(command -v "$command_name" 2>/dev/null || true)"
    if [[ -n "$command_path" ]]; then
      log "$command_name=$command_path"
    else
      warn "$command_name 未在 PATH 中找到"
    fi
  done
  if [[ -n "${HOME:-}" && -d "$HOME/.cargo/bin" ]]; then
    log "发现 Rust 候选目录：$HOME/.cargo/bin"
  fi
  for candidate in /usr/local/cargo/bin /opt/rust/bin; do
    if [[ -d "$candidate" ]]; then
      log "发现 Rust 候选目录：$candidate"
    fi
  done
  log "特权诊断由固定 固定 Bash adapter pipeline adapter 负责；after_script 不请求 root"
fi

if [[ -f "${CI_PROJECT_DIR:-.}/.adms-pipeline-inputs" ]]; then
  input_summary=""
  if input_summary="$(
    load_pipeline_inputs
    printf '%s\t%s\t%s' "$PIPELINE_MODE" "$ADMS_DEPLOY_ROOT" "$ADMS_REQUIRE_READY"
  )" 2>/dev/null; then
    IFS=$'\t' read -r pipeline_mode deploy_root require_ready <<<"$input_summary"
    log "inputs: mode=$pipeline_mode root=$deploy_root ready=$require_ready"
    stage_dir="$deploy_root/.adms-ci/pipelines/${CI_PIPELINE_ID:-0}"
    if [[ -d "$stage_dir" && ! -L "$stage_dir" ]]; then
      log "pipeline staging inventory: $stage_dir"
      find "$stage_dir" -maxdepth 3 -type f -printf '%p %s bytes\n' 2>/dev/null | LC_ALL=C sort | sed -n '1,200p'
    fi
    release_stage="$deploy_root/.adms-ci/releases/${CI_PIPELINE_ID:-0}"
    if [[ -d "$release_stage" && ! -L "$release_stage" ]]; then
      log "release staging inventory: $release_stage"
      find "$release_stage" -maxdepth 3 -type f -printf '%p %s bytes\n' 2>/dev/null | LC_ALL=C sort | sed -n '1,200p'
    fi
    if [[ -L "$deploy_root/current" ]]; then
      active="$(readlink -f "$deploy_root/current" 2>/dev/null || true)"
      log "active deployment: $active"
      if [[ -f "$active/activation-manifest.env" ]]; then
        sed -n '1,20p' "$active/activation-manifest.env"
      fi
    fi
  else
    warn "Pipeline Inputs 契约读取失败，仅保留基础诊断"
  fi
fi

if [[ "$JOB_STATUS" == "failed" && "$JOB_NAME" == "deploy:full" ]]; then
  for unit in adms-base-connection.service adms-base-connection-gateway.service adms-snmp-executor.service adms-snmp-watcher.service adms-storage-executor.service adms-identity-executor.service adms-notification-executor.service adms-rdaemon.service; do
    systemctl is-active "$unit" 2>/dev/null || true
  done
  if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
    journalctl --no-pager -n 120 \
      -u adms-base-connection.service -u adms-base-connection-gateway.service -u adms-snmp-executor.service \
      -u adms-storage-executor.service -u adms-identity-executor.service -u adms-notification-executor.service -u adms-snmp-watcher.service -u adms-rdaemon.service 2>/dev/null || true
  else
    log "当前 Runner 非 root，跳过 journald 特权读取；请查看 deploy adapter 产物"
  fi
fi

section_end after_job_diagnostics
exit 0
