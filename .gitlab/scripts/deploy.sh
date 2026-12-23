#!/usr/bin/env bash
set -Eeuo pipefail

# Contract:
# - Assembles a completely new deployment from pipeline-scoped build outputs and an exact
#   `git archive` of CI_COMMIT_SHA. preflight has already deleted all old ADMS deployment state and
#   rebuilt the application database; this script never restores legacy layouts or old releases.
# - Installs hardened systemd units, switches `current`, then starts and verifies the new deployment.
#   A failed activation stops ADMS and leaves the failed release only for CI diagnostics.
# - Does not install packages, alter TLS certificates, or modify GitLab.
# - Filesystem/network side effects: writes below ADMS_DEPLOY_ROOT, writes four systemd units,
#   controls those services, and performs loopback health checks.
# - Complexity: O(n) in source/artifact size; activation controls a fixed service set.

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly CI_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
readonly LOG_DIR="${CI_PROJECT_DIR:?CI_PROJECT_DIR is required}/.ci-logs"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"
# shellcheck source=webserver.sh
source "$SCRIPT_DIR/webserver.sh"
load_pipeline_inputs
require_pipeline_root_context

[[ "$PIPELINE_MODE" == "deploy" ]] || die "部署激活脚本只允许全量部署流程调用"
require_ci_context
require_exact_checkout
require_runtime_identities
require_command systemctl
require_command curl

readonly ROOT="${ADMS_DEPLOY_ROOT%/}"
readonly CONFIG_FILE="${ADMS_CONFIG_FILE:-$ROOT/shared/conf.yml}"
readonly STAGE_DIR="$(ci_stage_dir)"
readonly RELEASES_ROOT="$ROOT/releases"
readonly RELEASE_DIR="$RELEASES_ROOT/${CI_COMMIT_SHA}-${CI_PIPELINE_ID}"
readonly RELEASE_ASSEMBLY_DIR="$STAGE_DIR/${CI_COMMIT_SHA}-${CI_PIPELINE_ID}"
readonly CURRENT_LINK="$ROOT/current"
readonly ACTIVATION_HELPER="/usr/lib/adms-admin/adms-activate"
readonly MANIFEST_VALIDATOR="/usr/lib/adms-admin/activation-manifest.py"
readonly AUTH_BOOTSTRAP_PASSWORD_FILE="${ADMS_BOOTSTRAP_ADMIN_PASSWORD_FILE:-}"
# SNMP worker 不再使用落盘配置；部署只安装执行面和 worker，候选快照由 SNMP executor
# 经 Unix IPC 校验、保存并按需在内存中返回。
readonly SYSTEMD_STAGE="$STAGE_DIR/systemd"
readonly BACKEND_PORT="${ADMS_BACKEND_PORT:-18085}"
readonly GATEWAY_SOCKET_DIR="/run/devicemanage/gateway"
readonly GATEWAY_SOCKET_PATH="$GATEWAY_SOCKET_DIR/gateway.sock"
readonly API_PREFIX="${API_PREFIX:-/api/v1}"
readonly REQUIRE_READY="${ADMS_REQUIRE_READY:-true}"
# journalctl accepts the local wall-clock format reliably on the deployment host;
# RFC3339 offsets such as +08:00 are rejected by some systemd versions.
readonly ACTIVATION_STARTED_AT="$(date '+%Y-%m-%d %H:%M:%S')"
# 规则 18（配置-逻辑联动）修复：`conf.yml` 的 `plugins.baseConnection.backlog`
# 此前**从未被消费**——RDaemon 解析成字段却不用，runner 只读
# `BASE_CONNECTION_GUACD_BACKLOG` 环境变量并回退到硬编码 64，故改配置完全不生效。
# 这里从源码 conf.yml 读出并渲染进 unit，使该配置真实驱动 guacd 的监听队列长度。
readonly PROJECT_ROOT="$(cd "$CI_ROOT/.." && pwd)"
readonly GUACD_BACKLOG="$(config_nested_scalar plugins baseConnection backlog "$PROJECT_ROOT/conf.yml")"
[[ "$GUACD_BACKLOG" =~ ^[0-9]+$ ]] && (( GUACD_BACKLOG >= 1 && GUACD_BACKLOG <= 65535 )) ||
  die "baseConnection.backlog 必须是 1..65535 的整数：${GUACD_BACKLOG:-<空>}"
readonly HEALTH_ATTEMPTS="${ADMS_HEALTH_ATTEMPTS}"
readonly HEALTH_INTERVAL_SECONDS="${ADMS_HEALTH_INTERVAL_SECONDS}"
readonly SERVICE_START_ATTEMPTS="${ADMS_SERVICE_START_ATTEMPTS}"
readonly -a UNITS=(adms-extra-connection.socket adms-database-workspace.socket adms-device-probe.service adms-base-connection.service adms-snmp-executor.service adms-snmp-watcher.service adms-storage-executor.service adms-identity-executor.service adms-notification-executor.service adms-idcl-executor.service adms-rdaemon.service adms-recordings-manager.service adms-base-connection-gateway.service adms-snmp-audit-relay.service)

require_absolute_path "$CONFIG_FILE" "ADMS_CONFIG_FILE"
[[ "$BACKEND_PORT" =~ ^[0-9]+$ ]] && (( BACKEND_PORT >= 1 && BACKEND_PORT <= 65535 )) ||
  die "ADMS_BACKEND_PORT 非法"
require_enum "$REQUIRE_READY" "ADMS_REQUIRE_READY" true false

validate_staging() {
  [[ -d "$STAGE_DIR/frontend" ]] || die "缺少前端 staging"
  [[ -d "$STAGE_DIR/rdaemon" ]] || die "缺少 RDaemon staging"
  [[ -d "$STAGE_DIR/plugins" ]] || die "缺少插件 staging"
  [[ -f "$STAGE_DIR/frontend/index.html" ]] || die "前端 staging 缺少 index.html"
  [[ -x "$STAGE_DIR/rdaemon/ADMS_RDaemon" ]] || die "RDaemon staging 缺少可执行文件"
  [[ -x "$STAGE_DIR/rdaemon/base-connection-gateway" ]] || die "RDaemon staging 缺少 Gateway 可执行文件"
  [[ -x "$STAGE_DIR/rdaemon/storage-executor" ]] || die "RDaemon staging 缺少 StorageExecutor 可执行文件"
  [[ -x "$STAGE_DIR/rdaemon/recordings-manager" ]] || die "RDaemon staging 缺少 recordingsManager 框架"
  [[ -x "$STAGE_DIR/rdaemon/snmp-executor" ]] || die "RDaemon staging 缺少 SNMP 执行面可执行文件"
  [[ -x "$STAGE_DIR/rdaemon/snmp-audit-relay" ]] ||
    die "RDaemon staging 缺少 SNMP 审计 relay 可执行文件"
  [[ -x "$STAGE_DIR/rdaemon/identity-executor" ]] || die "RDaemon staging 缺少 IdentityExecutor 可执行文件"
  [[ -x "$STAGE_DIR/rdaemon/notification-executor" ]] || die "RDaemon staging 缺少 NotificationExecutor 可执行文件"
  [[ -x "$STAGE_DIR/rdaemon/idcl-executor" ]] || die "RDaemon staging 缺少 IDCL-Executor 可执行文件"
  [[ -x "$STAGE_DIR/plugins/ExtraConnection/bin/extra-connection" ]] || die "缺少 ExtraConnection 插件"
  [[ -x "$STAGE_DIR/plugins/ExtraConnection/bin/dbx-oracle" ]] || die "缺少 DBX Oracle 驱动"
  [[ ! -e "$STAGE_DIR/plugins/ExtraConnection/bin/dbx-kingbase" ]] || die "存在已下线的数据库驱动"
  local jdbc="$STAGE_DIR/plugins/ExtraConnection/jdbc"
  [[ -x "$jdbc/runtime/bin/java" && -s "$jdbc/classes/adms/WorkspaceAgent.class" && -s "$jdbc/classes/com/dbx/agent/mongodb/MongoAgent.class" ]] || die "缺少 DBX Java 运行时或 Agent"
  [[ -x "$STAGE_DIR/plugins/baseConnection/bin/guacd" ]] || die "Base-Connection staging 缺少 guacd"
  [[ -x "$STAGE_DIR/plugins/snmpWatcher/bin/snmp-watcher-worker" ]] ||
    die "SNMP-Watcher staging 缺少 worker"
  [[ -f "$STAGE_DIR/plugins/identityExecutor/scripts/sql/schema.postgres.sql" ]] ||
    die "IdentityExecutor staging 缺少数据库 schema"
  [[ -f "$STAGE_DIR/plugins/idclExecutor/scripts/sql/schema.postgres.sql" ]] ||
    die "IDCL-Executor staging 缺少数据库 schema"

  python3 "$CI_PROJECT_DIR/Plugins/ExtraConnection/dbx/jdbc/check-drivers.py" "$jdbc" --manifest-only
  (cd "$STAGE_DIR/frontend" && sha256sum -c SHA256SUMS)
  (cd "$STAGE_DIR/rdaemon" && sha256sum -c SHA256SUMS)
  (cd "$STAGE_DIR/plugins" && sha256sum -c SHA256SUMS)
  cmp "$STAGE_DIR/plugins/agentContainer/plugin.json" "$CI_PROJECT_DIR/Plugins/agentContainer/plugin.json" ||
    die "AgentContainer 清单与当前提交不一致"
  cmp "$STAGE_DIR/plugins/agentContainer/bin/agent-container" "$STAGE_DIR/rdaemon/agent-container" ||
    die "AgentContainer 程序与本次构建不一致"
  "$STAGE_DIR/plugins/agentContainer/bin/agent-container" --check || die "AgentContainer 必须保持禁用"
}

assemble_release() {
  safe_reset_dir "$RELEASE_ASSEMBLY_DIR" "$STAGE_DIR"
  mkdir -p "$RELEASE_ASSEMBLY_DIR/source" "$RELEASE_ASSEMBLY_DIR/web" \
    "$RELEASE_ASSEMBLY_DIR/daemon" "$RELEASE_ASSEMBLY_DIR/Plugins" "$RELEASE_ASSEMBLY_DIR/scripts"

  run_as_ci_operator git -C "$CI_PROJECT_DIR" archive --format=tar "$CI_COMMIT_SHA" |
    tar -xf - -C "$RELEASE_ASSEMBLY_DIR/source"
  rm -f "$RELEASE_ASSEMBLY_DIR/source/conf.yml"
  cp -a "$STAGE_DIR/frontend/." "$RELEASE_ASSEMBLY_DIR/web/"
  install -m 0755 "$STAGE_DIR/rdaemon/ADMS_RDaemon" "$RELEASE_ASSEMBLY_DIR/daemon/ADMS_RDaemon"
  cp -a "$STAGE_DIR/plugins/." "$RELEASE_ASSEMBLY_DIR/Plugins/"
  [[ -x "$RELEASE_ASSEMBLY_DIR/Plugins/ExtraConnection/bin/extra-connection" ]] || die "发行目录缺少 ExtraConnection"
  install -m 0755 "$STAGE_DIR/rdaemon/base-connection-gateway" \
    "$RELEASE_ASSEMBLY_DIR/Plugins/baseConnection/bin/base-connection-gateway"
  install -d "$RELEASE_ASSEMBLY_DIR/Plugins/storageExecutor/bin"
  install -m 0755 "$STAGE_DIR/rdaemon/storage-executor" \
    "$RELEASE_ASSEMBLY_DIR/Plugins/storageExecutor/bin/storage-executor"
  install -d "$RELEASE_ASSEMBLY_DIR/Plugins/recordingsManager/bin"
  install -m 0755 "$STAGE_DIR/rdaemon/recordings-manager" \
    "$RELEASE_ASSEMBLY_DIR/Plugins/recordingsManager/bin/recordings-manager"
  install -m 0755 "$STAGE_DIR/rdaemon/snmp-executor" \
    "$RELEASE_ASSEMBLY_DIR/Plugins/snmpWatcher/bin/snmp-executor"
  install -m 0755 "$STAGE_DIR/rdaemon/snmp-audit-relay" \
    "$RELEASE_ASSEMBLY_DIR/Plugins/snmpWatcher/bin/snmp-audit-relay"
  install -d "$RELEASE_ASSEMBLY_DIR/Plugins/identityExecutor/bin"
  install -m 0755 "$STAGE_DIR/rdaemon/identity-executor" \
    "$RELEASE_ASSEMBLY_DIR/Plugins/identityExecutor/bin/identity-executor"
  install -d "$RELEASE_ASSEMBLY_DIR/Plugins/notificationExecutor/bin"
  install -m 0755 "$STAGE_DIR/rdaemon/notification-executor" \
    "$RELEASE_ASSEMBLY_DIR/Plugins/notificationExecutor/bin/notification-executor"
  install -d "$RELEASE_ASSEMBLY_DIR/Plugins/idclExecutor/bin"
  install -m 0755 "$STAGE_DIR/rdaemon/idcl-executor" \
    "$RELEASE_ASSEMBLY_DIR/Plugins/idclExecutor/bin/idcl-executor"
  cp -a "$RELEASE_ASSEMBLY_DIR/source/scripts/." "$RELEASE_ASSEMBLY_DIR/scripts/"
  rm -f \
    "$RELEASE_ASSEMBLY_DIR/web/SHA256SUMS" \
    "$RELEASE_ASSEMBLY_DIR/daemon/SHA256SUMS" \
    "$RELEASE_ASSEMBLY_DIR/Plugins/SHA256SUMS"
  python3 "$SCRIPT_DIR/activation-manifest.py" seal \
    --release-dir "$RELEASE_ASSEMBLY_DIR" \
    --commit "$CI_COMMIT_SHA" \
    --pipeline-id "$CI_PIPELINE_ID" \
    --ref-name "${CI_COMMIT_REF_NAME:-main}" || return 1

  [[ ! -e "$RELEASE_DIR" && ! -L "$RELEASE_DIR" ]] || die "目标 Release 已存在，拒绝覆盖：$RELEASE_DIR"
  as_root install -d -o root -g "$ADMS_RELEASE_READ_GROUP" -m 0750 "$RELEASE_DIR"
  as_root cp -a "$RELEASE_ASSEMBLY_DIR/." "$RELEASE_DIR/"
  as_root chown -R "root:$ADMS_RELEASE_READ_GROUP" "$RELEASE_DIR"
  as_root chmod -R u=rwX,g=rX,o= "$RELEASE_DIR"
  log "完整、root-owned 的不可变 Release 已封存：$RELEASE_DIR"
  du -sh "$RELEASE_ASSEMBLY_DIR"
}

install_activation_helper() {
  local template="$SCRIPT_DIR/adms-activate.template"
  local staged="$STAGE_DIR/adms-activate"
  local validator="$SCRIPT_DIR/activation-manifest.py"
  [[ -f "$template" ]] || die "受限激活助手模板不存在：$template"
  [[ -f "$validator" ]] || die "ActivationManifest 验证器不存在：$validator"
  sed \
    -e "s|__DEPLOY_ROOT__|$ROOT|g" \
    -e "s|__SERVICE_START_ATTEMPTS__|$SERVICE_START_ATTEMPTS|g" \
    "$template" >"$staged"
  chmod 0700 "$staged"
  as_root install -d -o root -g root -m 0755 /usr/lib/adms-admin
  as_root install -o root -g root -m 0755 "$validator" "$MANIFEST_VALIDATOR"
  as_root install -o root -g root -m 0750 "$staged" "$ACTIVATION_HELPER"
  log "已安装 root-owned 受限激活助手：$ACTIVATION_HELPER"
}

render_unit() {
  local unit="$1"
  local template="$CI_ROOT/systemd/${unit}.template"
  local output="$SYSTEMD_STAGE/$unit"
  [[ -f "$template" ]] || die "systemd 模板不存在：$template"
  # SNMP worker 的控制 API 以 UID 作为每请求调用方边界（FIX-13）；RDaemon 以
  # ADMS_RDAEMON_USER 运行，故此处解析其数字 UID 注入。解析失败即 fail-closed。
  local rdaemon_uid
  rdaemon_uid="$(id -u "$ADMS_RDAEMON_USER" 2>/dev/null)" ||
    die "无法解析 $ADMS_RDAEMON_USER 的 UID，SNMP 控制面调用方边界无法建立"
  [[ "$rdaemon_uid" =~ ^[0-9]+$ ]] || die "RDaemon UID 非法：$rdaemon_uid"
  sed \
    -e "s|__DEPLOY_ROOT__|$ROOT|g" \
    -e "s|__CONFIG_FILE__|$CONFIG_FILE|g" \
    -e "s|__ADMS_RDAEMON_UID__|$rdaemon_uid|g" \
    -e "s|__RELEASE_ID__|${CI_COMMIT_SHA}-${CI_PIPELINE_ID}|g" \
    -e "s|__BASE_CONNECTION_GUACD_BACKLOG__|$GUACD_BACKLOG|g" \
    "$template" >"$output"
}

install_units() {
  safe_reset_dir "$SYSTEMD_STAGE" "$STAGE_DIR"
  # 只应用本项目的目录规则，重启时由 systemd-tmpfiles-setup 恢复。
  as_root install -o root -g root -m 0644 "$CI_ROOT/systemd/adms-ipc.conf" /etc/tmpfiles.d/adms-ipc.conf
  as_root systemd-tmpfiles --create /etc/tmpfiles.d/adms-ipc.conf
  local unit system_path
  for unit in adms-extra-connection@.service adms-database-workspace@.service "${UNITS[@]}"; do
    system_path="/etc/systemd/system/$unit"
    render_unit "$unit"
    if [[ "$unit" == "adms-recordings-manager.service" ]]; then
      # Release 已封存，动态导入不得在其中生成 __pycache__ 改变文件清单。
      python3 -B "$RELEASE_DIR/Plugins/recordingsManager/scripts/render-devices.py" \
        --config "$RELEASE_DIR/Plugins/recordingsManager/config/framework.json" --unit "$SYSTEMD_STAGE/$unit"
    fi
    as_root install -m 0644 "$SYSTEMD_STAGE/$unit" "$system_path"
  done
  as_root systemctl daemon-reload
}

install_gateway_socket_directory() {
  # Gateway 运行账号拥有目录写权限；Web 服务器仅通过目录的 adms-gateway-web 组遍历和
  # socket 自身的 0660 组权限连接，不能创建、替换或删除 socket。
  as_root install -d -o "$ADMS_GATEWAY_USER" -g "$ADMS_GATEWAY_WEB_GROUP" -m 0750 "$GATEWAY_SOCKET_DIR"
  require_canonical_runtime_directory "$GATEWAY_SOCKET_DIR" "Gateway Unix socket 目录"
}

activate_release() {
  as_root "$ACTIVATION_HELPER" activate "$RELEASE_DIR/activation-manifest.env"
}

bootstrap_auth_credential() {
  [[ -n "$AUTH_BOOTSTRAP_PASSWORD_FILE" ]] || die "缺少受保护的 ADMS_BOOTSTRAP_ADMIN_PASSWORD_FILE"
  [[ -f "$AUTH_BOOTSTRAP_PASSWORD_FILE" && ! -L "$AUTH_BOOTSTRAP_PASSWORD_FILE" ]] || die "bootstrap 管理员密码 File variable 不存在或不是安全的普通文件"
  chmod 0600 "$AUTH_BOOTSTRAP_PASSWORD_FILE" || die "无法收敛 bootstrap 管理员密码 File variable 权限"
  require_private_data_file "$AUTH_BOOTSTRAP_PASSWORD_FILE" "bootstrap 管理员密码 File variable"
  local system_tenant
  system_tenant="$(as_root runuser -u postgres -- psql -XAtq -v ON_ERROR_STOP=1 -d device_manage -c 'SELECT u.tenant_id FROM data.iam_users u JOIN data.platform_administrators a ON a.id=u.id WHERE u.bootstrap_admin')"
  python3 - "$AUTH_BOOTSTRAP_PASSWORD_FILE" "$system_tenant" <<'PY' |
import json
from pathlib import Path
import sys

from uuid import UUID

system_tenant = UUID(sys.argv[2])
source = Path(sys.argv[1])
raw = source.read_bytes()
if raw.endswith(b"\n"):
    raw = raw[:-1]
if b"\n" in raw or b"\r" in raw or b"\0" in raw or not 16 <= len(raw) <= 256:
    raise SystemExit("bootstrap 管理员密码长度或控制字符非法")
try:
    password = raw.decode("utf-8")
except UnicodeDecodeError as error:
    raise SystemExit("bootstrap 管理员密码必须是 UTF-8") from error
if any(ord(character) < 0x20 or ord(character) == 0x7F for character in password):
    raise SystemExit("bootstrap 管理员密码不得包含控制字符")
classes = (
    any(character.islower() for character in password),
    any(character.isupper() for character in password),
    any(character.isascii() and character.isdigit() for character in password),
    any(not character.isalnum() for character in password),
)
if sum(classes) < 3:
    raise SystemExit("bootstrap 管理员密码必须至少包含大小写字母、数字和符号中的三类")
payload = {
    "principalId": "user-bootstrap-admin",
    "tenantId": str(system_tenant),
    "username": "admin",
    "password": password,
    "enabled": True,
    "credentialVersion": 1,
}
print(json.dumps(payload, ensure_ascii=False))
PY
    as_runtime_user "$ADMS_AUTH_USER" env \
      IDENTITY_EXECUTOR_CONFIG="$ROOT/shared/plugin-config/identity-executor/executor.json" \
      "$RELEASE_DIR/Plugins/identityExecutor/bin/identity-executor" bootstrap-credential
  as_root rm -f -- "$AUTH_BOOTSTRAP_PASSWORD_FILE"
  as_root runuser -u postgres -- psql -Xq -v ON_ERROR_STOP=1 -d device_manage \
    -c 'REVOKE EXECUTE ON FUNCTION identity.bootstrap_credential(text,bigint,uuid) FROM adms_auth_app' \
    -c 'BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SET LOCAL row_security=off' \
    -f - -c 'ROLLBACK' < "$CI_PROJECT_DIR/scripts/database/check-identity.sql"
}

runtime_probe() {
  local unit
  for unit in "${UNITS[@]}"; do
    try_as_root systemctl is-active --quiet "$unit" || return 1
  done
  try_as_root python3 "$SCRIPT_DIR/verify-runtime-release.py" --release "$RELEASE_DIR" || return 1
  # 框架探针只读取 Release 内非敏感配置，不借用 StorageExecutor 的运行账号或凭据。
  (cd "$ROOT/current" && run_as_ci_operator env \
    RECORDINGS_MANAGER_CONFIG="$RELEASE_DIR/Plugins/recordingsManager/config/framework.json" \
    "$RELEASE_DIR/Plugins/recordingsManager/bin/recordings-manager" --check) || return 1

  try_as_root curl --fail --silent --show-error --unix-socket "$GATEWAY_SOCKET_PATH" \
    --connect-timeout 2 --max-time 5 \
    "http://localhost/healthz" >/dev/null || return 1

  curl --fail --silent --show-error \
    --connect-timeout 2 --max-time 5 \
    "http://127.0.0.1:$BACKEND_PORT/healthz/live" >/dev/null || return 1
  if [[ "$REQUIRE_READY" == "true" ]]; then
    curl --fail --silent --show-error \
      --connect-timeout 2 --max-time 10 \
      "http://127.0.0.1:$BACKEND_PORT/healthz/ready" >/dev/null || return 1
  fi
  try_as_root test -f "$ROOT/current/web/index.html" || return 1

  local active
  active="$(readlink -f "$CURRENT_LINK")"
  [[ "$active" == "$RELEASE_DIR" ]] || return 1
}

verify_runtime() {
  local attempt
  for (( attempt = 1; attempt <= HEALTH_ATTEMPTS; attempt++ )); do
    if runtime_probe; then
      log "运行时检查成功（尝试 $attempt/$HEALTH_ATTEMPTS）"
      return 0
    fi
    warn "运行时检查尚未通过（尝试 $attempt/$HEALTH_ATTEMPTS）"
    if (( attempt < HEALTH_ATTEMPTS )); then
      sleep "$HEALTH_INTERVAL_SECONDS"
    fi
  done
  print_runtime_logs
  return 1
}

print_runtime_logs() {
  printf '%s\n' "----- 当前 release 激活诊断（since $ACTIVATION_STARTED_AT） -----"
  local unit
  for unit in "${UNITS[@]}"; do
    as_root_best_effort systemctl show "$unit" \
      --property=Id,LoadState,ActiveState,SubState,Result,MainPID,ExecMainStatus,ExecStart \
      --no-pager || true
  done
  as_root_best_effort journalctl --no-pager --since "$ACTIVATION_STARTED_AT" -n 200 \
    -u adms-base-connection.service \
    -u adms-base-connection-gateway.service \
    -u adms-storage-executor.service \
    -u adms-identity-executor.service \
    -u adms-notification-executor.service \
    -u adms-idcl-executor.service \
    -u adms-snmp-executor.service \
    -u adms-snmp-watcher.service \
    -u adms-recordings-manager.service \
    -u adms-rdaemon.service
  for log_file in \
    "$ROOT/shared/runtime/base-connection/base-connection.log" \
    "$ROOT/shared/runtime/snmp-watcher/snmp-watcher.log"; do
    if [[ -f "$log_file" ]]; then
      printf '%s\n' "----- $log_file -----"
      as_root_best_effort tail -n 200 "$log_file"
    fi
  done
  printf '%s\n' "----- RDaemon IPC 权限诊断 -----"
  as_runtime_user "$ADMS_RDAEMON_USER" id -a 2>&1 || true
  for ipc_path in \
    "/run/devicemanage/snmp-watcher" \
    "/run/devicemanage/snmp-watcher/executor.sock" \
    "/run/devicemanage/storage-executor" \
    "/run/devicemanage/storage-executor/control.sock" \
    "/run/devicemanage/identity-executor" \
    "/run/devicemanage/identity-executor/control.sock" \
    "/run/devicemanage/notification-executor" \
    "/run/devicemanage/notification-executor/control.sock" \
    "/run/devicemanage/idcl-executor" \
    "/run/devicemanage/idcl-executor/control.sock"; do
    as_root_best_effort stat -Lc '%n mode=%a uid=%u gid=%g type=%F' "$ipc_path" 2>&1 || true
  done
}

on_error() {
  local rc="$1"
  trap - ERR
  set +e
  as_root_best_effort rm -f -- "$AUTH_BOOTSTRAP_PASSWORD_FILE"
  print_runtime_logs
  if try_as_root test -x "$ACTIVATION_HELPER"; then
    as_root_best_effort "$ACTIVATION_HELPER" deactivate
  fi
  warn "全量部署失败；开发阶段不回退旧版本，ADMS 已保持停机，失败 release 仅供流水线诊断：$RELEASE_DIR"
  exit "$rc"
}

trap 'on_error $?' ERR

run_section privileged_access "再次检查固定 Bash adapter 与 systemd 特权通道" require_deploy_privileged_access
require_canonical_directory "$ROOT" "部署根目录"
require_canonical_directory "$STAGE_DIR" "本流水线 staging"
require_canonical_directory "$ROOT/shared" "共享运行目录"
as_root install -d -o root -g root -m 0755 "$RELEASES_ROOT"
require_canonical_directory "$RELEASES_ROOT" "部署版本根目录"
run_section staging_verify "验证三个构建任务的完整性和 SHA-256" validate_staging

run_section release_assembly "组装并封存 root-owned 不可变 Release" assemble_release
run_section auth_bootstrap "通过 IdentityExecutor stdin 写入一次性 bootstrap 凭据" bootstrap_auth_credential
run_section activation_helper_install "安装 root-owned 受限激活助手" install_activation_helper
run_section systemd_install "安装 ADMS systemd 服务单元" install_units
run_section gateway_socket_directory "准备 Gateway Unix socket 目录" install_gateway_socket_directory
run_section restricted_activation "校验 ActivationManifest 并原子激活固定服务" activate_release
run_section runtime_verify "验证进程、插件、后端存活及依赖就绪状态" verify_runtime
run_section runtime_logs "输出本次部署运行日志" print_runtime_logs

safe_remove_dir "$STAGE_DIR" "$ROOT/.adms-ci/pipelines"
# 安装面在后端就绪后启用唯一的 HTTPS 入口，并验证 SPA、API 和 WebSocket 代理。
run_section web_server_configure \
  "配置并验收 Apache/Nginx 的 443 HTTPS 入口" \
  configure_web_server
log "全量部署成功：$CI_COMMIT_SHA"
log "当前部署：$(readlink -f "$CURRENT_LINK")"
