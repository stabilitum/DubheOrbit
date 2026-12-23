#!/usr/bin/env bash
set -euo pipefail

# Contract:
# - 仅供“全量部署”在测试机使用；MR 流水线不得调用本脚本。
# - 删除 ADMS 管理的部署成果，重建配置指定的 ADMS PostgreSQL 应用库，并删除
#   Redis 中带有 ADMS key prefix 的键。不会触碰 PostgreSQL 系统库、其他数据库、
#   其他 Redis 键、外部 TLS 文件或项目根目录 Certs/CA。
# - 失败后不恢复旧应用版本；开发阶段不兼容旧数据、旧配置或旧部署目录。
# - 所有删除目标都通过显式路径和 canonical 检查，绝不跟随指向部署根目录外的符号链接。

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"
load_pipeline_inputs
require_pipeline_root_context

readonly CONFIG_FILE="${1:?必须提供仓库中的 conf.yml 路径}"
readonly ROOT="${ADMS_DEPLOY_ROOT%/}"
readonly ACTIVATION_HELPER="/usr/lib/adms-admin/adms-activate"
readonly -a UNITS=(adms-extra-connection.socket adms-database-workspace.socket adms-device-probe.service adms-recordings-manager.service adms-base-connection-gateway.service adms-rdaemon.service adms-snmp-watcher.service adms-snmp-executor.service adms-storage-executor.service adms-identity-executor.service adms-auth-executor.service adms-notification-executor.service adms-idcl-executor.service adms-base-connection.service adms-snmp-audit-relay.service)
readonly -a ROOT_ENTRIES=(current releases .adms-ci web daemon Plugins source scripts run data config logs)
readonly -a SHARED_ENTRIES=(conf.yml runtime plugin-config storage-executor jwe logs .auth-bootstrap-password .storage-executor-db-password .snmp-executor-db-password .identity-executor-db-password .auth-executor-db-password .idcl-executor-db-password)

yaml_nested_scalar() {
  local section="$1"
  local subsection="$2"
  local key="$3"
  awk -v section="$section" -v subsection="$subsection" -v key="$key" '
    $0 ~ "^" section ":[[:space:]]*$" { in_section=1; next }
    in_section && $0 ~ "^[^[:space:]]" { in_section=0; in_subsection=0 }
    in_section && $0 ~ "^  " subsection ":[[:space:]]*$" { in_subsection=1; next }
    in_subsection && $0 ~ "^[^[:space:]]" { exit }
    in_subsection && $0 ~ "^    " key ":[[:space:]]*" {
      sub("^    " key ":[[:space:]]*", "")
      print
      exit
    }
  ' "$CONFIG_FILE"
}

yaml_triplet_scalar() {
  local section="$1"
  local subsection="$2"
  local group="$3"
  local key="$4"
  awk -v section="$section" -v subsection="$subsection" -v group="$group" -v key="$key" '
    $0 ~ "^" section ":[[:space:]]*$" { in_section=1; next }
    in_section && $0 ~ "^[^[:space:]]" { in_section=0; in_subsection=0; in_group=0 }
    in_section && $0 ~ "^  " subsection ":[[:space:]]*$" { in_subsection=1; next }
    in_subsection && $0 ~ "^  [^[:space:]]" { in_subsection=0; in_group=0 }
    in_subsection && $0 ~ "^    " group ":[[:space:]]*$" { in_group=1; next }
    in_group && $0 ~ "^    [^[:space:]]" { in_group=0 }
    in_group && $0 ~ "^      " key ":[[:space:]]*" {
      sub("^      " key ":[[:space:]]*", "")
      print
      exit
    }
  ' "$CONFIG_FILE"
}

yaml_section_scalar() {
  local section="$1"
  local key="$2"
  awk -v section="$section" -v key="$key" '
    $0 ~ "^" section ":[[:space:]]*$" { in_section=1; next }
    in_section && $0 ~ "^[^[:space:]]" { exit }
    in_section && $0 ~ "^  " key ":[[:space:]]*" {
      sub("^  " key ":[[:space:]]*", "")
      print
      exit
    }
  ' "$CONFIG_FILE"
}

unquote_yaml_scalar() {
  local value="$1"
  if [[ "${#value}" -ge 2 && "${value:0:1}" == '"' && "${value: -1}" == '"' ]]; then
    value="${value:1:${#value}-2}"
  elif [[ "${#value}" -ge 2 && "${value:0:1}" == "'" && "${value: -1}" == "'" ]]; then
    value="${value:1:${#value}-2}"
  fi
  [[ "$value" != *$'\n'* && "$value" != *$'\r'* ]] || die "配置标量不得包含换行"
  printf '%s' "$value"
}

require_identifier() {
  local value="$1"
  local label="$2"
  [[ "$value" =~ ^[A-Za-z_][A-Za-z0-9_]{0,62}$ ]] || die "$label 不是允许重置的 PostgreSQL 标识符"
}

postgres_database_exists() {
  local database_name="$1"
  # 不用 psql 变量：`-c` 不进行 `:'name'` 替换（pipeline #222 实测报语法错误）。
  # 名称先按固定标识符白名单校验，再做受控插值。
  [[ "$database_name" =~ ^[A-Za-z_][A-Za-z0-9_]{0,62}$ ]] ||
    die "数据库名不是允许重置的 PostgreSQL 标识符：$database_name"
  runuser -u postgres -- psql -Atq -d postgres \
    -c "SELECT datname FROM pg_database WHERE datname = '$database_name'"
}

stop_legacy_pid() {
  local pid_file="$1"
  local expected_pattern="$2"
  [[ -f "$pid_file" ]] || return 0
  local pid
  pid="$(sed -n '1p' "$pid_file" 2>/dev/null || true)"
  [[ "$pid" =~ ^[0-9]+$ ]] || die "旧 PID 文件非法：$pid_file"
  [[ -r "/proc/$pid/cmdline" ]] || { safe_remove_path "$pid_file" "$ROOT"; return 0; }
  tr '\0' ' ' <"/proc/$pid/cmdline" | grep -Eq "$expected_pattern" ||
    die "PID 文件指向非 ADMS 进程，拒绝终止：$pid_file -> $pid"
  as_root kill "$pid" 2>/dev/null || true
  for _ in 1 2 3 4 5; do
    as_root kill -0 "$pid" 2>/dev/null || break
    sleep 1
  done
  as_root kill -9 "$pid" 2>/dev/null || true
  safe_remove_path "$pid_file" "$ROOT"
}

# 轮询确认 systemd 单元已停止；超时仍为 active 即 fail-closed。
# 判定口径与 deploy.sh/webserver.sh 一致，均为 `systemctl is-active --quiet`。
verify_unit_stopped() {
  local unit="$1"
  local attempt
  for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if ! try_as_root systemctl is-active --quiet "$unit" 2>/dev/null; then
      return 0
    fi
    sleep 1
  done
  die "单元在 10 秒内未停止，拒绝继续重置：$unit"
}

check_legacy_identity() {
  local owner
  owner="$(runuser -u postgres -- psql -X -Atq -v ON_ERROR_STOP=1 -d postgres -c \
    "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname='adms_auth'")"
  [[ -z "$owner" || "$owner" == adms_auth_owner ]] || die "旧身份库属主不符，拒绝重置"
}

retire_legacy_identity() {
  if [[ -f /etc/systemd/system/adms-auth-executor.service ]]; then
    as_root systemctl disable adms-auth-executor.service
  fi
  # 旧运行角色将在新库复用。封存旧库并确认没有遗留连接，避免两套凭据继续生效。
  runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d postgres <"$SCRIPT_DIR/retire-identity.psql"
}

stop_adms_services() {
  local unit
  # FIX-27 复核 #5：此前只用 `as_root_best_effort systemctl stop`，停服失败会被静默吞掉，
  # 而本函数之后**紧接着删除数据库并重置部署根目录**——服务仍在运行会继续持有文件句柄与
  # 数据库连接，使重置结果不可预期。
  # 现在：停止动作本身仍允许"无此单元/已停止"而不报错，但**最终状态必须被验证为已停止**；
  # 否则立即 die，不再执行后续破坏性步骤（fail-closed）。
  for unit in "${UNITS[@]}"; do
    as_root_best_effort systemctl stop "$unit"
    verify_unit_stopped "$unit"
  done
  stop_legacy_pid "$ROOT/run/backend.pid" 'ADMS_RDaemon'
  stop_legacy_pid "$ROOT/run/web.pid" '(vite|node|pnpm)'
  stop_legacy_pid "$ROOT/Plugins/baseConnection/runtime/base-connection.pid" 'base-connection'
  stop_legacy_pid "$ROOT/Plugins/snmpWatcher/runtime/snmp-watcher.pid" 'snmp-watcher'
}

verify_removed_entries() {
  local parent="$1"
  local label="$2"
  shift 2
  local entry path
  for entry in "$@"; do
    path="$parent/$entry"
    [[ ! -e "$path" && ! -L "$path" ]] || die "${label}清理验证失败：$path"
  done
}

reset_filesystem() {
  require_canonical_directory "$ROOT" "部署根目录"
  [[ -x "$ACTIVATION_HELPER" && ! -L "$ACTIVATION_HELPER" ]] ||
    die "root-owned 受限激活助手不存在：$ACTIVATION_HELPER"
  [[ "$(stat -c '%U:%G:%a' "$ACTIVATION_HELPER")" == "root:root:750" ]] ||
    die "受限激活助手属主或权限不正确"
  as_root "$ACTIVATION_HELPER" purge-development
  verify_removed_entries "$ROOT" "部署产物" "${ROOT_ENTRIES[@]}"

  local shared="$ROOT/shared"
  if [[ -e "$shared" && ! -d "$shared" ]]; then
    die "共享目录不是实体目录：$shared"
  fi
  mkdir -p -- "$shared"
  require_canonical_directory "$shared" "共享运行目录"
  verify_removed_entries "$shared" "共享运行产物" "${SHARED_ENTRIES[@]}"
  local snmp_runtime="/run/devicemanage/snmp-watcher"
  [[ ! -e "$snmp_runtime" || -d "$snmp_runtime" && ! -L "$snmp_runtime" ]] ||
    die "SNMP runtime 目录类型非法：$snmp_runtime"
  as_root rm -rf -- "$snmp_runtime"
  [[ ! -e "$snmp_runtime" && ! -L "$snmp_runtime" ]] ||
    die "SNMP runtime 清理验证失败：$snmp_runtime"
  # shared/tls 明确属于外部基础设施凭据，保留且不复制进 Git。
  mkdir -p -- "$shared/runtime/base-connection" "$shared/runtime/snmp-watcher" \
    "$shared/plugin-config/snmp-watcher" "$shared/logs"

  local unit
  for unit in "${UNITS[@]}"; do
    as_root rm -f -- "/etc/systemd/system/$unit"
  done
  as_root systemctl daemon-reload
}

reset_postgres() {
  local db_host db_port db_name db_user db_password
  db_host="$(unquote_yaml_scalar "$(yaml_nested_scalar database postgres host)")"
  db_port="$(unquote_yaml_scalar "$(yaml_nested_scalar database postgres port)")"
  db_name="$(unquote_yaml_scalar "$(yaml_nested_scalar database postgres database)")"
  db_user="$(unquote_yaml_scalar "$(yaml_nested_scalar database postgres username)")"
  db_password="$ADMS_CORE_DB_PASSWORD"
  [[ "$db_host" == "127.0.0.1" && "$db_port" == "5432" ]] ||
    die "全量部署只允许重置测试机本地 PostgreSQL 127.0.0.1:5432"
  [[ -n "$db_name" && -n "$db_user" && -n "$db_password" ]] ||
    die "仓库 conf.yml 缺少 PostgreSQL 重置所需字段"
  require_identifier "$db_name" "database.postgres.database"
  require_identifier "$db_user" "database.postgres.username"
  [[ "$db_name" == "device_manage" && "$db_user" == "AuroraDVM_User" ]] ||
    die "RDaemon 数据库配置不在固定 allowlist"

  log "仅重置 ADMS PostgreSQL 应用数据库：$db_name"
  runuser -u postgres -- psql -v ON_ERROR_STOP=1 -d postgres -v db_name="$db_name" <<'SQL'
SELECT pg_terminate_backend(pid)
  FROM pg_stat_activity
 WHERE datname = :'db_name' AND pid <> pg_backend_pid();
SELECT format('DROP DATABASE IF EXISTS %I', :'db_name') \gexec
SQL
  local password_file relay_password_file
  # 双库共用同一集群角色和持久密码，禁止分别轮换。
  relay_password_file="$(ensure_relay_password_file)"
  password_file="$(mktemp "${TMPDIR:-/tmp}/adms-db-password.XXXXXX")"
  chmod 0600 "$password_file"
  trap 'rm -f -- "$password_file"' RETURN
  printf '%s' "$db_password" >"$password_file"
  as_root env \
    "ADMS_DB_NAME=$db_name" \
    "ADMS_DB_USER=$db_user" \
    "ADMS_DB_PASSWORD_FILE=$password_file" \
    "RELAY_USER=$ADMS_SNMP_RELAY_DATABASE_USER" \
    "RELAY_PASSWORD_FILE=$relay_password_file" \
    bash "$CI_PROJECT_DIR/scripts/sql/init.postgres.sh"
  rm -f -- "$password_file"
  trap - RETURN
  [[ "$(postgres_database_exists "$db_name")" == "$db_name" ]] ||
    die "ADMS PostgreSQL 应用数据库重建验证失败：$db_name"
  if [[ "$(config_nested_scalar deployment web host)" == 192.168.40.60 ]]; then
    runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d "$db_name" <<'SQL'
INSERT INTO data.system_settings(setting_key,setting_value,updated_at)
VALUES ('database_connections.policy','{"enabled":true}',(extract(epoch FROM now())*1000)::bigint)
ON CONFLICT (setting_key) DO UPDATE SET setting_value=excluded.setting_value,updated_at=excluded.updated_at;
SQL
  fi
  log "ADMS PostgreSQL 应用数据库重建报告：database=$db_name，验证=present"
}

reset_storage_postgres() {
  local db_host db_port db_name db_user db_password password_file bootstrap_file
  db_host="$(unquote_yaml_scalar "$(yaml_nested_scalar storageExecutor database host)")"
  db_port="$(unquote_yaml_scalar "$(yaml_nested_scalar storageExecutor database port)")"
  db_name="$(unquote_yaml_scalar "$(yaml_nested_scalar storageExecutor database database)")"
  db_user="$(unquote_yaml_scalar "$(yaml_nested_scalar storageExecutor database username)")"
  [[ "$db_host" == "127.0.0.1" && "$db_port" == "5432" ]] ||
    die "全量部署只允许重置测试机本地 StorageExecutor PostgreSQL"
  require_identifier "$db_name" "storageExecutor.database.database"
  require_identifier "$db_user" "storageExecutor.database.username"
  [[ "$db_name" == "adms_storage" && "$db_user" == "adms_storage_app" ]] ||
    die "StorageExecutor 数据库配置不在 allowlist"

  log "仅重置 StorageExecutor PostgreSQL 数据库：$db_name"
  runuser -u postgres -- psql -v ON_ERROR_STOP=1 -d postgres -v db_name="$db_name" <<'SQL'
SELECT pg_terminate_backend(pid)
  FROM pg_stat_activity
 WHERE datname = :'db_name' AND pid <> pg_backend_pid();
SELECT format('DROP DATABASE IF EXISTS %I', :'db_name') \gexec
SQL
  db_password="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
  password_file="$(mktemp "${TMPDIR:-/tmp}/adms-storage-db-password.XXXXXX")"
  chmod 0600 "$password_file"
  trap 'rm -f -- "$password_file"' RETURN
  printf '%s' "$db_password" >"$password_file"
  as_root env \
    "ADMS_STORAGE_DB_NAME=$db_name" \
    "ADMS_STORAGE_DB_USER=$db_user" \
    "ADMS_STORAGE_DB_PASSWORD_FILE=$password_file" \
    bash "$CI_PROJECT_DIR/Plugins/storageExecutor/scripts/sql/init.postgres.sh"
  rm -f -- "$password_file"
  trap - RETURN
  [[ "$(postgres_database_exists "$db_name")" == "$db_name" ]] ||
    die "StorageExecutor PostgreSQL 数据库重建验证失败：$db_name"
  log "StorageExecutor PostgreSQL 数据库重建报告：database=$db_name，验证=present"

  # 只在同一次 preflight 内暂存；随后渲染到仅 adms-storage 可读的执行面配置并删除。
  bootstrap_file="$ROOT/shared/.storage-executor-db-password"
  install -m 0600 /dev/null "$bootstrap_file"
  printf '%s' "$db_password" >"$bootstrap_file"
  as_root chown "$(ci_operator_name):$(ci_operator_group)" "$bootstrap_file"
}

reset_snmp_postgres() {
  local db_host db_port db_name db_user db_password password_file relay_password_file
  db_host="$(unquote_yaml_scalar "$(yaml_triplet_scalar plugins snmpWatcher database host)")"
  db_port="$(unquote_yaml_scalar "$(yaml_triplet_scalar plugins snmpWatcher database port)")"
  db_name="$(unquote_yaml_scalar "$(yaml_triplet_scalar plugins snmpWatcher database database)")"
  db_user="$(unquote_yaml_scalar "$(yaml_triplet_scalar plugins snmpWatcher database username)")"
  [[ "$db_host" == "127.0.0.1" && "$db_port" == "5432" ]] ||
    die "全量部署只允许重置测试机本地 SNMP-Watcher PostgreSQL"
  require_identifier "$db_name" "plugins.snmpWatcher.database.database"
  require_identifier "$db_user" "plugins.snmpWatcher.database.username"
  [[ "$db_name" == "adms_snmp" && "$db_user" == "adms_snmp_app" ]] ||
    die "SNMP-Watcher 数据库配置不在固定 allowlist"

  log "仅重置 SNMP-Watcher PostgreSQL 数据库：$db_name"
  runuser -u postgres -- psql -v ON_ERROR_STOP=1 -d postgres -v db_name="$db_name" <<'SQL'
SELECT pg_terminate_backend(pid)
  FROM pg_stat_activity
 WHERE datname = :'db_name' AND pid <> pg_backend_pid();
SELECT format('DROP DATABASE IF EXISTS %I', :'db_name') \gexec
SQL

  db_password="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
  relay_password_file="$(ensure_relay_password_file)"
  password_file="$(mktemp "${TMPDIR:-/tmp}/adms-snmp-db-password.XXXXXX")"
  chmod 0600 "$password_file"
  trap 'rm -f -- "$password_file"' RETURN
  printf '%s' "$db_password" >"$password_file"
  as_root env \
    "ADMS_SNMP_DB_NAME=$db_name" \
    "ADMS_SNMP_DB_USER=$db_user" \
    "ADMS_SNMP_DB_PASSWORD_FILE=$password_file" \
    "RELAY_USER=$ADMS_SNMP_RELAY_DATABASE_USER" \
    "RELAY_PASSWORD_FILE=$relay_password_file" \
    bash "$CI_PROJECT_DIR/Plugins/snmpWatcher/scripts/sql/init.postgres.sh"
  rm -f -- "$password_file"
  trap - RETURN
  [[ "$(postgres_database_exists "$db_name")" == "$db_name" ]] ||
    die "SNMP-Watcher PostgreSQL 数据库重建验证失败：$db_name"
  log "SNMP-Watcher PostgreSQL 数据库重建报告：database=$db_name，验证=present"

  # 仅暂存本次部署生成的随机密码，供 preflight 渲染 SNMP 执行面配置；随后删除。
  local bootstrap_file="$ROOT/shared/.snmp-executor-db-password"
  install -m 0600 /dev/null "$bootstrap_file"
  printf '%s' "$db_password" >"$bootstrap_file"
  as_root chown "$(ci_operator_name):$(ci_operator_group)" "$bootstrap_file"
}

reset_auth_postgres() {
  local db_host db_port db_name db_user db_password password_file
  db_host="$(unquote_yaml_scalar "$(yaml_nested_scalar identityExecutor database host)")"
  db_port="$(unquote_yaml_scalar "$(yaml_nested_scalar identityExecutor database port)")"
  db_name="$(unquote_yaml_scalar "$(yaml_nested_scalar identityExecutor database database)")"
  db_user="$(unquote_yaml_scalar "$(yaml_nested_scalar identityExecutor database username)")"
  [[ "$db_host" == "127.0.0.1" && "$db_port" == "5432" ]] || die "全量部署只允许重置测试机本地 IdentityExecutor PostgreSQL"
  require_identifier "$db_name" "identityExecutor.database.database"
  require_identifier "$db_user" "identityExecutor.database.username"
  [[ "$db_name" == "device_manage" && "$db_user" == "adms_auth_app" ]] || die "IdentityExecutor 数据库配置不在固定 allowlist"
  log "在已初始化主库安装独立身份域"
  db_password="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
  password_file="$(mktemp "${TMPDIR:-/tmp}/adms-auth-db-password.XXXXXX")"
  trap 'rm -f -- "$password_file"' RETURN
  chmod 0600 "$password_file"
  printf '%s' "$db_password" >"$password_file"
  as_root env ADMS_AUTH_DB_NAME="$db_name" ADMS_AUTH_DB_USER="$db_user" \
    ADMS_AUTH_DB_PASSWORD_FILE="$password_file" \
    bash "$CI_PROJECT_DIR/Plugins/identityExecutor/scripts/sql/init.postgres.sh"
  rm -f -- "$password_file"
  trap - RETURN
  [[ "$(postgres_database_exists "$db_name")" == "$db_name" ]] || die "IdentityExecutor 身份域安装验证失败：$db_name"
  local bootstrap_file="$ROOT/shared/.identity-executor-db-password"
  install -m 0600 /dev/null "$bootstrap_file"
  printf '%s' "$db_password" >"$bootstrap_file"
  as_root chown "$(ci_operator_name):$(ci_operator_group)" "$bootstrap_file"
  log "IdentityExecutor 身份域安装报告：database=$db_name，验证=present"
}

reset_idcl_postgres() {
  local db_password password_file
  local db_name="$ADMS_IDCL_DATABASE_NAME"
  local db_user="$ADMS_IDCL_DATABASE_USER"
  [[ "$db_name" == "adms_idcl" && "$db_user" == "adms_idcl_app" ]] ||
    die "IDCL-Executor 数据库配置不在固定 allowlist"
  runuser -u postgres -- psql -v ON_ERROR_STOP=1 -d postgres -v db_name="$db_name" <<'SQL'
SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = :'db_name' AND pid <> pg_backend_pid();
SELECT format('DROP DATABASE IF EXISTS %I', :'db_name') \gexec
SQL
  db_password="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
  password_file="$(mktemp "${TMPDIR:-/tmp}/adms-idcl-db-password.XXXXXX")"
  chmod 0600 "$password_file"
  trap 'rm -f -- "$password_file"' RETURN
  printf '%s' "$db_password" >"$password_file"
  as_root env ADMS_IDCL_DB_NAME="$db_name" ADMS_IDCL_DB_USER="$db_user" \
    ADMS_IDCL_DB_PASSWORD_FILE="$password_file" bash "$CI_PROJECT_DIR/Plugins/idclExecutor/scripts/sql/init.postgres.sh"
  rm -f -- "$password_file"
  trap - RETURN
  [[ "$(postgres_database_exists "$db_name")" == "$db_name" ]] || die "IDCL 数据库重建验证失败"
  local bootstrap_file="$ROOT/shared/.idcl-executor-db-password"
  install -m 0600 /dev/null "$bootstrap_file"
  printf '%s' "$db_password" >"$bootstrap_file"
  as_root chown "$(ci_operator_name):$(ci_operator_group)" "$bootstrap_file"
}

reset_redis_namespace() {
  local enabled host port database username password prefix
  enabled="$(unquote_yaml_scalar "$(yaml_section_scalar redis enabled)")"
  [[ "$enabled" == "true" ]] || { log "Redis 未启用，跳过 ADMS namespace 清理"; return 0; }
  host="$(unquote_yaml_scalar "$(yaml_section_scalar redis host)")"
  port="$(unquote_yaml_scalar "$(yaml_section_scalar redis port)")"
  database="$(unquote_yaml_scalar "$(yaml_section_scalar redis database)")"
  username="$(unquote_yaml_scalar "$(yaml_section_scalar redis username)")"
  password="$(unquote_yaml_scalar "$(yaml_section_scalar redis password)")"
  prefix="$(unquote_yaml_scalar "$(yaml_section_scalar redis keyPrefix)")"
  [[ "$host" == "127.0.0.1" ]] || die "全量部署只允许清理测试机本地 Redis 127.0.0.1"
  [[ "$port" == "6379" ]] || die "全量部署只允许清理测试机 Redis 6379"
  [[ "$database" =~ ^[0-9]+$ ]] && (( database >= 0 && database <= 15 )) || die "Redis database 非法"
  [[ "$prefix" =~ ^adms:[A-Za-z0-9:_-]+:$ ]] || die "Redis keyPrefix 必须是受限的 adms:* 前缀"

  local -a redis_args=(redis-cli --no-auth-warning --raw -h "$host" -p "$port" -n "$database")
  [[ -n "$username" ]] && redis_args+=(--user "$username")
  log "仅清理 Redis namespace：${prefix}*（database=$database）"
  local -a batch=()
  local key
  while IFS= read -r key; do
    [[ -n "$key" ]] || continue
    batch+=("$key")
    if (( ${#batch[@]} >= 100 )); then
      if [[ -n "$password" ]]; then REDISCLI_AUTH="$password" "${redis_args[@]}" DEL "${batch[@]}" >/dev/null
      else "${redis_args[@]}" DEL "${batch[@]}" >/dev/null
      fi
      batch=()
    fi
  done < <(
    if [[ -n "$password" ]]; then REDISCLI_AUTH="$password" "${redis_args[@]}" --scan --pattern "${prefix}*"
    else "${redis_args[@]}" --scan --pattern "${prefix}*"
    fi
  )
  if (( ${#batch[@]} > 0 )); then
    if [[ -n "$password" ]]; then REDISCLI_AUTH="$password" "${redis_args[@]}" DEL "${batch[@]}" >/dev/null
    else "${redis_args[@]}" DEL "${batch[@]}" >/dev/null
      fi
  fi
  local remaining_count=0
  while IFS= read -r key; do
    [[ -n "$key" ]] && ((remaining_count += 1))
  done < <(
    if [[ -n "$password" ]]; then REDISCLI_AUTH="$password" "${redis_args[@]}" --scan --pattern "${prefix}*"
    else "${redis_args[@]}" --scan --pattern "${prefix}*"
    fi
  )
  (( remaining_count == 0 )) || die "Redis namespace 清理验证失败：剩余 $remaining_count 个键"
  log "Redis namespace 清理报告：prefix=${prefix}*，验证=absent"
}

require_ci_context
require_canonical_file "$CONFIG_FILE" "仓库开发配置"
require_command awk
require_command psql
require_command redis-cli
require_command runuser
run_section legacy_check "检查旧身份库归属" check_legacy_identity
run_section service_stop "停止现有 ADMS 服务" stop_adms_services
run_section legacy_retire "封存旧身份库并停用旧服务" retire_legacy_identity
run_section deployment_cleanup "清理 ADMS 管理的旧部署产物" reset_filesystem
run_section postgres_reset "重建 ADMS PostgreSQL 应用数据库" reset_postgres
run_section storage_postgres_reset "重建 StorageExecutor PostgreSQL 数据库" reset_storage_postgres
run_section snmp_postgres_reset "重建 SNMP-Watcher PostgreSQL 数据库" reset_snmp_postgres
run_section auth_postgres_reset "安装 IdentityExecutor 身份域" reset_auth_postgres
run_section idcl_postgres_reset "重建 IDCL-Executor PostgreSQL 数据库" reset_idcl_postgres
run_section redis_reset "清理 ADMS Redis namespace" reset_redis_namespace
log "开发阶段全新环境重置完成"
