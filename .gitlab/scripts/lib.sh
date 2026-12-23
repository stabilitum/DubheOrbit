#!/usr/bin/env bash

# Shared GitLab CI contract for ADMS deployment and release scripts.
# All callers must use `set -euo pipefail`, validate GitLab-provided identifiers,
# and keep mutable data below the configured deployment root.
# Complexity: validation and logging helpers are O(1); checksum generation is O(n)
# in the number and total size of files being recorded.

readonly ADMS_CI_LIB_VERSION="1"
readonly ADMS_PIPELINE_INPUT_SCHEMA="4"
readonly ADMS_RDAEMON_USER="adms-rdaemon"
readonly ADMS_GATEWAY_USER="adms-gateway"
readonly ADMS_GUACD_USER="adms-guacd"
readonly ADMS_STORAGE_USER="adms-storage"
readonly ADMS_RECORDINGS_USER="adms-recordings"
readonly ADMS_RECORDINGS_CLIENT_GROUP="adms-recordings-client"
readonly ADMS_SNMP_USER="adms-snmp"
readonly ADMS_AUTH_USER="adms-auth"
readonly ADMS_NOTIFY_USER="adms-notify"
readonly ADMS_IDCL_USER="adms-idcl"
# PLAN-03 P4b 方案 A：SNMP 双库审计 relay 的独立运行时账户。
# 刻意不复用执行面账户——relay 持有双库专用凭据，身份隔离后它的凭据泄露面
# 不会扩散到监控数据面。
readonly ADMS_SNMP_RELAY_USER="adms-snmp-relay"
readonly ADMS_SNMP_RELAY_DATABASE_USER="adms_snmp_relay"
# PostgreSQL 角色属于整个集群；同一个角色连接两库时必须使用同一份密码。
readonly ADMS_RELAY_PASSWORD_NAME=".snmp-audit-relay-db-password"

# 确保 relay 密码文件存在，并输出其路径。
# 权限恒为 0600、属主为 relay 用户（唯一需要读它的账户）。
ensure_relay_password_file() {
  local path="${ADMS_DEPLOY_ROOT%/}/shared/$ADMS_RELAY_PASSWORD_NAME"
  [[ ! -L "$path" ]] || die "relay 密码文件不得为符号链接：$path"
  if [[ ! -f "$path" ]]; then
    [[ ! -e "$path" ]] || die "relay 密码路径必须为普通文件"
    local password
    password="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
    [[ -n "$password" ]] || die "生成 relay 数据库密码失败"
    (umask 077 && printf '%s' "$password" >"$path")
  fi
  [[ -s "$path" ]] || die "relay 密码文件不能为空"
  as_root chown "$ADMS_SNMP_RELAY_USER:$ADMS_SNMP_RELAY_USER" "$path"
  as_root chmod 0600 "$path"
  printf '%s\n' "$path"
}
readonly ADMS_LIFECYCLE_GROUP="service-group"
readonly ADMS_RELEASE_READ_GROUP="adms-release-read"
readonly ADMS_GATEWAY_RDAEMON_GROUP="adms-gateway-rdaemon"
readonly ADMS_GATEWAY_GUACD_GROUP="adms-gateway-guacd"
readonly ADMS_STORAGE_CLIENT_GROUP="adms-storage-client"
readonly ADMS_RDAEMON_SNMP_GROUP="adms-rdaemon-snmp"
readonly ADMS_AUTH_CLIENT_GROUP="adms-auth-client"
readonly ADMS_NOTIFY_CLIENT_GROUP="adms-notify-client"
readonly ADMS_IDCL_CLIENT_GROUP="adms-idcl-client"
# IDCL-Executor 专属数据库（控制面不直连；迁移/重建只经固定 init 脚本）。
readonly ADMS_IDCL_DATABASE_HOST="127.0.0.1"
readonly ADMS_IDCL_DATABASE_PORT="5432"
readonly ADMS_IDCL_DATABASE_NAME="adms_idcl"
readonly ADMS_IDCL_DATABASE_USER="adms_idcl_app"
readonly ADMS_GATEWAY_WEB_GROUP="adms-gateway-web"
# 设备连通性试连（A3）：RDaemon 发起、Gateway 执行 guacd 真握手并回结果。
# 该组只授予"连接试连 socket"这一件事，**不等于** guacd 访问权（后者仍仅 Gateway 持有）。
readonly ADMS_GATEWAY_TEST_CLIENT_GROUP="adms-gateway-test-client"
readonly -a ADMS_PIPELINE_INPUT_KEYS=(
  SCHEMA_VERSION
  PIPELINE_MODE
  ADMS_DEPLOY_ROOT
  ADMS_CONFIG_FILE
  ADMS_BACKEND_PORT
  ADMS_REQUIRE_READY
  ADMS_HEALTH_ATTEMPTS
  ADMS_HEALTH_INTERVAL_SECONDS
  ADMS_SERVICE_START_ATTEMPTS
  ADMS_RELEASE_UPLOAD_RETRIES
  ADMS_RELEASE_PACKAGE_NAME
  RELEASE_BUMP
  RELEASE_CHANNEL
  RELEASE_ALLOW_SAME_COMMIT
)

log() {
  printf '[adms-ci] %s\n' "$*"
}

warn() {
  printf '[adms-ci][warning] %s\n' "$*" >&2
}

die() {
  printf '[adms-ci][error] %s\n' "$*" >&2
  exit 1
}

require_private_data_file() {
  local file="$1"
  local label="$2"
  local expected_uid="$(id -u)"
  if [[ "${EUID:-$(id -u)}" -eq 0 && -n "${ADMS_LIFECYCLE_OPERATOR:-}" ]]; then
    expected_uid="$(id -u "$ADMS_LIFECYCLE_OPERATOR")"
  fi
  [[ -f "$file" && ! -L "$file" ]] || die "$label 不存在或不是安全的普通文件"
  [[ "$(stat -c '%a' "$file")" == "600" ]] || die "$label 权限必须为 0600"
  [[ "$(stat -c '%u' "$file")" == "$expected_uid" ]] || die "$label 所有者不正确"
}

require_exact_kv_keys() {
  local file="$1"
  local label="$2"
  shift 2
  local -a expected=("$@")
  local key value expected_key
  local -A seen=()
  while IFS='=' read -r key value || [[ -n "$key" ]]; do
    [[ "$key" =~ ^[A-Z][A-Z0-9_]*$ ]] || die "$label 键非法：$key"
    [[ -z "${seen[$key]+x}" ]] || die "$label 键重复：$key"
    case " ${expected[*]} " in
      *" $key "*) ;;
      *) die "$label 含未知键：$key" ;;
    esac
    [[ "$value" != *$'\n'* && "$value" != *$'\r'* ]] || die "$label 值含控制字符：$key"
    seen[$key]=1
  done <"$file"
  for expected_key in "${expected[@]}"; do
    [[ -n "${seen[$expected_key]+x}" ]] || die "$label 缺少键：$expected_key"
  done
}

load_pipeline_inputs() {
  local input_file="${CI_PROJECT_DIR:?CI_PROJECT_DIR is required}/.adms-pipeline-inputs"
  require_private_data_file "$input_file" "GitLab Pipeline Inputs 契约文件"
  require_exact_kv_keys "$input_file" "GitLab Pipeline Inputs 契约" "${ADMS_PIPELINE_INPUT_KEYS[@]}"

  local key value
  while IFS='=' read -r key value || [[ -n "$key" ]]; do
    printf -v "$key" '%s' "$value"
  done <"$input_file"

  for key in "${ADMS_PIPELINE_INPUT_KEYS[@]}"; do
    declare -gr "$key"
  done
  [[ "$SCHEMA_VERSION" == "$ADMS_PIPELINE_INPUT_SCHEMA" ]] || die "Pipeline Inputs 契约版本不兼容"

  require_enum "$PIPELINE_MODE" "执行流程" deploy release
  require_enum "$ADMS_REQUIRE_READY" "依赖就绪检查" true false
  require_enum "$RELEASE_BUMP" "版本递增" patch minor major none
  require_enum "$RELEASE_CHANNEL" "版本阶段" base alpha beta RC release
  require_enum "$RELEASE_ALLOW_SAME_COMMIT" "允许同提交再发版" true false
  require_deploy_root_input_path "$ADMS_DEPLOY_ROOT" "ADMS_DEPLOY_ROOT"
  require_external_runtime_path "$ADMS_CONFIG_FILE" "ADMS_CONFIG_FILE" "$ADMS_DEPLOY_ROOT"
  [[ "$ADMS_BACKEND_PORT" =~ ^[0-9]+$ ]] && (( ADMS_BACKEND_PORT >= 1 && ADMS_BACKEND_PORT <= 65535 )) ||
    die "ADMS_BACKEND_PORT 非法"
  [[ "$ADMS_RELEASE_PACKAGE_NAME" =~ ^[a-z0-9][a-z0-9._-]{0,127}$ ]] ||
    die "ADMS_RELEASE_PACKAGE_NAME 非法"
  require_enum "$ADMS_HEALTH_ATTEMPTS" "健康检查次数" 6 12 24
  require_enum "$ADMS_HEALTH_INTERVAL_SECONDS" "健康检查间隔" 2 5 10
  require_enum "$ADMS_SERVICE_START_ATTEMPTS" "服务启动尝试次数" 1 2 3
  require_enum "$ADMS_RELEASE_UPLOAD_RETRIES" "发版上传重试次数" 1 3 5
  if [[ "$PIPELINE_MODE" == "deploy" ]]; then
    [[ "$RELEASE_BUMP" == "patch" && "$RELEASE_CHANNEL" == "base" &&
       "$RELEASE_ALLOW_SAME_COMMIT" == "false" ]] ||
      die "部署流程不得携带可生效的发版输入"
  fi
}

section_start() {
  local name="$1"
  local title="$2"
  printf '\e[0Ksection_start:%d:%s\r\e[0K%s\n' "$(date +%s)" "$name" "$title"
}

section_end() {
  local name="$1"
  printf '\e[0Ksection_end:%d:%s\r\e[0K\n' "$(date +%s)" "$name"
}

run_section() {
  local name="$1"
  local title="$2"
  local status=0
  local errexit_enabled=0
  shift 2
  section_start "$name" "$title"
  # 在独立 shell 中恢复 errexit。调用方若位于 `if`/`||` 状态包装内，直接执行
  # 回调会让 Bash 对整个函数忽略 errexit，从而把失败清理错误地变成绿色流水线。
  [[ "$-" == *e* ]] && errexit_enabled=1
  set +e
  (
    set -Eeuo pipefail
    "$@"
  )
  status=$?
  if (( errexit_enabled == 1 )); then
    set -e
  fi
  section_end "$name"
  return "$status"
}

require_command() {
  local command_name="$1"
  command -v "$command_name" >/dev/null 2>&1 || die "缺少必需命令：$command_name"
}

require_enum() {
  local value="$1"
  local label="$2"
  shift 2
  local candidate
  for candidate in "$@"; do
    if [[ "$value" == "$candidate" ]]; then
      return 0
    fi
  done
  die "$label 取值非法：$value"
}

require_absolute_safe_path() {
  local value="$1"
  local label="$2"
  require_absolute_path "$value" "$label"
  case "$value" in
    /opt/*|/srv/*) ;;
    *) die "$label 必须位于 /opt 或 /srv 下：$value" ;;
  esac
}

require_deploy_root_input_path() {
  local value="$1"
  local label="$2"
  require_absolute_safe_path "$value" "$label"
  [[ "$value" =~ ^/(opt|srv)(/[A-Za-z0-9][A-Za-z0-9._-]*)+$ ]] ||
    die "$label 含不允许的路径段：$value"
}

require_absolute_path() {
  local value="$1"
  local label="$2"
  [[ "$value" == /* ]] || die "$label 必须是绝对路径：$value"
  [[ "$value" != "/" ]] || die "$label 不得指向根目录"
  [[ "$value" =~ ^/[A-Za-z0-9._/-]+$ ]] || die "$label 包含不允许的字符：$value"
  [[ "$value" != *//* && "$value" != */./* && "$value" != */../* && \
     "$value" != */. && "$value" != */.. ]] || die "$label 不得包含空或点路径段：$value"
}

# 断言渲染产物中不再残留任何 `__PLACEHOLDER__`。
#
# 各执行面配置的渲染方式并不统一：有的做字符串替换，有的是「解析模板 → 按字段覆盖 → 再输出」。
# 任何一处漏接线，`__XXX__` 都会以**字面量**写进运行时配置——执行面不会因此启动失败
# （它只是一个字符串），而是**拿着错误的值继续跑**，极难察觉。
# 故在每个渲染器内部统一收口，覆盖将来新增的占位符。
require_rendered_without_placeholders() {
  local file="$1"
  local label="$2"
  local residual
  residual="$(grep -oE '__[A-Z0-9_]+__' "$file" | sort -u | tr '\n' ' ')" || true
  [[ -z "${residual// /}" ]] || die "$label 渲染后仍含未替换的占位符：$residual"
}

# 校验密钥/标识可安全嵌入 YAML/JSON 的**双引号标量**。
#
# 背景：`conf.yml` 与执行面模板都是「把占位符替换成实际值」的纯字符串渲染，**不做转义**。
# 以下字符会造成静默损坏：
# - `"` —— 提前闭合字符串，破坏结构（解析失败或字段被注入）；
# - `\` —— 在 YAML 双引号与 JSON 字符串中都是**转义引导符**（`\n` 会被解析成换行），
#   结果是"渲染成功但值已被改写"，表现为签名永不匹配，极难定位；
# - 换行/回车 —— 撕裂行结构。
#
# 允许空格与常见符号（在双引号标量内合法），避免误伤已能正常工作的密钥。
require_secret_charset() {
  local name="$1"
  local value="$2"
  [[ -n "$value" ]] || die "$name 不得为空"
  [[ "$value" != *'"'* ]] || die "$name 不得包含双引号（会破坏配置渲染）"
  [[ "$value" != *'\'* ]] || die "$name 不得包含反斜杠（会被 YAML/JSON 当作转义引导符）"
  [[ "$value" != *$'\n'* && "$value" != *$'\r'* ]] || die "$name 不得包含换行"
}

# 读取 conf.yml 中「顶层段 → 二级段 → 键」的标量值。
#
# 契约：
# - 匹配 `section:`（列 0）→ `  subsection:`（缩进 2）→ `    key:`（缩进 4）；
# - 值去除首尾双引号；未命中返回空串，**由调用方判定**是否致命（本函数不 die）；
# - 纯 awk 文本解析，避免为单个标量引入 YAML 依赖；
# - 第四个参数可指定配置文件，默认 `$CI_PROJECT_DIR/conf.yml`（preflight 场景）。
#
# 该函数原仅存在于 preflight.sh；deploy.sh 需要读取 `plugins.baseConnection.backlog`
# 渲染到 unit，故上移到共享库，避免两份实现漂移。
config_nested_scalar() {
  local section="$1"
  local subsection="$2"
  local key="$3"
  local file="${4:-$CI_PROJECT_DIR/conf.yml}"
  awk -v section="$section" -v subsection="$subsection" -v key="$key" '
    $0 ~ "^" section ":[[:space:]]*$" { in_section=1; next }
    in_section && $0 ~ "^[^[:space:]]" { in_section=0; in_subsection=0 }
    in_section && $0 ~ "^  " subsection ":[[:space:]]*$" { in_subsection=1; next }
    in_subsection && $0 ~ "^    " key ":[[:space:]]*" {
      sub("^    " key ":[[:space:]]*", ""); gsub(/^"|"$/, ""); print; exit
    }
  ' "$file"
}

valid_web_host() {
  local host="$1"
  [[ "$host" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ && ${#host} -le 253 ]]
}

# 只有明确登记的测试入口可跳过 CA；其他站点默认使用系统信任库。
web_tls_policy() {
  local policy
  policy="$(config_nested_scalar deployment web tlsPolicy)" || return 1
  case "${policy:-system-ca}" in
    system-ca) echo system-ca ;;
    test-pinned) [[ "$1" == 192.168.40.60 ]] || die "test-pinned 仅适用于指定测试机"; echo test-pinned ;;
    *) die "未知的 deployment.web.tlsPolicy" ;;
  esac
}

# 在任何停服或清库前验证受管入口，并在激活前复核外部证书材料。
 # 只采用部署地址实际绑定的前缀，避免误用其他网卡或容器网络。
adms_panel_network() {
  local host
  host="$(config_nested_scalar deployment web host)" || return 1
  ip -j address show up | python3 -c '
import ipaddress, json, sys
host = ipaddress.IPv4Address(sys.argv[1])
matches = [record for link in json.load(sys.stdin) for record in link["addr_info"]
           if record.get("local") == str(host) and record.get("scope") == "global"]
if len(matches) != 1 or not 1 <= matches[0]["prefixlen"] <= 32:
    sys.exit("面板内网地址必须唯一绑定到已启用网卡并具备有效前缀")
print(ipaddress.ip_interface((host, matches[0]["prefixlen"])).network)
' "$host"
}

validate_web_tls() {
  local root="$1" host cert key cert_pub key_pub policy
  host="$(config_nested_scalar deployment web host)"
  valid_web_host "$host" ||
    die "deployment.web.host 必须是证书 SAN 中的 DNS 名或 IPv4 地址"
  cert="$root/shared/tls/server.crt"
  key="$root/shared/tls/server.key"
  require_canonical_file "$cert" "Web TLS 证书"
  require_canonical_file "$key" "Web TLS 私钥"
  # 站点文件提供叶证书和中间证书；只有部署主机独立配置的 CA 才能建立信任。
  local -a identity=(-verify_hostname "$host")
  if [[ "$host" =~ ^[0-9.]+$ ]]; then identity=(-verify_ip "$host"); fi
  policy="$(web_tls_policy "$host")" || die "Web TLS 策略无效"
  if [[ "$policy" == system-ca ]]; then
    openssl verify -untrusted "$cert" -purpose sslserver "${identity[@]}" "$cert" >/dev/null ||
      die "Web TLS 信任链、有效期、用途或 deployment.web.host 身份核验失败"
  else
    openssl x509 -in "$cert" -checkend 0 -noout >/dev/null || die "测试入口证书已过期或无法读取"
  fi
  cert_pub="$(openssl x509 -in "$cert" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum)" ||
    die "无法读取 Web TLS 证书公钥"
  key_pub="$(openssl pkey -in "$key" -passin pass: -pubout -outform DER | sha256sum)" ||
    die "无法读取 Web TLS 私钥"
  [[ "$cert_pub" == "$key_pub" ]] || die "Web TLS 证书与私钥不匹配"
}

# 读取 conf.yml 中「顶层段 → 一级键」下的**块状列表**（YAML block sequence）。
#
# 契约：
# - 形如 `section:` → `  key:` → `    - item`（每行一个元素，去首尾双引号）；
# - 每行输出一个元素，未命中则无输出（由调用方判定是否致命）；
# - 只支持块状列表，**不支持**内联 `[a, b]`（当前 conf.yml 全部使用块状形式；
#   若将来改成内联形式，本函数会静默返回空，调用方必须自行断言非空）。
config_section_block_list() {
  local section="$1"
  local key="$2"
  local file="${3:-$CI_PROJECT_DIR/conf.yml}"
  awk -v section="$section" -v key="$key" '
    $0 ~ "^" section ":[[:space:]]*$" { in_section=1; next }
    in_section && $0 ~ "^[^[:space:]]" { in_section=0; in_list=0 }
    in_section && $0 ~ "^  " key ":[[:space:]]*$" { in_list=1; next }
    in_list && $0 ~ "^    - " {
      value = $0
      sub("^    - ", "", value)
      gsub(/^"|"$/, "", value)
      print value
      next
    }
    in_list && $0 !~ "^    " { in_list=0 }
  ' "$file"
}

require_external_runtime_path() {
  local value="$1"
  local label="$2"
  local deploy_root="${3%/}"
  local managed_name
  require_absolute_path "$value" "$label"
  [[ "$value" =~ ^/(etc|opt|srv)(/[A-Za-z0-9][A-Za-z0-9._-]*)+$ ]] ||
    die "$label 必须位于 /etc、/opt 或 /srv 下且不得含特殊路径段：$value"
  for managed_name in current releases .adms-ci web daemon Plugins source scripts; do
    case "$value" in
      "$deploy_root/$managed_name"|"$deploy_root/$managed_name/"*)
        die "$label 不得位于 CI 管理的可切换或临时目录内：$value"
        ;;
    esac
  done
}

require_canonical_directory() {
  local value="${1%/}"
  local label="$2"
  require_absolute_safe_path "$value" "$label"
  [[ -d "$value" && ! -L "$value" ]] || die "$label 必须是实体目录：$value"
  local resolved
  resolved="$(readlink -f -- "$value")"
  [[ "$resolved" == "$value" ]] || die "$label 含符号链接路径段：$value -> $resolved"
}

require_canonical_runtime_directory() {
  local value="${1%/}"
  local label="$2"
  require_absolute_path "$value" "$label"
  [[ "$value" =~ ^/run/devicemanage(/[A-Za-z0-9][A-Za-z0-9._-]*)+$ ]] ||
    die "$label 必须位于 /run/devicemanage 下且不得含特殊路径段：$value"
  [[ -d "$value" && ! -L "$value" ]] || die "$label 必须是实体目录：$value"
  local resolved
  resolved="$(readlink -f -- "$value")"
  [[ "$resolved" == "$value" ]] || die "$label 含符号链接路径段：$value -> $resolved"
}

require_canonical_file() {
  local value="$1"
  local label="$2"
  require_absolute_path "$value" "$label"
  [[ -f "$value" && ! -L "$value" ]] || die "$label 必须是非符号链接普通文件：$value"
  local resolved
  resolved="$(readlink -f -- "$value")"
  [[ "$resolved" == "$value" ]] || die "$label 含符号链接路径段：$value -> $resolved"
}

require_ci_context() {
  : "${CI_PIPELINE_ID:?CI_PIPELINE_ID is required}"
  : "${CI_COMMIT_SHA:?CI_COMMIT_SHA is required}"
  : "${CI_PROJECT_DIR:?CI_PROJECT_DIR is required}"
  : "${CI_RUNNER_ID:?CI_RUNNER_ID is required}"
  : "${ADMS_DEPLOY_ROOT:?ADMS_DEPLOY_ROOT is required}"

  [[ "$CI_PIPELINE_ID" =~ ^[0-9]+$ ]] || die "CI_PIPELINE_ID 格式非法"
  [[ "$CI_RUNNER_ID" =~ ^[0-9]+$ ]] || die "CI_RUNNER_ID 格式非法"
  [[ "$CI_COMMIT_SHA" =~ ^[0-9a-f]{40}$ ]] || die "CI_COMMIT_SHA 必须是 40 位 SHA-1"
  require_deploy_root_input_path "$ADMS_DEPLOY_ROOT" "ADMS_DEPLOY_ROOT"
}

# 返回本次受控流水线的真实调用者。root 入口不得把 root 当作部署成果的
# 所有者，否则后续 build 阶段降权后无法写入 staging，也会扩大 root 的文件信任域。
ci_operator_name() {
  local operator="${ADMS_LIFECYCLE_OPERATOR:-${SUDO_USER:-$(id -un)}}"
  id "$operator" >/dev/null 2>&1 || die "生命周期调用者不存在：$operator"
  [[ "$(id -u "$operator")" != "0" ]] || die "生命周期调用者不得为 root"
  printf '%s\n' "$operator"
}

ci_operator_group() {
  local operator
  operator="$(ci_operator_name)"
  id -gn "$operator"
}

run_as_ci_operator() {
  local operator operator_home operator_path
  operator="$(ci_operator_name)"
  operator_home="${ADMS_OPERATOR_HOME:?ADMS_OPERATOR_HOME is required}"
  operator_path="${ADMS_OPERATOR_PATH:?ADMS_OPERATOR_PATH is required}"
  require_command runuser
  /usr/sbin/runuser -u "$operator" --preserve-environment -- \
    env HOME="$operator_home" PATH="$operator_path" "$@"
}

require_pipeline_root_context() {
  [[ "${EUID:-$(id -u)}" -eq 0 ]] || die "部署脚本只能由 root-owned 固定 Bash adapter pipeline adapter 调用"
  local operator
  operator="$(ci_operator_name)"
  [[ "${SUDO_USER:-}" == "$operator" ]] || die "缺少受控的 SUDO_USER 调用者身份"
  id -nG "$operator" | tr ' ' '\n' | grep -qx "$ADMS_LIFECYCLE_GROUP" ||
    die "生命周期调用者不属于 $ADMS_LIFECYCLE_GROUP"
}

require_exact_checkout() {
  local actual_commit
  local object_format
  if [[ "${EUID:-$(id -u)}" -eq 0 && -n "${ADMS_LIFECYCLE_OPERATOR:-}" ]]; then
    actual_commit="$(run_as_ci_operator git -C "$CI_PROJECT_DIR" rev-parse HEAD)"
    object_format="$(run_as_ci_operator git -C "$CI_PROJECT_DIR" rev-parse --show-object-format)"
  else
    actual_commit="$(git -C "$CI_PROJECT_DIR" rev-parse HEAD)"
    object_format="$(git -C "$CI_PROJECT_DIR" rev-parse --show-object-format)"
  fi
  [[ "$actual_commit" == "$CI_COMMIT_SHA" ]] ||
    die "Runner checkout 与流水线提交不一致：$actual_commit != $CI_COMMIT_SHA"
  [[ "$object_format" == "sha1" ]] || die "主仓必须使用 SHA-1 Git 对象格式"
}

# 只校验本次作业独占的目录。此检查不授予部署目录清理权限。
require_build_directory() {
  local path="$1" root="$CI_PROJECT_DIR/.ci-build-$CI_PIPELINE_ID"
  [[ "$path" == "$root" || "$path" == "$root/frontend" || "$path" == "$root/rdaemon" || "$path" == "$root/plugins" ]] ||
    die "构建路径超出本次作业范围"
  [[ -d "$path" && ! -L "$path" && "$(readlink -f -- "$path")" == "$path" ]] || die "构建目录缺失或包含链接"
}

validate_build_outputs() {
  local root="$CI_PROJECT_DIR/.ci-build-$CI_PIPELINE_ID" component
  require_build_directory "$root"
  for component in frontend rdaemon plugins; do
    require_build_directory "$root/$component"
    require_canonical_file "$root/$component.commit" "制品提交"
    [[ "$(<"$root/$component.commit")" == "$CI_COMMIT_SHA" ]] || die "$component 构建提交不符"
    require_canonical_file "$root/$component/SHA256SUMS" "制品校验清单"
    run_as_ci_operator bash -ec 'cd "$1" && sha256sum --strict --quiet -c SHA256SUMS' -- "$root/$component" || die "制品摘要不符"
  done
}

ci_stage_dir() {
  printf '%s/.adms-ci/pipelines/%s' "${ADMS_DEPLOY_ROOT%/}" "$CI_PIPELINE_ID"
}

release_stage_dir() {
  printf '%s/.adms-ci/releases/%s' "${ADMS_DEPLOY_ROOT%/}" "$CI_PIPELINE_ID"
}

safe_reset_dir() {
  local target="$1"
  local allowed_parent="$2"
  safe_remove_dir "$target" "$allowed_parent"
  mkdir -p -- "$target"
}

safe_remove_dir() {
  local target="$1"
  local allowed_parent="$2"
  require_absolute_safe_path "$target" "待清理目录"
  require_canonical_directory "$allowed_parent" "允许的父目录"
  case "$target" in
    "${allowed_parent%/}"/*) ;;
    *) die "拒绝清理父目录范围外的路径：$target" ;;
  esac
  [[ ! -L "$target" ]] || die "拒绝递归清理符号链接：$target"
  if [[ ! -e "$target" ]]; then
    return 0
  fi
  # 普通构建/发版 staging 仍由 Runner 所有；root-owned 树只在固定 Bash
  # adapter 已建立的 root 上下文中删除。
  if [[ -w "$target" && -x "$target" ]]; then
    rm -rf -- "$target"
  else
    as_root rm -rf -- "$target"
  fi
  if try_as_root test -e "$target" || try_as_root test -L "$target"; then
    die "清理目录后仍有残留：$target"
  fi
}

safe_remove_path() {
  local target="$1"
  local allowed_parent="$2"
  require_absolute_safe_path "$target" "待清理路径"
  require_canonical_directory "$allowed_parent" "允许的父目录"
  case "$target" in
    "${allowed_parent%/}"/*) ;;
    *) die "拒绝清理父目录范围外的路径：$target" ;;
  esac
  [[ ! -L "$target" || ! -d "$target" ]] || die "拒绝递归清理符号链接目录：$target"
  if [[ -d "$target" && ! -L "$target" ]]; then
    safe_remove_dir "$target" "$allowed_parent"
    return 0
  fi
  [[ -e "$target" || -L "$target" ]] || return 0
  as_root rm -f -- "$target"
  if try_as_root test -e "$target" || try_as_root test -L "$target"; then
    die "清理路径后仍有残留：$target"
  fi
}

# Executes one command only in the root context established by the fixed Bash
# adapter. Deployment scripts must never initiate a second sudo chain. It still
# returns the wrapped command status so rollback probes remain safe.
try_as_root() {
  [[ "${EUID:-$(id -u)}" -eq 0 ]] || return 126
  "$@"
}

# Executes a privileged command and fails immediately outside the fixed root
# adapter.
# The caller must still handle the wrapped command's exit status according to
# whether the operation is strict or best-effort.
as_root() {
  [[ "${EUID:-$(id -u)}" -eq 0 ]] || die "特权动作必须经固定 Bash adapter 调用"
  "$@"
}

# Executes a privileged command while deliberately suppressing failure; this is
# reserved for diagnostics and rollback cleanup after the primary failure.
as_root_best_effort() {
  try_as_root "$@" || true
}

# 检查部署所需 root 上下文是否已由固定 adapter 建立；不接收或转发 sudo 密码。
require_noninteractive_root_access() {
  [[ "${EUID:-$(id -u)}" -eq 0 ]] || die "固定 Bash adapter 未建立 root 上下文"
  log "已确认固定 Bash adapter root 特权通道：uid=0"
}

# Verifies the complete read-only privilege boundary shared by preflight and
# activation: UID 0 access plus the ability to invoke the host systemd client.
require_deploy_privileged_access() {
  require_command systemctl
  require_noninteractive_root_access
  local systemd_version
  systemd_version="$(systemctl --version | sed -n '1p')" ||
    die "固定 Bash adapter 无法执行 systemctl"
  log "特权 systemd 工具：$systemd_version"
}

as_runtime_user() {
  local user_name="$1"
  shift
  id "$user_name" >/dev/null 2>&1 || die "运行时系统账户不存在：$user_name"
  if [[ "$(id -un)" == "$user_name" ]]; then
    "$@"
  else
    require_command runuser
    as_root runuser -u "$user_name" -- "$@"
  fi
}

require_runtime_identities() {
  local user_name expected_group
  local -a identities=(
    "adms-probe:adms-probe"
    "$ADMS_RDAEMON_USER:$ADMS_RDAEMON_USER"
    "$ADMS_GATEWAY_USER:$ADMS_GATEWAY_USER"
    "$ADMS_GUACD_USER:$ADMS_GUACD_USER"
    "$ADMS_STORAGE_USER:$ADMS_STORAGE_USER"
    "$ADMS_RECORDINGS_USER:$ADMS_RECORDINGS_USER"
    "$ADMS_SNMP_USER:$ADMS_SNMP_USER"
    "$ADMS_AUTH_USER:$ADMS_AUTH_USER"
    "$ADMS_NOTIFY_USER:$ADMS_NOTIFY_USER"
    "$ADMS_IDCL_USER:$ADMS_IDCL_USER"
    "$ADMS_SNMP_RELAY_USER:$ADMS_SNMP_RELAY_USER"
  )
  local -a required_groups=(
    "$ADMS_RELEASE_READ_GROUP"
    "$ADMS_GATEWAY_RDAEMON_GROUP"
    "$ADMS_GATEWAY_GUACD_GROUP"
    "$ADMS_STORAGE_CLIENT_GROUP"
    "$ADMS_RECORDINGS_CLIENT_GROUP"
    "$ADMS_RDAEMON_SNMP_GROUP"
    "$ADMS_GATEWAY_WEB_GROUP"
    "$ADMS_AUTH_CLIENT_GROUP"
    "$ADMS_NOTIFY_CLIENT_GROUP"
    "$ADMS_IDCL_CLIENT_GROUP"
    "$ADMS_GATEWAY_TEST_CLIENT_GROUP"
  )
  for expected_group in "${required_groups[@]}"; do
    getent group "$expected_group" >/dev/null 2>&1 || die "IPC 或发布读取组不存在：$expected_group"
  done
  for identity in "${identities[@]}"; do
    user_name="${identity%%:*}"
    expected_group="${identity##*:}"
    id "$user_name" >/dev/null 2>&1 || die "执行面运行时账户不存在：$user_name"
    [[ "$(id -gn "$user_name")" == "$expected_group" ]] ||
      die "运行时账户主组不正确：$user_name"
    id -nG "$user_name" | tr ' ' '\n' | grep -qx "$ADMS_RELEASE_READ_GROUP" ||
      die "运行时账户无法读取不可变发布内容：$user_name"
    case "$user_name" in
      "$ADMS_IDCL_USER")
        id -nG "$user_name" | tr ' ' '\n' | grep -qx "$ADMS_IDCL_CLIENT_GROUP" ||
          die "IDCL 执行面账户未加入控制 socket 组：$user_name"
        ;;
      "$ADMS_SNMP_USER")
        id -nG "$user_name" | tr ' ' '\n' | grep -qx "$ADMS_RDAEMON_SNMP_GROUP" ||
          die "SNMP 执行面账户未加入控制 socket 组：$user_name"
        ;;
    esac
    if id -nG "$user_name" | tr ' ' '\n' | grep -qx "$ADMS_LIFECYCLE_GROUP"; then
      die "常驻运行时账户不得加入 service-group：$user_name"
    fi
  done
}

ensure_runtime_identities() {
  local user_name group_name current_group deployer_user
  local -a users=(
    "adms-probe"
    "$ADMS_RDAEMON_USER"
    "$ADMS_GATEWAY_USER"
    "$ADMS_GUACD_USER"
    "$ADMS_STORAGE_USER"
    "$ADMS_RECORDINGS_USER"
    "$ADMS_SNMP_USER"
    "$ADMS_AUTH_USER"
    "$ADMS_NOTIFY_USER"
    "$ADMS_IDCL_USER"
    "$ADMS_SNMP_RELAY_USER"
  )
  local -a shared_groups=(
    "$ADMS_RECORDINGS_CLIENT_GROUP"
    "$ADMS_RELEASE_READ_GROUP"
    "$ADMS_GATEWAY_RDAEMON_GROUP"
    "$ADMS_GATEWAY_GUACD_GROUP"
    "$ADMS_STORAGE_CLIENT_GROUP"
    "$ADMS_RDAEMON_SNMP_GROUP"
    "$ADMS_GATEWAY_WEB_GROUP"
    "$ADMS_GATEWAY_TEST_CLIENT_GROUP"
    "$ADMS_AUTH_CLIENT_GROUP"
    "$ADMS_NOTIFY_CLIENT_GROUP"
    "$ADMS_IDCL_CLIENT_GROUP"
  )
  require_command groupadd
  require_command useradd
  require_command usermod
  require_command gpasswd
  for group_name in "${users[@]}" "${shared_groups[@]}" "$ADMS_LIFECYCLE_GROUP"; do
    if ! getent group "$group_name" >/dev/null 2>&1; then
      as_root groupadd --system "$group_name"
    fi
  done
  for user_name in "${users[@]}"; do
    if ! id "$user_name" >/dev/null 2>&1; then
      as_root useradd --system --gid "$user_name" --home-dir /nonexistent \
        --no-create-home --shell /usr/sbin/nologin "$user_name"
    else
      as_root usermod --gid "$user_name" "$user_name"
    fi
    while IFS= read -r current_group; do
      [[ "$current_group" == "$user_name" ]] && continue
      as_root gpasswd --delete "$user_name" "$current_group" >/dev/null
    done < <(id -nG "$user_name" | tr ' ' '\n')
    case "$user_name" in
      "adms-probe")
        as_root usermod --append --groups "$ADMS_RELEASE_READ_GROUP,$ADMS_GATEWAY_TEST_CLIENT_GROUP" "$user_name"
        ;;
      "$ADMS_RDAEMON_USER")
        as_root usermod --append --groups "$ADMS_RELEASE_READ_GROUP,$ADMS_GATEWAY_RDAEMON_GROUP,$ADMS_STORAGE_CLIENT_GROUP,$ADMS_RECORDINGS_CLIENT_GROUP,$ADMS_RDAEMON_SNMP_GROUP,$ADMS_AUTH_CLIENT_GROUP,$ADMS_NOTIFY_CLIENT_GROUP,$ADMS_IDCL_CLIENT_GROUP,$ADMS_GATEWAY_TEST_CLIENT_GROUP" "$user_name"
        ;;
      "$ADMS_GATEWAY_USER")
        as_root usermod --append --groups "$ADMS_RECORDINGS_CLIENT_GROUP" "$user_name"
        as_root usermod --append --groups "$ADMS_RELEASE_READ_GROUP,$ADMS_GATEWAY_WEB_GROUP,$ADMS_GATEWAY_RDAEMON_GROUP,$ADMS_GATEWAY_GUACD_GROUP,$ADMS_AUTH_CLIENT_GROUP" "$user_name"
        ;;
      "$ADMS_GUACD_USER")
        as_root usermod --append --groups "$ADMS_RELEASE_READ_GROUP,$ADMS_GATEWAY_GUACD_GROUP" "$user_name"
        ;;
      "$ADMS_STORAGE_USER")
        as_root usermod --append --groups "$ADMS_RELEASE_READ_GROUP,$ADMS_STORAGE_CLIENT_GROUP" "$user_name"
        ;;
      "$ADMS_RECORDINGS_USER")
        as_root usermod --append --groups "$ADMS_RELEASE_READ_GROUP,$ADMS_STORAGE_CLIENT_GROUP,$ADMS_RECORDINGS_CLIENT_GROUP" "$user_name"
        ;;
      "$ADMS_SNMP_USER")
        as_root usermod --append --groups "$ADMS_RELEASE_READ_GROUP,$ADMS_RDAEMON_SNMP_GROUP,$ADMS_NOTIFY_CLIENT_GROUP" "$user_name"
        ;;
      "$ADMS_AUTH_USER")
        as_root usermod --append --groups "$ADMS_RELEASE_READ_GROUP,$ADMS_AUTH_CLIENT_GROUP" "$user_name"
        ;;
      "$ADMS_NOTIFY_USER")
        as_root usermod --append --groups "$ADMS_RELEASE_READ_GROUP,$ADMS_NOTIFY_CLIENT_GROUP" "$user_name"
        ;;
      "$ADMS_IDCL_USER")
        as_root usermod --append --groups "$ADMS_RELEASE_READ_GROUP,$ADMS_NOTIFY_CLIENT_GROUP,$ADMS_IDCL_CLIENT_GROUP" "$user_name"
        ;;
      "$ADMS_SNMP_RELAY_USER")
        # 只需要读取发布内容（可执行文件）与自己的凭据文件；
        # **不加入任何 IPC 组**——relay 不参与控制面通信，只连两个数据库。
        as_root usermod --append --groups "$ADMS_RELEASE_READ_GROUP" "$user_name"
        ;;
    esac
  done
  deployer_user="$(ci_operator_name)"
  if [[ "$deployer_user" != "root" ]]; then
    as_root usermod --append --groups "$ADMS_RELEASE_READ_GROUP,$ADMS_LIFECYCLE_GROUP" "$deployer_user"
  fi
  require_runtime_identities
}

write_tree_checksums() {
  local root="$1"
  local output="$2"
  (
    cd "$root"
    find . \( -type f -o -type l \) ! -name SHA256SUMS -print0 |
      LC_ALL=C sort -z |
      xargs -0 -r sha256sum
  ) >"$output"
}

read_manifest_value() {
  local manifest="$1"
  local key="$2"
  awk -F= -v expected="$key" '$1 == expected { print substr($0, index($0, "=") + 1); exit }' "$manifest"
}
