#!/usr/bin/env bash
set -euo pipefail

# Contract:
# - Run manually as root on the Debian/Ubuntu host that terminates ADMS-V1 TLS.
# - Parses deployment settings as strict data and never executes them as shell code.
# - Renders the repository template using validated deployment values.
# - 备份原站点供诊断。配置或验收失败即撤销受管启用链接。
# - 仅在显式提供 --reload 时重载，经有效配置安全撤销本站点。
# - Does not create certificates, modify the firewall, or start ADMS_RDaemon.
# - Complexity: O(n + c), where n is the template size and c is configured CIDR count.

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly TEMPLATE_PATH="${SCRIPT_DIR}/adms-v1.conf.template"
readonly SITE_AVAILABLE="/etc/nginx/sites-available/adms-v1.conf"
readonly SITE_ENABLED="/etc/nginx/sites-enabled/adms-v1.conf"
readonly DEFAULT_ENABLED="/etc/nginx/sites-enabled/default"
readonly MAX_UPLOAD_BODY_BYTES=524288000

server_name=""
web_root=""
tls_certificate=""
tls_private_key=""
backend_upstream="127.0.0.1:18085"
settings_path=""
reload_nginx=0

hsts_max_age_seconds=31536000
hsts_include_subdomains=false
hsts_preload=false
auth_max_body_bytes=65536
api_max_body_bytes=524288
upload_max_body_bytes=${MAX_UPLOAD_BODY_BYTES}
api_timeout_seconds=30
upload_timeout_seconds=300
websocket_heartbeat_seconds=30
websocket_idle_timeout_seconds=90
rate_limit_dry_run=true
api_rate_limit="60r/s"
api_rate_burst=120
auth_rate_limit="30r/m"
auth_rate_burst=10
ws_rate_limit="30r/m"
ws_rate_burst=10
connection_limit=100
health_allow_cidrs="127.0.0.1/32,::1/128"
real_ip_trusted_cidrs=""
# nginx 日志路径。默认沿用本模板既有命名以**不破坏现有日志采集与 logrotate**；
# 若需与 CI 渲染模板（.gitlab/webserver/adms-nginx.conf.template 的
# /var/log/nginx/adms-access.log 与 adms-error.log）统一，在 deployment settings 中显式覆盖即可，
# 无需改代码（台账 FIX-28：两套模板的日志路径此前硬编码且互不相同）。
nginx_access_log=/var/log/nginx/adms-v1.access.log
nginx_error_log=/var/log/nginx/adms-v1.error.log
panel_allow_cidrs=""
panel_mtls_ca=""
csp_connect_origins=""

usage() {
  printf '%s\n' \
    'usage: sudo bash scripts/nginx/install-config.sh \' \
    '  --server-name <domain-or-ip> \' \
    '  --web-root <absolute-directory> \' \
    '  --certificate <absolute-pem-certificate> \' \
    '  --private-key <absolute-pem-private-key> \' \
    '  [--backend-upstream 127.0.0.1:18085] \' \
    '  [--settings /absolute/deployment.conf] [--reload]'
}

fail() {
  printf '%s\n' "$1" >&2
  exit "${2:-1}"
}

require_value() {
  local option="$1"
  local value="${2:-}"
  if [[ -z "${value}" || "${value}" == --* ]]; then
    printf 'missing value for %s\n' "${option}" >&2
    usage >&2
    exit 2
  fi
}

while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --server-name)
      require_value "$1" "${2:-}"
      server_name="$2"
      shift 2
      ;;
    --web-root)
      require_value "$1" "${2:-}"
      web_root="$2"
      shift 2
      ;;
    --certificate)
      require_value "$1" "${2:-}"
      tls_certificate="$2"
      shift 2
      ;;
    --private-key)
      require_value "$1" "${2:-}"
      tls_private_key="$2"
      shift 2
      ;;
    --backend-upstream)
      require_value "$1" "${2:-}"
      backend_upstream="$2"
      shift 2
      ;;
    --settings)
      require_value "$1" "${2:-}"
      settings_path="$2"
      shift 2
      ;;
    --reload)
      reload_nginx=1
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      printf 'unknown option: %s\n' "$1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

parse_settings() {
  local path="$1"
  local line key value
  declare -A seen_keys=()

  [[ -f "${path}" ]] || fail "deployment settings file not found: ${path}"
  while IFS= read -r line || [[ -n "${line}" ]]; do
    line="${line%$'\r'}"
    [[ -z "${line}" || "${line}" == \#* ]] && continue
    [[ "${line}" =~ ^([A-Z][A-Z0-9_]*)=(.*)$ ]] || fail "invalid deployment settings line: ${line}" 2
    key="${BASH_REMATCH[1]}"
    value="${BASH_REMATCH[2]}"
    [[ "${value}" != *[$'\t\r\n']* ]] || fail "deployment setting contains control characters: ${key}" 2
    [[ -z "${seen_keys[${key}]:-}" ]] || fail "duplicate deployment setting: ${key}" 2
    seen_keys["${key}"]=1

    case "${key}" in
      HSTS_MAX_AGE_SECONDS) hsts_max_age_seconds="${value}" ;;
      HSTS_INCLUDE_SUBDOMAINS) hsts_include_subdomains="${value}" ;;
      HSTS_PRELOAD) hsts_preload="${value}" ;;
      AUTH_MAX_BODY_BYTES) auth_max_body_bytes="${value}" ;;
      API_MAX_BODY_BYTES) api_max_body_bytes="${value}" ;;
      UPLOAD_MAX_BODY_BYTES) upload_max_body_bytes="${value}" ;;
      API_TIMEOUT_SECONDS) api_timeout_seconds="${value}" ;;
      UPLOAD_TIMEOUT_SECONDS) upload_timeout_seconds="${value}" ;;
      WEBSOCKET_HEARTBEAT_SECONDS) websocket_heartbeat_seconds="${value}" ;;
      WEBSOCKET_IDLE_TIMEOUT_SECONDS) websocket_idle_timeout_seconds="${value}" ;;
      RATE_LIMIT_DRY_RUN) rate_limit_dry_run="${value}" ;;
      API_RATE_LIMIT) api_rate_limit="${value}" ;;
      API_RATE_BURST) api_rate_burst="${value}" ;;
      AUTH_RATE_LIMIT) auth_rate_limit="${value}" ;;
      AUTH_RATE_BURST) auth_rate_burst="${value}" ;;
      WS_RATE_LIMIT) ws_rate_limit="${value}" ;;
      WS_RATE_BURST) ws_rate_burst="${value}" ;;
      CONNECTION_LIMIT) connection_limit="${value}" ;;
      HEALTH_ALLOW_CIDRS) health_allow_cidrs="${value}" ;;
      REAL_IP_TRUSTED_CIDRS) real_ip_trusted_cidrs="${value}" ;;
      PANEL_ALLOW_CIDRS) panel_allow_cidrs="${value}" ;;
      PANEL_MTLS_CA) panel_mtls_ca="${value}" ;;
      CSP_CONNECT_ORIGINS) csp_connect_origins="${value}" ;;
      NGINX_ACCESS_LOG) nginx_access_log="${value}" ;;
      NGINX_ERROR_LOG) nginx_error_log="${value}" ;;
      *) fail "unknown deployment setting: ${key}" 2 ;;
    esac
  done < "${path}"
}

if [[ -n "${settings_path}" ]]; then
  parse_settings "${settings_path}"
fi

if [[ "${EUID}" -ne 0 ]]; then
  fail 'install-config.sh must be run as root.'
fi

for command in nginx grep install ln mktemp cp rm readlink date openssl ss; do
  command -v "${command}" >/dev/null 2>&1 || fail "required command is missing: ${command}"
done

[[ -f "${TEMPLATE_PATH}" ]] || fail "Nginx template not found: ${TEMPLATE_PATH}"

if [[ ! "${server_name}" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]] || [[ "${server_name}" == *..* ]]; then
  fail 'invalid --server-name value' 2
fi

validate_absolute_path() {
  local name="$1"
  local value="$2"
  [[ "${value}" =~ ^/[A-Za-z0-9._/-]+$ ]] || fail "${name} must be an absolute path containing only letters, digits, dot, underscore, slash, or hyphen" 2
}

validate_absolute_path '--web-root' "${web_root}"
validate_absolute_path '--certificate' "${tls_certificate}"
validate_absolute_path '--private-key' "${tls_private_key}"
if [[ -n "${panel_mtls_ca}" ]]; then
  validate_absolute_path 'PANEL_MTLS_CA' "${panel_mtls_ca}"
fi

if [[ ! "${backend_upstream}" =~ ^127\.0\.0\.1:([0-9]{1,5})$ ]]; then
  fail 'backend upstream must use loopback IPv4, for example 127.0.0.1:18085' 2
fi
backend_port="${BASH_REMATCH[1]}"
if (( backend_port < 1 || backend_port > 65535 )); then
  fail 'backend upstream port is out of range' 2
fi

validate_integer() {
  local name="$1"
  local value="$2"
  local minimum="$3"
  local maximum="$4"
  [[ "${value}" == 0 || "${value}" =~ ^[1-9][0-9]*$ ]] || fail "${name} must be an integer without leading zeros" 2
  (( value >= minimum && value <= maximum )) || fail "${name} must be between ${minimum} and ${maximum}" 2
}

validate_boolean() {
  local name="$1"
  local value="$2"
  [[ "${value}" == true || "${value}" == false ]] || fail "${name} must be true or false" 2
}

validate_rate() {
  local name="$1"
  local value="$2"
  [[ "${value}" =~ ^[1-9][0-9]*r/(s|m)$ ]] || fail "${name} must use Nginx rate syntax such as 60r/s or 30r/m" 2
}

validate_cidr_list() {
  local name="$1"
  local value="$2"
  local allow_empty="$3"
  local cidr
  local -a cidrs=()
  if [[ -z "${value}" ]]; then
    [[ "${allow_empty}" == true ]] || fail "${name} must contain at least one CIDR" 2
    return
  fi
  IFS=',' read -r -a cidrs <<< "${value}"
  for cidr in "${cidrs[@]}"; do
    [[ "${cidr}" =~ ^[0-9A-Fa-f:.]+/[0-9]{1,3}$ ]] || fail "${name} contains invalid CIDR syntax: ${cidr}" 2
  done
}

validate_origin_list() {
  local name="$1"
  local value="$2"
  local origin
  local port
  local -a origins=()
  [[ -z "${value}" ]] && return
  IFS=',' read -r -a origins <<< "${value}"
  for origin in "${origins[@]}"; do
    [[ "${origin}" =~ ^(https|wss)://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?$ ]] || fail "${name} contains an invalid HTTPS/WSS origin: ${origin}" 2
    [[ "${origin}" != *..* ]] || fail "${name} contains an invalid origin: ${origin}" 2
    if [[ "${origin}" =~ :([0-9]+)$ ]]; then
      port="${BASH_REMATCH[1]}"
      [[ "${port}" =~ ^[1-9][0-9]*$ ]] || fail "${name} contains an invalid port: ${origin}" 2
      (( port >= 1 && port <= 65535 )) || fail "${name} contains an out-of-range port: ${origin}" 2
    fi
  done
}

validate_integer HSTS_MAX_AGE_SECONDS "${hsts_max_age_seconds}" 31536000 63072000
validate_boolean HSTS_INCLUDE_SUBDOMAINS "${hsts_include_subdomains}"
validate_boolean HSTS_PRELOAD "${hsts_preload}"
validate_integer AUTH_MAX_BODY_BYTES "${auth_max_body_bytes}" 1024 "${MAX_UPLOAD_BODY_BYTES}"
validate_integer API_MAX_BODY_BYTES "${api_max_body_bytes}" 1024 "${MAX_UPLOAD_BODY_BYTES}"
validate_integer UPLOAD_MAX_BODY_BYTES "${upload_max_body_bytes}" 1024 "${MAX_UPLOAD_BODY_BYTES}"
validate_integer API_TIMEOUT_SECONDS "${api_timeout_seconds}" 1 300
validate_integer UPLOAD_TIMEOUT_SECONDS "${upload_timeout_seconds}" 1 3600
validate_integer WEBSOCKET_HEARTBEAT_SECONDS "${websocket_heartbeat_seconds}" 5 300
validate_integer WEBSOCKET_IDLE_TIMEOUT_SECONDS "${websocket_idle_timeout_seconds}" 15 3600
validate_boolean RATE_LIMIT_DRY_RUN "${rate_limit_dry_run}"
validate_rate API_RATE_LIMIT "${api_rate_limit}"
validate_rate AUTH_RATE_LIMIT "${auth_rate_limit}"
validate_rate WS_RATE_LIMIT "${ws_rate_limit}"
validate_integer API_RATE_BURST "${api_rate_burst}" 1 10000
validate_integer AUTH_RATE_BURST "${auth_rate_burst}" 1 10000
validate_integer WS_RATE_BURST "${ws_rate_burst}" 1 10000
validate_integer CONNECTION_LIMIT "${connection_limit}" 1 10000
validate_cidr_list HEALTH_ALLOW_CIDRS "${health_allow_cidrs}" false
validate_cidr_list REAL_IP_TRUSTED_CIDRS "${real_ip_trusted_cidrs}" true
validate_cidr_list PANEL_ALLOW_CIDRS "${panel_allow_cidrs}" true
validate_origin_list CSP_CONNECT_ORIGINS "${csp_connect_origins}"
validate_absolute_path NGINX_ACCESS_LOG "${nginx_access_log}"
validate_absolute_path NGINX_ERROR_LOG "${nginx_error_log}"
# 两者必须位于同一目录：否则 logrotate 与日志采集需要维护两套规则（FIX-28 的对齐目标之一）。
[[ "$(dirname "${nginx_access_log}")" == "$(dirname "${nginx_error_log}")" ]] ||
  fail 'NGINX_ACCESS_LOG 与 NGINX_ERROR_LOG 必须位于同一目录' 2

(( auth_max_body_bytes <= api_max_body_bytes )) || fail 'AUTH_MAX_BODY_BYTES must not exceed API_MAX_BODY_BYTES' 2
(( api_max_body_bytes <= upload_max_body_bytes )) || fail 'API_MAX_BODY_BYTES must not exceed UPLOAD_MAX_BODY_BYTES' 2
(( websocket_idle_timeout_seconds >= websocket_heartbeat_seconds * 3 )) || fail 'WEBSOCKET_IDLE_TIMEOUT_SECONDS must allow at least three heartbeat intervals' 2
if [[ "${hsts_preload}" == true ]]; then
  [[ "${hsts_include_subdomains}" == true ]] || fail 'HSTS_PRELOAD=true requires HSTS_INCLUDE_SUBDOMAINS=true' 2
  (( hsts_max_age_seconds >= 31536000 )) || fail 'HSTS_PRELOAD=true requires HSTS_MAX_AGE_SECONDS >= 31536000' 2
fi

[[ -d "${web_root}" && -f "${web_root}/index.html" ]] || fail "web root must exist and contain index.html: ${web_root}"
[[ -f "${tls_certificate}" ]] || fail "TLS certificate not found: ${tls_certificate}"
[[ -f "${tls_private_key}" ]] || fail "TLS private key not found: ${tls_private_key}"
identity=(-verify_hostname "${server_name}")
if [[ "${server_name}" =~ ^[0-9.]+$ ]]; then
  identity=(-verify_ip "${server_name}")
fi
openssl verify -untrusted "${tls_certificate}" -purpose sslserver "${identity[@]}" "${tls_certificate}" >/dev/null ||
  fail 'TLS 证书信任链、有效期、用途或主机身份不符合部署配置'
if [[ -n "${panel_mtls_ca}" && ! -f "${panel_mtls_ca}" ]]; then
  fail "panel mTLS CA certificate not found: ${panel_mtls_ca}"
fi
if [[ -e "${SITE_ENABLED}" && ! -L "${SITE_ENABLED}" ]]; then
  fail "refusing to replace non-symlink path: ${SITE_ENABLED}"
fi
[[ ! -L "${SITE_AVAILABLE}" ]] || fail '受管 ADMS 配置路径指向其他文件，请先核实其归属'
if [[ -L "${SITE_ENABLED}" && "$(readlink -f "${SITE_ENABLED}")" != "${SITE_AVAILABLE}" ]]; then
  fail 'ADMS 启用链接指向其他站点，请先核实其归属'
fi

build_access_rules() {
  local cidr_list="$1"
  local cidr
  local -a cidrs=()
  local indentation="$2"
  IFS=',' read -r -a cidrs <<< "${cidr_list}"
  for cidr in "${cidrs[@]}"; do
    printf '%sallow %s;\n' "${indentation}" "${cidr}"
  done
  printf '%sdeny all;\n' "${indentation}"
}

health_access_rules="$(build_access_rules "${health_allow_cidrs}" '        ')"
panel_access_rules=""
if [[ -n "${panel_allow_cidrs}" ]]; then
  panel_access_rules="$(build_access_rules "${panel_allow_cidrs}" '    ')"
fi

real_ip_directives=""
if [[ -n "${real_ip_trusted_cidrs}" ]]; then
  declare -a cidrs=()
  IFS=',' read -r -a cidrs <<< "${real_ip_trusted_cidrs}"
  for cidr in "${cidrs[@]}"; do
    real_ip_directives+="    set_real_ip_from ${cidr};"$'\n'
  done
  real_ip_directives+="    real_ip_header X-Forwarded-For;"$'\n'
  real_ip_directives+="    real_ip_recursive on;"
fi

mtls_directives=""
if [[ -n "${panel_mtls_ca}" ]]; then
  mtls_directives="    ssl_client_certificate ${panel_mtls_ca};"$'\n'
  mtls_directives+="    ssl_verify_client on;"$'\n'
  mtls_directives+="    ssl_verify_depth 2;"
fi

hsts_value="max-age=${hsts_max_age_seconds}"
[[ "${hsts_include_subdomains}" == true ]] && hsts_value+="; includeSubDomains"
[[ "${hsts_preload}" == true ]] && hsts_value+="; preload"
hsts_directive="    add_header Strict-Transport-Security \"${hsts_value}\" always;"


rate_limit_dry_run_nginx=off
[[ "${rate_limit_dry_run}" == true ]] && rate_limit_dry_run_nginx=on

csp_connect_origins_directive=""
if [[ -n "${csp_connect_origins}" ]]; then
  csp_connect_origins_directive=" ${csp_connect_origins//,/ }"
fi

umask 077
rendered_path="$(mktemp /tmp/adms-v1-nginx.XXXXXX)"
backup_path=""

cleanup() {
  rm -f "${rendered_path}"
}
trap cleanup EXIT

render_template() {
  local line
  while IFS= read -r line || [[ -n "${line}" ]]; do
    case "${line}" in
      '__REAL_IP_DIRECTIVES__') printf '%s\n' "${real_ip_directives}" ;;
      '__MTLS_DIRECTIVES__') printf '%s\n' "${mtls_directives}" ;;
      '__PANEL_ACCESS_RULES__') printf '%s\n' "${panel_access_rules}" ;;
      '__HSTS_DIRECTIVE__') printf '%s\n' "${hsts_directive}" ;;
      '__HEALTH_ACCESS_RULES__') printf '%s\n' "${health_access_rules}" ;;
      *)
        line="${line//__SERVER_NAME__/${server_name}}"
        line="${line//__WEB_ROOT__/${web_root}}"
        line="${line//__TLS_CERTIFICATE__/${tls_certificate}}"
        line="${line//__TLS_PRIVATE_KEY__/${tls_private_key}}"
        line="${line//__BACKEND_UPSTREAM__/${backend_upstream}}"
        line="${line//__AUTH_MAX_BODY_BYTES__/${auth_max_body_bytes}}"
        line="${line//__API_MAX_BODY_BYTES__/${api_max_body_bytes}}"
        line="${line//__UPLOAD_MAX_BODY_BYTES__/${upload_max_body_bytes}}"
        line="${line//__API_TIMEOUT_SECONDS__/${api_timeout_seconds}}"
        line="${line//__UPLOAD_TIMEOUT_SECONDS__/${upload_timeout_seconds}}"
        line="${line//__WEBSOCKET_IDLE_TIMEOUT_SECONDS__/${websocket_idle_timeout_seconds}}"
  line="${line//__NGINX_ACCESS_LOG__/${nginx_access_log}}"
  line="${line//__NGINX_ERROR_LOG__/${nginx_error_log}}"
        line="${line//__RATE_LIMIT_DRY_RUN__/${rate_limit_dry_run_nginx}}"
        line="${line//__API_RATE_LIMIT__/${api_rate_limit}}"
        line="${line//__AUTH_RATE_LIMIT__/${auth_rate_limit}}"
        line="${line//__WS_RATE_LIMIT__/${ws_rate_limit}}"
        line="${line//__API_RATE_BURST__/${api_rate_burst}}"
        line="${line//__AUTH_RATE_BURST__/${auth_rate_burst}}"
        line="${line//__WS_RATE_BURST__/${ws_rate_burst}}"
        line="${line//__CONNECTION_LIMIT__/${connection_limit}}"
        line="${line//__CSP_CONNECT_ORIGINS__/${csp_connect_origins_directive}}"
        printf '%s\n' "${line}"
        ;;
    esac
  done < "${TEMPLATE_PATH}"
}

render_template > "${rendered_path}"
if grep -q '__[A-Z0-9_]*__' "${rendered_path}"; then
  fail 'rendered Nginx configuration contains unresolved placeholders'
fi

has_http_listener() {
  grep -Eiq '^[[:space:]]*listen[[:space:]]+([^[:space:];]+:)?80([[:space:];]|$)'
}

check_https_configuration() {
  local configuration
  configuration="$(nginx -T)" || return 1
  ! has_http_listener <<< "${configuration}"
}

reload_service() {
  if command -v systemctl >/dev/null 2>&1; then
    systemctl reload nginx
  else
    nginx -s reload
  fi
}

shared_sites=0
for site in /etc/nginx/sites-enabled/* /etc/nginx/conf.d/*.conf; do
  [[ -e "${site}" || -L "${site}" ]] || continue
  [[ "${site}" == "${SITE_ENABLED}" ]] && continue
  if [[ "${site}" == "${DEFAULT_ENABLED}" && -L "${site}" && "$(readlink -f "${site}")" == /etc/nginx/sites-available/default ]]; then
    continue
  fi
  shared_sites=1
  break
done
existing_configuration="$(nginx -T)" || fail '现有 Nginx 配置无效，请先修复或使用独立代理'
if (( shared_sites )) && has_http_listener <<< "${existing_configuration}"; then
  fail '共享 Nginx 已配置 HTTP 80 监听，请使用独立代理或由管理员按站点配置 HTTPS'
fi

if [[ -f "${SITE_AVAILABLE}" ]]; then
  backup_path="${SITE_AVAILABLE}.backup.$(date -u +%Y%m%dT%H%M%SZ)"
  cp -a "${SITE_AVAILABLE}" "${backup_path}"
fi
reject_configuration() {
  local reason="$1"
  rm -f -- "${SITE_ENABLED}"
  if (( reload_nginx )); then
    if ! check_https_configuration; then
      printf '撤销 ADMS 后其余配置仍未通过检查，请管理员处理；运行中的 Nginx 保持原状。\n' >&2
    elif ! reload_service; then
      printf '撤销 ADMS 后重载失败，请检查当前工作进程；运行中的站点可能仍使用上一份配置。\n' >&2
    fi
  fi
  [[ -z "${backup_path}" ]] || printf '原站点备份保存在 %s\n' "${backup_path}" >&2
  fail "${reason}"
}

install -m 0644 "${rendered_path}" "${SITE_AVAILABLE}"
ln -sfn "${SITE_AVAILABLE}" "${SITE_ENABLED}"
# Debian 默认站点会单独监听 80，仅移除系统默认站点的标准链接。
if (( ! shared_sites )) && [[ -L "${DEFAULT_ENABLED}" && "$(readlink -f "${DEFAULT_ENABLED}")" == /etc/nginx/sites-available/default ]]; then
  rm -- "${DEFAULT_ENABLED}"
fi

if ! check_https_configuration; then
  reject_configuration 'Nginx 配置无效或存在 HTTP 80 监听，已撤销 ADMS 站点启用链接'
fi

if [[ "${reload_nginx}" -eq 1 ]]; then
  reload_service || reject_configuration 'Nginx 重载失败'
  # reload 异步释放旧 worker 的监听描述符，等待内核确认端口关闭。
  for ((attempt=0; attempt<5; attempt++)); do
    http_listeners="$(ss -H -ltn 'sport = :80')" || reject_configuration '无法检查 HTTP 端口'
    [[ -z "${http_listeners}" ]] && break
    sleep 1
  done
  [[ -z "${http_listeners}" ]] || reject_configuration '80 端口仍有监听，请检查主机上的 HTTP 服务'
fi

printf 'Nginx site installed: %s\n' "${SITE_AVAILABLE}"
if [[ -n "${backup_path}" ]]; then
  printf 'Previous site backup: %s\n' "${backup_path}"
fi
if [[ "${reload_nginx}" -eq 0 ]]; then
  printf 'Configuration validated but not reloaded. Re-run with --reload or reload Nginx manually.\n'
fi
