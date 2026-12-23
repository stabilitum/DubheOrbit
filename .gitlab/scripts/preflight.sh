#!/usr/bin/env bash
set -euo pipefail

# Contract:
# - 全量部署先核对已完成的构建，再排空网关并重置测试环境。
# - Never installs system packages, changes GitLab settings, or modifies TLS certificates.
# - 在重置前以非特权构建身份准备并核对当前提交的前端工具链。
# - Development deployments deliberately do not preserve data, generated runtime state, old releases,
#   legacy layouts, or external application configuration. shared/tls remains external and preserved.
# - Complexity: O(t), where t is the fixed number of required tools and layout checks.

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"
load_pipeline_inputs

readonly MODE="${1:-}"
readonly ACTIVATION_HELPER="/usr/lib/adms-admin/adms-activate"
readonly MANIFEST_VALIDATOR="/usr/lib/adms-admin/activation-manifest.py"
require_enum "$MODE" "preflight mode" deploy release
[[ "$MODE" == "$PIPELINE_MODE" ]] || die "作业模式与 Pipeline Input 不一致：$MODE != $PIPELINE_MODE"
require_ci_context
if [[ "$MODE" == "deploy" ]]; then
  require_pipeline_root_context
fi

check_runner() {
  log "Runner #$CI_RUNNER_ID / ${CI_RUNNER_DESCRIPTION:-无描述}"
  log "执行器架构：${CI_RUNNER_EXECUTABLE_ARCH:-unknown}"
  log "流水线：$CI_PIPELINE_ID，模式：$MODE"
  log "目标根目录：$ADMS_DEPLOY_ROOT"
}

check_checkout() {
  require_command git
  require_exact_checkout
  [[ "${CI_COMMIT_BRANCH:-}" == "${CI_DEFAULT_BRANCH:-}" ]] ||
    die "部署和发版只允许从默认分支执行"
  log "提交：$CI_COMMIT_SHA"
  log "分支：${CI_COMMIT_BRANCH:-detached}"
  if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
    run_as_ci_operator git -C "$CI_PROJECT_DIR" status --short
  else
    git -C "$CI_PROJECT_DIR" status --short
  fi
}

check_common_tools() {
  local command_name
  for command_name in \
    bash git python3 curl zip unzip sha256sum tar find xargs sort awk sed grep wc \
    install getent readlink basename cp chmod chown date du env journalctl ln mv rm rmdir stat tail tr openssl; do
    require_command "$command_name"
  done
  [[ -x /usr/bin/ssh-keyscan ]] || die "远程连接公钥发现需要 /usr/bin/ssh-keyscan"
  bash --version | sed -n '1p'
  git --version
  python3 --version
  curl --version | sed -n '1p'
  zip -v | sed -n '1,2p'
}

check_build_tools() {
  local command_name
  for command_name in gcc make pkg-config nproc curl; do
    run_as_ci_operator bash -c 'command -v "$1" >/dev/null' -- "$command_name" ||
      die "Runner 身份缺少必需命令：$command_name"
  done
  run_as_ci_operator gcc --version | sed -n '1p'
  run_as_ci_operator make --version | sed -n '1p'
  run_as_ci_operator pkg-config --version

  run_as_ci_operator env -i HOME="$ADMS_OPERATOR_HOME" PATH="$ADMS_OPERATOR_PATH" CI_PROJECT_DIR="$CI_PROJECT_DIR" bash -euo pipefail -c '
    source "$1/.gitlab/scripts/rust-toolchain.sh"
    with_rust_toolchain true
    cd "$1/Web"
    source "$1/.gitlab/scripts/frontend-toolchain.sh"
    use_frontend_toolchain
    pnpm --version
  ' -- "$CI_PROJECT_DIR"
}

check_reset_tools() {
  local command_name
  for command_name in psql redis-cli runuser systemd-tmpfiles; do
    require_command "$command_name"
  done
  [[ -s "$CI_PROJECT_DIR/.gitlab/systemd/adms-ipc.conf" ]] || die "缺少 IPC 目录规则"
  psql --version
  redis-cli --version
}

render_runtime_config() {
  local source_file="$1"
  local output_file="$2"
  [[ -n "${ADMS_AUTH_HMAC_SECRET:-}" && -n "${ADMS_AUTH_SESSION_DIGEST_SECRET:-}" &&
     -n "${ADMS_PLAYBACK_TOKEN_SECRET:-}" &&
     -n "${ADMS_IDCL_EXECUTOR_HMAC_SECRET:-}" &&
     -n "${ADMS_STORAGE_EXECUTOR_HMAC_SECRET:-}" &&
     -n "${ADMS_STORAGE_EXECUTOR_RECORDINGS_HMAC_SECRET:-}" &&
     -n "${ADMS_SNMP_EXECUTOR_HMAC_SECRET:-}" ]] ||
    die "执行面 HMAC、Session digest 或回放票据 secret 缺失（生成或注入均失败）"
  # 控制面和录像执行面分别使用独立 secret，不向 Gateway 下发存储凭据。
  [[ "$ADMS_STORAGE_EXECUTOR_HMAC_SECRET" != "$ADMS_STORAGE_EXECUTOR_RECORDINGS_HMAC_SECRET" &&
     "$ADMS_STORAGE_EXECUTOR_HMAC_SECRET" != "$ADMS_IDCL_EXECUTOR_HMAC_SECRET" &&
     "$ADMS_STORAGE_EXECUTOR_HMAC_SECRET" != "$ADMS_AUTH_HMAC_SECRET" ]] ||
    die "StorageExecutor secret 必须与其 recordingsManager 调用方及其它执行面独立"
  [[ "$ADMS_PLAYBACK_TOKEN_SECRET" != "$ADMS_AUTH_HMAC_SECRET" &&
     "$ADMS_PLAYBACK_TOKEN_SECRET" != "$ADMS_AUTH_SESSION_DIGEST_SECRET" ]] ||
    die "回放票据 secret 必须与 IdentityExecutor secret 独立"
  [[ -n "${ADMS_JWE_KID:-}" && -n "${ADMS_JWE_PRIVATE_KEY_PATH:-}" && -n "${ADMS_JWE_PUBLIC_JWK_PATH:-}" ]] ||
    die "JWE 密钥材料未注入"
  # 渲染是纯字符串替换、不做转义：含引号/反斜杠/换行的值会静默破坏 YAML 或改写密钥本身。
  # 在**任何**替换发生之前统一校验，避免"部署成功但签名永不匹配"这类难定位故障。
  require_secret_charset "ADMS_AUTH_HMAC_SECRET" "$ADMS_AUTH_HMAC_SECRET"
  require_secret_charset "ADMS_AUTH_SESSION_DIGEST_SECRET" "$ADMS_AUTH_SESSION_DIGEST_SECRET"
  require_secret_charset "ADMS_PLAYBACK_TOKEN_SECRET" "$ADMS_PLAYBACK_TOKEN_SECRET"
  require_secret_charset "ADMS_IDCL_EXECUTOR_HMAC_SECRET" "$ADMS_IDCL_EXECUTOR_HMAC_SECRET"
  require_secret_charset "ADMS_STORAGE_EXECUTOR_HMAC_SECRET" "$ADMS_STORAGE_EXECUTOR_HMAC_SECRET"
  require_secret_charset "ADMS_STORAGE_EXECUTOR_RECORDINGS_HMAC_SECRET" "$ADMS_STORAGE_EXECUTOR_RECORDINGS_HMAC_SECRET"
  require_secret_charset "ADMS_SNMP_EXECUTOR_HMAC_SECRET" "$ADMS_SNMP_EXECUTOR_HMAC_SECRET"
  require_secret_charset "ADMS_JWE_KID" "$ADMS_JWE_KID"
  python3 -B - "$source_file" "$output_file" "$SCRIPT_DIR" <<'PY'
from pathlib import Path
import os
import sys

sys.path.insert(0, sys.argv[3])
from managed_redis import render

source_path = Path(sys.argv[1])
output_path = Path(sys.argv[2])
auth_hmac_secret = os.environ["ADMS_AUTH_HMAC_SECRET"]
auth_session_digest_secret = os.environ["ADMS_AUTH_SESSION_DIGEST_SECRET"]
playback_token_secret = os.environ["ADMS_PLAYBACK_TOKEN_SECRET"]
jwe_kid = os.environ["ADMS_JWE_KID"]
jwe_private_key_path = os.environ["ADMS_JWE_PRIVATE_KEY_PATH"]
jwe_public_jwk_path = os.environ["ADMS_JWE_PUBLIC_JWK_PATH"]
source = source_path.read_text(encoding="utf-8")
original_newlines = source.count("\n")
source = render(source)
if source.count("__CORE_DB_PASSWORD__") != 1:
    raise SystemExit("主库口令占位符数量错误")
source = source.replace("__CORE_DB_PASSWORD__", os.environ["ADMS_CORE_DB_PASSWORD"])
placeholder = '  hmacSecret: "__GENERATED_AT_DEPLOY__"'
if source.count(placeholder) != 1:
    raise SystemExit("conf.yml 中 IdentityExecutor HMAC 占位符不唯一")
source = source.replace(placeholder, f'  hmacSecret: "{auth_hmac_secret}"')
session_placeholder = '    sessionSecret: "dev-only-main-session-secret-change-before-production-32-bytes"'
if source.count(session_placeholder) != 1:
    raise SystemExit("conf.yml 中 Session digest secret 占位值不唯一")
source = source.replace(
    session_placeholder, f'    sessionSecret: "{auth_session_digest_secret}"'
)
playback_placeholder = '    playbackTokenSecret: "dev-only-playback-token-secret-change-before-production-32-bytes"'
if source.count(playback_placeholder) != 1:
    raise SystemExit("conf.yml 中回放票据 secret 占位值不唯一")
source = source.replace(
    playback_placeholder, f'    playbackTokenSecret: "{playback_token_secret}"'
)
idcl_placeholder = '  hmacSecret: "__GENERATED_IDCL_EXECUTOR_HMAC__"'
if source.count(idcl_placeholder) != 1:
    raise SystemExit("conf.yml 中 IDCL-Executor HMAC 占位符不唯一")
source = source.replace(
    idcl_placeholder, f'  hmacSecret: "{os.environ["ADMS_IDCL_EXECUTOR_HMAC_SECRET"]}"'
)
# FIX-12：StorageExecutor 调用凭据。conf.yml 侧供 RDaemon 签名，执行面侧供其验签，
# 两者**必须同值**，故此处在同一份 secret 上渲染两处。
storage_placeholder = '  hmacSecret: "__GENERATED_STORAGE_EXECUTOR_HMAC__"'
if source.count(storage_placeholder) != 1:
    raise SystemExit("conf.yml 中 StorageExecutor HMAC 占位符不唯一")
source = source.replace(
    storage_placeholder, f'  hmacSecret: "{os.environ["ADMS_STORAGE_EXECUTOR_HMAC_SECRET"]}"'
)
# FIX-12 第 2 步：SNMP 执行面调用凭据（conf.yml 侧供 RDaemon 签名，执行面侧供其验签）。
snmp_placeholder = '      executorHmacSecret: "__GENERATED_SNMP_EXECUTOR_HMAC__"'
if source.count(snmp_placeholder) != 1:
    raise SystemExit("conf.yml 中 SNMP 执行面 HMAC 占位符不唯一")
source = source.replace(
    snmp_placeholder,
    f'      executorHmacSecret: "{os.environ["ADMS_SNMP_EXECUTOR_HMAC_SECRET"]}"',
)
replacements = {
    'activeKid: "__GENERATED_JWE_KID__"': f'activeKid: "{jwe_kid}"',
    'privateKeyPath: "__GENERATED_JWE_PRIVATE_KEY_PATH__"': f'privateKeyPath: "{jwe_private_key_path}"',
    'publicJwkPath: "__GENERATED_JWE_PUBLIC_JWK_PATH__"': f'publicJwkPath: "{jwe_public_jwk_path}"',
}
for placeholder, value in replacements.items():
    if source.count(placeholder) != 1:
        raise SystemExit(f"conf.yml 中 JWE 占位符不唯一：{placeholder}")
    source = source.replace(placeholder, value)
# 渲染结果自检：每个值必须**原样**出现在输出里，且行结构未变。
# 由于替换不做转义，一旦值被 YAML 转义改写（例如反斜杠），`value in source` 仍可能成立，
# 但换行数变化能捕获注入；两者合起来覆盖"渲染成功但内容已变"的静默失败。
if source.count("\n") != original_newlines:
    raise SystemExit("conf.yml 渲染后换行数变化，疑似值注入或结构损坏")
for label, value in (
    ("ADMS_AUTH_HMAC_SECRET", auth_hmac_secret),
    ("ADMS_AUTH_SESSION_DIGEST_SECRET", auth_session_digest_secret),
    ("ADMS_PLAYBACK_TOKEN_SECRET", playback_token_secret),
    ("ADMS_JWE_KID", jwe_kid),
    ("ADMS_JWE_PRIVATE_KEY_PATH", jwe_private_key_path),
    ("ADMS_JWE_PUBLIC_JWK_PATH", jwe_public_jwk_path),
    ("ADMS_IDCL_EXECUTOR_HMAC_SECRET", os.environ["ADMS_IDCL_EXECUTOR_HMAC_SECRET"]),
    ("ADMS_STORAGE_EXECUTOR_HMAC_SECRET", os.environ["ADMS_STORAGE_EXECUTOR_HMAC_SECRET"]),
    ("ADMS_SNMP_EXECUTOR_HMAC_SECRET", os.environ["ADMS_SNMP_EXECUTOR_HMAC_SECRET"]),
):
    if value not in source:
        raise SystemExit(f"conf.yml 渲染后未原样保留 {label}，疑似被转义改写")
output_path.write_text(source, encoding="utf-8")
PY
  chmod 0600 "$output_file"
}

generate_jwe_key_material() {
  local shared_dir="$1"
  local jwe_dir="$shared_dir/jwe"
  local private_key="$jwe_dir/private-key.pem"
  local public_der_temp public_jwk_temp
  as_root install -d -o "$ADMS_RDAEMON_USER" -g "$ADMS_RDAEMON_USER" -m 0700 "$jwe_dir"
  as_root openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$private_key"
  as_root chown "$ADMS_RDAEMON_USER:$ADMS_RDAEMON_USER" "$private_key"
  as_root chmod 0600 "$private_key"

  public_der_temp="$(mktemp "${TMPDIR:-/tmp}/adms-jwe-public.XXXXXX")"
  public_jwk_temp="$(mktemp "${TMPDIR:-/tmp}/adms-jwe-jwk.XXXXXX")"
  trap 'rm -f -- "$public_der_temp" "$public_jwk_temp"' RETURN
  as_root openssl pkey -in "$private_key" -pubout -outform DER -out "$public_der_temp"
  local kid
  kid="$(python3 - "$public_der_temp" "$public_jwk_temp" <<'PY'
import base64
import hashlib
import json
from pathlib import Path
import sys

der = Path(sys.argv[1]).read_bytes()
point = der[-65:]
if len(der) < 91 or point[0] != 4:
    raise SystemExit("无法从 P-256 SubjectPublicKeyInfo 导出公钥坐标")
encode = lambda value: base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")
kid = encode(hashlib.sha256(der).digest())
jwk = {
    "kty": "EC", "crv": "P-256", "x": encode(point[1:33]), "y": encode(point[33:]),
    "kid": kid, "alg": "ECDH-ES", "use": "enc", "key_ops": ["deriveKey", "deriveBits"],
}
Path(sys.argv[2]).write_text(json.dumps(jwk, separators=(",", ":")) + "\n", encoding="utf-8")
print(kid)
PY
  )"
  as_root install -o "$ADMS_RDAEMON_USER" -g "$ADMS_RDAEMON_USER" -m 0600 \
    "$public_jwk_temp" "$jwe_dir/public.jwk"
  rm -f -- "$public_der_temp" "$public_jwk_temp"
  trap - RETURN
  export ADMS_JWE_KID="$kid"
  export ADMS_JWE_PRIVATE_KEY_PATH="$private_key"
  export ADMS_JWE_PUBLIC_JWK_PATH="$jwe_dir/public.jwk"
}

# config_nested_scalar 已上移到 lib.sh（deploy.sh 也需要读取 conf.yml 的嵌套标量）。

config_triplet_scalar() {
  local section="$1"
  local subsection="$2"
  local triplet="$3"
  local key="$4"
  awk -v section="$section" -v subsection="$subsection" -v triplet="$triplet" -v key="$key" '
    $0 ~ "^" section ":[[:space:]]*$" { in_section=1; next }
    in_section && $0 ~ "^[^[:space:]]" { in_section=0; in_subsection=0; in_triplet=0 }
    in_section && $0 ~ "^  " subsection ":[[:space:]]*$" { in_subsection=1; next }
    in_subsection && $0 ~ "^  [^[:space:]]" { in_subsection=0; in_triplet=0 }
    in_subsection && $0 ~ "^    " triplet ":[[:space:]]*$" { in_triplet=1; next }
    in_triplet && $0 ~ "^    [^[:space:]]" && $0 !~ "^    " triplet ":[[:space:]]*$" { in_triplet=0 }
    in_triplet && $0 ~ "^      " key ":[[:space:]]*" {
      sub("^      " key ":[[:space:]]*", ""); gsub(/^\"|\"$/, ""); print; exit
    }
  ' "$CI_PROJECT_DIR/conf.yml"
}

render_storage_executor_config() {
  local output_file="$1"
  local local_root="$2"
  local host port database username password password_file
  host="$(config_nested_scalar storageExecutor database host)"
  port="$(config_nested_scalar storageExecutor database port)"
  database="$(config_nested_scalar storageExecutor database database)"
  username="$(config_nested_scalar storageExecutor database username)"
  password_file="${ADMS_DEPLOY_ROOT%/}/shared/.storage-executor-db-password"
  [[ "$host" == "127.0.0.1" && "$port" == "5432" ]] || die "StorageExecutor 仅允许测试机本地 PostgreSQL"
  [[ "$database" == "adms_storage" && "$username" == "adms_storage_app" ]] ||
    die "StorageExecutor 数据库配置不在固定 allowlist"
  [[ -f "$password_file" && ! -L "$password_file" ]] || die "StorageExecutor 一次性数据库密码文件不存在"
  [[ "$(stat -c '%a' "$password_file")" == "600" ]] || die "StorageExecutor 一次性数据库密码文件权限必须为 0600"
  password="$(<"$password_file")"
  [[ -n "$password" ]] || die "StorageExecutor 数据库密码为空"
  trap 'rm -f -- "$password_file"' RETURN
  python3 - "$output_file" "$host" "$port" "$database" "$username" "$local_root" "$password_file" \
    "$CI_PROJECT_DIR/Plugins/storageExecutor/config/executor.json.template" <<'PY'
import json
import os
from pathlib import Path
import sys
from urllib.parse import quote

output, host, port, database, username, local_root, password_file, template_path = sys.argv[1:]
password = Path(password_file).read_text(encoding="utf-8")
database_url = f"postgres://{quote(username, safe='')}:{quote(password, safe='')}@{host}:{port}/{database}"
# FIX-12：执行面配置改为**从模板渲染**。此前该模板只被 verify:ci 当作存在性断言，
# 真正生效的是下面这份内联字典——即模板与实际配置可以各自漂移（与 FIX-20 为
# IdentityExecutor 修掉的是同一类缺陷）。现在模板是唯一来源，漂移在结构上不再可能。
template = Path(template_path).read_text(encoding="utf-8")
replacements = {
    "__STORAGE_DATABASE_URL__": database_url,
    "__STORAGE_LOCAL_ROOT__": local_root,
    "__STORAGE_EXECUTOR_RDAEMON_HMAC__": os.environ["ADMS_STORAGE_EXECUTOR_HMAC_SECRET"],
    "__STORAGE_EXECUTOR_RECORDINGS_HMAC__": os.environ["ADMS_STORAGE_EXECUTOR_RECORDINGS_HMAC_SECRET"],
}
for placeholder, value in replacements.items():
    if placeholder not in template:
        raise SystemExit(f"StorageExecutor 配置模板缺少占位符：{placeholder}")
    template = template.replace(placeholder, value)
# 必须确认**模板自身**已无遗留占位符（校验对象是渲染结果，不是被替换进去的值）。
if any(placeholder in template for placeholder in replacements):
    raise SystemExit("StorageExecutor 配置渲染后仍含占位符")
config = json.loads(template)
Path(output).write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
PY
  require_rendered_without_placeholders "$output_file" "StorageExecutor 配置"
  chmod 0600 "$output_file"
  trap - RETURN
  rm -f -- "$password_file"
}

render_snmp_executor_config() {
  local output_file="$1"
  local host port database username password password_file credential_key_path
  host="$(config_triplet_scalar plugins snmpWatcher database host)"
  port="$(config_triplet_scalar plugins snmpWatcher database port)"
  database="$(config_triplet_scalar plugins snmpWatcher database database)"
  username="$(config_triplet_scalar plugins snmpWatcher database username)"
  password_file="${ADMS_DEPLOY_ROOT%/}/shared/.snmp-executor-db-password"
  credential_key_path="${ADMS_DEPLOY_ROOT%/}/shared/plugin-config/snmp-watcher/credential.key"
  [[ "$host" == "127.0.0.1" && "$port" == "5432" ]] || die "SNMP 执行面仅允许测试机本地 PostgreSQL"
  [[ "$database" == "adms_snmp" && "$username" == "adms_snmp_app" ]] || die "SNMP 执行面数据库配置不在固定 allowlist"
  [[ -f "$password_file" && ! -L "$password_file" ]] || die "SNMP 执行面数据库密码文件不存在"
  [[ "$(stat -c '%a' "$password_file")" == "600" ]] || die "SNMP 执行面数据库密码文件权限必须为 0600"
  password="$(<"$password_file")"
  [[ -n "$password" ]] || die "SNMP 执行面数据库密码为空"
  trap 'rm -f -- "$password_file"' RETURN
  python3 - "$output_file" "$host" "$port" "$database" "$username" "$password_file" "$credential_key_path" \
    "$CI_PROJECT_DIR/Plugins/snmpWatcher/config/executor.json.template" <<'PY'
import json
import os
from pathlib import Path
import sys
from urllib.parse import quote

output, host, port, database, username, password_file, credential_key_path, template_path = sys.argv[1:]
password = Path(password_file).read_text(encoding="utf-8")
database_url = f"postgres://{quote(username, safe='')}:{quote(password, safe='')}@{host}:{port}/{database}"
# FIX-12 第 2 步：与 StorageExecutor 同样改为**从模板渲染**。此前该模板只被 verify:ci
# 当作存在性断言，真正生效的是内联字典——模板与实际配置可各自漂移（FIX-20 同类缺陷）。
template = Path(template_path).read_text(encoding="utf-8")
replacements = {
    "__SNMP_DATABASE_PASSWORD__": quote(password, safe=''),
    "__SNMP_EXECUTOR_RDAEMON_HMAC__": os.environ["ADMS_SNMP_EXECUTOR_HMAC_SECRET"],
}
for placeholder, value in replacements.items():
    if placeholder not in template:
        raise SystemExit(f"SNMP 执行面配置模板缺少占位符：{placeholder}")
    template = template.replace(placeholder, value)
if any(placeholder in template for placeholder in replacements):
    raise SystemExit("SNMP 执行面配置渲染后仍含占位符")
config = json.loads(template)
# 这两个值是部署相关的绝对路径/URL，模板里保持占位或固定值，这里统一按实际部署覆盖。
config["database"]["url"] = database_url
config["credentialKeyPath"] = credential_key_path
Path(output).write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
PY
  require_rendered_without_placeholders "$output_file" "SNMP Watcher 配置"
  chmod 0600 "$output_file"
  trap - RETURN
  rm -f -- "$password_file"
}

render_identity_executor_config() {
  local output_file="$1"
  local host port database username password password_file password_checks max_failed failure_window lock_seconds
  host="$(config_nested_scalar identityExecutor database host)"
  port="$(config_nested_scalar identityExecutor database port)"
  database="$(config_nested_scalar identityExecutor database database)"
  username="$(config_nested_scalar identityExecutor database username)"
  password_checks="$(config_nested_scalar identityExecutor authentication maxConcurrentPasswordChecks)"
  # backend.auth.login.* 是四层嵌套，必须用 config_triplet_scalar；
  # config_nested_scalar 只支持三层，多传的键会被 awk 当成文件名（pipeline #230 实测）。
  max_failed="$(config_triplet_scalar backend auth login maxFailedAttempts)"
  failure_window="$(config_triplet_scalar backend auth login failureWindowSeconds)"
  lock_seconds="$(config_triplet_scalar backend auth login lockSeconds)"
  password_file="${ADMS_DEPLOY_ROOT%/}/shared/.identity-executor-db-password"
  [[ "$host" == "127.0.0.1" && "$port" == "5432" ]] || die "IdentityExecutor 仅允许测试机本地 PostgreSQL"
  [[ "$database" == "device_manage" && "$username" == "adms_auth_app" ]] || die "IdentityExecutor 数据库配置不在固定 allowlist"
  [[ -f "$password_file" && ! -L "$password_file" ]] || die "IdentityExecutor 数据库密码文件不存在"
  [[ "$(stat -c '%a' "$password_file")" == "600" ]] || die "IdentityExecutor 数据库密码文件权限必须为 0600"
  password="$(<"$password_file")"
  [[ -n "${ADMS_AUTH_HMAC_SECRET:-}" && "${ADMS_AUTH_HMAC_SECRET}" != *$'\n'* ]] || die "IdentityExecutor HMAC secret 非法"
  [[ -n "${ADMS_AUTH_SESSION_DIGEST_SECRET:-}" && "${ADMS_AUTH_SESSION_DIGEST_SECRET}" != *$'\n'* ]] ||
    die "IdentityExecutor Session digest secret 非法"
  [[ "$ADMS_AUTH_HMAC_SECRET" != "$ADMS_AUTH_SESSION_DIGEST_SECRET" ]] ||
    die "IdentityExecutor HMAC 与 Session digest secret 必须独立"
  trap 'rm -f -- "$password_file"' RETURN
  # FIX-31：`conf.yml` 的 `identityExecutor.allowedUsers` 此前**完全不被消费**——真实生效值是
  # 模板里硬编码的数组，改配置毫无效果。这里读取它并与模板做**集合等价断言**：
  # 模板仍是结构来源（不改模板），但配置若与之不一致，部署期即 fail-closed。
  local allowed_users="" allowed_user_line
  while IFS= read -r allowed_user_line; do
    [[ -n "$allowed_user_line" ]] || continue
    allowed_users="${allowed_users:+$allowed_users,}$allowed_user_line"
  done < <(config_section_block_list identityExecutor allowedUsers)
  [[ -n "$allowed_users" ]] ||
    die "conf.yml 的 identityExecutor.allowedUsers 不得为空（期望块状列表）"
  local auth_template="$CI_PROJECT_DIR/Plugins/identityExecutor/config/executor.json.template"
  [[ -f "$auth_template" && ! -L "$auth_template" ]] ||
    die "IdentityExecutor 配置模板不存在或为符号链接：$auth_template"
  python3 - "$output_file" "$host" "$port" "$database" "$username" "$password_file" \
    "$password_checks" "$max_failed" "$failure_window" "$lock_seconds" \
    "$allowed_users" "$auth_template" <<'PY'
import json
from pathlib import Path
import os
import sys
from urllib.parse import quote

(
    output,
    host,
    port,
    database,
    username,
    password_file,
    password_checks,
    max_failed,
    failure_window,
    lock_seconds,
    allowed_users_arg,
    template_path,
) = sys.argv[1:]
hmac_secret = os.environ["ADMS_AUTH_HMAC_SECRET"]
session_digest_secret = os.environ["ADMS_AUTH_SESSION_DIGEST_SECRET"]
password = Path(password_file).read_text(encoding="utf-8")
# 以仓库内模板为唯一输入：静态结构（socketPath / allowedUsers / loginProofTtlSeconds /
# cleanupRetentionSeconds）只在这里定义一次，避免 preflight 与模板两份定义漂移。
config = json.loads(Path(template_path).read_text(encoding="utf-8"))
# FIX-31：conf.yml 的 allowedUsers 必须与模板**集合等价**（模板仍是结构来源）。
# 不一致即部署期失败——否则"配置里改了白名单却不生效"会再次发生。
conf_allowed_users = [item for item in allowed_users_arg.split(",") if item]
template_allowed_users = config.get("server", {}).get("allowedUsers")
if not isinstance(template_allowed_users, list) or not template_allowed_users:
    raise SystemExit("IdentityExecutor 模板缺少非空的 server.allowedUsers 列表")
if sorted(conf_allowed_users) != sorted(template_allowed_users):
    raise SystemExit(
        "conf.yml 与模板的 allowedUsers 不一致："
        f"conf.yml={sorted(conf_allowed_users)} 模板={sorted(template_allowed_users)}"
    )
if len(set(conf_allowed_users)) != len(conf_allowed_users):
    raise SystemExit("conf.yml 的 allowedUsers 含重复项")
config["database"] = {
    "url": f"postgres://{quote(username, safe='')}:{quote(password, safe='')}@{host}:{port}/{database}"
}

config["security"] = {
    "gatewayHmacSecret": os.environ["ADMS_GATEWAY_AUTH_HMAC"],
    "hmacSecret": hmac_secret,
    "sessionDigestSecret": session_digest_secret,
}
authentication = config.setdefault("authentication", {})
authentication["maxConcurrentPasswordChecks"] = int(password_checks)
authentication["maxFailedAttempts"] = int(max_failed)
authentication["failureWindowSeconds"] = int(failure_window)
authentication["lockSeconds"] = int(lock_seconds)
Path(output).write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
PY
  require_rendered_without_placeholders "$output_file" "IdentityExecutor 配置"
  chmod 0600 "$output_file"
  trap - RETURN
  rm -f -- "$password_file"
}

verify_identity_executor_secret_consistency() {
  local runtime_file="$1"
  local auth_file="$2"
  python3 "$SCRIPT_DIR/auth-config-contract.py" "$runtime_file" "$auth_file"
  log "runtime 与 IdentityExecutor HMAC secret 一致性校验通过"
}

validate_auth_bootstrap_password() {
  local source_file="${ADMS_BOOTSTRAP_ADMIN_PASSWORD_FILE:-}"
  [[ -n "$source_file" ]] || die "缺少受保护的 ADMS_BOOTSTRAP_ADMIN_PASSWORD_FILE"
  [[ -f "$source_file" && ! -L "$source_file" ]] || die "bootstrap 管理员密码 File variable 不存在或不是安全的普通文件"
  chmod 0600 "$source_file" || die "无法收敛 bootstrap 管理员密码 File variable 权限"
  require_private_data_file "$source_file" "bootstrap 管理员密码 File variable"
  python3 - "$source_file" <<'PY'
from pathlib import Path
import sys

raw = Path(sys.argv[1]).read_bytes()
if raw.endswith(b"\n"):
    raw = raw[:-1]
if b"\n" in raw or b"\r" in raw or b"\0" in raw or not 16 <= len(raw) <= 256:
    raise SystemExit("bootstrap 管理员密码长度必须为 16..256 字节且不得包含换行或 NUL")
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
PY
}

render_idcl_executor_config() {
  local output_file="$1"
  local password_file="${ADMS_DEPLOY_ROOT%/}/shared/.idcl-executor-db-password"
  [[ -f "$password_file" && ! -L "$password_file" ]] || die "IDCL-Executor 数据库密码文件不存在"
  [[ "$(stat -c '%a' "$password_file")" == "600" ]] || die "IDCL-Executor 数据库密码文件权限必须为 0600"
  [[ -n "${ADMS_IDCL_EXECUTOR_HMAC_SECRET:-}" && "${ADMS_IDCL_EXECUTOR_HMAC_SECRET}" != *$'\n'* ]] || die "IDCL-Executor HMAC secret 非法"
  trap 'rm -f -- "$password_file"' RETURN
  python3 - "$CI_PROJECT_DIR/Plugins/idclExecutor/config/executor.json.template" "$output_file" "$password_file" <<'PY'
import json
import os
import sys
from pathlib import Path
from urllib.parse import quote
template, output, password_file = map(Path, sys.argv[1:])
config = json.loads(template.read_text(encoding="utf-8"))
config["security"]["callerSecrets"]["adms-rdaemon"] = os.environ["ADMS_IDCL_EXECUTOR_HMAC_SECRET"]
password = password_file.read_text(encoding="utf-8")
config["database"]["url"] = f"postgres://{quote('adms_idcl_app', safe='')}:{quote(password, safe='')}@127.0.0.1:5432/adms_idcl"
output.write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
PY
  require_rendered_without_placeholders "$output_file" "IDCL-Executor 配置"
  chmod 0600 "$output_file"
  trap - RETURN
  rm -f -- "$password_file"
}

render_notification_executor_config() {
  local output_file="$1"
  local template="$CI_PROJECT_DIR/Plugins/notificationExecutor/config/executor.json.template"
  [[ -f "$template" ]] || die "NotificationExecutor 配置模板不存在"
  [[ -n "${ADMS_NOTIFICATION_RDAEMON_HMAC_SECRET:-}" && "${ADMS_NOTIFICATION_RDAEMON_HMAC_SECRET}" != *$'\n'* ]] || die "RDaemon 通知 HMAC secret 非法"
  [[ -n "${ADMS_NOTIFICATION_SNMP_HMAC_SECRET:-}" && "${ADMS_NOTIFICATION_SNMP_HMAC_SECRET}" != *$'\n'* ]] || die "SNMP 通知 HMAC secret 非法"
  [[ -n "${ADMS_NOTIFICATION_IDCL_HMAC_SECRET:-}" && "${ADMS_NOTIFICATION_IDCL_HMAC_SECRET}" != *$'\n'* ]] || die "IDCL 通知 HMAC secret 非法"
  python3 - "$template" "$output_file" <<'PY'
import json
import os
from pathlib import Path
import sys

source, output = map(Path, sys.argv[1:])
config = json.loads(source.read_text(encoding="utf-8"))
expected = {
    "adms-rdaemon": "__RDAEMON_SECRET_GENERATED_AT_DEPLOY__",
    "adms-snmp": "__SNMP_SECRET_GENERATED_AT_DEPLOY__",
    "adms-idcl": "__IDCL_SECRET_GENERATED_AT_DEPLOY__",
}
secrets = {
    "adms-rdaemon": os.environ["ADMS_NOTIFICATION_RDAEMON_HMAC_SECRET"],
    "adms-snmp": os.environ["ADMS_NOTIFICATION_SNMP_HMAC_SECRET"],
    "adms-idcl": os.environ["ADMS_NOTIFICATION_IDCL_HMAC_SECRET"],
}
if config.get("security", {}).get("callerSecrets") != expected:
    raise SystemExit("NotificationExecutor 调用方 HMAC 占位符异常")
config["security"]["callerSecrets"] = secrets
output.write_text(json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
PY
  require_rendered_without_placeholders "$output_file" "NotificationExecutor 配置"
  chmod 0600 "$output_file"
}

install_preflight_activation_helper() {
  local template="$SCRIPT_DIR/adms-activate.template"
  local validator="$SCRIPT_DIR/activation-manifest.py"
  local staged
  [[ -f "$template" ]] || die "受限激活助手模板不存在：$template"
  [[ -f "$validator" ]] || die "ActivationManifest 验证器不存在：$validator"
  staged="$(mktemp "${TMPDIR:-/tmp}/adms-activate.XXXXXX")"
  trap 'rm -f -- "$staged"' RETURN
  sed \
    -e "s|__DEPLOY_ROOT__|$ADMS_DEPLOY_ROOT|g" \
    -e "s|__SERVICE_START_ATTEMPTS__|$ADMS_SERVICE_START_ATTEMPTS|g" \
    "$template" >"$staged"
  chmod 0700 "$staged"
  as_root install -d -o root -g root -m 0755 /usr/lib/adms-admin
  as_root install -o root -g root -m 0755 "$validator" "$MANIFEST_VALIDATOR"
  as_root install -o root -g root -m 0750 "$staged" "$ACTIVATION_HELPER"
  rm -f -- "$staged"
  trap - RETURN
  log "已安装用于全新部署清理和激活的受限助手：$ACTIVATION_HELPER"
}

prepare_target() {
  ensure_runtime_identities
  local deployer_user deployer_group
  deployer_user="$(ci_operator_name)"
  deployer_group="$(ci_operator_group)"

  if [[ ! -d "$ADMS_DEPLOY_ROOT" ]]; then
    as_root install -d -m 0750 -o "$deployer_user" -g "$ADMS_RELEASE_READ_GROUP" "$ADMS_DEPLOY_ROOT"
  fi
  [[ ! -L "$ADMS_DEPLOY_ROOT" ]] || die "部署根目录不得是符号链接"
  require_canonical_directory "$ADMS_DEPLOY_ROOT" "部署根目录"
  # Runner 是唯一可写所有者；运行服务经只读发布组只能遍历根目录、读取 current Release，
  # 无法列出或读取 shared/conf.yml 等受限运行数据。
  as_root chown "$deployer_user:$ADMS_RELEASE_READ_GROUP" "$ADMS_DEPLOY_ROOT"
  as_root chmod 0750 "$ADMS_DEPLOY_ROOT"
  [[ -w "$ADMS_DEPLOY_ROOT" ]] || die "Runner 对部署根目录没有写权限：$ADMS_DEPLOY_ROOT"
  as_runtime_user "$ADMS_RDAEMON_USER" test -x "$ADMS_DEPLOY_ROOT" ||
    die "RDaemon 系统账户无法遍历部署根目录：$ADMS_DEPLOY_ROOT"

  local shared_dir="${ADMS_DEPLOY_ROOT%/}/shared"
  local config_file="${ADMS_CONFIG_FILE:-${shared_dir}/conf.yml}"
  require_absolute_path "$config_file" "ADMS_CONFIG_FILE"
  [[ "$config_file" == "$shared_dir/conf.yml" ]] ||
    die "全量部署只允许受管配置路径：$shared_dir/conf.yml"

  # 此步骤是开发期全新部署的唯一清理入口：先停止 ADMS，再清理受管目录、重建
  # PostgreSQL 应用库和删除 Redis ADMS namespace。TLS 和项目根目录 Certs/CA 不在清理范围。
  validate_auth_bootstrap_password
  require_command openssl
  require_command ss
  require_command nginx
  require_command ip
  [[ -d /etc/nginx/sites-available && -d /etc/nginx/sites-enabled ]] || die "缺少 Nginx 站点目录"
  nginx -V 2>&1 | grep -F -- '--with-http_auth_request_module' >/dev/null || die "Nginx 缺少 auth_request 模块"
  adms_panel_network >/dev/null || die "无法确定部署地址的实际网段"
  validate_web_tls "${ADMS_DEPLOY_ROOT%/}"
  # FIX-07：健康端口一致性校验（消费链路强制点）。
  # deploy.sh 的健康检查与 Web 反代目标都取 ${ADMS_BACKEND_PORT:-18085}，而实际监听端口
  # 来自 conf.yml 的 backend.server.port。两者不一致时会出现「探活通过但反代指向错误端口」
  # 的部署假象，因此必须在任何破坏性动作（drain / 停服 / 清库）之前 fail-closed。
  # 读取仓库内 conf.yml（随后由 render_runtime_config 渲染为受管 shared/conf.yml）。
  local configured_port
  configured_port="$(config_nested_scalar backend server port)"
  [[ "$configured_port" =~ ^[0-9]+$ ]] && (( configured_port >= 1 && configured_port <= 65535 )) ||
    die "conf.yml 的 backend.server.port 缺失或非法：${configured_port:-<空>}"
  [[ "$configured_port" == "$ADMS_BACKEND_PORT" ]] ||
    die "健康端口不一致：conf.yml 的 backend.server.port=$configured_port，而 Pipeline Input backend_port=$ADMS_BACKEND_PORT；请令两者相等"
  log "健康端口一致性校验通过：backend.server.port=$configured_port"
  python3 -B "$SCRIPT_DIR/managed_redis.py" preflight
  install_preflight_activation_helper
  ADMS_CORE_DB_PASSWORD="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
  export ADMS_CORE_DB_PASSWORD
  drain_gateway_before_reset
  bash "$SCRIPT_DIR/reset-development.sh" "$CI_PROJECT_DIR/conf.yml"

  if [[ ! -e "$shared_dir" ]]; then
    mkdir "$shared_dir"
  fi
  require_canonical_directory "$shared_dir" "共享运行目录"
  mkdir -p "$shared_dir/runtime/base-connection" "$shared_dir/runtime/snmp-watcher" "$shared_dir/logs"
  local auth_hmac_secret
  auth_hmac_secret="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
  export ADMS_AUTH_HMAC_SECRET="$auth_hmac_secret"
  export ADMS_AUTH_SESSION_DIGEST_SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
  export ADMS_PLAYBACK_TOKEN_SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
  export ADMS_IDCL_EXECUTOR_HMAC_SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
  export ADMS_NOTIFICATION_RDAEMON_HMAC_SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
  export ADMS_NOTIFICATION_SNMP_HMAC_SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
  export ADMS_NOTIFICATION_IDCL_HMAC_SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
  # 三个执行面签名密钥（StorageExecutor 的 RDaemon/Gateway 两侧 + SNMP-Executor）此前要求由
  # 运维在 CI/CD Variables 中预置。该通路在现行契约下**不可达**：write-inputs.sh 无条件拒绝
  # 任何导出的 ADMS_* 变量，而 sudoers 的 env_delete 又会在 root 阶段剥离
  # ADMS_STORAGE_*/ADMS_SNMP_*，因此 preflight 永远收不到它们——全量部署必然在
  # render_runtime_config 处失败，且该失败发生在 reset-development.sh 清空旧部署之后。
  # 现改为与上面 5 个部署期密钥同构：缺省即生成独立强随机值，仅在运维以受控方式预置时沿用。
  # 三个值只在同一次部署内被 RDaemon 与对应执行面同时消费，每次全量部署都会重新渲染两侧配置，
  # 因此不需要跨部署稳定。
  [[ -n "${ADMS_STORAGE_EXECUTOR_HMAC_SECRET:-}" ]] ||
    export ADMS_STORAGE_EXECUTOR_HMAC_SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
  [[ -n "${ADMS_STORAGE_EXECUTOR_RECORDINGS_HMAC_SECRET:-}" ]] ||
    export ADMS_STORAGE_EXECUTOR_RECORDINGS_HMAC_SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
  export ADMS_RECORDINGS_CONTROL_HMAC_SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
  [[ -n "${ADMS_SNMP_EXECUTOR_HMAC_SECRET:-}" ]] ||
    export ADMS_SNMP_EXECUTOR_HMAC_SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
  [[ "$ADMS_STORAGE_EXECUTOR_HMAC_SECRET" != "$ADMS_STORAGE_EXECUTOR_RECORDINGS_HMAC_SECRET" &&
     "$ADMS_STORAGE_EXECUTOR_HMAC_SECRET" != "$ADMS_SNMP_EXECUTOR_HMAC_SECRET" &&
     "$ADMS_STORAGE_EXECUTOR_RECORDINGS_HMAC_SECRET" != "$ADMS_SNMP_EXECUTOR_HMAC_SECRET" ]] ||
    die "三个执行面签名密钥必须互不相同"
  [[ "$ADMS_PLAYBACK_TOKEN_SECRET" != "$ADMS_NOTIFICATION_RDAEMON_HMAC_SECRET" &&
     "$ADMS_PLAYBACK_TOKEN_SECRET" != "$ADMS_NOTIFICATION_SNMP_HMAC_SECRET" ]] ||
    die "回放票据 secret 必须与其他执行面 secret 独立"
  generate_jwe_key_material "$shared_dir"
  ADMS_REDIS_PASSWORD="$(openssl rand -hex 32)"
  ADMS_READREDIS_PASSWORD="$(openssl rand -hex 32)"
  export ADMS_REDIS_PASSWORD ADMS_READREDIS_PASSWORD
  python3 -B "$SCRIPT_DIR/managed_redis.py" activate
  render_runtime_config \
    "$CI_PROJECT_DIR/conf.yml" \
    "$config_file"
  unset ADMS_CORE_DB_PASSWORD ADMS_REDIS_PASSWORD ADMS_READREDIS_PASSWORD
  log "已从当前提交重新播种开发配置：$config_file"
  as_root chown "$deployer_user:$deployer_group" "$shared_dir"
  as_root chmod 0755 "$shared_dir"
  as_root install -d -o "$deployer_user" -g "$deployer_group" -m 0755 \
    "$shared_dir/runtime" "$shared_dir/logs"
  as_root install -d -o "$ADMS_GUACD_USER" -g "$ADMS_GATEWAY_GUACD_GROUP" -m 0770 \
    "$shared_dir/runtime/base-connection"
  as_root install -d -o "$ADMS_SNMP_USER" -g "$ADMS_SNMP_USER" -m 0750 \
    "$shared_dir/runtime/snmp-watcher"
  as_root install -d -o "$deployer_user" -g "$deployer_group" -m 0755 \
    "$shared_dir/plugin-config"
  as_root install -d -o "$ADMS_SNMP_USER" -g "$ADMS_SNMP_USER" -m 0700 \
    "$shared_dir/plugin-config/snmp-watcher"
  local snmp_credential_key_temp
  snmp_credential_key_temp="$(mktemp "${TMPDIR:-/tmp}/adms-snmp-credential-key.XXXXXX")"
  trap 'rm -f -- "$snmp_credential_key_temp"' RETURN
  openssl rand -hex 32 >"$snmp_credential_key_temp"
  chmod 0600 "$snmp_credential_key_temp"
  as_root install -o "$ADMS_SNMP_USER" -g "$ADMS_SNMP_USER" -m 0600 \
    "$snmp_credential_key_temp" "$shared_dir/plugin-config/snmp-watcher/credential.key"
  rm -f -- "$snmp_credential_key_temp"
  trap - RETURN
  local snmp_config_temp
  snmp_config_temp="$(mktemp "${TMPDIR:-/tmp}/adms-snmp-config.XXXXXX")"
  trap 'rm -f -- "$snmp_config_temp"' RETURN
  render_snmp_executor_config "$snmp_config_temp"
  as_root install -o "$ADMS_SNMP_USER" -g "$ADMS_SNMP_USER" -m 0600 \
    "$snmp_config_temp" "$shared_dir/plugin-config/snmp-watcher/executor.json"
  rm -f -- "$snmp_config_temp"
  trap - RETURN
  as_root install -d -o "$ADMS_STORAGE_USER" -g "$ADMS_STORAGE_USER" -m 0700 \
    "$shared_dir/plugin-config/storage-executor" "$shared_dir/storage-executor" \
    "$shared_dir/storage-executor/objects"
  local storage_config_temp
  storage_config_temp="$(mktemp "${TMPDIR:-/tmp}/adms-storage-config.XXXXXX")"
  trap 'rm -f -- "$storage_config_temp"' RETURN
  render_storage_executor_config "$storage_config_temp" "$shared_dir/storage-executor/objects"
  as_root install -o "$ADMS_STORAGE_USER" -g "$ADMS_STORAGE_USER" -m 0600 \
    "$storage_config_temp" "$shared_dir/plugin-config/storage-executor/executor.json"
  rm -f -- "$storage_config_temp"
  trap - RETURN
  as_root install -d -o "$ADMS_AUTH_USER" -g "$ADMS_AUTH_USER" -m 0700 \
    "$shared_dir/plugin-config/identity-executor"
  local auth_config_temp
  auth_config_temp="$(mktemp "${TMPDIR:-/tmp}/adms-auth-config.XXXXXX")"
  trap 'rm -f -- "$auth_config_temp"' RETURN
  ADMS_GATEWAY_AUTH_HMAC="$(openssl rand -hex 32)"
  export ADMS_GATEWAY_AUTH_HMAC
  render_identity_executor_config "$auth_config_temp"
  as_root install -d -o root -g root -m 0700 /etc/adms/gateway
  printf '%s' "$ADMS_GATEWAY_AUTH_HMAC" | as_root install -o root -g root -m 0600 /dev/stdin /etc/adms/gateway/auth.hmac
  unset ADMS_GATEWAY_AUTH_HMAC
  verify_identity_executor_secret_consistency "$config_file" "$auth_config_temp"
  as_root install -o "$ADMS_AUTH_USER" -g "$ADMS_AUTH_USER" -m 0600 \
    "$auth_config_temp" "$shared_dir/plugin-config/identity-executor/executor.json"
  rm -f -- "$auth_config_temp"
  trap - RETURN
  as_root install -d -o "$ADMS_NOTIFY_USER" -g "$ADMS_NOTIFY_USER" -m 0700 \
    "$shared_dir/plugin-config/notification-executor"
  local notification_config_temp
  notification_config_temp="$(mktemp "${TMPDIR:-/tmp}/adms-notification-config.XXXXXX")"
  trap 'rm -f -- "$notification_config_temp"' RETURN
  render_notification_executor_config "$notification_config_temp"
  as_root install -o "$ADMS_NOTIFY_USER" -g "$ADMS_NOTIFY_USER" -m 0600 \
    "$notification_config_temp" "$shared_dir/plugin-config/notification-executor/executor.json"
  rm -f -- "$notification_config_temp"
  trap - RETURN
  as_root install -d -o "$ADMS_IDCL_USER" -g "$ADMS_IDCL_USER" -m 0700 "$shared_dir/plugin-config/idcl-executor"
  local idcl_config_temp
  idcl_config_temp="$(mktemp "${TMPDIR:-/tmp}/adms-idcl-config.XXXXXX")"
  trap 'rm -f -- "$idcl_config_temp"' RETURN
  render_idcl_executor_config "$idcl_config_temp"
  as_root install -o "$ADMS_IDCL_USER" -g "$ADMS_IDCL_USER" -m 0600 "$idcl_config_temp" "$shared_dir/plugin-config/idcl-executor/executor.json"
  rm -f -- "$idcl_config_temp"
  trap - RETURN
  local notification_credentials_dir notification_credential notification_credential_temp notification_credential_user
  notification_credentials_dir="$shared_dir/plugin-config/notification-clients"
  as_root install -d -o root -g root -m 0755 "$notification_credentials_dir"
  for notification_credential in rdaemon snmp idcl; do
    notification_credential_temp="$(mktemp "${TMPDIR:-/tmp}/adms-notification-credential.XXXXXX")"
    trap 'rm -f -- "$notification_credential_temp"' RETURN
    case "$notification_credential" in
      rdaemon) printf '%s\n' "$ADMS_NOTIFICATION_RDAEMON_HMAC_SECRET" >"$notification_credential_temp"; notification_credential_user="$ADMS_RDAEMON_USER" ;;
      snmp) printf '%s\n' "$ADMS_NOTIFICATION_SNMP_HMAC_SECRET" >"$notification_credential_temp"; notification_credential_user="$ADMS_SNMP_USER" ;;
      idcl) printf '%s\n' "$ADMS_NOTIFICATION_IDCL_HMAC_SECRET" >"$notification_credential_temp"; notification_credential_user="$ADMS_IDCL_USER" ;;
    esac
    chmod 0400 "$notification_credential_temp"
    as_root install -o "$notification_credential_user" -g "$notification_credential_user" -m 0400 \
      "$notification_credential_temp" "$notification_credentials_dir/$notification_credential.hmac"
    rm -f -- "$notification_credential_temp"
    trap - RETURN
  done
  # 同一控制凭据分别安装给两个独立账户，不向 unit 环境暴露明文。
  local recordings_credential_temp recordings_identity recordings_directory
  for recordings_identity in "$ADMS_RECORDINGS_USER" "$ADMS_RDAEMON_USER"; do
    recordings_directory="$shared_dir/plugin-config/recordings-manager"
    [[ "$recordings_identity" != "$ADMS_RDAEMON_USER" ]] ||
      recordings_directory="$shared_dir/plugin-config/recordings-control"
    as_root install -d -o "$recordings_identity" -g "$recordings_identity" -m 0700 "$recordings_directory"
    recordings_credential_temp="$(mktemp "${TMPDIR:-/tmp}/adms-recordings-credential.XXXXXX")"
    trap 'rm -f -- "$recordings_credential_temp"' RETURN
    chmod 0600 "$recordings_credential_temp"
    printf '%s\n' "$ADMS_RECORDINGS_CONTROL_HMAC_SECRET" >"$recordings_credential_temp"
    as_root install -o "$recordings_identity" -g "$recordings_identity" -m 0400 \
      "$recordings_credential_temp" "$recordings_directory/control.hmac"
    if [[ "$recordings_identity" == "$ADMS_RECORDINGS_USER" ]]; then
      printf '%s\n' "$ADMS_STORAGE_EXECUTOR_RECORDINGS_HMAC_SECRET" >"$recordings_credential_temp"
      as_root install -o "$recordings_identity" -g "$recordings_identity" -m 0400 \
        "$recordings_credential_temp" "$recordings_directory/storage.hmac"
    fi
    rm -f -- "$recordings_credential_temp"
    trap - RETURN
  done
  unset ADMS_AUTH_HMAC_SECRET ADMS_AUTH_SESSION_DIGEST_SECRET ADMS_PLAYBACK_TOKEN_SECRET ADMS_IDCL_EXECUTOR_HMAC_SECRET
  unset ADMS_NOTIFICATION_RDAEMON_HMAC_SECRET ADMS_NOTIFICATION_SNMP_HMAC_SECRET ADMS_NOTIFICATION_IDCL_HMAC_SECRET
  unset ADMS_JWE_KID ADMS_JWE_PRIVATE_KEY_PATH ADMS_JWE_PUBLIC_JWK_PATH
  # FIX-12：两个执行面 secret 已分别渲染进 conf.yml 与凭据文件，此处清除环境副本。
  unset ADMS_STORAGE_EXECUTOR_HMAC_SECRET ADMS_STORAGE_EXECUTOR_RECORDINGS_HMAC_SECRET
  unset ADMS_STORAGE_EXECUTOR_RECORDINGS_HMAC_SECRET ADMS_RECORDINGS_CONTROL_HMAC_SECRET
  unset ADMS_SNMP_EXECUTOR_HMAC_SECRET
  as_root chown "$ADMS_RDAEMON_USER:$ADMS_RDAEMON_USER" "$config_file"
  require_canonical_file "$config_file" "外部运行配置"
  [[ "$(stat -c '%a' "$config_file")" == "600" ]] || die "外部运行配置权限必须为 0600：$config_file"
  [[ "$(stat -c '%u' "$config_file")" == "$(id -u "$ADMS_RDAEMON_USER")" ]] ||
    die "外部运行配置必须归 RDaemon 系统账户所有：$config_file"
  as_runtime_user "$ADMS_RDAEMON_USER" test -r "$config_file" ||
    die "RDaemon 系统账户无法读取外部配置：$config_file"

  if [[ "$MODE" == "deploy" ]]; then
    local ci_root="${ADMS_DEPLOY_ROOT%/}/.adms-ci"
    local pipelines_root="${ADMS_DEPLOY_ROOT%/}/.adms-ci/pipelines"
    local stage_dir
    as_root install -d -o "$deployer_user" -g "$deployer_group" -m 0750 "$ci_root"
    require_canonical_directory "$ci_root" "CI 状态目录"
    as_root install -d -o "$deployer_user" -g "$deployer_group" -m 0750 "$pipelines_root"
    require_canonical_directory "$pipelines_root" "流水线 staging 根目录"
    stage_dir="$(ci_stage_dir)"
    safe_reset_dir "$stage_dir" "$pipelines_root"
    as_root chown "$deployer_user:$deployer_group" "$stage_dir"
    as_root chmod 0750 "$stage_dir"
    as_runtime_user "$deployer_user" test -w "$stage_dir" ||
      die "Runner 身份无法写入本流水线 staging：$stage_dir"
    local component
    for component in frontend rdaemon plugins; do
      run_as_ci_operator mv -T -- "$CI_PROJECT_DIR/.ci-build-$CI_PIPELINE_ID/$component" "$stage_dir/$component"
    done
    log "已接收本次构建制品：$stage_dir"
  fi

}

drain_gateway_before_reset() {
  local gateway_unit="adms-base-connection-gateway.service"
  local current_link="${ADMS_DEPLOY_ROOT%/}/current"
  local control_socket="/run/devicemanage/gateway/control.sock"
  local data_socket="/run/devicemanage/gateway/gateway.sock"
  local gateway_state
  gateway_state="$(systemctl is-active "$gateway_unit" 2>/dev/null || true)"

  # fuser 属于可选系统工具；测试 Runner 不一定安装 psmisc。缺失时由 root
  # 扫描 /proc fd 中与 socket inode 相同的句柄，仍保持无法确认时 fail-closed。
  socket_is_in_use() {
    local socket_path="$1"
    if command -v fuser >/dev/null 2>&1; then
      if fuser -s -- "$socket_path"; then
        return 0
      fi
      [[ "$?" -eq 1 ]] && return 1
      return 2
    fi
    python3 - "$socket_path" <<'PY'
import os
import stat
import sys
from pathlib import Path

socket_path = Path(sys.argv[1])
try:
    socket_stat = socket_path.stat()
except OSError:
    raise SystemExit(2)
if not stat.S_ISSOCK(socket_stat.st_mode):
    raise SystemExit(2)

target = f"socket:[{socket_stat.st_ino}]"
proc_root = Path("/proc")
if not proc_root.is_dir():
    raise SystemExit(2)
permission_error = False
for pid_dir in proc_root.iterdir():
    if not pid_dir.name.isdigit():
        continue
    try:
        fd_entries = (pid_dir / "fd").iterdir()
    except OSError:
        permission_error = True
        continue
    try:
        for fd_entry in fd_entries:
            try:
                if os.readlink(fd_entry) == target:
                    raise SystemExit(0)
            except FileNotFoundError:
                continue
            except PermissionError:
                permission_error = True
    except OSError:
        permission_error = True

raise SystemExit(2 if permission_error else 1)
PY
  }

  case "$gateway_state" in
    active) ;;
    inactive)
      if [[ -L "$data_socket" ]]; then
        die "Gateway 未运行但数据 socket 是符号链接，拒绝清理"
      fi
      if [[ -e "$data_socket" ]]; then
        [[ -S "$data_socket" ]] ||
          die "Gateway 未运行但数据 socket 路径不是 Unix socket，拒绝清理"
        if socket_is_in_use "$data_socket"; then
          die "Gateway 未运行但数据 socket 仍被进程占用，拒绝清理"
        else
          local socket_usage_status=$?
          [[ "$socket_usage_status" -eq 1 ]] ||
            die "无法验证 stale Gateway socket 是否仍被进程使用，拒绝清理"
        fi
        as_root rm -f -- "$data_socket"
        [[ ! -e "$data_socket" && ! -L "$data_socket" ]] ||
          die "无法清理 stale Gateway 数据 socket"
        log "已清理上一次失败激活遗留的 stale Gateway 数据 socket"
      fi
      local confirmed_state
      confirmed_state="$(systemctl is-active "$gateway_unit" 2>/dev/null || true)"
      [[ "$confirmed_state" == "$gateway_state" ]] ||
        die "Gateway 状态在部署排空检查期间发生变化"
      log "Gateway 单元未运行且数据 socket 不存在；按首次部署 bootstrap 合同视为已排空"
      return
      ;;
    *)
      die "Gateway 处于不允许清理的过渡状态：$gateway_state"
      ;;
  esac

  [[ -S "$data_socket" && ! -L "$data_socket" ]] ||
    die "运行中的 Gateway 数据 socket 不可用"
  [[ -L "$current_link" ]] || die "运行中的 Gateway 必须对应当前受管 Release"
  local active_release
  active_release="$(readlink -f -- "$current_link")"
  [[ "$active_release" == "${ADMS_DEPLOY_ROOT%/}/releases/"* ]] ||
    die "当前 Gateway Release 不在受管 releases 目录"
  [[ -S "$control_socket" && ! -L "$control_socket" ]] ||
    die "运行中的 Gateway lifecycle control socket 不可用，拒绝绕过排空"

  local grace_seconds=300
  log "先请求 Gateway 排空，宽限期=${grace_seconds}s，随后才允许停止服务和清理受管数据"
  python3 - "$control_socket" "$grace_seconds" "$(basename -- "$active_release")" <<'PY'
import json
import socket
import sys
import time
import uuid

socket_path, grace_text, expected_release = sys.argv[1:]
grace_seconds = int(grace_text)
if not 1 <= grace_seconds <= 3600:
    raise RuntimeError("Gateway drain grace is outside the protocol range")


def request(action, grace=None, overall_deadline=None):
    payload = {
        "version": 1,
        "request_id": str(uuid.uuid4()),
        "action": action,
    }
    if grace is not None:
        payload["grace_seconds"] = grace
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    request_timeout = 5.0
    if overall_deadline is not None:
        request_timeout = min(request_timeout, overall_deadline - time.monotonic())
        if request_timeout <= 0:
            raise RuntimeError("Gateway drain timed out; destructive cleanup was not authorized")
    client.settimeout(request_timeout)
    try:
        client.connect(socket_path)
        client.sendall((json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8"))
        response = b""
        while not response.endswith(b"\n") and len(response) <= 4096:
            chunk = client.recv(4096)
            if not chunk:
                break
            response += chunk
    finally:
        client.close()
    if not response.endswith(b"\n"):
        raise RuntimeError("Gateway lifecycle control response truncated")
    if len(response) > 4096:
        raise RuntimeError("Gateway lifecycle control response exceeded the size limit")
    result = json.loads(response.decode("utf-8"))
    if result.get("request_id") != payload["request_id"] or result.get("ok") is not True:
        raise RuntimeError(f"Gateway lifecycle control rejected: {result.get('error', 'unknown')}")
    snapshot = result.get("snapshot")
    if not isinstance(snapshot, dict):
        raise RuntimeError("Gateway lifecycle control response missing snapshot")
    if snapshot.get("protocol_version") != 1:
        raise RuntimeError("Gateway lifecycle protocol version changed during preflight")
    if snapshot.get("release_id") != expected_release:
        raise RuntimeError("Gateway lifecycle release identity changed during preflight")
    active_sessions = snapshot.get("active_sessions")
    if isinstance(active_sessions, bool) or not isinstance(active_sessions, int) or active_sessions < 0:
        raise RuntimeError("Gateway lifecycle active session count is invalid")
    return snapshot


initial = request("status")
if initial.get("state") not in ("RUNNING", "DRAINING", "DRAINED"):
    raise RuntimeError("Gateway lifecycle status is invalid")
initial_instance_id = initial.get("instance_id")
if not isinstance(initial_instance_id, str) or not initial_instance_id:
    raise RuntimeError("Gateway lifecycle response missing instance_id")
deadline = time.monotonic() + grace_seconds
drained = request("begin_drain", grace_seconds, deadline)
if drained.get("accepting_connections") is not False:
    raise RuntimeError("Gateway accepted connections after begin_drain")
instance_id = drained.get("instance_id")
if instance_id != initial_instance_id:
    raise RuntimeError("Gateway instance changed before drain started")
started_at_ms = drained.get("drain_started_at_ms")
deadline_at_ms = drained.get("drain_deadline_at_ms")
if (
    isinstance(started_at_ms, bool)
    or not isinstance(started_at_ms, int)
    or started_at_ms <= 0
    or isinstance(deadline_at_ms, bool)
    or not isinstance(deadline_at_ms, int)
    or not started_at_ms < deadline_at_ms <= started_at_ms + 3_600_000
):
    raise RuntimeError("Gateway lifecycle drain timestamps are invalid")

while drained.get("state") != "DRAINED":
    if time.monotonic() >= deadline:
        raise RuntimeError("Gateway drain timed out; destructive cleanup was not authorized")
    time.sleep(1)
    drained = request("status", overall_deadline=deadline)
    if drained.get("instance_id") != instance_id:
        raise RuntimeError("Gateway instance changed during drain")
    if drained.get("state") not in ("DRAINING", "DRAINED"):
        raise RuntimeError("Gateway left the drain state unexpectedly")
    if (
        drained.get("drain_started_at_ms") != started_at_ms
        or drained.get("drain_deadline_at_ms") != deadline_at_ms
    ):
        raise RuntimeError("Gateway drain deadline changed during preflight")

if drained.get("drained") is not True or drained.get("active_sessions") != 0:
    raise RuntimeError("Gateway reported DRAINED without completing all sessions")

print(
    "Gateway drain verified: "
    f"instance_id={instance_id} release_id={expected_release} "
    f"active_sessions={drained.get('active_sessions')} state={drained.get('state')}"
)
PY
}

inspect_active_release() {
  local current_link="${ADMS_DEPLOY_ROOT%/}/current"
  if [[ -L "$current_link" ]]; then
    local active
    active="$(readlink -f "$current_link")"
    log "当前部署：$active"
    [[ -f "$active/activation-manifest.env" ]] || die "当前部署缺少 ActivationManifest，不能自动发版"
  else
    die "当前没有由 ADMS CI 激活的部署，必须先执行 deploy 流程"
  fi
}

run_section runner_context "Runner 与流水线上下文" check_runner
run_section source_checkout "确认主仓完整克隆和指定提交" check_checkout
run_section common_tools "检查通用工具链" check_common_tools

if [[ "$MODE" == "deploy" ]]; then
  python3 "$CI_PROJECT_DIR/Plugins/recordingsManager/scripts/render-config.py" \
    --config "$CI_PROJECT_DIR/conf.yml" --check
  run_section build_tools "检查 Node.js、Rust 与 GCC 构建环境" check_build_tools
  run_section reset_tools "检查 PostgreSQL 与 Redis 重置工具" check_reset_tools
  run_section privileged_access "检查固定 Bash adapter 与 systemd 特权通道" require_deploy_privileged_access
  run_section build_outputs "重置前核对构建提交和制品摘要" validate_build_outputs
  run_section target_prepare "重置开发环境并接收已校验制品" prepare_target
else
  run_section target_access "检查当前已部署成果" inspect_active_release
fi

log "preflight 完成"
