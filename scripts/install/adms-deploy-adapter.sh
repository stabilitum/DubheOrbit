#!/usr/bin/env bash
set -Eeuo pipefail

# ADMS 安装平面入口：由 GitLab CI 作业 `deploy:preflight` 经
# `.gitlab/scripts/install-deploy-adapter.sh` 通过免密 sudo 以 root 调用。
# 合同：幂等；只安装 GitLab 私有 CA、固定 Bash adapter 与受限 sudoers；不注册/修改/重启
# Runner，不写 GitLab 设置；失败即停止并保留可回滚现场。

readonly EXPECTED_CA_SHA256="f8622492f643bdc367b78d267c1f89e71acc18b57591855499d6e80fa8755048"
readonly ADAPTER_CA_FILE="/etc/adms/certs/gitlab-ca.crt"
readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

die() {
  printf '[ADMS deploy adapter][错误] %s\n' "$*" >&2
  exit 1
}

log() {
  printf '[ADMS deploy adapter] %s\n' "$*"
}

usage() {
  printf '用法：sudo %s /absolute/path/Self-Sign.cer\n' "$0" >&2
  exit 2
}

[[ $# -eq 1 ]] || usage
readonly CA_SOURCE="$1"
[[ "${EUID:-$(id -u)}" -eq 0 ]] || die "必须由部署主机管理员以 root 运行"

[[ "$CA_SOURCE" == /* && -f "$CA_SOURCE" && ! -L "$CA_SOURCE" ]] ||
  die "CA 必须是非符号链接普通文件的绝对路径"

for command_name in awk chown chmod cmp cp date find getent git grep install ln mktemp mv openssl rm runuser stat visudo; do
  command -v "$command_name" >/dev/null 2>&1 || die "缺少命令：$command_name"
done

# 只读 git 查询必须以 **CI 操作者** 身份执行：本安装器由 root 调用，而 `git diff` 会刷新并
# 可能回写 .git/index；以 root 回写会把索引留成 root 所有，下一次 CI checkout 就在
# `chmod .git/index` 处失败（2026-10-24 pipeline #180/#182 实测）。
# `--no-optional-locks` 进一步抑制可选锁与索引刷新；两者叠加后索引归属不会再变化。
# 仅当调用者是普通用户时降权；管理员直接以 root 运行（无 SUDO_USER）时保持原行为。
git_ro() {
  if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" && "$(id -u "$SUDO_USER" 2>/dev/null)" != "0" ]]; then
    runuser -u "$SUDO_USER" -- git --no-optional-locks "$@"
  else
    git --no-optional-locks "$@"
  fi
}

current_branch="$(git_ro -C "$REPO_ROOT" branch --show-current)"
head_sha="$(git_ro -C "$REPO_ROOT" rev-parse HEAD)"
if [[ -n "$current_branch" ]]; then
  [[ "$current_branch" == "main" ]] || die "只能从合并后的 main 安装"
else
  remote_main_sha="$(git_ro -C "$REPO_ROOT" rev-parse --verify refs/remotes/origin/main 2>/dev/null)" ||
    die "detached checkout 缺少 origin/main"
  [[ "$head_sha" == "$remote_main_sha" ]] || die "detached checkout 不是 origin/main"
fi
git_ro -c core.filemode=false -C "$REPO_ROOT" diff --quiet HEAD -- \
  .gitlab .gitlab-ci.yml scripts/install/adms-deploy-adapter.sh ||
  die "CI 或 adapter 安装合同含未提交修改"
# 兜底：无论上面发生什么，索引必须仍属于 CI 操作者，否则下一次 checkout 无法启动。
if [[ -n "${SUDO_UID:-}" && -e "$REPO_ROOT/.git/index" ]]; then
  chown "${SUDO_UID}:${SUDO_GID:-$SUDO_UID}" "$REPO_ROOT/.git/index"
fi

actual_ca_sha="$(openssl x509 -in "$CA_SOURCE" -outform DER | openssl dgst -sha256 -r | awk '{print $1}')"
[[ "$actual_ca_sha" == "$EXPECTED_CA_SHA256" ]] || die "CA X.509 SHA-256 指纹不匹配"

log "安装 root-owned GitLab 私有 CA"
install -d -o root -g root -m 0755 "${ADAPTER_CA_FILE%/*}"
if [[ "$CA_SOURCE" == "$ADAPTER_CA_FILE" ]]; then
  # CI 主机可预置同一固定证书；此时只需收敛属主和权限，避免 install 拷贝同一文件失败。
  chown root:root "$ADAPTER_CA_FILE"
  chmod 0644 "$ADAPTER_CA_FILE"
else
  install -o root -g root -m 0644 "$CA_SOURCE" "$ADAPTER_CA_FILE"
fi
openssl s_client -connect 192.168.40.210:443 -servername 192.168.40.210 \
  -CAfile "$ADAPTER_CA_FILE" -verify_return_error </dev/null 2>/dev/null |
  grep -q "Verify return code: 0 (ok)" || die "CA 无法验证 GitLab TLS"

getent group service-group >/dev/null || die "缺少预置生命周期组：service-group"
install -o root -g service-group -m 0750 \
  "$REPO_ROOT/.gitlab/scripts/adms-deploy-launcher" /usr/local/sbin/adms-deploy
[[ -x /usr/local/sbin/adms-deploy ]] || die "固定 Bash adapter 安装失败"

log "安装经过语法校验的受限 sudoers"
sudoers_staging="$(mktemp /etc/sudoers.d/.adms-deploy.XXXXXX)"
install -o root -g root -m 0440 "$REPO_ROOT/.gitlab/sudoers/adms-deploy" "$sudoers_staging"
visudo -cf "$sudoers_staging"
if [[ -f /etc/sudoers.d/adms-deploy ]]; then
  if cmp -s "$sudoers_staging" /etc/sudoers.d/adms-deploy; then
    rm -f -- "$sudoers_staging"
    log "sudoers 内容未变化"
  else
    cp -a /etc/sudoers.d/adms-deploy "/etc/sudoers.d/adms-deploy.backup-$(date -u +%Y%m%dT%H%M%SZ)"
    mv -f -- "$sudoers_staging" /etc/sudoers.d/adms-deploy
  fi
else
  mv -f -- "$sudoers_staging" /etc/sudoers.d/adms-deploy
fi

log "安装完成；本脚本未注册、修改、重启或验证 GitLab Runner"
log "回滚：恢复最近的 adms-deploy sudoers 备份并重新安装上一版本 adapter"
