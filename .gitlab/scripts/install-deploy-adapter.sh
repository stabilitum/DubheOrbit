#!/usr/bin/env bash
set -Eeuo pipefail

readonly INSTALLED_CA_FILE="/etc/adms/certs/gitlab-ca.crt"
readonly INSTALLER="scripts/install/adms-deploy-adapter.sh"

resolve_ca_file() {
  local git_ca_file=""
  local candidate

  git_ca_file="$(git config --path --get http.sslCAInfo 2>/dev/null || true)"
  for candidate in "$INSTALLED_CA_FILE" "${CI_SERVER_TLS_CA_FILE:-}" "$git_ca_file"; do
    [[ -n "$candidate" && "$candidate" == /* && -f "$candidate" && ! -L "$candidate" && -r "$candidate" ]] ||
      continue
    printf '%s\n' "$candidate"
    return 0
  done

  printf '[adms-ci][error] 未找到可信 GitLab CA；已检查固定路径、CI_SERVER_TLS_CA_FILE 和 Git sslCAInfo\n' >&2
  return 1
}

CA_SOURCE="$(resolve_ca_file)"
readonly CA_SOURCE
# GitLab API 提交无法保留可执行位；缺 +x 时 sudo 会报"找不到命令"（pipeline #191 实测）。
# 该文件来自受保护的 main checkout，补执行位不改变内容信任链。
[[ -x "$INSTALLER" ]] || chmod +x "$INSTALLER"
sudo -n "$INSTALLER" "$CA_SOURCE"

[[ -x /usr/local/sbin/adms-deploy ]] || {
  printf '[adms-ci][error] adapter 安装后固定入口仍不存在：/usr/local/sbin/adms-deploy\n' >&2
  exit 1
}

printf '[adms-ci] 已通过免密 sudo 安装并确认固定 Bash adapter\n'
