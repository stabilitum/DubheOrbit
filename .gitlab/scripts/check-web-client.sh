#!/usr/bin/env bash
# 在用户工作站运行，无凭据；默认使用系统 CA，测试机例外仅对本次调用有效。
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib.sh"
source "$SCRIPT_DIR/webserver.sh"
host="$(config_nested_scalar deployment web host "$SCRIPT_DIR/../../conf.yml")"
valid_web_host "$host" || die 'deployment.web.host 无效'
curl_opts=(--disable --proto '=https')
if (( $# != 0 )); then
  [[ $# == 1 && "$1" == '--test-without-ca' && "$host" == '192.168.40.60' ]] ||
    die '仅固定测试机可使用 --test-without-ca，不接受其他参数'
  curl_opts+=(--insecure)
  warn '仅本次测试机无凭据探测跳过 CA 校验，不能作为生产证书验收'
fi
# Windows 工作站的 python3 可能仅为商店占位符，实际执行后再选择解释器。
for adms_web_python in python3 python; do
  "$adms_web_python" -c 'import sys; sys.exit(sys.version_info < (3,9))' >/dev/null 2>&1 && break
  adms_web_python=''
done
[[ -n "$adms_web_python" ]] || die '客户端检查需要 Python 3.9 或更新版本'
# 验收人员从已核对的合并提交运行；旧页面即使响应 200 也不能通过。
expected_web_commit="$(git -C "$SCRIPT_DIR" rev-parse --verify HEAD)" || die '无法确定待验收提交'
[[ "$expected_web_commit" =~ ^[0-9a-f]{40}$ ]] || die '待验收提交号无效'
base="https://$host"
log "正在从当前客户端验证入口：$base/，期望版本 $expected_web_commit"
adms_web_verify_static_assets "$base" "${curl_opts[@]}"
adms_web_verify_websocket_routes "$base" "${curl_opts[@]}"
log '客户端静态页面、深链与未登录 WebSocket 拒绝已通过；仍须在新浏览器中验证登录、授权连接及核心业务。'
