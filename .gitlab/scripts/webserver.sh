#!/usr/bin/env bash

# ADMS Web 服务器配置脚本，由 deploy.sh 引入；后者提供 lib.sh 辅助函数、ROOT、
# API_PREFIX、BACKEND_PORT、ADMS_RELEASE_READ_GROUP、ADMS_GATEWAY_WEB_GROUP 与 CI_ROOT。
#
# 外部入口只接受 HTTPS，REST 转至回环 RDaemon，WebSocket 转至 Gateway Unix socket。
# Debian 默认 Listen 80 独立于虚拟主机，必须同时收敛监听配置并检查内核套接字。

adms_web_python=python3
expected_web_commit=''
readonly ADMS_WEB_APACHE_SITE="adms.conf"
readonly ADMS_WEB_APACHE_DEFAULT="000-default.conf"
readonly ADMS_WEB_APACHE_DEFAULT_SSL="default-ssl.conf"
readonly ADMS_WEB_NGINX_SITE="adms"
readonly ADMS_GATEWAY_SOCKET_PATH="/run/devicemanage/gateway/gateway.sock"

# 将占位符模板渲染到参数 $2 指定的 root 所有临时文件，替换部署变量但不执行模板内容。
# 模板缺失或残留占位符时立即失败。
#
# 安全合同（台账 FIX-14）：
# - **不经 shell**：`as_root` 直接 exec 目标命令（`lib.sh:398-401`），因此这里不使用
#   `bash -c`——此前把变量插入双引号串交给 bash 解析，属需要消除的脆弱模式。
# - **取值白名单**：`ROOT` / `API_PREFIX` 走 `require_absolute_path`
#   （`^/[A-Za-z0-9._/-]+$`，与 `lib.sh:209` 同一契约），故替换文本不含 shell 或
#   sed 的元字符（`&`、`\`、分隔符），单遍 sed 即可安全渲染，无需转义。
# - `BACKEND_PORT` 只允许十进制数字并校验端口范围。
adms_web_render() {
  local template="$1" out="$2"
  local network
  network="$(adms_panel_network)" || die "无法确定面板内网地址的前缀"
  [[ -f "$template" ]] || die "web 服务模板不存在：$template"
  require_absolute_path "$ROOT" "ADMS_DEPLOY_ROOT"
  require_absolute_path "$API_PREFIX" "API_PREFIX"
  [[ "$BACKEND_PORT" =~ ^[0-9]+$ ]] || die "ADMS_BACKEND_PORT 必须为十进制数字：$BACKEND_PORT"
  (( BACKEND_PORT >= 1 && BACKEND_PORT <= 65535 )) || die "ADMS_BACKEND_PORT 超出端口范围：$BACKEND_PORT"
  as_root sed \
    -e "s|__DEPLOY_ROOT__|$ROOT|g" \
    -e "s|__BACKEND_PORT__|$BACKEND_PORT|g" \
    -e "s|__API_PREFIX__|$API_PREFIX|g" \
    -e "s|__TLS_CERT__|$ROOT/shared/tls/server.crt|g" \
    -e "s|__TLS_KEY__|$ROOT/shared/tls/server.key|g" \
    -e "s|__TLS_HOST__|$(config_nested_scalar deployment web host)|g" \
    -e "s|__PANEL_NETWORK__|$network|g" \
    "$template" > "$out" || die "web 服务配置渲染失败：$out"
  if try_as_root grep -q '__[A-Z_]*__' "$out"; then
    die "web 服务配置仍含未替换占位符：$out"
  fi
}

# 将 Web 服务器运行账号加入发布读取组和 Gateway socket 组；后者只授予 gateway.sock 连接权限，
# 父目录仍只允许 adms-gateway 写入。
adms_web_grant_required_access() {
  local web_user="$1"
  id "$web_user" >/dev/null 2>&1 || die "web 服务运行用户不存在：$web_user"
  local group_name
  for group_name in "$ADMS_RELEASE_READ_GROUP" "$ADMS_GATEWAY_WEB_GROUP"; do
    if id -nG "$web_user" | tr ' ' '\n' | grep -qx "$group_name"; then
      continue
    fi
    as_root usermod -aG "$group_name" "$web_user" ||
      die "无法将 $web_user 加入必需用户组 $group_name"
    log "已将 $web_user 加入必需用户组：$group_name"
  done
  try_as_root runuser -u "$web_user" -- curl --fail --silent --show-error \
    --unix-socket "$ADMS_GATEWAY_SOCKET_PATH" --connect-timeout 2 --max-time 5 \
    "http://localhost/healthz" >/dev/null ||
    die "web 服务运行用户无法连接 Gateway Unix socket"
  try_as_root runuser -u "$web_user" -- test -r "$ROOT/current/web/index.html" ||
    die "web 服务运行用户无法读取当前 Release 的前端入口：$ROOT/current/web/index.html"
}

# 验证唯一 WebSocket 入口携带升级头但不带 Cookie 时，到达 Gateway 并返回 401。
adms_web_verify_websocket_routes() {
  local base="$1"
  shift
  local -a curl_opts=("$@")
  local new_body new_status headers
  new_body="$(mktemp)" || return 1

  headers="$(mktemp)" || { rm -f -- "$new_body"; return 1; }
  new_status="$(curl "${curl_opts[@]}" --silent --show-error --connect-timeout 3 --max-time 8 \
    --header 'Connection: Upgrade' --header 'Upgrade: websocket' \
    --header 'Sec-WebSocket-Version: 13' --header 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
    --dump-header "$headers" --output "$new_body" --write-out '%{http_code}' "$base/ws/connection")" || {
      rm -f -- "$new_body" "$headers"
      return 1
    }
  if [[ "$new_status" != "401" ]] || ! adms_web_has_security_headers "$headers" private || grep -qiE '<html|id="app"' "$new_body"; then
    warn "新 WebSocket 入口未到达 Gateway 的无凭据拒绝边界"
    rm -f -- "$new_body" "$headers"
    return 1
  fi

  rm -f -- "$new_body" "$headers"
  return 0
}

adms_web_has_security_headers() {
  "$adms_web_python" -X utf8 "$SCRIPT_DIR/check-response-policy.py" "$1" "$2"
}

# 验证原子 Release 切换后的静态资源合同：入口不缓存、hashed 资源可长期缓存、
# 缺失资源必须是真实 404，并且入口引用的脚本/样式不能被 SPA HTML 回退吞掉。
adms_web_verify_static_assets() {
  local base="$1"
  shift
  local -a curl_opts=("$@")
  local html root_headers missing_status assets asset asset_headers asset_status
  root_headers="$(mktemp)" || return 1
  html="$(curl "${curl_opts[@]}" --fail --silent --show-error --connect-timeout 3 --max-time 8 \
    --dump-header "$root_headers" "$base/")" || {
      rm -f -- "$root_headers"
      return 1
    }
  if [[ -n "${expected_web_commit:-}" ]] && ! "$adms_web_python" -X utf8 "$SCRIPT_DIR/check-frontend-artifact.py" --served-commit "$expected_web_commit" <<< "$html"; then
    warn '客户端实际取得的首页并非待验收提交'
    rm -f -- "$root_headers"
    return 1
  fi
  if ! adms_web_has_security_headers "$root_headers" entry || ! grep -Eqi '^Cache-Control:.*no-cache' "$root_headers"; then
    warn "入口 HTML 缺少 no-cache Cache-Control"
    rm -f -- "$root_headers"
    return 1
  fi

  # 设备等菜单的 /assets/ 是业务路由，直接刷新必须取得同一版 HTML，不能长期缓存。
  local route page
  for route in devices platforms groups credentials; do
    page="$(curl "${curl_opts[@]}" --fail --silent --show-error --connect-timeout 3 --max-time 8 \
      --dump-header "$root_headers" "$base/assets/$route")" || { rm -f -- "$root_headers"; return 1; }
    if [[ "$page" != "$html" ]] || ! adms_web_has_security_headers "$root_headers" page; then
      warn "资产页面刷新未得到当前前端入口或缓存策略不正确：/assets/$route"
      rm -f -- "$root_headers"
      return 1
    fi
  done

  missing_status="$(curl "${curl_opts[@]}" --silent --show-error --connect-timeout 3 --max-time 8 \
    --dump-header "$root_headers" --output /dev/null --write-out '%{http_code}' "$base/web-static/__adms_missing_probe__.js")" || {
      rm -f -- "$root_headers"
      return 1
    }
  if [[ "$missing_status" != "404" ]] || ! adms_web_has_security_headers "$root_headers" private; then
    warn "缺失静态资源未返回 404：status=$missing_status"
    rm -f -- "$root_headers"
    return 1
  fi

  mapfile -t assets < <(printf '%s' "$html" | grep -oE '/web-static/[A-Za-z0-9._/-]+\.(js|css)' | sort -u)
  if (( ${#assets[@]} == 0 )); then
    warn "入口 HTML 未发现可验证的 hashed 静态资源"
    rm -f -- "$root_headers"
    return 1
  fi
  for asset in "${assets[@]}"; do
    asset_headers="$(mktemp)" || { rm -f -- "$root_headers"; return 1; }
    asset_status="$(curl "${curl_opts[@]}" --head --silent --show-error --connect-timeout 3 --max-time 8 \
      --dump-header "$asset_headers" --output /dev/null --write-out '%{http_code}' "$base$asset")" || {
        rm -f -- "$root_headers" "$asset_headers"
        return 1
      }
    if [[ "$asset_status" != "200" ]] || grep -Eqi '<html|text/html' "$asset_headers"; then
      warn "入口引用的静态资源不可达或 MIME 错误：$asset status=$asset_status"
      rm -f -- "$root_headers" "$asset_headers"
      return 1
    fi
    if ! adms_web_has_security_headers "$asset_headers" asset || ! grep -Eqi '^Cache-Control:.*max-age=31536000.*immutable' "$asset_headers"; then
      warn "hashed 静态资源缺少 immutable Cache-Control：$asset"
      rm -f -- "$root_headers" "$asset_headers"
      return 1
    fi
    if [[ "$asset" == *.js ]] && ! grep -Eqi '^Content-Type: (text/javascript|application/javascript)' "$asset_headers"; then
      warn "JavaScript 静态资源 MIME 错误：$asset"
      rm -f -- "$root_headers" "$asset_headers"
      return 1
    fi
    if [[ "$asset" == *.css ]] && ! grep -Eqi '^Content-Type: text/css' "$asset_headers"; then
      warn "CSS 静态资源 MIME 错误：$asset"
      rm -f -- "$root_headers" "$asset_headers"
      return 1
    fi
    rm -f -- "$asset_headers"
  done
  rm -f -- "$root_headers"
  log "静态资源合同校验通过：入口 no-cache、缺失资源 404、引用资源可达且 MIME/immutable 正确"
  return 0
}

# 验证未登录头像请求的请求体经过代理仍得到统一拒绝，不会变成 502 HTML。
adms_web_verify_avatar_upload() {
  local base="$1"
  shift
  local payload response headers status
  payload="$(mktemp)" || return 1
  response="$(mktemp)" || { rm -f -- "$payload"; return 1; }
  headers="$(mktemp)" || { rm -f -- "$payload" "$response"; return 1; }
  if ! head -c 65536 /dev/zero > "$payload"; then
    rm -f -- "$payload" "$response" "$headers"
    return 1
  fi
  status="$(curl "$@" --silent --show-error --connect-timeout 3 --max-time 10 \
    --form "file=@$payload;type=image/png" \
    --output "$response" --dump-header "$headers" --write-out '%{http_code}' \
    "$base$API_PREFIX/user-center/upload-avatar")" || {
      rm -f -- "$payload" "$response" "$headers"
      return 1
    }
  if [[ "$status" != "401" ]] || ! adms_web_has_security_headers "$headers" private || ! grep -qi '^Content-Type: application/json' "$headers"; then
    warn "头像上传代理拒绝合同失败：期望 401 JSON，实际 status=$status"
    rm -f -- "$payload" "$response" "$headers"
    return 1
  fi
  rm -f -- "$payload" "$response" "$headers"
  log "头像上传代理合同通过：64 KiB 无凭据请求返回 401 JSON"
}

# HTTPS 请求验证服务器身份，同时从内核核对 IPv4 与 IPv6 的明文端口。
adms_web_verify_serving() {
  local host base listeners policy
  host="$(config_nested_scalar deployment web host)"
  base="https://$host"
  local -a curl_opts=(--disable --proto '=https' --noproxy '*' --pinnedpubkey /etc/adms/web-probe/public-key.pem
    --connect-to "$host:443:127.0.0.1:443")
  policy="$(web_tls_policy "$host")" || return 1
  if [[ "$policy" == test-pinned ]]; then curl_opts+=(--insecure); fi
  listeners="$(ss -H -ltn 'sport = :80')" || return 1
  if [[ -n "$listeners" ]]; then
    warn "80 端口仍有 TCP 监听"
    return 1
  fi
  local attempt html
  for (( attempt=1; attempt<=6; attempt++ )); do
    html="$(curl "${curl_opts[@]}" --fail --silent --show-error --connect-timeout 3 --max-time 8 "$base/" 2>&1)" || { sleep 3; continue; }
    if echo "$html" | grep -q "Apache2 Debian Default Page"; then
      warn "根路径仍返回 Apache 默认页（attempt $attempt/6）"; sleep 3; continue
    fi
    if echo "$html" | grep -qiE 'id="app"|<script|vite|adms'; then
      # API 前缀也必须经反向代理可达（FIX-27 复核 #6）。
      # 此前该探测的结果被 `|| true` 丢弃，即使代理未接通，下面仍会记录"校验通过"——
      # 注释声称 "confirm proxy is wired" 而实现并未确认。现在它与 WebSocket 校验同级：
      # 失败即视为本轮尝试失败并重试，重试耗尽后整体失败。
      if ! curl "${curl_opts[@]}" --fail --silent --show-error --connect-timeout 3 --max-time 8 \
        "$base/healthz/live" >/dev/null 2>&1; then
        warn "后端 healthz 未经反向代理可达（attempt $attempt/6）"; sleep 3; continue
      fi
      if ! adms_web_verify_static_assets "$base" "${curl_opts[@]}"; then
        warn "静态资源合同校验失败（attempt $attempt/6）"; sleep 3; continue
      fi
      if ! adms_web_verify_websocket_routes "$base" "${curl_opts[@]}"; then
        warn "WebSocket 路由合同校验失败（attempt $attempt/6）"; sleep 3; continue
      fi
      if ! adms_web_verify_avatar_upload "$base" "${curl_opts[@]}"; then
        warn "头像上传代理合同校验失败（attempt $attempt/6）"; sleep 3; continue
      fi
      log "HTTPS 入口验收通过：$host:443 匹配部署公钥（TLS 策略：$policy），80 无 TCP 监听，首页、健康检查、静态资源、WebSocket 和头像探针通过（attempt $attempt）"
      return 0
    fi
    warn "根路径内容不可识别（attempt $attempt/6）"; sleep 3
  done
  warn "web 服务校验失败：根路径未返回 ADMS 前端或后端代理不可达"
  return 1
}

# Apache management tools live in /usr/sbin, which is NOT on the non-root runner's PATH. They run
# via sudo (secure_path covers sbin), so we invoke and verify them by absolute path.
readonly ADMS_A2ENMOD=/usr/sbin/a2enmod
readonly ADMS_A2ENSITE=/usr/sbin/a2ensite
readonly ADMS_A2DISSITE=/usr/sbin/a2dissite
readonly ADMS_APACHECTL=/usr/sbin/apache2ctl

configure_apache() {
  local bin
  for bin in "$ADMS_A2ENMOD" "$ADMS_A2ENSITE" "$ADMS_A2DISSITE" "$ADMS_APACHECTL"; do
    [[ -x "$bin" ]] || die "缺少必需命令：$bin"
  done
  local web_user="${APACHE_RUN_USER:-www-data}"
  adms_web_grant_required_access "$web_user"

  as_root install -o root -g root -m 0644 "$SCRIPT_DIR/apache-panel-map.py" /etc/adms/web-probe/apache-panel-map.py ||
    die "安装 Apache 面板白名单查询程序失败"

  local module
  for module in ssl proxy proxy_http proxy_wstunnel rewrite headers setenvif; do
    as_root "$ADMS_A2ENMOD" "$module" >/dev/null || die "启用 Apache 模块失败：$module"
  done

  local site_path="/etc/apache2/sites-available/$ADMS_WEB_APACHE_SITE"
  adms_web_render "$CI_ROOT/webserver/adms-apache-tls.conf.template" "$site_path"
  local ports=/etc/apache2/ports.conf
  require_canonical_file "$ports" "Apache 监听配置"
  as_root sed -i -E '/^[[:space:]]*Listen[[:space:]]+([^[:space:]]+:)?80([[:space:]]|$)/Id' "$ports"
  as_root chmod 0644 "$site_path" || die "无法设置站点文件权限"
  as_root "$ADMS_A2ENSITE" "$ADMS_WEB_APACHE_SITE" >/dev/null || die "启用 ADMS 站点失败"
  if [[ -L "/etc/apache2/sites-enabled/$ADMS_WEB_APACHE_DEFAULT" ]]; then
    as_root "$ADMS_A2DISSITE" "$ADMS_WEB_APACHE_DEFAULT"
  fi
  if [[ -L "/etc/apache2/sites-enabled/$ADMS_WEB_APACHE_DEFAULT_SSL" ]]; then
    as_root "$ADMS_A2DISSITE" "$ADMS_WEB_APACHE_DEFAULT_SSL"
  fi
  as_root "$ADMS_APACHECTL" configtest || die "Apache HTTPS 配置未通过语法检查，入口保持关闭"
}

configure_nginx() {
  require_command nginx
  [[ -d /etc/nginx/sites-available ]] || die "nginx sites-available 目录不存在（仅支持 Debian/Ubuntu 布局）"
  local site_avail="/etc/nginx/sites-available/$ADMS_WEB_NGINX_SITE"
  adms_web_render "$CI_ROOT/webserver/adms-nginx.conf.template" "$site_avail"
  as_root chmod 0644 "$site_avail" || die "无法设置 nginx 站点文件权限"
  if [[ -L /etc/nginx/sites-enabled/default ]]; then
    as_root rm -f /etc/nginx/sites-enabled/default
  fi
  as_root ln -sf "$site_avail" "/etc/nginx/sites-enabled/$ADMS_WEB_NGINX_SITE" \
    || die "无法启用 nginx ADMS 站点"
  local web_user
  web_user="$(nginx -T | awk '!found && $1 == "user" { sub(/;$/, "", $2); print $2; found=1 }')" ||
    die "Nginx HTTPS 配置未通过语法检查，入口保持关闭"
  adms_web_grant_required_access "${web_user:-www-data}"
}

# 本函数仅用于 ADMS 专用测试机的全量部署。先关闭所选代理，配置校验通过后才开放 HTTPS。
adms_web_stop() {
  local server="$1" state
  as_root systemctl stop "$server" || die "无法关闭 $server，需排查 Web 入口"
  state="$(systemctl show --property=ActiveState --value "$server")" || die "无法确认 $server 的停机状态"
  [[ "$state" == inactive || "$state" == failed ]] || die "$server 仍在运行，状态为 $state"
}

configure_web_server() {
  : "${ROOT:?ROOT is required}"
  : "${BACKEND_PORT:?BACKEND_PORT is required}"
  : "${ADMS_RELEASE_READ_GROUP:?ADMS_RELEASE_READ_GROUP is required}"
  : "${ADMS_GATEWAY_WEB_GROUP:?ADMS_GATEWAY_WEB_GROUP is required}"
  : "${CI_ROOT:?CI_ROOT is required}"
  # deploy.sh already declares API_PREFIX (readonly); only default it when sourced standalone.
  : "${API_PREFIX:=/api/v1}"

  local server="nginx"
  require_command nginx
  if systemctl is-active --quiet apache2 2>/dev/null; then
    adms_web_stop apache2
  fi
  if systemctl is-enabled --quiet apache2 2>/dev/null; then
    as_root systemctl disable apache2 || die "无法取消 Apache 自启动"
  fi
  log "检测到 web 服务：$server；开始配置 ADMS 站点"
  adms_web_stop "$server"
  validate_web_tls "$ROOT"
  # 探针始终匹配本次部署的公钥，按站点策略决定是否验证系统信任链，无需遍历 TLS 私钥目录。
  install -d -o root -g root -m 0755 /etc/adms/web-probe
  openssl x509 -in "$ROOT/shared/tls/server.crt" -pubkey -noout > /etc/adms/web-probe/public-key.pem
  chmod 0644 /etc/adms/web-probe/public-key.pem
  config_nested_scalar deployment web host > /etc/adms/web-probe/host
  web_tls_policy "$(cat /etc/adms/web-probe/host)" > /etc/adms/web-probe/tls-policy || die "无法配置探针 TLS 策略"
  chmod 0644 /etc/adms/web-probe/host /etc/adms/web-probe/tls-policy
  configure_nginx
  as_root systemctl enable nginx || die "无法启用 Nginx 自启动"
  if ! try_as_root systemctl start "$server" || ! adms_web_verify_serving; then
    as_root_best_effort systemctl --no-pager --full status "$server"
    adms_web_stop "$server"
    die "$server 启动或 HTTPS 验收失败，已关闭代理"
  fi
  log "$server HTTPS 入口已启用"
}
