#!/usr/bin/env bash
set -euo pipefail

# Contract:
# - Builds exactly one component from the GitLab checkout at CI_COMMIT_SHA.
# - Writes only to the checkout's ignored build paths and this pipeline's isolated staging tree.
# - Does not install packages, start services, change databases, or mutate the active deployment.
# - Complexity is the native project build complexity plus O(n) staging copy/checksum work.

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"
# shellcheck source=compile.sh
source "$SCRIPT_DIR/compile.sh"
load_pipeline_inputs

readonly COMPONENT="${1:-}"
require_enum "$COMPONENT" "build component" frontend rdaemon plugins
[[ "$PIPELINE_MODE" == "deploy" ]] || die "构建作业只允许全量部署流程调用"
require_ci_context
require_exact_checkout

readonly STAGE_DIR="$CI_PROJECT_DIR/.ci-build-$CI_PIPELINE_ID"
require_build_directory "$STAGE_DIR"

build_frontend() {
  local output="$STAGE_DIR/frontend"
  mkdir -- "$output"

  cd "$CI_PROJECT_DIR/Web"
  source "$SCRIPT_DIR/frontend-toolchain.sh"
  use_frontend_toolchain || die "无法准备前端锁定的包管理器"
  pnpm install --frozen-lockfile --config.ignore-scripts=false
  pnpm run build
  [[ -f dist/index.html ]] || die "前端构建缺少 dist/index.html"
  python3 "$SCRIPT_DIR/check-frontend-artifact.py" dist
  cp -a dist/. "$output/"
  write_tree_checksums "$output" "$output/SHA256SUMS"
  log "前端 staging：$output"
  du -sh "$output"
}

build_rdaemon() {
  local output="$STAGE_DIR/rdaemon"
  mkdir -- "$output"

  cd "$CI_PROJECT_DIR/RDaemon"
  cargo build --release --locked --bin agent-container --bin ADMS_RDaemon --bin base-connection-gateway --bin storage-executor --bin recordings-manager --bin snmp-executor --bin snmp-audit-relay --bin identity-executor --bin notification-executor --bin idcl-executor
  [[ -x target/release/ADMS_RDaemon ]] || die "后端构建缺少 ADMS_RDaemon"
  [[ -x target/release/base-connection-gateway ]] || die "后端构建缺少 Base-Connection Gateway"
  [[ -x target/release/storage-executor ]] || die "后端构建缺少 StorageExecutor"
  [[ -x target/release/recordings-manager ]] || die "后端构建缺少 recordingsManager 框架"
  [[ -x target/release/snmp-executor ]] || die "后端构建缺少 SNMP 执行面"
  [[ -x target/release/snmp-audit-relay ]] || die "后端构建缺少 SNMP 审计 relay"
  [[ -x target/release/identity-executor ]] || die "后端构建缺少 IdentityExecutor"
  [[ -x target/release/notification-executor ]] || die "后端构建缺少 NotificationExecutor"
  [[ -x target/release/idcl-executor ]] || die "后端构建缺少 IDCL-Executor"
  install -m 0755 target/release/ADMS_RDaemon "$output/ADMS_RDaemon"
  install -m 0755 target/release/agent-container "$output/agent-container"
  install -m 0755 target/release/base-connection-gateway "$output/base-connection-gateway"
  install -m 0755 target/release/storage-executor "$output/storage-executor"
  install -m 0755 target/release/recordings-manager "$output/recordings-manager"
  install -m 0755 target/release/snmp-executor "$output/snmp-executor"
  install -m 0755 target/release/snmp-audit-relay "$output/snmp-audit-relay"
  install -m 0755 target/release/identity-executor "$output/identity-executor"
  install -m 0755 target/release/notification-executor "$output/notification-executor"
  install -m 0755 target/release/idcl-executor "$output/idcl-executor"
  (cd "$output" && sha256sum ADMS_RDaemon agent-container base-connection-gateway storage-executor recordings-manager snmp-executor snmp-audit-relay identity-executor notification-executor idcl-executor >SHA256SUMS)
  log "RDaemon staging：$output"
  ls -lh "$output/ADMS_RDaemon"
}

stage_plugins() {
  local output="$STAGE_DIR/plugins"
  mkdir -- "$output"
  install -Dm 0755 "$STAGE_DIR/rdaemon/agent-container" "$output/agentContainer/bin/agent-container"
  install -m 0644 "$CI_PROJECT_DIR/Plugins/agentContainer/plugin.json" "$output/agentContainer/plugin.json"
  "$output/agentContainer/bin/agent-container" --check
  bash "$CI_PROJECT_DIR/Plugins/ExtraConnection/build.sh" "$output/ExtraConnection/bin/extra-connection"
  mkdir -p "$output/baseConnection" "$output/snmpWatcher" "$output/storageExecutor" "$output/identityExecutor" "$output/notificationExecutor" "$output/idclExecutor" "$output/recordingsManager"
  cp -a "$CI_PROJECT_DIR/Plugins/baseConnection/." "$output/baseConnection/"
  cp -a "$CI_PROJECT_DIR/Plugins/snmpWatcher/." "$output/snmpWatcher/"
  # 原生中间产物只留在 checkout，依赖源码、许可和最终工具随 Release 发布。
  cp -a "$CI_PROJECT_DIR/Plugins/storageExecutor/." "$output/storageExecutor/"
  tar -C "$CI_PROJECT_DIR/Plugins/recordingsManager" --exclude='./.build' -cf - . |
    tar -C "$output/recordingsManager" -xf -
  python3 "$CI_PROJECT_DIR/Plugins/recordingsManager/scripts/render-config.py" \
    --config "$CI_PROJECT_DIR/conf.yml" --output "$output/recordingsManager/config/framework.json"
  cp -a "$CI_PROJECT_DIR/Plugins/identityExecutor/." "$output/identityExecutor/"
  cp -a "$CI_PROJECT_DIR/Plugins/notificationExecutor/." "$output/notificationExecutor/"
  local ansible_stage="$CI_PROJECT_DIR/.ci-ansible-$CI_PIPELINE_ID"
  [[ -s "$ansible_stage/run.py" && -s "$ansible_stage/versions.txt" ]] || die "缺少本次全量部署已验证的 Ansible 运行时"
  mkdir "$output/AnsibleRunner"
  cp -a "$ansible_stage/." "$output/AnsibleRunner/"
  chmod 0755 "$output/AnsibleRunner"
  cp -a "$CI_PROJECT_DIR/Plugins/idclExecutor/." "$output/idclExecutor/"
  install -m 0755 "$STAGE_DIR/rdaemon/snmp-executor" "$output/snmpWatcher/bin/snmp-executor"

  # 激活清单禁止符号链接（Release 必须不可变）。autotools/libtool 会在构建目录留下
  # .so/.la 符号链接（例如 protocols/telnet/.libs/libguac-client-telnet.la），
  # 直接 cp -a 会把它们带进 Release。这里把每个符号链接替换成目标文件的普通副本；
  # 悬空链接或指向非普通文件的目标立即失败（pipeline #236 实测）。
  local link target
  while IFS= read -r -d '' link; do
    target="$(readlink -f -- "$link")" || die "插件 staging 存在悬空符号链接：$link"
    [[ -f "$target" ]] || die "插件 staging 符号链接目标不是普通文件：$link -> $target"
    cp --remove-destination -- "$target" "$link"
  done < <(find "$output" -type l -print0)
  [[ -z "$(find "$output" -type l -print -quit)" ]] ||
    die "插件 staging 仍存在符号链接"

  python3 - "$output/baseConnection/config/plugin.yml" <<'PY'
from pathlib import Path
import sys

path = Path(sys.argv[1])
text = path.read_text(encoding="utf-8")
old = "executable: guacd"
new = "executable: ./bin/guacd"
if old not in text and new not in text:
    raise SystemExit(f"无法识别 Base-Connection executable 配置：{path}")
path.write_text(text.replace(old, new), encoding="utf-8")
PY

  chmod +x \
    "$output/baseConnection/bin/base-connection-runner" \
    "$output/baseConnection/bin/guacd" \
    "$output/snmpWatcher/bin/snmp-watcher-runner" \
    "$output/snmpWatcher/bin/snmp-watcher-worker"
  write_tree_checksums "$output" "$output/SHA256SUMS"
  log "插件 staging：$output"
  du -sh "$output"
}

build_plugins() {
  run_section recordings_manager "构建 recordingsManager 内置 FFmpeg/FFprobe" compile_recordings_manager
  run_section base_connection "编译 Base-Connection（SSH/RDP/VNC/guacd）" compile_base_connection
  run_section recordings_renderer "编译服务端录像渲染器" compile_recordings_renderer
  run_section snmp_watcher "编译 SNMP-Watcher" compile_snmp_watcher
  run_section plugin_staging "组装插件运行目录并生成校验和" stage_plugins
}

source "$SCRIPT_DIR/rust-toolchain.sh"
case "$COMPONENT" in
  frontend)
    run_section frontend_build "安装锁定依赖并编译前端" build_frontend
    ;;
  rdaemon)
    run_section rdaemon_build "使用 Cargo --release --locked 编译 RDaemon" with_rust_toolchain build_rdaemon
    ;;
  plugins)
    build_plugins
    ;;
esac

printf '%s' "$CI_COMMIT_SHA" >"$STAGE_DIR/$COMPONENT.commit"
log "$COMPONENT 构建完成"
