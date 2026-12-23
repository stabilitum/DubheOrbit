#!/usr/bin/env bash
set -euo pipefail

# Contract:
# - Merge-request verification gate. Compiles/tests exactly one component from the checkout to
#   catch platform-specific breakage before it reaches main — the class of failure that Windows
#   local `cargo check` cannot see (`#[cfg(unix)]` stubs) and that only surfaced at deploy time.
# - Read-only w.r.t. the host: never loads pipeline inputs, touches the deploy root, writes the
#   external config, locks the fixed runner, or mutates any deployment. Builds in-tree only.
# - RDaemon 产生本次提交的浏览器验收制品，交付构建由 build.sh 在受保护流水线中完成。
# - Tests execute only on the Linux test Runner; Windows/local execution is prohibited by the
#   project contract. The job never deploys, deletes a database, or mutates the test host runtime.
# - Complexity: native project build/test complexity (parallelised by nproc).

readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"
# shellcheck source=compile.sh
source "$SCRIPT_DIR/compile.sh"

readonly COMPONENT="${1:-}"
require_enum "$COMPONENT" "verify component" frontend browser rdaemon database plugins
: "${CI_PROJECT_DIR:?CI_PROJECT_DIR is required}"

verify_frontend() {
  cd "$CI_PROJECT_DIR/Web"
  source "$SCRIPT_DIR/frontend-toolchain.sh"
  use_frontend_toolchain || die "无法准备前端锁定的包管理器"
  # Node 26's experimental Web Storage is not part of this browser-oriented unit-test contract.
  # Disable it in CI so the suite uses its explicit in-memory storage adapter.
  export NODE_OPTIONS="--no-experimental-webstorage${NODE_OPTIONS:+ $NODE_OPTIONS}"
  local validation_status=0
  run_section department_contract "部门管理页面契约" python3 "$CI_PROJECT_DIR/.gitlab/scripts/verify-department-contract.py" || validation_status=1
  pnpm install --frozen-lockfile --config.ignore-scripts=false
  npm ci --prefix "$CI_PROJECT_DIR/scripts/dbx-catalog-tools" --prefer-offline --ignore-scripts --no-audit --no-fund
  run_section database_catalog "核对 DBX 完整连接目录" node ../scripts/dbx-catalog.mjs || validation_status=1
  if ! run_section frontend_format "前端格式" pnpm run fmt:check; then
    pnpm run fmt || true
    git -C "$CI_PROJECT_DIR" diff --binary -- Web > "$CI_PROJECT_DIR/.ci-logs/frontend-format.patch"
    if [[ -s "$CI_PROJECT_DIR/.ci-logs/frontend-format.patch" ]]; then
      git -C "$CI_PROJECT_DIR" apply -R "$CI_PROJECT_DIR/.ci-logs/frontend-format.patch"
    fi
    validation_status=1
  fi
  run_section frontend_lint "前端 oxlint" pnpm run lint || validation_status=1
  run_section frontend_typecheck "前端 TypeScript 类型检查" pnpm run typecheck || validation_status=1
  run_section frontend_test "前端 Vitest 单元测试" pnpm run test || validation_status=1
  run_section frontend_build "前端生产构建" pnpm run build || validation_status=1
  # 新的文件路由由 Linux 工具链生成，并要求提交完全一致的登记结果。
  if ! git -C "$CI_PROJECT_DIR" diff --quiet -- Web/src/routeTree.gen.ts; then
    git -C "$CI_PROJECT_DIR" diff --binary -- Web/src/routeTree.gen.ts > "$CI_PROJECT_DIR/.ci-logs/frontend-routes.patch"
    validation_status=1
  fi
  run_section frontend_artifact "检查前端发布边界" python3 "$SCRIPT_DIR/check-frontend-artifact.py" dist || validation_status=1
  run_section tls_chain "部署前验证独立 CA、完整证书链及主机身份" bash "$SCRIPT_DIR/test-deployment-tls.sh" || validation_status=1
  run_section frontend_proxy "HTTPS 代理与资产页面刷新" python3 "$SCRIPT_DIR/test-web-proxy.py" dist || validation_status=1
  run_section pagination_styles "生产分页样式合同" python3 "$CI_PROJECT_DIR/.gitlab/scripts/test-pagination-styles.py" || validation_status=1
  return "$validation_status"
}

verify_browser() {
  cd "$CI_PROJECT_DIR/Web"
  [[ -s dist/index.html ]] || die "缺少同一流水线构建的前端产物"
  source "$SCRIPT_DIR/frontend-toolchain.sh"
  use_frontend_toolchain || die "无法准备浏览器验收的包管理器"
  export NODE_OPTIONS="--no-experimental-webstorage${NODE_OPTIONS:+ $NODE_OPTIONS}"
  pnpm install --frozen-lockfile --config.ignore-scripts=false
  run_section browser_types "浏览器用例类型检查" pnpm run e2e:typecheck
  run_section frontend_e2e "前端浏览器验收" bash "$SCRIPT_DIR/test-browser.sh"
}

verify_rdaemon() {
  cd "$CI_PROJECT_DIR/RDaemon"
  # Blocking gate: fmt + clippy(-D warnings) + test are all enforced now that the backend is clean.
  local format_status=0
  if ! run_section rdaemon_fmt "cargo fmt --check" cargo fmt --check; then
    # 本机禁止格式化；失败时仅在隔离的 CI checkout 生成修复稿，门禁仍保持失败。
    cargo fmt --all
    git -C "$CI_PROJECT_DIR" diff --binary -- RDaemon/src RDaemon/examples ':(glob)Plugins/*/src/**/*.rs' > "$CI_PROJECT_DIR/.ci-logs/rdaemon-format.patch"
    local patch_file="$CI_PROJECT_DIR/.ci-logs/rdaemon-format.patch"
    # 还原 Runner 临时格式稿，继续收集同一原始提交的编译诊断，最终仍保留格式失败状态。
    if [[ -s "$patch_file" ]]; then git -C "$CI_PROJECT_DIR" apply -R "$patch_file"; fi
    format_status=1
  fi
  local clippy_log="$CI_PROJECT_DIR/.ci-logs/rdaemon-clippy.log"
  if ! run_section rdaemon_clippy "cargo clippy --all-targets -D warnings" \
    cargo clippy --all-targets --locked -- -D warnings 2>&1 | tee "$clippy_log"; then
    # `--locked` remains a hard gate. For a stale lockfile, leave the Runner's offline canonical
    # result in the failure artifact so maintainers can repair the exact graph without guessing
    # locally or weakening the gate. This mutates only the disposable CI checkout.
    if grep -Eqi '(lock ?file.*needs to be updated|cannot update the lock file)' "$clippy_log" && cargo generate-lockfile --offline; then
      cp Cargo.lock "$CI_PROJECT_DIR/.ci-logs/Cargo.lock.generated"
      warn "Cargo.lock 与 Cargo 解析结果不一致；已附加离线生成的诊断副本"
    fi
    return 1
  fi
  # --locked fails if Cargo.lock is stale; test compiles lib+bins+tests on the Linux runner.
  run_section rdaemon_test "cargo test --locked" cargo test --locked
  run_section benchmark_check "检查隔离压测构建" cargo check --locked --features iam-benchmark --bin ADMS_RDaemon
  cargo run --locked --quiet --example api-catalog > "$CI_PROJECT_DIR/.ci-logs/api-catalog.md"
  local fixture="$CI_PROJECT_DIR/.ci-browser-bin" bin target
  local bins=(ADMS_RDaemon identity-executor idcl-executor storage-executor snmp-executor)
  local args=()
  for bin in "${bins[@]}"; do args+=(--bin "$bin"); done
  cargo build --locked "${args[@]}"
  target="$(cargo metadata --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
  mkdir -p "$fixture"
  for bin in "${bins[@]}"; do install -s -m 0755 "$target/debug/$bin" "$fixture/$bin"; done
  printf '%s\n' "${CI_COMMIT_SHA:?}" >"$fixture/commit"
  return "$format_status"
}

verify_database() {
  run_section database_lifecycle "独立临时 PostgreSQL 数据库与身份事务测试" bash "$SCRIPT_DIR/test-storage-lifecycle.sh"
}

verify_plugins() {
  local ansible_stage
  ansible_stage=$(mktemp -d)
  run_section extra_connection "构建并验证 ExtraConnection" bash "$CI_PROJECT_DIR/Plugins/ExtraConnection/build.sh" "$ansible_stage/extra/bin/extra-connection" --verify
  run_section ansible_runtime "打包并执行真实 Ansible playbook" bash "$CI_PROJECT_DIR/Plugins/AnsibleRunner/package.sh" "$ansible_stage/ansible"
  rm -rf -- "$ansible_stage"
  run_section base_connection "编译 Base-Connection（SSH/Telnet/RDP/VNC/guacd）" compile_base_connection
  local base_source="$CI_PROJECT_DIR/Plugins/baseConnection/src"
  run_section rdp_drive "FileExchanger 隔离、限额及清理" env \
    LD_LIBRARY_PATH="$base_source/../freerdp-runtime/lib:$base_source/libguac/.libs:$base_source/common/.libs:$base_source/common-ssh/.libs:$base_source/terminal/.libs:$base_source/protocols/rdp/.libs" \
    python3 "$CI_PROJECT_DIR/.gitlab/scripts/test-rdp-drive.py"
  run_section rdp_certificates "RDP 自签证书首次信任和变更拒绝" python3 "$CI_PROJECT_DIR/.gitlab/scripts/test-rdp-certificates.py"
  run_section recordings_manager "构建 recordingsManager 内置 FFmpeg/FFprobe" compile_recordings_manager
  run_section recordings_renderer "编译服务端录像渲染器" compile_recordings_renderer
  run_section recordings_pixels "录像生产尺寸逐帧颜色回归" python3 "$CI_PROJECT_DIR/.gitlab/scripts/test-renderer-pixels.py"
  run_section ssh_host_key "临时 SSH 多算法公钥校验" python3 "$CI_PROJECT_DIR/.gitlab/scripts/test-ssh-host-key.py"
  run_section snmp_watcher "编译 SNMP-Watcher" compile_snmp_watcher
  run_section idcl_executor "编译 IDCL-Executor" compile_rust_executor idcl-executor
  run_section storage_executor "编译 Storage-Executor" compile_rust_executor storage-executor
  run_section recordings_binary "编译 recordingsManager 独立框架" compile_rust_executor recordings-manager
  run_section recordings_contract "recordingsManager 最终配置与依赖检查" python3 "$CI_PROJECT_DIR/.gitlab/scripts/test-recordings-manager.py"
  local media_status=0
  run_section recordings_timeline "真实编码片段续转与解码" env RECORDINGS_TOOLS="$CI_PROJECT_DIR/Plugins/recordingsManager/bin" \
    cargo test --manifest-path "$CI_PROJECT_DIR/RDaemon/Cargo.toml" --locked --lib \
    recordings_engine::media::tests::real_encoder_fragments_resume_and_decode_on_one_timeline -- --ignored || media_status=1
  run_section recordings_capacity "两并发媒体任务容量采样" python3 "$CI_PROJECT_DIR/.gitlab/scripts/test-recordings-capacity.py" || media_status=1
  (( media_status == 0 )) || return 1
  run_section identity_executor "编译 Identity-Executor" compile_rust_executor identity-executor
  run_section agent_container "验证 AgentContainer 禁用清单" cargo run --locked --quiet \
    --manifest-path "$CI_PROJECT_DIR/RDaemon/Cargo.toml" --bin agent-container -- --check
  run_section notification_executor "编译 Notification-Executor" compile_rust_executor notification-executor
}

source "$SCRIPT_DIR/rust-toolchain.sh"
case "$COMPONENT" in
  frontend) verify_frontend ;;
  browser) verify_browser ;;
  rdaemon) with_rust_toolchain verify_rdaemon ;;
  database) with_rust_toolchain verify_database ;;
  plugins) with_rust_toolchain verify_plugins ;;
esac

log "$COMPONENT 验证完成"
