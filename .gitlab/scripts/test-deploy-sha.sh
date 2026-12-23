#!/usr/bin/env bash
set -euo pipefail

# 运行真实输入写入器，只在临时目录生成参数文件，不运行预检、重置或部署。
root=$(cd "$(dirname "$0")" && pwd)
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
args=(--workflow 全量部署 --version-bump 不适用 --release-channel 不适用 --allow-same-commit false
      --deploy-root /opt/build --config-file /opt/build/shared/conf.yml --backend-port 18085 --require-ready true
      --health-attempts 12 --health-interval 5 --service-start-attempts 2 --release-upload-retries 3 --release-package-name adms-release)
merged=1234567890abcdef1234567890abcdef12345678
invoke() {
  env -i PATH="$PATH" HOME="$HOME" CI_PROJECT_DIR="$scratch" CI_COMMIT_SHA="$merged" CI_PIPELINE_SOURCE="$1" \
    bash "$root/write-inputs.sh" "${args[@]}" --expected-deploy-sha "$2"
}
for rejected in '' "${merged:0:8}" "a${merged:1}"; do
  if invoke api "$rejected" >"$scratch/error" 2>&1 || ! grep -q '部署 SHA' "$scratch/error" || [[ -e "$scratch/.adms-pipeline-inputs" ]]; then
    echo '错误版本未在写入部署输入前被拒绝' >&2; exit 1
  fi
done
invoke api "$merged"
grep -qx PIPELINE_MODE=deploy "$scratch/.adms-pipeline-inputs"
invoke web ''

# 在临时目录运行正式制品检查，模拟普通 Runner 身份，不调用特权入口。
source "$root/lib.sh"
run_as_ci_operator() { "$@"; }
CI_PROJECT_DIR="$scratch"
CI_PIPELINE_ID=123
CI_COMMIT_SHA="$merged"
outputs="$scratch/.ci-build-123"
mkdir "$outputs"
for component in frontend rdaemon plugins; do
  mkdir "$outputs/$component"
  printf '%s' "$merged" >"$outputs/$component.commit"
  printf '%s' "$component" >"$outputs/$component/content"
  write_tree_checksums "$outputs/$component" "$outputs/$component/SHA256SUMS"
done
validate_build_outputs
expect_build_rejected() {
  if (validate_build_outputs) >"$scratch/rejection" 2>&1; then
    echo '预检接受了无效制品' >&2
    exit 1
  fi
}
printf '%s' stale >"$outputs/plugins.commit"
expect_build_rejected
printf '%s' "$merged" >"$outputs/plugins.commit"
printf '%s' changed >"$outputs/frontend/content"
expect_build_rejected
printf '%s' frontend >"$outputs/frontend/content"
validate_build_outputs
mv "$outputs/rdaemon" "$scratch/other"
ln -s "$scratch/other" "$outputs/rdaemon"
expect_build_rejected
