#!/usr/bin/env bash
# 仅在非特权 MR 工作区解析候选版本；不安装到宿主机，不向 Git 写入提交。
set -euo pipefail
: "${CI_PROJECT_DIR:?缺少作业目录}"
[[ "${CI_PIPELINE_SOURCE:-}" == merge_request_event && "$EUID" != 0 ]]
cd "$CI_PROJECT_DIR"
files=(Web/package.json Web/pnpm-lock.yaml)
git diff --quiet HEAD -- "${files[@]}"
(
  cd Web
  source ../.gitlab/scripts/frontend-toolchain.sh
  use_frontend_toolchain
  pnpm update --ignore-scripts
)
git diff --check HEAD -- "${files[@]}"
git diff --binary HEAD -- "${files[@]}" > .ci-logs/dependency-refresh.patch
if [[ -s .ci-logs/dependency-refresh.patch ]]; then
  git diff --stat HEAD -- "${files[@]}"
else
  echo '现有清单范围内没有候选依赖更新。'
fi
