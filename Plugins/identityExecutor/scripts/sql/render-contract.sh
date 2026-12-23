#!/usr/bin/env bash
set -euo pipefail
# 公共审计和队列合同共用一份源码，身份消费者只能领取自己的事件。
sed -E 's/\<audit\>/auth_audit/g; s/\<data\>/auth/g; s/\<api\>/identity/g' "$1"
