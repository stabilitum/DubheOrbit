#!/usr/bin/env bash
# 作业内仅挂载实际依赖；独立的网络、PID、/run 和 /tmp 随前台 bwrap 退出销毁。
set -euo pipefail
: "${CI_PROJECT_DIR:?}"
private="$1"
[[ "$(id -u)" != 0 && -d "$private/root" && -f "$private/localhost.key" ]]
command -v bwrap >/dev/null || { echo '浏览器验收需要 Linux Runner 提供 bubblewrap 和非特权用户命名空间' >&2; exit 1; }
for tool in gcc pg_config redis-server redis-cli python3 openssl curl node; do
  command -v "$tool" >/dev/null || { echo "浏览器验收缺少 $tool" >&2; exit 1; }
done
uid="$(id -u)"; gid="$(id -g)"; gateway=65530
[[ "$uid" != "$gateway" ]] || gateway=65529
printf 'adms-rdaemon:x:%d:%d::/tmp/home:/bin/sh\nadms-gateway:x:%d:%d::/nonexistent:/bin/false\n' "$uid" "$gid" "$gateway" "$gid" >"$private/passwd"
printf 'adms-auth-client:x:%d:\nadms-idcl-client:x:%d:\nadms-storage-client:x:%d:\nadms-rdaemon-snmp:x:%d:\n' "$gid" "$gid" "$gid" "$gid" >"$private/group"
printf '127.0.0.1 localhost\n' >"$private/hosts"
arch="$(gcc -print-multiarch)"
args=(--unshare-user --unshare-net --unshare-pid --unshare-ipc --unshare-uts --die-with-parent --new-session --cap-drop ALL --clearenv --ro-bind /usr /usr)
for prefix in /lib /lib64 /bin /sbin; do [[ ! -e "$prefix" ]] || args+=(--ro-bind "$prefix" "$prefix"); done
bwrap "${args[@]}" -- /bin/true || { echo 'Runner 不支持作业私有用户和网络命名空间' >&2; exit 1; }
# GitLab needs 只下载同一流水线的制品；挂载前再次核对源码提交。
target="$CI_PROJECT_DIR/.ci-browser-bin"
[[ "$(cat "$target/commit")" == "${CI_COMMIT_SHA:?}" ]] || { echo '浏览器后端制品提交不匹配' >&2; exit 1; }
# 只复制 Git 登记的前端源码；依赖保留在作业副本，Vite 生成的缓存不会回写工作区。
mkdir "$private/web"
git -C "$CI_PROJECT_DIR/Web" ls-files -z | tar -C "$CI_PROJECT_DIR/Web" -cf - --null -T - | tar -C "$private/web" -xf -
cp -a --reflink=auto "$CI_PROJECT_DIR/Web/node_modules" "$private/web/"
bash "$CI_PROJECT_DIR/Plugins/AnsibleRunner/package.sh" "$private/ansible"
args+=(--proc /proc --dev /dev --tmpfs /dev/shm --tmpfs /run --tmpfs /tmp --dir /etc
  --ro-bind "$private/passwd" /etc/passwd --ro-bind "$private/group" /etc/group --ro-bind "$private/hosts" /etc/hosts
  --ro-bind-try /etc/ld.so.cache /etc/ld.so.cache --ro-bind-try /etc/ssl/openssl.cnf /etc/ssl/openssl.cnf
  --ro-bind "$CI_PROJECT_DIR/Plugins/ExtraConnection/dbx/catalog.json" /Plugins/ExtraConnection/dbx/catalog.json
  --ro-bind "$CI_PROJECT_DIR/scripts/sql" /fixture/sql --ro-bind "$CI_PROJECT_DIR/Plugins/identityExecutor/scripts/sql" /fixture/auth-sql
  --ro-bind "$CI_PROJECT_DIR/Plugins/snmpWatcher/scripts/sql" /fixture/snmp-sql
  --ro-bind "$CI_PROJECT_DIR/Plugins/snmpWatcher/config/executor.json.template" /fixture/snmp-template.json
  --ro-bind "$target/snmp-executor" /fixture/bin/snmp-executor
  --ro-bind "$CI_PROJECT_DIR/Plugins/storageExecutor/scripts/sql" /fixture/storage-sql
  --ro-bind "$CI_PROJECT_DIR/Plugins/storageExecutor/config/executor.json.template" /fixture/storage-template.json
  --ro-bind "$target/storage-executor" /fixture/bin/storage-executor
  --ro-bind "$CI_PROJECT_DIR/Plugins/idclExecutor/scripts/sql" /fixture/idcl-sql
  --ro-bind "$CI_PROJECT_DIR/Plugins/idclExecutor/config/executor.json.template" /fixture/idcl-template.json
  --ro-bind "$private/ansible" /Plugins/AnsibleRunner
  --ro-bind "$target/idcl-executor" /fixture/bin/idcl-executor
  --ro-bind "$CI_PROJECT_DIR/Plugins/identityExecutor/config/executor.json.template" /fixture/auth-template.json
  --ro-bind "$CI_PROJECT_DIR/.gitlab/scripts/auth-config-contract.py" /fixture/auth-config-contract.py
  --ro-bind "$CI_PROJECT_DIR/scripts/security/proxy-policy.py" /fixture/scripts/security/proxy-policy.py
  --ro-bind "$CI_PROJECT_DIR/.gitlab/scripts/browser-fixture" /fixture/tools
  --ro-bind "$CI_PROJECT_DIR/.gitlab/scripts/managed_redis.py" /fixture/managed_redis.py
  --ro-bind "$target/ADMS_RDaemon" /fixture/bin/rdaemon --ro-bind "$target/identity-executor" /fixture/bin/identity-executor
  --ro-bind "$(realpath "$(command -v node)")" /fixture/bin/node
  --ro-bind "$private/root" /fixture/libs --ro-bind "$private/localhost.crt" /fixture/tls.crt --ro-bind "$private/localhost.key" /fixture/tls.key
  --ro-bind "$PLAYWRIGHT_BROWSERS_PATH" /fixture/chromium --bind "$private/web" /web
  --ro-bind "$CI_PROJECT_DIR/Web/dist" /web/dist
  --setenv PATH "/fixture/bin:$(pg_config --bindir):/usr/local/bin:/usr/sbin:/usr/bin:/bin" --setenv HOME /tmp/home
  --setenv LC_ALL C --setenv LD_LIBRARY_PATH "/fixture/libs/usr/lib/$arch:/fixture/libs/lib/$arch"
  --setenv PLAYWRIGHT_BROWSERS_PATH /fixture/chromium --setenv NODE_OPTIONS --no-experimental-webstorage
  --setenv ADMS_E2E_TLS_CERT /fixture/tls.crt --setenv ADMS_E2E_TLS_KEY /fixture/tls.key --setenv NODE_EXTRA_CA_CERTS /fixture/tls.crt
  --chdir /web)
exec bwrap "${args[@]}" -- /bin/bash /fixture/tools/start.sh "$(readlink /proc/self/ns/net)"
