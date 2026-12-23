#!/usr/bin/env bash
# 在配有 MariaDB 服务端的 Linux 验证机启动临时实例，绝不使用系统实例或默认数据目录。
set -euo pipefail
base=$(realpath "${1:?缺少 JDBC 发布目录}")
for tool in mariadb mariadbd mariadb-install-db openssl; do command -v "$tool" >/dev/null || { echo "缺少测试依赖 $tool" >&2; exit 1; }; done
umask 077
work=$(mktemp -d)
pid=
cleanup() {
  if [[ -n $pid ]]; then kill -TERM "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  rm -rf -- "$work"
}
trap cleanup EXIT
mariadb-install-db --no-defaults --datadir="$work/data" --auth-root-authentication-method=socket --auth-root-socket-user="$(id -un)" --skip-test-db >"$work/init.log" 2>&1
openssl rand -hex 24 > "$work/password"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=ADMS Maria CI' -keyout "$work/ca.key" -out "$work/ca.crt" 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=127.0.0.1' -keyout "$work/key" -out "$work/csr" 2>/dev/null
printf '%s\n' 'subjectAltName=IP:127.0.0.1' 'extendedKeyUsage=serverAuth' > "$work/extensions"
openssl x509 -req -in "$work/csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial -days 1 -extfile "$work/extensions" -out "$work/server.crt" 2>/dev/null
"$base/runtime/bin/keytool" -importcert -noprompt -alias ci-ca -file "$work/ca.crt" -keystore "$work/trust.p12" -storepass changeit >/dev/null 2>&1
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
mariadbd --no-defaults --datadir="$work/data" --socket="$work/db.sock" --pid-file="$work/db.pid" --log-error="$work/server.log" --skip-name-resolve --bind-address=127.0.0.1 --port="$port" --ssl-ca="$work/ca.crt" --ssl-cert="$work/server.crt" --ssl-key="$work/key" --require-secure-transport=ON &
pid=$!
client=(mariadb --no-defaults --protocol=socket --socket="$work/db.sock" --user="$(id -un)")
for ((i=0;i<120;i++)); do if "${client[@]}" -e 'SELECT 1' >/dev/null 2>&1; then break; fi; kill -0 "$pid"; sleep 0.25; done
"${client[@]}" <<SQL
CREATE DATABASE grid_ci;
CREATE USER 'workspace'@'127.0.0.1' IDENTIFIED BY '$(cat "$work/password")' REQUIRE SSL;
GRANT ALL ON grid_ci.* TO 'workspace'@'127.0.0.1';
SQL
timeout 90 python3 "$(dirname "$0")/mariadb-session.py" "$base" "$work" "$port"
