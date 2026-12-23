#!/usr/bin/env bash
# 只在 Linux MR 中使用一次性 PG 集群，不使用部署凭据或应用数据库。
set -euo pipefail
base=$(realpath "${1:?缺少 JDBC 发布目录}")
export PATH="$(pg_config --bindir):$PATH"
work=$(mktemp -d)
cleanup() {
  pg_ctl -D "$work/pg" -m immediate -w stop >/dev/null 2>&1 || true
  rm -rf -- "$work"
}
trap cleanup EXIT
umask 077
openssl rand -hex 24 > "$work/password"
initdb -D "$work/pg" -U workspace --pwfile="$work/password" --auth=scram-sha-256 --no-locale -E UTF8 >/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=ADMS CI' -keyout "$work/ca.key" -out "$work/ca.crt" 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=127.0.0.1' -keyout "$work/pg/server.key" -out "$work/server.csr" 2>/dev/null
printf '%s\n' 'subjectAltName=IP:127.0.0.1' 'extendedKeyUsage=serverAuth' > "$work/extensions"
openssl x509 -req -in "$work/server.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial -days 1 -extfile "$work/extensions" -out "$work/pg/server.crt" 2>/dev/null
printf '%s\n' 'local all all scram-sha-256' 'hostssl all all 127.0.0.1/32 scram-sha-256' > "$work/pg/pg_hba.conf"
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
pg_ctl -D "$work/pg" -l "$work/log" -o "-F -h 127.0.0.1 -p $port -k $work -c ssl=on" -w start >/dev/null
timeout 75 python3 "$(dirname "$0")/postgres-session.py" "$base" "$work" "$port"
