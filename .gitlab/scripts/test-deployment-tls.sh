#!/usr/bin/env bash
# 只在 Runner 私有目录建立一次性证书链，不修改系统信任库或现有站点。
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
cd "$work"
mkdir -p shared/tls ca-dir
export SSL_CERT_FILE="$work/root.crt" SSL_CERT_DIR="$work/ca-dir"
fixture_host=192.0.2.1
fixture_policy=
config_nested_scalar() {
  case "$3" in host) echo "$fixture_host" ;; tlsPolicy) echo "$fixture_policy" ;; *) return 1 ;; esac
}
expect_rejected() {
  if (set -e; validate_web_tls "$work"); then die "不应接受：$1"; fi
}
issue_request() {
  openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$1" -keyout "$1.key" -out "$1.csr" 2>/dev/null
}
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=ADMS CI root' -addext 'basicConstraints=critical,CA:TRUE' -keyout root.key -out root.crt 2>/dev/null
issue_request intermediate
issue_request server
echo 'basicConstraints=critical,CA:TRUE,pathlen:0' > intermediate.ext
openssl x509 -req -in intermediate.csr -CA root.crt -CAkey root.key -set_serial 10 -days 1 -extfile intermediate.ext -out intermediate.crt
printf '%s\n' 'basicConstraints=CA:FALSE' 'extendedKeyUsage=serverAuth' "subjectAltName=IP:$fixture_host" > server.ext
openssl x509 -req -in server.csr -CA intermediate.crt -CAkey intermediate.key -set_serial 11 -days 1 -extfile server.ext -out leaf.crt
install -m 0600 server.key shared/tls/server.key
cp leaf.crt shared/tls/server.crt
expect_rejected '缺少中间证书'
cat intermediate.crt >>shared/tls/server.crt
validate_web_tls "$work"
fixture_host=192.0.2.2
expect_rejected '证书主机不匹配'
fixture_host=192.0.2.1
# 即使站点附上自己的根证书，调用方也不能因此信任它。
cat root.crt >>shared/tls/server.crt
export SSL_CERT_FILE="$work/no-trusted-root"
expect_rejected '客户端未配置签发 CA'
fixture_policy=test-pinned
expect_rejected '其他站点不得跳过 CA'
fixture_host=192.168.40.60
validate_web_tls "$work"
fixture_policy=typo
expect_rejected '未知 TLS 策略'
fixture_policy=test-pinned
install -m 0600 intermediate.key shared/tls/server.key
expect_rejected '测试机的证书和私钥不配对'
