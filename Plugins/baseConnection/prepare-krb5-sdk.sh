#!/usr/bin/env bash
# 仅在当前 checkout 展开 Debian 12 开发包，不运行维护脚本或向宿主安装软件。
set -euo pipefail
sdk=${1:?缺少编译目录}
packages=$(cd "$(dirname "$0")/../../.gitlab/toolchains" && pwd)
[[ $(dpkg --print-architecture) == amd64 && $(dpkg-query -W -f='${Version}' libkrb5-3) == 1.20.* ]] || {
  echo '需要与宿主运行库匹配的 MIT Kerberos 开发包' >&2; exit 1;
}
mkdir -p "$sdk/pkgconfig" "$sdk/lib"
cd "$packages"
sha256sum -c <<'SUMS'
c47364fbcddffdc9efd239daef34e46b6ed817669d9ca587dcb99273a0860a91d  krb5-multidev_1.20.1-2+deb12u5_amd64.deb
e72521fd1b8af99ad99e83af7d87926a4c4d7e8238e61846761f7818220a48a2  comerr-dev_2.1-1.47.0-2+b2_amd64.deb
SUMS
dpkg-deb -x krb5-multidev_1.20.1-2+deb12u5_amd64.deb "$sdk"
dpkg-deb -x comerr-dev_2.1-1.47.0-2+b2_amd64.deb "$sdk"
# 仅链接宿主提供的 SONAME，补丁升级由系统包管理器负责。
for mapping in krb5:3 k5crypto:3 com_err:2 krb5support:0; do
  name=${mapping%:*}
  library="/usr/lib/x86_64-linux-gnu/lib$name.so.${mapping#*:}"
  [[ -r "$library" ]] || { echo "缺少 Kerberos 运行库：$name" >&2; exit 1; }
  ln -sfn "$library" "$sdk/lib/lib$name.so"
done
sed -e "s|^prefix=.*|prefix=$sdk/usr|" -e "s|^libdir=.*|libdir=$sdk/lib|" \
    -e 's|^Cflags:.*|Cflags: -I${includedir} -I${prefix}/include|' \
    "$sdk/usr/lib/x86_64-linux-gnu/pkgconfig/mit-krb5.pc" > "$sdk/pkgconfig/mit-krb5.pc"
