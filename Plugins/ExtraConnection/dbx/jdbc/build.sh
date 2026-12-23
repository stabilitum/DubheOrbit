#!/usr/bin/env bash
# 仅使用发布快照，在 Linux 编译 DBX 公共 Agent 并验证每个 JDBC 类确实能加载。
set -euo pipefail
cd "$(dirname "$0")"
bin=${1:?缺少发行目录}
base="$bin/../jdbc"
mkdir -p -- "$base/runtime" "$base/lib" "$base/classes" "$base/drivers"
(cd modules && sha256sum -c SHA256SUMS)
tar xzf modules/bellsoft-*-linux-amd64-lite.tar.gz --strip-components=1 -C "$base/runtime"
install -m 0644 modules/{gson,HikariCP,slf4j-api,slf4j-nop}-*.jar "$base/lib/"
install -m 0644 modules/{postgresql,mariadb-java-client,mssql-jdbc,snowflake-jdbc}-*.jar "$base/drivers/"
mkdir -p "$base/mongo"
install -m 0644 modules/{mongodb-driver-sync,mongodb-driver-core,bson}-*.jar "$base/mongo/"
sources=$(mktemp)
trap 'rm -f "$sources"' EXIT
find common/main/java -name '*.java' -print > "$sources"
"$base/runtime/bin/javac" --release 21 -encoding UTF-8 -classpath "$base/lib/*:$base/mongo/*:$base/drivers/mariadb-java-client-3.5.7.jar:$base/drivers/postgresql-42.7.10.jar" -d "$base/classes" @"$sources" WorkspaceAgent.java MongoAgent.java SnowflakeAgent.java
cp -a common/main/resources/. "$base/classes/"
install -m 0644 sources.json "$base/"
if [[ ${2:-} == --verify ]]; then
  python3 check-drivers.py "$base"
  bash postgres-session.sh "$base"
  if command -v mariadbd >/dev/null; then
    bash mariadb-session.sh "$base"
  else
    echo "MariaDB 实例回归未运行：Runner 未安装 mariadbd；不可登记为实测。"
  fi
fi
