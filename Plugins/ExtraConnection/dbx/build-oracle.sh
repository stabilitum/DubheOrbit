#!/usr/bin/env bash
# 模块由上游 go.sum 和仓库归档双重校验，构建与运行都不需要在线取驱动。
set -euo pipefail
cd "$(dirname "$0")"
output=${1:?缺少输出目录}
proxy=$(mktemp -d)
trap 'rm -rf -- "$proxy"' EXIT
(cd modules && sha256sum -c SHA256SUMS)
mkdir -p -- "$output" "$output/../licenses"
python3 - "$proxy" "$output/../licenses" <<'PY'
from pathlib import Path
from zipfile import ZipFile
import json, sys
for module, version in [('github.com/sijms/go-ora/v2','v2.9.0'), ('golang.org/x/text','v0.22.0')]:
    prefix = module.replace('/', '-')
    archive = Path('modules', f'{prefix}-{version}.zip').resolve(strict=True)
    target = Path(sys.argv[1], module, '@v'); target.mkdir(parents=True)
    (target / (version + '.zip')).symlink_to(archive)
    with ZipFile(archive) as z:
        root = f'{module}@{version}/'
        (target / (version + '.mod')).write_bytes(z.read(root + 'go.mod'))
        license = next(i for i in z.namelist() if i.lower() in (root.lower()+'license', root.lower()+'license.md',root.lower()+'license.txt'))
        Path(sys.argv[2], prefix + '-LICENSE').write_bytes(z.read(license))
    (target / (version + '.info')).write_text(json.dumps({'Version':version,'Time':'1970-01-01T00:00:00Z'}))
PY
install -m 0644 DBX-LICENSE.txt DBX-NOTICE.txt "$output/../licenses/"
install -m 0644 ../vendor/github.com/gomodule/redigo/redigo-LICENSE.txt "$output/../licenses/"
install -m 0644 catalog.json "$output/../dbx-catalog.json"
export GOWORK=off GOPROXY="file://$proxy" GOSUMDB=off GONOPROXY=none GOFLAGS=-mod=readonly
for engine in oracle; do
  (cd "drivers/$engine-go"
   if [[ ${2:-} == --verify ]]; then go test ./...; fi
   go build -trimpath -buildvcs=false -o "$output/dbx-$engine" .)
done
