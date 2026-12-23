from pathlib import Path
import json, subprocess, sys

base = Path(sys.argv[1]).resolve()
engines = json.loads(Path(__file__).resolve().parents[1].joinpath('engines.json').read_text())
expected = {spec['artifact'] for spec in engines.values() if spec['agent'] == 'jdbc'}
actual = {path.name for path in (base / 'drivers').iterdir() if path.is_file() and path.stat().st_size}
if actual != expected:
    raise SystemExit(f'JDBC 驱动清单不符，缺少 {sorted(expected - actual)}，多出 {sorted(actual - expected)}')
profiles = sum(len(spec['profiles']) for spec in engines.values() if spec['agent'] == 'jdbc')
print(f'JDBC 驱动清单核验通过，{len(expected)} 个驱动，覆盖 {profiles} 种 JDBC 预设')
if sys.argv[2:] == ['--manifest-only']:
    sys.exit(0)

for engine, spec in engines.items():
    if spec['agent'] != 'jdbc':
        continue
    cp = f"{base}/classes:{base}/lib/*:{base}/drivers/{spec['artifact']}"
    subprocess.run([base/'runtime/bin/java', '-cp', cp, 'adms.WorkspaceAgent', engine, 'check'], timeout=15, check=True)
