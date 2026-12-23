"""用独立核准的历史清单和旧发布介质核对主库账本。默认仅演练。"""
import argparse
import hashlib
import re
import subprocess
from pathlib import Path


def release_files(directory, manifest, approved_digest):
    raw = manifest.read_bytes()
    if hashlib.sha256(raw).hexdigest() != approved_digest:
        raise ValueError('清单与独立核准摘要不符')
    records = {}
    for line in raw.decode('ascii').splitlines():
        match = re.fullmatch(r'([a-f0-9]{64}) [ *]((?:schema|[0-9][A-Za-z0-9._-]*)\.postgres\.sql)', line)
        if not match:
            raise ValueError('清单格式非法')
        digest, name = match.groups()
        file = directory / name
        if name in records or file.is_symlink() or not file.is_file():
            raise ValueError('重复、链接或缺少发布文件 ' + name)
        if hashlib.sha256(file.read_bytes()).hexdigest() != digest:
            raise ValueError('旧发布文件与清单不符 ' + name)
        records[name] = digest
    if 'schema.postgres.sql' not in records:
        raise ValueError('缺少建库基线')
    return records


def attest(records, commit):
    rows = ''.join(f'{name}\t{digest}\n' for name, digest in records.items())
    sql = r"""
BEGIN;
SET LOCAL lock_timeout='5s';
SET LOCAL search_path=pg_catalog;
SET LOCAL ROLE device_manage_owner;
LOCK TABLE audit.schema_migrations IN ACCESS EXCLUSIVE MODE;
CREATE TEMP TABLE expected_files(filename text PRIMARY KEY, sha256 text NOT NULL) ON COMMIT DROP;
COPY pg_temp.expected_files FROM STDIN;
""" + rows + r"""\.
ALTER TABLE audit.schema_migrations ADD COLUMN IF NOT EXISTS sha256 text
    CHECK (sha256 ~ '^[a-f0-9]{64}$');
DO $$ BEGIN
    IF current_database() <> 'device_manage' OR EXISTS (
        SELECT FROM audit.schema_migrations m FULL JOIN pg_temp.expected_files e USING(filename)
        WHERE m.filename IS NULL OR e.filename IS NULL OR m.sha256 <> e.sha256
    ) THEN RAISE EXCEPTION '历史账本与发布清单不一致'; END IF;
END $$;
UPDATE audit.schema_migrations m SET sha256=e.sha256 FROM pg_temp.expected_files e
WHERE m.filename=e.filename AND m.sha256 IS NULL;
ALTER TABLE audit.schema_migrations ALTER COLUMN sha256 SET NOT NULL;
""" + ('COMMIT;' if commit else 'ROLLBACK;')
    subprocess.run(['psql', '-Xw', '-h', '/var/run/postgresql', '-p', '5432', '-U', 'postgres',
                    '-d', 'device_manage', '-v', 'ON_ERROR_STOP=1'], input=sql.encode(), check=True,
                   env={'PATH': '/usr/bin:/bin', 'PGCLIENTENCODING': 'UTF8'})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('release_sql', type=Path)
    parser.add_argument('manifest', type=Path)
    parser.add_argument('approved_sha256')
    parser.add_argument('--commit', action='store_true')
    args = parser.parse_args()
    attest(release_files(args.release_sql, args.manifest, args.approved_sha256), args.commit)
