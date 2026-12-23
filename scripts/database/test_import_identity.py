"""验证 COPY 边界，不连接实际数据库。"""
import io
import runpy
import unittest
from pathlib import Path
from types import SimpleNamespace


stream = runpy.run_path(str(Path(__file__).with_name('import-identity.py')))['stream_table']


def channel(data):
    return SimpleNamespace(stdin=io.BytesIO(), stdout=io.BytesIO(data))


class CopyTests(unittest.TestCase):
    def test_content_and_order(self):
        rows = b'1\ta\\nb\n2\t\\N\n'
        source = channel(b'id COLLATE "C",version\n' + rows + b'done\n')
        dest = channel(b'')
        digest = stream(source, 'data.fixture', 2, dest)
        self.assertEqual(dest.stdin.getvalue(), rows)
        self.assertIn(b'ORDER BY id COLLATE "C",version', source.stdin.getvalue())
        changed = channel(b'id\n' + rows.replace(b'b', b'c') + b'done\n')
        self.assertNotEqual(digest, stream(changed, 'auth.fixture', 2))

    def test_truncated_and_extra_rows(self):
        for rows in [b'', b'partial', b'\\.\ndone\n', b'1\n2\ndone\n', b'1\n']:
            with self.assertRaises(RuntimeError):
                stream(channel(b'id\n' + rows), 'data.fixture', 1)
        with self.assertRaises(RuntimeError):
            stream(channel(b'\n'), 'data.fixture', 0)
