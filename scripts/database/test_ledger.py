"""历史发布核验测试，仅使用临时文件，不连接数据库。"""
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from attest_ledger import attest, release_files


class LedgerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.schema = self.directory / 'schema.postgres.sql'
        self.schema.write_bytes(b'SELECT 1;')
        self.digest = hashlib.sha256(self.schema.read_bytes()).hexdigest()
        self.manifest = self.directory / 'manifest'
        self.entry = self.digest + '  schema.postgres.sql\n'

    def load(self, content):
        raw = content.encode()
        self.manifest.write_bytes(raw)
        return release_files(self.directory, self.manifest, hashlib.sha256(raw).hexdigest())

    def test_mismatches(self):
        for invalid in ('', self.entry * 2, self.entry.replace('schema', '../schema')):
            with self.assertRaises(ValueError):
                self.load(invalid)
        with self.assertRaises(ValueError):
            release_files(self.directory, self.manifest, '0' * 64)
        self.schema.write_bytes(b'SELECT 2;')
        with self.assertRaises(ValueError):
            self.load(self.entry)

    @patch('attest_ledger.subprocess.run')
    def test_dry_run(self, run):
        records = self.load(self.entry)
        self.assertEqual(records, {self.schema.name: self.digest})
        attest(records, False)
        self.assertTrue(run.call_args.kwargs['input'].endswith(b'ROLLBACK;'))
        attest(records, True)
        self.assertTrue(run.call_args.kwargs['input'].endswith(b'COMMIT;'))
