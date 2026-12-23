#!/usr/bin/env python3
"""模拟官方发布文件的不同传输结果，不依赖外网或系统目录。"""
import hashlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from locked_assets import acquire, fetch_release


class ReleaseDownload(unittest.TestCase):
    def transfer(self, steps):
        payload = b"node-release-test"
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "node.tar.xz"
            def attempt(argv):
                before, received, code = steps.pop(0)
                self.assertEqual(dest.read_bytes() if dest.exists() else b"", before)
                self.assertIn("--continue-at", argv)
                with dest.open("ab") as part:
                    part.write(received)
                return subprocess.CompletedProcess(argv, code)
            with patch.object(subprocess, "run", side_effect=attempt):
                fetch_release("https://nodejs.org/dist/v1/node.tar.xz", dest, hashlib.sha256(payload).hexdigest())
            self.assertFalse(steps)
            self.assertEqual(dest.read_bytes(), payload)

    def test_partial_response(self):
        self.transfer([(b"", b"node-", 28), (b"node-", b"release-test", 0)])

    def test_no_range(self):
        self.transfer([(b"", b"partial", 18), (b"partial", b"", 33), (b"", b"node-release-test", 0)])

    def test_checksum_mismatch(self):
        with self.assertRaisesRegex(SystemExit, "SHA-256"):
            self.transfer([(b"", b"different-release", 0)])


class ArchiveCache(unittest.TestCase):
    payload = b"locked release"
    package = {"url": "https://example.test/tool.zip", "sha256": hashlib.sha256(payload).hexdigest()}

    def test_cold_hit_corrupt_and_version_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp)
            def receive(argv):
                dest = Path(argv[argv.index("--output") + 1])
                dest.write_bytes(b"next" if argv[-1].endswith("v2.zip") else self.payload)
                return subprocess.CompletedProcess(argv, 0)
            with patch.object(subprocess, "run", side_effect=receive) as transfer:
                archive = acquire(self.package, cache)
                self.assertEqual(acquire(self.package, cache), archive)
                self.assertEqual(transfer.call_count, 1)
                archive.write_bytes(b"truncated")
                self.assertEqual(acquire(self.package, cache).read_bytes(), self.payload)
                next_version = {"url": "https://example.test/v2.zip", "sha256": hashlib.sha256(b"next").hexdigest()}
                self.assertNotEqual(acquire(next_version, cache), archive)
                self.assertEqual(transfer.call_count, 3)

    def test_concurrent_downloads_publish_one_complete_file(self):
        barrier = Barrier(2)
        def receive(argv):
            part = Path(argv[argv.index("--output") + 1])
            part.write_bytes(self.payload)
            barrier.wait(timeout=5)
            return subprocess.CompletedProcess(argv, 0)
        with tempfile.TemporaryDirectory() as tmp, patch.object(subprocess, "run", side_effect=receive):
            with ThreadPoolExecutor(2) as pool:
                files = list(pool.map(lambda _: acquire(self.package, Path(tmp)), range(2)))
            self.assertEqual(files[0], files[1])
            self.assertEqual(list(Path(tmp).iterdir()), [files[0]])
            self.assertEqual(files[0].read_bytes(), self.payload)

    def test_interrupted_download_never_published(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(subprocess, "run",
                return_value=subprocess.CompletedProcess([], 28)):
            with self.assertRaisesRegex(SystemExit, "未完整下载"):
                acquire(self.package, Path(tmp))
            self.assertEqual(list(Path(tmp).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
