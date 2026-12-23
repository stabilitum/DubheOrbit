#!/usr/bin/env python3
"""验证部署进程版本门禁，使用隔离目录代替主机 /proc，不操作服务。"""

import importlib.util
from pathlib import Path
import tempfile
import unittest


spec = importlib.util.spec_from_file_location("runtime_release", Path(__file__).with_name("verify-runtime-release.py"))
runtime = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runtime)


class RuntimeReleaseTests(unittest.TestCase):
    def test_current_release_and_old_process_are_distinguished(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            release = root / "release"
            proc = root / "proc"
            units = {}
            for pid, (unit, relative) in enumerate(runtime.PROGRAMS.items(), start=1):
                expected = release / relative
                expected.parent.mkdir(parents=True, exist_ok=True)
                expected.write_bytes(b"executable")
                (proc / str(pid)).mkdir(parents=True)
                (proc / str(pid) / "exe").symlink_to(expected)
                units[unit] = pid
            self.assertEqual(runtime.verify(release, pid_reader=units.__getitem__, proc=proc), sorted(units))
            old = root / "old-binary"
            old.write_bytes(b"executable")
            link = proc / "1" / "exe"
            link.unlink()
            link.symlink_to(old)
            with self.assertRaises(ValueError):
                runtime.verify(release, pid_reader=units.__getitem__, proc=proc)
            old.unlink()
            with self.assertRaises(FileNotFoundError):
                runtime.verify(release, pid_reader=units.__getitem__, proc=proc)

    def test_process_replacement_during_probe_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            relative = next(iter(runtime.PROGRAMS.values()))
            expected = root / "release" / relative
            expected.parent.mkdir(parents=True)
            expected.write_bytes(b"executable")
            (root / "proc" / "1").mkdir(parents=True)
            (root / "proc" / "1" / "exe").symlink_to(expected)
            values = iter([1, 2])
            with self.assertRaises(ValueError):
                runtime.verify(root / "release", pid_reader=lambda _: next(values), proc=root / "proc")


if __name__ == "__main__":
    unittest.main()
