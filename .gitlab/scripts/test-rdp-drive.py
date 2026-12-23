#!/usr/bin/env python3
"""在 Linux CI 中调用真实 RDP 库，验证临时盘隔离、限额和不跟随链接的清理。"""
import ctypes
from concurrent.futures import ThreadPoolExecutor
import os
import shlex
import subprocess
from pathlib import Path
import tempfile


def main():
    source = Path(__file__).resolve().parents[2] / "Plugins/baseConnection/src"
    guac = ctypes.CDLL(str(source / "libguac/.libs/libguac.so"), mode=os.RTLD_GLOBAL)
    rdp = ctypes.CDLL(str(source / "protocols/rdp/.libs/libguac-client-rdp.so"), mode=os.RTLD_NOW)
    guac.guac_client_alloc.restype = ctypes.c_void_p
    guac.guac_client_free.argtypes = [ctypes.c_void_p]
    rdp.guac_rdp_fs_alloc_ephemeral.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    rdp.guac_rdp_fs_alloc_ephemeral.restype = ctypes.c_void_p
    rdp.guac_rdp_fs_free.argtypes = [ctypes.c_void_p]
    rdp.guac_rdp_fs_open.argtypes = [ctypes.c_void_p, ctypes.c_char_p] + [ctypes.c_int] * 4
    rdp.guac_rdp_fs_write.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_uint64, ctypes.c_char_p, ctypes.c_int]
    rdp.guac_rdp_fs_truncate.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_uint64]
    rdp.guac_rdp_fs_close.argtypes = [ctypes.c_void_p, ctypes.c_int]
    rdp.guac_rdp_fs_rename.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p]
    client = guac.guac_client_alloc()
    assert client
    filesystems = []
    try:
        with tempfile.TemporaryDirectory(prefix="adms-rdp-drive-") as directory:
            root = Path(directory)
            # 使用构建 RDP 插件时选定的 WinPR 版本验证实际分片重组函数。
            # winpr3 的私有编译依赖也需要离线 Kerberos SDK。
            pc_paths = [source.parent / 'freerdp-runtime/lib/pkgconfig',
                        source.parents[2] / '.ci-krb5-sdk/pkgconfig']
            config_env = {**os.environ, 'PKG_CONFIG_PATH': os.pathsep.join(
                [str(path) for path in pc_paths if path.is_dir()] + [os.environ.get('PKG_CONFIG_PATH', '')])}
            flags = shlex.split(subprocess.check_output(['pkg-config', '--cflags', '--libs', 'winpr3'], env=config_env, text=True))
            harness = root / 'svc-packet-test'
            subprocess.run(['cc', '-I' + str(source / 'protocols/rdp/channels'),
                            str(Path(__file__).with_name('test-svc-packet.c')), *flags, '-o', str(harness)], check=True)
            subprocess.run([str(harness)], check=True)
            sentinel = root / "unrelated.txt"
            sentinel.write_text("不得删除", encoding="utf-8")
            for _ in range(2):
                fs = rdp.guac_rdp_fs_alloc_ephemeral(client, os.fsencode(root))
                assert fs
                filesystems.append(fs)
            drives = sorted(root.glob("fileexchanger-*"))
            assert len(drives) == 2
            assert all((path / "Download").is_dir() for path in drives)
            assert all(path.stat().st_mode & 0o777 == 0o700 for path in drives)
            fs = filesystems[0]
            # Win32 GENERIC_WRITE / FILE_CREATE，不允许碰到已有同名文件。
            handle = rdp.guac_rdp_fs_open(fs, b"/sample.bin", 0x40000000, 0, 2, 0)
            assert handle >= 0
            assert rdp.guac_rdp_fs_write(fs, handle, 0, b"data", 4) == 4
            assert sum((path / "sample.bin").exists() for path in drives) == 1
            limit = 500 * 1024 * 1024
            assert rdp.guac_rdp_fs_write(fs, handle, limit, b"x", 1) < 0
            assert rdp.guac_rdp_fs_write(fs, handle, 2**64 - 1, b"x", 1) < 0
            assert rdp.guac_rdp_fs_truncate(fs, handle, limit + 1) < 0
            assert rdp.guac_rdp_fs_truncate(fs, handle, 2**32) < 0
            assert rdp.guac_rdp_fs_truncate(fs, handle, limit) == 0
            assert rdp.guac_rdp_fs_truncate(fs, handle, 0) == 0
            assert rdp.guac_rdp_fs_truncate(fs, handle, limit) == 0
            assert rdp.guac_rdp_fs_truncate(fs, handle, 0) == 0
            assert rdp.guac_rdp_fs_truncate(fs, handle, 25 * 1024 * 1024) < 0
            assert rdp.guac_rdp_fs_rename(fs, handle, b"/Download/sample.bin") == 0
            assert sum((path / "Download/sample.bin").exists() for path in drives) == 1
            assert not any((path / "sample.bin").exists() for path in drives)
            rdp.guac_rdp_fs_close(fs, handle)
            assert rdp.guac_rdp_fs_write(fs, handle, 0, b"x", 1) < 0
            # 不同原生线程同时申请额度，最多只能容纳两次 400 MiB 扩容。
            concurrent_fs = filesystems[1]
            handles = [rdp.guac_rdp_fs_open(concurrent_fs, f"/parallel-{index}".encode(),
                       0x40000000, 0, 2, 0) for index in range(8)]
            assert all(handle >= 0 for handle in handles)
            with ThreadPoolExecutor(max_workers=8) as workers:
                results = list(workers.map(lambda file_id: rdp.guac_rdp_fs_truncate(
                    concurrent_fs, file_id, 400 * 1024 * 1024), handles))
            assert results.count(0) == 2, results
            for path in drives:
                (path / "nested").mkdir()
                (path / "nested/data").write_bytes(b"temporary")
                (path / "outside-link").symlink_to(sentinel)
            for fs in filesystems:
                rdp.guac_rdp_fs_free(fs)
            filesystems.clear()
            assert not list(root.glob("fileexchanger-*"))
            assert sentinel.read_text(encoding="utf-8") == "不得删除"
    finally:
        for fs in filesystems:
            rdp.guac_rdp_fs_free(fs)
        guac.guac_client_free(client)
    print("FileExchanger 真实文件系统隔离、限额及清理通过")


if __name__ == "__main__":
    main()
