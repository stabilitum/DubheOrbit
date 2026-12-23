#!/usr/bin/env python3
"""录像入口探针身份、socket 权限与实际连接的回归，仅在 Linux CI 执行。"""

import importlib.util
from pathlib import Path
import stat
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch


spec = importlib.util.spec_from_file_location("adms_ci", Path(__file__).with_name("ci.py"))
ci = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ci)


class RecordingIngestSmokeTests(unittest.TestCase):
    def test_gateway_protocol_negotiation(self):
        accounts = {"adms-gateway": SimpleNamespace(pw_uid=10), "adms-guacd": SimpleNamespace(pw_uid=11)}
        client = MagicMock()
        client.__enter__.return_value = client
        client.getsockopt.return_value = struct.pack("3i", 100, 11, 20)
        client.recv.side_effect = [b"4.args,8.host", b"name,4.port;"] * 4
        with patch.object(ci.os, "geteuid", return_value=10), \
                patch("pwd.getpwnam", side_effect=accounts.__getitem__), \
                patch.object(ci.socket, "socket", return_value=client), \
                patch.object(ci, "summary") as report:
            ci.smoke_guacd_args()
            self.assertEqual(report.call_count, 4)
            self.assertEqual([call.args[0] for call in client.sendall.call_args_list], [
                b"6.select,3.ssh;", b"6.select,6.telnet;", b"6.select,3.vnc;", b"6.select,3.rdp;"
            ])
            for reply in (b"", b"5.error;", b"4.args,8.hostname,4.port,1.!;", b"a" * 32769):
                client.recv.side_effect = [reply]
                with self.assertRaises(ci.CiError):
                    ci.smoke_guacd_args()

    def invoke(self, *, caller=10, owner=11, group=20, mode=stat.S_IFSOCK | 0o660, peer=11, error=None):
        client = MagicMock()
        client.__enter__.return_value = client
        client.getsockopt.return_value = struct.pack("3i", 100, peer, 20)
        client.connect.side_effect = error
        accounts = {"adms-gateway": SimpleNamespace(pw_uid=10), "adms-recordings": SimpleNamespace(pw_uid=11)}
        metadata = SimpleNamespace(st_uid=owner, st_gid=group, st_mode=mode)
        with patch.object(ci.os, "geteuid", return_value=caller), \
                patch("pwd.getpwnam", side_effect=accounts.__getitem__), \
                patch("grp.getgrnam", return_value=SimpleNamespace(gr_gid=20)), \
                patch.object(ci.os, "lstat", return_value=metadata), \
                patch.object(ci.socket, "socket", return_value=client), \
                patch.object(ci, "summary") as report:
            ci.smoke_recording_ingest()
            report.assert_called_once_with("smoke:recording-ingest", "success", connected=True,
                                           peer_verified=True, client="adms-gateway")
        client.connect.assert_called_once_with("/run/devicemanage/recordings-tap/tap.sock")
        client.sendall.assert_not_called()

    def test_gateway_connects_without_creating_recording_objects(self):
        self.invoke()

    def test_wrong_primary_group_regression_and_unsafe_modes_fail(self):
        for options in ({"group": 99}, {"owner": 99}, {"mode": stat.S_IFSOCK | 0o666},
                        {"mode": stat.S_IFREG | 0o660}, {"caller": 0}, {"peer": 99}):
            with self.subTest(options=options), self.assertRaises(ci.CiError):
                self.invoke(**options)

    def test_permission_refusal_timeout_and_stopped_listener_fail(self):
        for error in (PermissionError(), TimeoutError(), ConnectionRefusedError()):
            with self.subTest(error=type(error).__name__), self.assertRaises(type(error)):
                self.invoke(error=error)


if __name__ == "__main__":
    unittest.main()
