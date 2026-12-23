#!/usr/bin/env python3
"""试连运行态探针的权限、报文与失败路径回归测试，仅在远端 CI 运行。"""

import importlib.util
import json
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch


spec = importlib.util.spec_from_file_location("adms_ci", Path(__file__).with_name("ci.py"))
ci = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ci)


class GatewayTestSmokeTests(unittest.TestCase):
    def invoke(self, *, gid=20, mode=0o2770, uid=10, chunks=None, probe_chunks=None):
        client = MagicMock()
        client.__enter__.return_value = client
        client.recv.side_effect = chunks if chunks is not None else [b'{"ok":false,', b'"errorKind":"handshake_failed"}\n'] + (
            probe_chunks if probe_chunks is not None else [b'{"ok":true,"probe":{"status":"online",', b'"reason":"tcp_connected"}}\n'])
        metadata = [
            SimpleNamespace(st_mode=stat.S_IFSOCK | 0o660, st_gid=gid),
            SimpleNamespace(st_mode=stat.S_IFDIR | mode, st_gid=20),
        ]
        with patch.object(ci.os, "geteuid", return_value=uid), \
                patch("pwd.getpwnam", return_value=SimpleNamespace(pw_uid=10)), \
                patch("grp.getgrnam", return_value=SimpleNamespace(gr_gid=20)), \
                patch.object(ci.os, "stat", side_effect=metadata), \
                patch.object(ci.socket, "socket", return_value=client), \
                patch.object(ci, "summary") as report:
            ci.smoke_gateway_test()
            report.assert_any_call("smoke:gateway-test", "success", connected=True, peer_verified=True, framed_response=True)
            report.assert_any_call("smoke:device-probe", "success", protocol="tcp", target="192.168.40.60:443")
        request = json.loads(client.sendall.call_args_list[0].args[0])
        self.assertEqual(request["params"]["values"], {})
        self.assertEqual(request["params"]["protocol"], "adms-smoke-invalid")
        self.assertEqual(json.loads(client.sendall.call_args_list[1].args[0])["probe"]["target"], "192.168.40.60:443")

    def test_fragmented_response_succeeds_without_target(self):
        self.invoke()

    def test_unavailable_probe_and_incomplete_frames_fail(self):
        for response in [[b''], [b'{"ok":false}\n'], [b'{"ok":true,"probe":{"status":"unknown"}}\n']]:
            with self.subTest(response=response), self.assertRaises(ci.CiError):
                self.invoke(probe_chunks=response)

    def test_wrong_socket_group_fails(self):
        with self.assertRaises(ci.CiError):
            self.invoke(gid=99)

    def test_missing_group_inheritance_fails(self):
        with self.assertRaises(ci.CiError):
            self.invoke(mode=0o770)

    def test_root_cannot_mask_client_permission_failure(self):
        with self.assertRaises(ci.CiError):
            self.invoke(uid=0)

    def test_eof_and_oversized_response_fail(self):
        for chunks in ([b""], [b"x" * 4097]):
            with self.subTest(chunks=len(chunks[0])), self.assertRaises(ci.CiError):
                self.invoke(chunks=chunks)

    def test_timeout_and_unexpected_success_fail(self):
        with self.assertRaises(TimeoutError):
            self.invoke(chunks=[TimeoutError()])
        with self.assertRaises(ci.CiError):
            self.invoke(chunks=[b'{"ok":true}\n'])


if __name__ == "__main__":
    unittest.main()
