#!/usr/bin/env python3
"""原始网络探测边界与报文校验回归，仅 Linux CI 执行。"""
import importlib.util
from pathlib import Path
import socket
import struct
import unittest
from unittest.mock import patch

root = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("raw_probe", root / "scripts/network/device-probe.py")
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class ProbeTests(unittest.TestCase):
    def test_input_is_single_private_ipv4_target(self):
        valid = {"requestId": "12345678-1234-1234-1234-123456789abc", "protocol": "syn", "target": "192.168.1.4", "port": 443}
        self.assertEqual(probe.validate(valid), valid)
        for update in ({"target": "127.0.0.1"}, {"target": "169.254.169.254"}, {"target": "::1"},
                       {"target": "192.168.1.4/24"}, {"port": 0}, {"port": True}, {"port": 65536},
                       {"protocol": "shell"}, {"requestId": "bad"}, {"requestId": None},
                       {"requestId": 123}, {"command": "whoami"}):
            with self.subTest(update=update), self.assertRaises((ValueError, TypeError)):
                probe.validate({**valid, **update})

    def test_checksum_and_no_response_are_not_fabricated_online(self):
        self.assertEqual(probe.checksum(b"\x00\x01\xf2\x03\xf4\xf5\xf6\xf7"), 0x220d)
        with patch.object(probe.socket, "socket") as factory, patch.object(probe, "route_source", return_value="192.168.1.2"), \
                patch.object(probe.select, "select", return_value=([], [], [])):
            factory.return_value.__enter__.return_value.getsockname.return_value = ("192.168.1.2", 12345)
            self.assertEqual(probe.syn("192.168.1.4", 443), {"status": "unknown", "reason": "syn_no_response"})

    def test_syn_checks_ports_and_acknowledgment(self):
        local, target, sequence = "192.168.1.2", "192.168.1.4", 55
        ip = bytearray(20)
        ip[0] = 0x45
        ip[16:20] = socket.inet_aton(local)
        response = struct.pack("!HHIIBBHHH", 443, 12345, 9, sequence + 1, 80, 0x12, 1024, 0, 0)
        with patch.object(probe.socket, "socket") as factory, patch.object(probe, "route_source", return_value=local), \
                patch.object(probe.secrets, "randbits", return_value=sequence), \
                patch.object(probe.select, "select", return_value=([True], [], [])):
            stream = factory.return_value.__enter__.return_value
            stream.getsockname.return_value = (local, 12345)
            stream.recvfrom.return_value = (bytes(ip) + response, (target, 0))
            self.assertEqual(probe.syn(target, 443)["reason"], "syn_ack")

    def test_privilege_is_isolated_from_gateway(self):
        unit = (root / ".gitlab/systemd/adms-device-probe.service.template").read_text()
        gateway = (root / ".gitlab/systemd/adms-base-connection-gateway.service.template").read_text()
        self.assertIn("AmbientCapabilities=CAP_NET_RAW", unit)
        self.assertIn("User=adms-probe", unit)
        self.assertIn("MemoryMax=64M", unit)
        self.assertIn("CapabilityBoundingSet=\n", gateway)

    def test_udp_send_rejection_is_an_observation(self):
        for error, expected in ((ConnectionRefusedError(), "udp_port_closed"),
                                (PermissionError(), "udp_send_failed")):
            with self.subTest(error=type(error).__name__), patch.object(probe.socket, "socket") as factory:
                stream = factory.return_value.__enter__.return_value
                stream.getsockname.return_value = ("192.168.1.2", 12345)
                stream.send.side_effect = error
                self.assertEqual(probe.udp("192.168.1.4", 33434)["reason"], expected)

    def test_udp_receive_rejection_and_silence(self):
        for error, expected in ((ConnectionRefusedError(), "udp_port_closed"),
                                (OSError(), "udp_receive_failed")):
            with self.subTest(error=type(error).__name__), patch.object(probe.socket, "socket") as factory, \
                    patch.object(probe.select, "select") as wait:
                stream = factory.return_value.__enter__.return_value
                stream.getsockname.return_value = ("192.168.1.2", 12345)
                stream.recv.side_effect = error
                wait.return_value = ([stream], [], [])
                self.assertEqual(probe.udp("192.168.1.4", 33434)["reason"], expected)
        with patch.object(probe.socket, "socket") as factory, \
                patch.object(probe.select, "select", return_value=([], [], [])), \
                patch.object(probe.time, "monotonic", side_effect=[0, 0, 2]):
            factory.return_value.__enter__.return_value.getsockname.return_value = ("192.168.1.2", 12345)
            self.assertEqual(probe.udp("192.168.1.4", 33434)["reason"], "udp_no_response")


if __name__ == "__main__":
    unittest.main()
