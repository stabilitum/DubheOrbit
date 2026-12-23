#!/usr/bin/env python3
"""受限 IPv4 ARP/UDP/SYN 执行面；仅控制面 UID、单目标和两秒预算。"""
import concurrent.futures
import fcntl
import ipaddress
import json
import os
import secrets
import select
import socket
import struct
import sys
import threading
import time


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def result(status, reason):
    return {"status": status, "reason": reason}


def allowed(address):
    ip = ipaddress.ip_address(address)
    return (ip.version == 4 and not (ip.is_loopback or ip.is_link_local or ip.is_multicast
            or ip.is_unspecified or ip.is_reserved) and any(ip in ipaddress.ip_network(network)
            for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def route_source(target):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route:
        route.connect((target, 9))
        return route.getsockname()[0]


def arp(target):
    """只认可目标主机的 ARP 响应，路由器的 MAC 不能证明远端在线。"""
    target_number = int.from_bytes(socket.inet_aton(target), "little")
    selected = None
    with open("/proc/net/route", encoding="ascii") as routes:
        for row in list(routes)[1:]:
            fields = row.split()
            destination, gateway, flags, mask = (int(fields[index], 16) for index in (1, 2, 3, 7))
            if flags & 1 and not gateway and target_number & mask == destination & mask:
                if selected is None or mask.bit_count() > selected[0]:
                    selected = (mask.bit_count(), fields[0])
    if selected is None:
        return result("unknown", "arp_not_on_link")
    interface = selected[1]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        name = struct.pack("256s", interface.encode("ascii")[:15])
        mac = fcntl.ioctl(control, 0x8927, name)[18:24]
        local = fcntl.ioctl(control, 0x8915, name)[20:24]
    destination = socket.inet_aton(target)
    packet = b"\xff" * 6 + mac + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
    packet += mac + local + bytes(6) + destination
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806)) as stream:
        stream.bind((interface, 0))
        stream.send(packet)
        deadline = time.monotonic() + 1.5
        while (remaining := deadline - time.monotonic()) > 0:
            if not select.select([stream], [], [], remaining)[0]:
                break
            data = stream.recv(2048)
            if (len(data) >= 42 and data[12:14] == b"\x08\x06"
                    and data[14:22] == struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2)
                    and data[28:32] == destination and data[32:38] == mac and data[38:42] == local):
                return result("online", "arp_responded")
    return result("unknown", "arp_no_response")


def udp(target, port):
    """UDP 回包或匹配本次报文的 ICMP port-unreachable 才能确认响应。"""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stream, \
            socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as icmp:
        stream.connect((target, port))
        local, local_port = stream.getsockname()
        try:
            stream.send(secrets.token_bytes(16))
        except ConnectionRefusedError:
            # Linux 也可能在发送时交付异步 ICMP 拒绝，仍属于有效的负向结果。
            return result("warning", "udp_port_closed")
        except OSError:
            # 路由或出站策略拒绝不能证明目标离线，保留明确的未知状态。
            return result("unknown", "udp_send_failed")
        deadline = time.monotonic() + 1.5
        while (remaining := deadline - time.monotonic()) > 0:
            readable = select.select([stream, icmp], [], [], remaining)[0]
            if stream in readable:
                try:
                    stream.recv(2048)
                    return result("online", "udp_responded")
                except ConnectionRefusedError:
                    return result("warning", "udp_port_closed")
                except OSError:
                    return result("unknown", "udp_receive_failed")
            if icmp in readable:
                packet, source = icmp.recvfrom(2048)
                header = (packet[0] & 15) * 4
                quoted = packet[header + 8:]
                if len(quoted) < 28 or source[0] != target:
                    continue
                inner = (quoted[0] & 15) * 4
                if (packet[header:header + 2] == b"\x03\x03" and quoted[9] == 17
                        and quoted[12:16] == socket.inet_aton(local)
                        and quoted[16:20] == socket.inet_aton(target)
                        and quoted[inner:inner + 4] == struct.pack("!HH", local_port, port)):
                    return result("warning", "udp_port_closed")
    return result("unknown", "udp_no_response")


def syn(target, port):
    """发送单次 TCP SYN 并验证反向四元组及 ACK；不完成应用连接。"""
    local = route_source(target)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
        reservation.bind((local, 0))
        source_port = reservation.getsockname()[1]
        sequence = secrets.randbits(32)
        tcp = struct.pack("!HHIIBBHHH", source_port, port, sequence, 0, 80, 2, 1024, 0, 0)
        pseudo = socket.inet_aton(local) + socket.inet_aton(target) + struct.pack("!BBH", 0, 6, len(tcp))
        tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp)) + tcp[18:]
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP) as stream:
            stream.sendto(tcp, (target, port))
            deadline = time.monotonic() + 1.5
            while (remaining := deadline - time.monotonic()) > 0:
                if not select.select([stream], [], [], remaining)[0]:
                    break
                packet, source = stream.recvfrom(2048)
                header = (packet[0] & 15) * 4
                if source[0] != target or len(packet) < header + 20 or packet[16:20] != socket.inet_aton(local):
                    continue
                response = packet[header:]
                remote_port, local_port, _, ack = struct.unpack("!HHII", response[:12])
                flags = response[13]
                if (remote_port, local_port, ack) != (port, source_port, (sequence + 1) & 0xffffffff):
                    continue
                if flags & 0x12 == 0x12:
                    return result("online", "syn_ack")
                if flags & 0x14 == 0x14:
                    return result("warning", "syn_reset")
    return result("unknown", "syn_no_response")


def validate(request):
    if not isinstance(request, dict) or set(request) != {"protocol", "target", "port", "requestId"}:
        raise ValueError("invalid_request")
    if request["protocol"] not in ("arp", "udp", "syn") or not allowed(request["target"]):
        raise ValueError("target_denied")
    if type(request["port"]) is not int or not 1 <= request["port"] <= 65535:
        raise ValueError("invalid_port")
    if not isinstance(request["requestId"], str) or len(request["requestId"]) != 36:
        raise ValueError("invalid_request_id")
    import uuid
    uuid.UUID(request["requestId"])
    return request


def serve():
    # systemd 创建私有目录；SO_PEERCRED 与目录权限分别约束调用方身份和可达性。
    path = os.environ["ADMS_PROBE_SOCKET"]
    caller = int(os.environ["ADMS_RDAEMON_UID"])
    if os.path.exists(path):
        os.unlink(path)
    slots = threading.BoundedSemaphore(4)

    def handle(connection):
        with connection:
            request_id = None
            try:
                deadline = time.monotonic() + 2
                data = bytearray()
                while b"\n" not in data and len(data) <= 1024:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise ValueError("request_timeout")
                    connection.settimeout(remaining)
                    chunk = connection.recv(1025 - len(data))
                    if not chunk:
                        break
                    data.extend(chunk)
                if len(data) > 1024 or not data.endswith(b"\n"):
                    raise ValueError("invalid_frame")
                request = validate(json.loads(data))
                request_id = request["requestId"]
                function = {"arp": arp, "udp": udp, "syn": syn}[request["protocol"]]
                outcome = function(request["target"]) if request["protocol"] == "arp" else function(request["target"], request["port"])
                reply = {"ok": True, "requestId": request_id, "probe": outcome}
            except (ValueError, OSError, KeyError, TypeError) as error:
                print(json.dumps({"error_kind": "device_probe_failed", "requestId": request_id,
                                  "exception": type(error).__name__, "errno": getattr(error, "errno", None)}),
                      file=sys.stderr, flush=True)
                reply = {"ok": False, "requestId": request_id}
            try:
                connection.sendall(json.dumps(reply).encode() + b"\n")
            except OSError:
                pass
            finally:
                slots.release()

    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener, \
            concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        listener.bind(path)
        os.chmod(path, 0o660)
        listener.listen(8)
        while True:
            connection, _ = listener.accept()
            _, uid, _ = struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if uid != caller or not slots.acquire(blocking=False):
                connection.close()
                continue
            pool.submit(handle, connection)


if __name__ == "__main__":
    serve()
