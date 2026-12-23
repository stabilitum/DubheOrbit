#!/usr/bin/env python3
"""仅 Linux CI：使用真实 guacd 和临时 TLS 服务核验证书策略，不连接真实设备。"""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import tempfile
import time


def receive_exact(connection, count):
    data = b""
    while len(data) < count:
        chunk = connection.recv(count - len(data))
        if not chunk:
            raise RuntimeError("临时服务握手提前结束")
        data += chunk
    return data


def send_instruction(connection, *elements):
    connection.sendall((",".join(f"{len(item)}.{item}" for item in elements) + ";").encode())


def read_instruction(connection):
    elements = []
    while True:
        length = b""
        while (character := receive_exact(connection, 1)) != b".":
            length += character
            if len(length) > 8 or not length.isdigit():
                raise RuntimeError("临时服务协议长度非法")
        elements.append(receive_exact(connection, int(length)).decode())
        separator = receive_exact(connection, 1)
        if separator == b";":
            return elements
        if separator != b",":
            raise RuntimeError("临时服务协议分隔符非法")


def serve_negotiation(listener, context, security):
    connection, _ = listener.accept()
    with connection:
        connection.settimeout(12)
        header = receive_exact(connection, 4)
        if header[:2] != b"\x03\x00":
            raise RuntimeError("临时 RDP 服务未收到 TPKT")
        negotiation = receive_exact(connection, int.from_bytes(header[2:], "big") - 4)
        if security == "rdp":
            # 传统服务器可以返回不含协商扩展的 X.224 确认；核实随后 MCS 中的 CS_SECURITY。
            connection.sendall(bytes.fromhex("0300000b06d00000000000"))
            tpkt = receive_exact(connection, 4)
            if tpkt[:2] != b"\x03\x00":
                raise RuntimeError("传统 RDP 未进入 MCS 握手")
            mcs = receive_exact(connection, int.from_bytes(tpkt[2:], "big") - 4)
            core = mcs.find(bytes.fromhex("01c0ea00"))
            if core < 0 or core + 146 > len(mcs):
                raise AssertionError("未收到完整的 TS_UD_CS_CORE")
            flags = int.from_bytes(mcs[core+144:core+146], "little")
            if flags & 0x0100 or not flags & 0x0002:
                raise AssertionError("无损会话应请求 32 位色且不声明有损图形管道")
            offset = mcs.find(bytes.fromhex("02c00c00"))
            return offset >= 0 and offset + 12 <= len(mcs) and bool(
                int.from_bytes(mcs[offset+4:offset+8], "little") & 2)
        selected = 2 if security == "nla" else 1
        offset = negotiation.find(b"\x01\x00\x08\x00")
        if offset < 0 or not (int.from_bytes(negotiation[offset+4:offset+8], "little") & selected):
            raise RuntimeError("客户端未提出目标要求的安全协议")
        # X.224 确认并选择 TLS；只有证书通过后客户端才发送 MCS 请求。
        connection.sendall(bytes.fromhex("030000130ed0000000000002000800") + selected.to_bytes(4, "little"))
        try:
            with context.wrap_socket(connection, server_side=True) as secured:
                data = secured.recv(4096)
                return data.startswith(b"\x30" if security == "nla" else b"\x03\x00")
        except (ssl.SSLError, ConnectionResetError):
            return False


def certificate_case(source, environment, folder, target_port, context, tofu, ignore, security="tls"):
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        guacd_port = reserved.getsockname()[1]
    with (folder / "guacd.log").open("w+") as log, socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", target_port))
        listener.listen(1)
        listener.settimeout(12)
        process = subprocess.Popen([str(source / "guacd/.libs/guacd"), "-f", "-b", "127.0.0.1",
                                    "-l", str(guacd_port), "-L", "debug"],
                                   env=environment, stdout=log, stderr=log, start_new_session=True)
        try:
            for _ in range(60):
                if process.poll() is not None:
                    raise RuntimeError("临时 guacd 启动失败")
                try:
                    with socket.create_connection(("127.0.0.1", guacd_port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                raise RuntimeError("临时 guacd 就绪超时")
            with ThreadPoolExecutor(max_workers=1) as executor:
                result = executor.submit(serve_negotiation, listener, context, security)
                with socket.create_connection(("127.0.0.1", guacd_port), timeout=12) as client:
                    send_instruction(client, "select", "rdp")
                    arguments = read_instruction(client)
                    assert arguments[0] == "args", arguments[0]
                    required = {"cert-name", "cert-tofu", "ignore-cert", "smartcard-certificate", "smartcard-private-key"}
                    assert required.issubset(arguments[1:]), "RDP 未声明完整的域登录和证书参数"
                    values = {"hostname": "127.0.0.1", "port": str(target_port),
                              "username": "fixture", "domain": "ADMS", "password": "fixture",
                              "force-lossless": "true", "security": security, "cert-tofu": str(tofu).lower(),
                              "ignore-cert": str(ignore).lower()}
                    send_instruction(client, "size", "640", "480", "96")
                    send_instruction(client, "audio")
                    send_instruction(client, "video")
                    send_instruction(client, "image", "image/png")
                    ordered = ["VERSION_1_5_0" if index == 0 and key.startswith("VERSION_")
                               else values.get(key, "") for index, key in enumerate(arguments[1:])]
                    send_instruction(client, "connect", *ordered)
                    return result.result(timeout=15)
        except Exception:
            log.flush()
            log.seek(0)
            print(log.read()[-14000:])
            raise
        finally:
            # 隔离 FreeRDP 失败后的自动重试，避免上一用例占用下一用例的 TLS 服务。
            # guacd 连接子进程自建进程组，但仍属于本用例 start_new_session 创建的 session。
            for entry in Path("/proc").iterdir():
                if not entry.name.isdigit():
                    continue
                pid = int(entry.name)
                try:
                    if pid != process.pid and os.getsid(pid) == process.pid:
                        os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            if process.poll() is None:
                process.kill()
            process.wait(timeout=5)


def main():
    root = Path(__file__).resolve().parents[2]
    source = root / "Plugins/baseConnection/src"
    with tempfile.TemporaryDirectory(prefix="adms-rdp-certificates-") as temporary:
        folder = Path(temporary)
        contexts = []
        for name in ("first", "changed"):
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                            "-keyout", str(folder / f"{name}.key"), "-out", str(folder / f"{name}.pem"),
                            "-subj", "/CN=127.0.0.1", "-days", "1", "-addext",
                            "subjectAltName=IP:127.0.0.1"], check=True, capture_output=True, timeout=15)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(folder / f"{name}.pem", folder / f"{name}.key")
            contexts.append(context)
        home = folder / "home"
        home.mkdir()
        # 此用例使用无 KDC 的虚构测试域。固定到未监听的本机 TCP 端口，避免域发现和外部 DNS 重试污染握手时限。
        with socket.socket() as unavailable_kdc:
            unavailable_kdc.bind(("127.0.0.1", 0))
            profile = folder / "krb5.conf"
            profile.write_text("[libdefaults]\n default_realm = ADMS\n dns_lookup_kdc = false\n"
                               " dns_lookup_realm = false\n rdns = false\n dns_canonicalize_hostname = false\n"
                               " udp_preference_limit = 1\n[realms]\n ADMS = {\n"
                               f"  kdc = 127.0.0.1:{unavailable_kdc.getsockname()[1]}\n }}\n", encoding="utf-8")
            environment = {**os.environ, "HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config"),
                           "KRB5_CONFIG": str(profile), "KRB5CCNAME": "FILE:" + str(folder / "ccache")}
            libraries = [source / name / ".libs" for name in
                         ("libguac", "common", "common-ssh", "terminal", "protocols/rdp")]
            environment["LD_LIBRARY_PATH"] = ":".join(map(str, [source.parent / "freerdp-runtime/lib", *libraries]))
            with socket.socket() as reserved:
                reserved.bind(("127.0.0.1", 0))
                target_port = reserved.getsockname()[1]
            cases = [(False, False, 0, False), (True, False, 0, True),
                     (True, False, 0, True), (True, False, 1, False),
                     (False, True, 1, True), (True, False, 1, False)]
            for index, (tofu, ignore, certificate, accepted) in enumerate(cases):
                actual = certificate_case(source, environment, folder, target_port,
                                          contexts[certificate], tofu, ignore)
                if actual != accepted:
                    print((folder / "guacd.log").read_text()[-14000:])
                    raise AssertionError(f"证书策略错误：tofu={tofu} ignore={ignore} changed={certificate}")
                # FreeRDP 3 按主机和端口保存 PEM；改证拒绝及临时忽略也不得覆盖首次信任。
                records = list(home.rglob(f"127.0.0.1_{target_port}.pem"))
                if index == 0:
                    assert not records, "严格校验失败后不应产生信任记录"
                else:
                    expected = ssl.PEM_cert_to_DER_cert((folder / "first.pem").read_text())
                    assert len(records) == 1 and ssl.PEM_cert_to_DER_cert(records[0].read_text()) == expected, \
                        "持久化的证书与该主机首次信任的证书不一致"
            # 使用已信任的临时证书；仅验证 TLS 后的首条 CredSSP 消息，不声称 AD 登录成功。
            for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                contexts[0].minimum_version = contexts[0].maximum_version = version
                if not certificate_case(source, environment, folder, target_port, contexts[0], True, False, "nla"):
                    raise AssertionError(f"强制 {version.name} 时没有开始 CredSSP 握手")
            if not certificate_case(source, environment, folder, target_port, None, False, False, "rdp"):
                raise AssertionError("传统 RDP 握手未声明 128 位加密支持")
    print("RDP 严格拒绝、首次信任持久化、重复连接、变更拒绝及显式忽略不改写信任通过")


if __name__ == "__main__":
    main()
