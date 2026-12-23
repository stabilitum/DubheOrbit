#!/usr/bin/env python3
"""ADMS CI orchestration helpers.

Complex contract and runtime checks live here so that YAML and shell wrappers only
select a stage. External system commands remain in the existing shell scripts.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import struct
import subprocess
import stat
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any


ROOT = Path(os.environ.get("CI_PROJECT_DIR", Path(__file__).resolve().parents[2]))
LOG_DIR = ROOT / ".ci-logs"
PLACEHOLDER = re.compile(r"__[A-Z0-9_]+__")


class CiError(RuntimeError):
    pass


def summary(stage: str, status: str, **details: Any) -> None:
    payload = {"stage": stage, "status": status, "commit": os.environ.get("CI_COMMIT_SHA", "")}
    payload.update(details)
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        (LOG_DIR / "summary.json").write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
    except PermissionError:
        print(json.dumps(payload, ensure_ascii=False), file=sys.stderr)


def fail(stage: str, message: str) -> None:
    summary(stage, "failed", error=message)
    raise CiError(message)


def run(command: list[str], *, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, cwd=ROOT, text=True, capture_output=True, timeout=timeout, check=False)


def contracts_ci() -> None:
    pipeline = (ROOT / ".gitlab-ci.yml").read_text(encoding="utf-8")
    if "merge_request_event" not in pipeline:
        fail("contracts:ci", "缺少 Merge Request pipeline 规则")
    sourced_helpers = {"compile.sh", "lib.sh", "after-job.sh", "webserver.sh"}
    for path in (ROOT / ".gitlab/scripts").glob("*.sh"):
        if path.name in sourced_helpers:
            continue
        if not re.search(r"set -E?euo pipefail", path.read_text(encoding="utf-8")):
            fail("contracts:ci", f"脚本缺少严格 Bash 模式：{path}")
    error_source = (ROOT / "RDaemon/src/error.rs").read_text(encoding="utf-8")
    for marker in ("sqlstate", "constraint", "table", "DatabaseContext"):
        if marker not in error_source:
            fail("contracts:ci", f"错误可观测性缺少结构化字段：{marker}")
    assets_service = (ROOT / "RDaemon/src/service/assets.rs").read_text(encoding="utf-8")
    for marker in ("find_node_in_tx", "find_credential_in_tx", "find_device_in_tx"):
        if marker not in assets_service:
            fail("contracts:ci", f"资产写路径缺少事务内读回：{marker}")
    for marker in ("node-local", "VIRTUAL_NODE_HOST", "VIRTUAL_NODE_PORT"):
        if marker not in assets_service:
            fail("contracts:ci", f"节点创建策略缺少后端强制合同：{marker}")
    database = (ROOT / "RDaemon/src/infrastructure/database.rs").read_text(encoding="utf-8")
    authz = (ROOT / "RDaemon/src/security/authz.rs").read_text(encoding="utf-8")
    migration = ROOT / "scripts/sql/20261106_audit_actor_display.postgres.sql"
    if "audit_context::scope" not in authz or "api.set_audit_context" not in database:
        fail("contracts:ci", "已认证操作人必须在事务内传入审计上下文")
    if not migration.is_file() or "actor_name" not in migration.read_text(encoding="utf-8"):
        fail("contracts:ci", "审计展示名迁移缺失")
    target_sources = {
        "RDaemon/src/modules/system.rs": ["/settings/connection-target-policy", "save_connection_target_policy"],
        "RDaemon/src/security/api_catalog.rs": ["/api/v1/system/settings/connection-target-policy"],
        "scripts/sql/seed.iam-catalog.postgres.sql": ["GET:/api/v1/system/settings/connection-target-policy", "POST:/api/v1/system/settings/connection-target-policy"],
        "RDaemon/src/service/system.rs": ["remote.connection.target_policy", "SYSTEM_SETTINGS_WRITE", ".validated()?"],
        "RDaemon/src/service/remote.rs": ["get_connection_target_policy", "policy.allows", "checked.ip"],
        "Web/src/lib/api/platform-policies.ts": ["允许网段", "拒绝网段", "connection-target-policy", "OpTokenScopes.systemSettingsWrite", "savePolicy"],
        "RDaemon/src/modules/assets.rs": ["/devices/ssh-host-key", "discover_ssh_host_key"],
        "Web/src/routes/(main)/(app)/assets/devices/-wizard.tsx": ["确认 SSH 主机身份", "确认并使用", "await discover(", "高级连接参数"],
        "Web/src/lib/api/device-wizard.ts": ["/ssh-host-key", "fingerprint", "/test-connection"],
    }
    for name, markers in target_sources.items():
        source = (ROOT / name).read_text(encoding="utf-8")
        for marker in markers:
            if marker not in source:
                fail("contracts:ci", f"目标策略消费链路缺失：{name}: {marker}")
    summary("contracts:ci", "success")


def contracts_idcl() -> None:
    conf = (ROOT / "conf.yml").read_text(encoding="utf-8")
    preflight = (ROOT / ".gitlab/scripts/preflight.sh").read_text(encoding="utf-8")
    placeholders = set(PLACEHOLDER.findall(conf))
    renderers = set(PLACEHOLDER.findall(preflight))
    missing = sorted(placeholders - renderers)
    if missing:
        fail("contracts:idcl", f"IDCL 占位符缺少渲染器：{missing}")
    if "__GENERATED_IDCL_EXECUTOR_HMAC__" not in conf:
        fail("contracts:idcl", "conf.yml 缺少 IDCL HMAC 占位符")
    if not (ROOT / "Plugins/idclExecutor/scripts/sql/schema.postgres.sql").is_file():
        fail("contracts:idcl", "缺少 IDCL 数据库 schema")
    for path in ("RDaemon/src/plugin/idcl_executor.rs", "Plugins/idclExecutor/src/executor.rs"):
        if "canonical_json_bytes" not in (ROOT / path).read_text(encoding="utf-8"):
            fail("contracts:idcl", f"控制脚本签名两端必须规范化 JSON：{path}")
    health = (ROOT / "RDaemon/src/http/health.rs").read_text(encoding="utf-8")
    client = (ROOT / "RDaemon/src/plugin/idcl_executor.rs").read_text(encoding="utf-8")
    executor = (ROOT / "Plugins/idclExecutor/src/executor.rs").read_text(encoding="utf-8")
    if ("timeout(timeout, client.health())" not in health or "client.list_scripts()" in health
            or not re.search(r"auth_ready\s*&&\s*idcl_ready", health)
            or 'self.exchange(json!({"action": "health"}))' not in client
            or "FROM data.idcl_scripts LIMIT 0" not in executor):
        fail("contracts:idcl", "就绪探测必须使用签名请求验证脚本表权限，不可读取脚本列表")
    summary("contracts:idcl", "success", placeholders=sorted(placeholders))


def contracts_permissions() -> None:
    scopes = (ROOT / "Web/src/security/op-token-scopes.ts").read_text(encoding="utf-8")
    required = ("idclScriptWrite", "idclScriptDelete", "idclScriptTest")
    missing = [name for name in required if name not in scopes]
    if missing:
        fail("contracts:permissions", f"前端缺少 IDCL scope：{missing}")
    backend = (ROOT / "RDaemon/src/security/op_token_scope.rs").read_text(encoding="utf-8")
    expected = {}
    for const, value in re.findall(r'^pub const (\w+): &str = "([^"]+)";', backend, re.M):
        head, *tail = const.lower().split("_")
        expected[head + "".join(part.capitalize() for part in tail)] = value
    actual = dict(re.findall(r"^\s*(\w+): ['\"]([^'\"]+)['\"]", scopes, re.M))
    if not expected or actual != expected:
        fail("contracts:permissions", "前后端静态操作票据用途不一致")
    summary("contracts:permissions", "success", scopes=len(expected))


def contracts_deployment() -> None:
    deploy = (ROOT / ".gitlab/scripts/deploy.sh").read_text(encoding="utf-8")
    # 冷启动时先挂载可写目录，不能依赖服务自己的 ExecStartPre 首次创建。
    systemd = ROOT / ".gitlab/systemd"
    rules = (systemd / "adms-ipc.conf").read_text(encoding="utf-8").splitlines()
    expected = set()
    for unit in systemd.glob("*.service.template"):
        for line in unit.read_text(encoding="utf-8").splitlines():
            if line.startswith("ExecStartPre=+/usr/bin/install -d -o "):
                fields = line.split()
                if len(fields) == 9 and fields[-1].startswith("/run/devicemanage/"):
                    expected.add(f"d {fields[8]} {fields[7]} {fields[3]} {fields[5]} -")
    actual = [line for line in rules if line and not line.startswith("#")]
    if sorted(actual) != sorted(expected) or not expected:
        fail("contracts:deployment", "IPC 预创建目录与服务的路径、属主、组或权限不一致")
    create = deploy.find("as_root systemd-tmpfiles --create /etc/tmpfiles.d/adms-ipc.conf")
    if not 0 < create < deploy.find("run_section systemd_install") < deploy.find("run_section restricted_activation"):
        fail("contracts:deployment", "必须在激活服务前应用 IPC 目录规则")
    activate = (ROOT / ".gitlab/scripts/adms-activate.template").read_text(encoding="utf-8")
    nginx = (ROOT / "scripts/nginx/adms-v1.conf.template").read_text(encoding="utf-8")
    for marker in ("activation-manifest.py", "runtime_probe", "healthz/live", "healthz/ready"):
        if marker not in deploy:
            fail("contracts:deployment", f"部署脚本缺少运行态检查：{marker}")
    for marker in ("SNMP_SOCKET_DIR", "prepare_runtime_directories", "adms-rdaemon-snmp"):
        if marker not in activate:
            fail("contracts:deployment", f"激活助手缺少 SNMP IPC 目录预创建合同：{marker}")
    units = {
        "auth": (ROOT / ".gitlab/systemd/adms-identity-executor.service.template").read_text(encoding="utf-8"),
        "idcl": (ROOT / ".gitlab/systemd/adms-idcl-executor.service.template").read_text(encoding="utf-8"),
        "storage": (ROOT / ".gitlab/systemd/adms-storage-executor.service.template").read_text(encoding="utf-8"),
        "notification": (ROOT / ".gitlab/systemd/adms-notification-executor.service.template").read_text(encoding="utf-8"),
        "gateway": (ROOT / ".gitlab/systemd/adms-base-connection-gateway.service.template").read_text(encoding="utf-8"),
        "snmp-watcher": (ROOT / ".gitlab/systemd/adms-snmp-watcher.service.template").read_text(encoding="utf-8"),
        "snmp-executor": (ROOT / ".gitlab/systemd/adms-snmp-executor.service.template").read_text(encoding="utf-8"),
    }
    required_unit_markers = {
        "auth": (
            "ExecStartPre=+/usr/bin/install -d -o adms-auth -g adms-auth-client -m 0750 /run/devicemanage/identity-executor",
            "ExecStartPre=+/usr/bin/chown adms-auth:adms-auth-client /run/devicemanage/identity-executor",
            "ExecStartPre=+/usr/bin/chmod 0750 /run/devicemanage/identity-executor",
        ),
        "idcl": (
            "ExecStartPre=+/usr/bin/install -d -o adms-idcl -g adms-idcl-client -m 0750 /run/devicemanage/idcl-executor",
            "ExecStartPre=+/usr/bin/chown adms-idcl:adms-idcl-client /run/devicemanage/idcl-executor",
            "ExecStartPre=+/usr/bin/chmod 0750 /run/devicemanage/idcl-executor",
        ),
        "notification": (
            "ExecStartPre=+/usr/bin/install -d -o adms-notify -g adms-notify-client -m 0750 /run/devicemanage/notification-executor",
            "ExecStartPre=+/usr/bin/chown adms-notify:adms-notify-client /run/devicemanage/notification-executor",
            "ExecStartPre=+/usr/bin/chmod 0750 /run/devicemanage/notification-executor",
        ),
        "gateway": (
            "ExecStartPre=+/usr/bin/install -d -o adms-gateway -g adms-gateway-web -m 0750 /run/devicemanage/gateway",
            "ExecStartPre=+/usr/bin/chown adms-gateway:adms-gateway-web /run/devicemanage/gateway",
            "ExecStartPre=+/usr/bin/chmod 0750 /run/devicemanage/gateway",
            "ReadWritePaths=/run/devicemanage/gateway /run/devicemanage/gateway-test",
            "ExecStartPre=+/usr/bin/install -d -o adms-gateway -g adms-gateway-test-client -m 2770 /run/devicemanage/gateway-test",
            "ExecStartPre=+/usr/bin/chmod 2770 /run/devicemanage/gateway-test",
        ),
        "snmp-watcher": (
            "ExecStartPre=+/usr/bin/install -d -o adms-snmp -g adms-rdaemon-snmp -m 0750 /run/devicemanage/snmp-watcher",
            "ExecStartPre=+/usr/bin/chown adms-snmp:adms-rdaemon-snmp /run/devicemanage/snmp-watcher",
            "ExecStartPre=+/usr/bin/chmod 0750 /run/devicemanage/snmp-watcher",
        ),
        "snmp-executor": (
            "ExecStartPre=+/usr/bin/install -d -o adms-snmp -g adms-rdaemon-snmp -m 0750 /run/devicemanage/snmp-watcher",
            "ExecStartPre=+/usr/bin/chown adms-snmp:adms-rdaemon-snmp /run/devicemanage/snmp-watcher",
            "ExecStartPre=+/usr/bin/chmod 0750 /run/devicemanage/snmp-watcher",
        ),
    }
    for name, markers in required_unit_markers.items():
        for marker in markers:
            if marker not in units[name]:
                fail("contracts:deployment", f"{name} unit 缺少固定运行目录权限收敛：{marker}")
        if "RuntimeDirectoryGroup=" in units[name]:
            fail("contracts:deployment", f"{name} unit 使用当前 systemd 不兼容的 RuntimeDirectoryGroup")
    if "RuntimeDirectory=devicemanage/gateway" in units["gateway"]:
        fail("contracts:deployment", "gateway unit 不得使用 RuntimeDirectory，目录属性必须由 root 显式收敛")
    for name in ("snmp-watcher", "snmp-executor"):
        if "RuntimeDirectory=devicemanage/snmp-watcher" in units[name]:
            fail(
                "contracts:deployment",
                f"{name} unit 不得使用共享 RuntimeDirectory，目录属性必须由 root 显式收敛",
            )
    for name in ("idcl", "storage", "notification"):
        if re.search(r"^RuntimeDirectory=devicemanage/", units[name], re.MULTILINE):
            fail(
                "contracts:deployment",
                f"{name} unit 不得使用 RuntimeDirectory，目录属性必须由 root 显式收敛",
            )
    if "RuntimeDirectory=devicemanage/identity-executor" in units["auth"]:
        fail("contracts:deployment", "auth unit 不得使用主组创建 RuntimeDirectory")
    if "map $http_x_request_id $adms_request_id" not in nginx:
        fail("contracts:deployment", "Nginx 缺少客户端 X-Request-ID 透传映射")
    if "proxy_set_header X-Request-ID $request_id" in nginx:
        fail("contracts:deployment", "Nginx 不得覆盖客户端 X-Request-ID")
    storage_client = (ROOT / "RDaemon/src/service/storage_executor.rs").read_text(encoding="utf-8")
    storage_state = (ROOT / "RDaemon/src/state.rs").read_text(encoding="utf-8")
    if "config.storage_executor.socket_path" not in storage_state or "set_socket_path" not in storage_state:
        fail("contracts:deployment", "StorageExecutor socketPath 缺少配置消费链路")
    smoke = (ROOT / ".gitlab/ci/deploy.yml").read_text(encoding="utf-8")
    for socket_marker in (
        "identity-executor/control.sock",
        "idcl-executor/control.sock",
        "storage-executor/control.sock",
        "notification-executor/control.sock",
        "snmp-watcher/worker.sock",
        "snmp-watcher/executor.sock",
    ):
        if socket_marker not in smoke:
            fail("contracts:deployment", f"deploy:smoke 缺少执行面 socket：{socket_marker}")
    if "ci.py smoke sockets" not in smoke or "ci.py smoke idcl-db" not in smoke:
        fail("contracts:deployment", "deploy:smoke 缺少真实执行面 socket 检查")
    if "sudo -n -u adms-rdaemon python3 .gitlab/scripts/ci.py smoke gateway-test" not in smoke:
        fail("contracts:deployment", "必须以 RDaemon 身份验证试连 socket 组权限和协议响应")
    if "sudo -n -u adms-gateway python3 .gitlab/scripts/ci.py smoke recording-ingest" not in smoke:
        fail("contracts:deployment", "必须以 Gateway 身份检查权威录像入口权限")
    webserver = (ROOT / ".gitlab/scripts/webserver.sh").read_text(encoding="utf-8")
    for marker in ("adms_web_verify_static_assets", "__adms_missing_probe__", "immutable", "no-cache"):
        if marker not in webserver:
            fail("contracts:deployment", f"Web 静态资源运行态校验缺少：{marker}")
    for name in ("nginx", "apache-tls"):
        template = (ROOT / f".gitlab/webserver/adms-{name}.conf.template").read_text(encoding="utf-8")
        for marker in ("Cache-Control", "31536000", "immutable"):
            if marker not in template:
                fail("contracts:deployment", f"{name} 模板缺少静态资源缓存合同：{marker}")
    nginx_template = (ROOT / ".gitlab/webserver/adms-nginx.conf.template").read_text(encoding="utf-8")
    if "location /web-static/" not in nginx_template or "try_files $uri =404" not in nginx_template:
        fail("contracts:deployment", "Nginx 缺少 assets 真实 404 终止规则")
    apache_tls = (ROOT / ".gitlab/webserver/adms-apache-tls.conf.template").read_text(encoding="utf-8")
    if "REQUEST_URI} ^/web-static/" not in apache_tls or "R=404" not in apache_tls:
        fail("contracts:deployment", "Apache TLS 缺少 assets 真实 404 终止规则")
    summary("contracts:deployment", "success")


def check_socket(path: str, *, connect_only: bool = False, max_frame: int = 65536) -> None:
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(3)
    try:
        client.connect(path)
        if not connect_only:
            client.sendall(b"{}\n")
            response = client.recv(max_frame + 1)
            if len(response) > max_frame:
                raise CiError(f"socket 响应超过上限：{path}")
    finally:
        client.close()


def smoke_sockets() -> None:
    paths = [p for p in os.environ.get("ADMS_SMOKE_SOCKETS", "").split(":") if p]
    if not paths:
        fail("smoke:sockets", "ADMS_SMOKE_SOCKETS 为空，禁止空 smoke 判定成功")
    checked: list[str] = []
    for path in paths:
        if not os.path.exists(path):
            fail("smoke:sockets", f"socket 不存在：{path}")
        check_socket(path, connect_only=True)
        checked.append(path)
    summary("smoke:sockets", "success", sockets=checked)


def smoke_gateway_test() -> None:
    """以真实 RDaemon 身份检查权限及完整试连报文；无效协议不连接任何目标设备。"""
    import grp
    import pwd

    stage = "smoke:gateway-test"
    path = "/run/devicemanage/gateway-test/test-control.sock"
    if os.geteuid() != pwd.getpwnam("adms-rdaemon").pw_uid:
        fail(stage, "试连探针必须以 adms-rdaemon 身份运行")
    metadata = os.stat(path, follow_symlinks=False)
    expected_gid = grp.getgrnam("adms-gateway-test-client").gr_gid
    if not stat.S_ISSOCK(metadata.st_mode) or metadata.st_gid != expected_gid or stat.S_IMODE(metadata.st_mode) != 0o660:
        fail(stage, "试连 socket 类型、属组或权限不符合合同")
    parent = os.stat(str(Path(path).parent), follow_symlinks=False)
    if not stat.S_ISDIR(parent.st_mode) or parent.st_gid != expected_gid or stat.S_IMODE(parent.st_mode) != 0o2770:
        fail(stage, "试连目录必须以 setgid 继承专用客户端组")
    request = {"requestId": str(uuid.uuid4()), "params": {
        "protocol": "adms-smoke-invalid", "values": {}, "width": 800, "height": 600, "dpi": 96,
    }}
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(5)
        client.connect(path)
        client.sendall(json.dumps(request).encode("utf-8") + b"\n")
        response = bytearray()
        while b"\n" not in response:
            chunk = client.recv(512)
            if not chunk or len(response) + len(chunk) > 4096:
                fail(stage, "试连响应提前关闭或超过上限")
            response.extend(chunk)
    payload = json.loads(response.split(b"\n", 1)[0])
    if payload != {"ok": False, "errorKind": "handshake_failed"}:
        fail(stage, "试连通道未返回预期的受控失败响应")
    summary(stage, "success", connected=True, peer_verified=True, framed_response=True)
    # 仅测试机固定 HTTPS 端口；验证独立执行面的新探测合同，不创建远程会话。
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(5)
        client.connect(path)
        client.sendall(json.dumps({"requestId": str(uuid.uuid4()), "probe": {
            "target": "192.168.40.60:443", "http": False, "https": False,
        }}).encode("utf-8") + b"\n")
        response = bytearray()
        while b"\n" not in response:
            chunk = client.recv(512)
            if not chunk or len(response) + len(chunk) > 4096:
                fail(stage, "设备探测响应提前关闭或超过上限")
            response.extend(chunk)
    payload = json.loads(response.split(b"\n", 1)[0])
    if payload.get("ok") is not True or payload.get("probe") != {"status": "online", "reason": "tcp_connected"}:
        fail(stage, "Gateway 不能探测测试机 HTTPS 端口")
    summary("smoke:device-probe", "success", protocol="tcp", target="192.168.40.60:443")


def web_probe_host() -> str:
    host = Path("/etc/adms/web-probe/host").read_text(encoding="ascii").strip()
    if len(host) > 253 or not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?", host):
        raise CiError("HTTPS 探针服务身份无效")
    return host


def web_probe_policy(host: str, policy_file: Path) -> str:
    try:
        policy = policy_file.read_text(encoding="ascii").strip()
    except FileNotFoundError:
        return "system-ca"
    if policy == "system-ca" or (policy == "test-pinned" and host == "192.168.40.60"):
        return policy
    raise CiError("HTTPS 探针策略或测试机地址无效")


def web_probe_request(host: str, path: str, *, port: int = 443,
                      trust_file: str | None = None, public_key: str = "/etc/adms/web-probe/public-key.pem",
                      policy_file: Path = Path("/etc/adms/web-probe/tls-policy"),
                      body: bytes | None = None,
                      request_id: str | None = None) -> tuple[int, str, bytes]:
    """通过回环连接访问已部署的 TLS 身份，保留 401 等业务响应。"""
    command = [
        "curl", "--disable", "--silent", "--show-error", "--proto", "=https", "--noproxy", "*",
        "--connect-timeout", "3", "--max-time", "10", "--max-filesize", "65536",
        "--pinnedpubkey", public_key, "--connect-to", f"{host}:{port}:127.0.0.1:{port}",
        "--header", "Accept: application/json", "--write-out", "\n%{http_code} %{content_type}",
    ]
    if web_probe_policy(host, policy_file) == "test-pinned":
        command.append("--insecure")
    elif trust_file is not None:
        command.extend(["--cacert", trust_file])
    if body is not None:
        command.extend(["--header", "Content-Type: application/jose", "--data-binary", "@-"])
    if request_id is not None:
        command.extend(["--header", f"X-Request-ID: {uuid.UUID(request_id)}"])
    response = subprocess.run([*command, f"https://{host}:{port}{path}"], input=body,
                              capture_output=True, timeout=12, check=False)
    if response.returncode:
        raise CiError(f"HTTPS 探针传输失败，curl 退出码 {response.returncode}")
    payload, sep, metadata = response.stdout.rpartition(b"\n")
    status, _, content_type = metadata.partition(b" ")
    if not sep or len(payload) > 65536 or len(status) != 3 or not status.isdigit():
        raise CiError("HTTPS 探针响应无效")
    return int(status), content_type.decode("ascii", errors="replace").lower(), payload


def read_web_readiness() -> dict[str, Any]:
    status, _, payload = web_probe_request(web_probe_host(), "/healthz/ready")
    if status != 200:
        raise CiError(f"HTTPS 就绪探针返回 {status}")
    return json.loads(payload)


def smoke_idcl_db() -> None:
    socket_path = os.environ.get("IDCL_EXECUTOR_CONTROL_SOCKET", "/run/devicemanage/idcl-executor/control.sock")
    if not os.path.exists(socket_path):
        fail("smoke:idcl-db", f"IDCL Executor socket 不存在：{socket_path}")
    try:
        check_socket(socket_path, connect_only=True)
    except (OSError, CiError) as error:
        fail("smoke:idcl-db", f"IDCL Executor socket 不可连接：{error}")
    try:
        payload = read_web_readiness()
        if payload.get("code") != 0 or payload.get("data", {}).get("idcl_executor") != "ready":
            fail("smoke:idcl-db", "RDaemon 签名调用控制脚本列表失败")
    except (CiError, OSError, ValueError) as error:
        fail("smoke:idcl-db", f"控制脚本签名与数据库探针失败：{type(error).__name__}")
    directory = subprocess.check_output(
        ["systemctl", "show", "adms-idcl-executor.service", "-p", "WorkingDirectory", "--value"],
        text=True, timeout=5,
    ).strip()
    runner = Path(directory) / "Plugins/AnsibleRunner/run.py"
    if not runner.is_absolute() or not runner.is_file():
        fail("smoke:idcl-db", "当前 Release 未安装 Ansible 运行时")
    with tempfile.TemporaryDirectory(prefix="adms-ansible-smoke-") as work:
        subprocess.run(["/usr/bin/python3", "-ISB", str(runner), "384"], cwd=work, check=True,
                       input=b'[{"hosts":"localhost","gather_facts":false,"tasks":[{"assert":{"that":["1 == 1"]}}]}]',
                       timeout=30, env={"LANG":"C.UTF-8", "PATH":"/usr/bin:/bin"})
    status, _, payload = web_probe_request(web_probe_host(), "/api/v1/public/runtime-ui-settings")
    settings = json.loads(payload)
    defaults = {"layoutMode": "left-top", "showTagsView": True, "showLogo": True, "showFooter": True,
                "showThemeSwitch": True, "showScreenfull": True, "showSearchMenu": True, "cacheTagsView": False,
                "showGreyMode": False, "showColorWeakness": False, "greyDates": []}
    if status != 200 or settings.get("code") != 0 or settings.get("data", {}).get("layout") != defaults:
        fail("smoke:idcl-db", "新部署返回的全局布局与默认策略不一致")
    summary("smoke:idcl-db", "success", socket=socket_path, connected=True, signed_list=True,
            ansible_release=True, layout_defaults=True)


def smoke_jwe() -> None:
    """使用浏览器兼容的 WebCrypto 生成 JWE；取公钥与提交密文均经过同一受信入口。"""
    host = web_probe_host()
    status, media_type, payload = web_probe_request(host, "/api/v1/public/jwe-key")
    if status != 200 or not media_type.startswith("application/json"):
        fail("smoke:jwe", f"JWE 公钥响应无效，HTTP {status}")
    encoded = subprocess.run(
        ["node", str(ROOT / ".gitlab/scripts/jwe-smoke.mjs")], cwd=ROOT, input=payload,
        capture_output=True, timeout=10, check=False,
    )
    if encoded.returncode:
        fail("smoke:jwe", "WebCrypto 生成登录 JWE 失败")
    envelope = json.loads(encoded.stdout)
    status, media_type, payload = web_probe_request(
        host, "/api/v1/auth/login", body=envelope["compact"].encode("ascii"), request_id=envelope["requestId"],
    )
    if status != 401 or not media_type.startswith("application/json"):
        fail("smoke:jwe", f"登录探针预期收到 JSON 401，实际 HTTP {status}")
    result = json.loads(payload)
    if result.get("code") != 401 or any(reason in payload for reason in (
        b"invalid encrypted request", b"encrypted request was already used",
    )):
        fail("smoke:jwe", "登录探针未到达预期的业务拒绝")
    summary("smoke:jwe", "success", http_status=status, jwe="decrypted")


def smoke_identity_executor() -> None:
    """通过反向代理验证 RDaemon 到 IdentityExecutor 的真实 health action。"""
    for attempt in range(16):
        if attempt:
            time.sleep(1)
        try:
            payload = read_web_readiness()
        except (CiError, OSError, ValueError) as error:
            fail("smoke:identity-executor", f"readiness 探针失败：{type(error).__name__}")
        data = payload.get("data", {})
        if payload.get("code") != 0 or data.get("identity_executor") != "ready":
            fail("smoke:identity-executor", "IdentityExecutor 未就绪")
        if data.get("read_models") == "ready" and data.get("redis") == "ready":
            summary("smoke:identity-executor", "success", identity_executor="ready", redis="ready", read_models="ready")
            return
    fail("smoke:identity-executor", "安全 Redis 或常驻读取投影未就绪")


def smoke_snmp_relay() -> None:
    """以 relay 身份验证服务最终配置的双库认证及函数权限，不领取或写入事件。"""
    import pwd

    stage = "smoke:snmp-relay"
    if os.geteuid() != pwd.getpwnam("adms-snmp-relay").pw_uid:
        fail(stage, "relay 探针必须以专用运行身份执行")
    unit = Path("/etc/systemd/system/adms-snmp-audit-relay.service")
    config = unit.read_text(encoding="utf-8")
    environment = os.environ.copy()
    for name in ("ADMS_SNMP_RELAY_MAIN_PASSWORD_FILE", "ADMS_SNMP_RELAY_SNMP_PASSWORD_FILE"):
        matches = re.findall(rf"^Environment={name}=(/[^\r\n]+)$", config, re.MULTILINE)
        if len(matches) != 1:
            fail(stage, "relay 最终服务配置缺失或重复")
        environment[name] = matches[0]
    commands = re.findall(r"^ExecStart=(/[^\r\n]+/snmp-audit-relay)$", config, re.MULTILINE)
    if len(commands) != 1:
        fail(stage, "relay 服务入口不符合合同")
    result = subprocess.run([commands[0], "--check"], env=environment, capture_output=True,
                            text=True, timeout=20, check=False)
    if result.returncode:
        fail(stage, "relay 双库连接或最小权限检查失败；请查看 relay 服务的稳定原因码")
    summary(stage, "success", databases=2, permissions="execute-only")


def smoke_guacd_args() -> None:
    """用 Gateway 的真实系统身份协商四种驱动，只发 select，不指定任何设备。"""
    import pwd

    stage = "smoke:guacd-args"
    if os.geteuid() != pwd.getpwnam("adms-gateway").pw_uid:
        fail(stage, "必须以 Gateway 身份执行")
    for protocol in ("ssh", "telnet", "vnc", "rdp"):
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(5)
            client.connect("/run/devicemanage/guacd/guacd.sock")
            _, uid, _ = struct.unpack("3i", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            if uid != pwd.getpwnam("adms-guacd").pw_uid:
                fail(stage, "guacd 身份不符")
            client.sendall(f"6.select,{len(protocol)}.{protocol};".encode())
            frame = bytearray()
            deadline = time.monotonic() + 5
            while b";" not in frame:
                chunk = client.recv(4096)
                if not chunk or len(frame) + len(chunk) > 32768 or time.monotonic() > deadline:
                    fail(stage, f"{protocol} 无有效握手响应")
                frame.extend(chunk)
            args = frame.split(b";", 1)[0].split(b",")
            if args[0] != b"4.args" or b"8.hostname" not in args or b"4.port" not in args or len(args) > 257:
                fail(stage, f"{protocol} 驱动参数不完整")
            for field in args[1:]:
                length, _, name = field.partition(b".")
                if length != str(len(name)).encode() or not re.fullmatch(rb"[a-zA-Z0-9_-]{1,64}", name):
                    fail(stage, f"{protocol} 参数与录像合同不兼容")
            summary(stage, "success", protocol=protocol, arguments=len(args) - 1)


def smoke_recording_ingest() -> None:
    """以真实 Gateway 身份检查入口 DAC 与 manager peer，禁止 root 掩盖组权限错误。"""
    import grp
    import pwd

    stage = "smoke:recording-ingest"
    if os.geteuid() != pwd.getpwnam("adms-gateway").pw_uid:
        fail(stage, "录像入口探针必须以 Gateway 身份执行")
    path = "/run/devicemanage/recordings-tap/tap.sock"
    expected_gid = grp.getgrnam("adms-recordings-client").gr_gid
    expected_uid = pwd.getpwnam("adms-recordings").pw_uid
    metadata = os.lstat(path)
    if not stat.S_ISSOCK(metadata.st_mode) or metadata.st_gid != expected_gid or metadata.st_uid != expected_uid:
        fail(stage, "录像入口 socket 类型或所有权不符合合同")
    if stat.S_IMODE(metadata.st_mode) != 0o660:
        fail(stage, "录像入口 socket 权限必须为 0660")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(3)
        client.connect(path)
        _, peer_uid, _ = struct.unpack("3i", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if peer_uid != expected_uid:
            fail(stage, "录像入口 peer 身份错误")
    summary(stage, "success", connected=True, peer_verified=True, client="adms-gateway")


def smoke_recordings() -> None:
    """验证经代理的录像就绪状态；心跳只会在真实绘制与编码启动探针通过后发送。"""
    stage = "smoke:recordings"
    payload = read_web_readiness()
    if payload.get("code") != 0 or payload.get("data", {}).get("recordings_manager") != "ready":
        fail(stage, "录像执行面未启用或真实媒体启动探针未通过")
    summary(stage, "success", media_startup_probe="render-encode-fmp4", control_heartbeat="ready")


def smoke_raw_probes() -> None:
    """真实控制面身份访问独立 raw 探测服务；仅探测 GitLab 测试网地址。"""
    import pwd

    if os.geteuid() != pwd.getpwnam("adms-rdaemon").pw_uid:
        fail("smoke:raw-probes", "探针必须以控制面身份执行")
    target = os.environ.get("ADMS_PROBE_SMOKE_TARGET", "192.168.40.210")
    for protocol in ("syn", "arp", "udp"):
        identifier = str(uuid.uuid4())
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(4)
            client.connect("/run/devicemanage/device-probe/control.sock")
            client.sendall(json.dumps({"requestId": identifier, "protocol": protocol, "target": target,
                                       "port": 443 if protocol == "syn" else 33434}).encode() + b"\n")
            response = bytearray()
            while b"\n" not in response:
                chunk = client.recv(512)
                if not chunk or len(response) + len(chunk) > 4096:
                    fail("smoke:raw-probes", "探测响应合同无效")
                response.extend(chunk)
        payload = json.loads(response)
        if payload.get("ok") is not True or payload.get("requestId") != identifier:
            fail("smoke:raw-probes", f"{protocol} 执行失败")
        observation = payload.get("probe", {})
        if protocol == "syn" and observation != {"status": "online", "reason": "syn_ack"}:
            fail("smoke:raw-probes", "真实 SYN/ACK 探针失败")
        if observation.get("status") not in ("online", "warning", "unknown"):
            fail("smoke:raw-probes", "探测状态无效")
        summary("smoke:raw-probes", "success", protocol=protocol, reason=observation.get("reason"))


def activate() -> None:
    command = ["bash", str(ROOT / ".gitlab/scripts/deploy.sh")]
    result = run(command, timeout=int(os.environ.get("CI_ACTIVATE_TIMEOUT", "1800")))
    (LOG_DIR / "activate.stdout.log").write_text(result.stdout, encoding="utf-8")
    (LOG_DIR / "activate.stderr.log").write_text(result.stderr, encoding="utf-8")
    if result.returncode:
        fail("activate", f"部署激活失败，退出码 {result.returncode}")
    summary("activate", "success")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("group", choices=("contracts", "smoke", "activate"))
    parser.add_argument("target", nargs="?", default="")
    args = parser.parse_args()
    handlers = {
        ("contracts", "ci"): contracts_ci,
        ("contracts", "idcl"): contracts_idcl,
        ("contracts", "permissions"): contracts_permissions,
        ("contracts", "deployment"): contracts_deployment,
        ("smoke", "sockets"): smoke_sockets,
        ("smoke", "gateway-test"): smoke_gateway_test,
        ("smoke", "idcl-db"): smoke_idcl_db,
        ("smoke", "jwe"): smoke_jwe,
        ("smoke", "identity-executor"): smoke_identity_executor,
        ("smoke", "snmp-relay"): smoke_snmp_relay,
        ("smoke", "recordings"): smoke_recordings,
        ("smoke", "recording-ingest"): smoke_recording_ingest,
        ("smoke", "guacd-args"): smoke_guacd_args,
        ("smoke", "raw-probes"): smoke_raw_probes,
        ("activate", ""): activate,
    }
    handler = handlers.get((args.group, args.target))
    if handler is None:
        parser.error("未知 CI 子命令")
    try:
        handler()
    except (CiError, OSError, subprocess.SubprocessError) as error:
        print(f"[adms-ci][error] {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
