"""仅在浏览器作业的私有 tmpfs 中生成一次性配置。"""

import base64
import hashlib
import json
import os
from pathlib import Path
from secrets import token_hex


def write(name, value):
    with Path(name).open("x", encoding="utf-8") as output:
        json.dump(value, output)


def encode(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


if Path.cwd() != Path("/tmp/config") or not Path("/fixture/auth-template.json").is_file():
    raise SystemExit("缺少浏览器作业的独立配置目录")
os.umask(0o077)
der = Path("public.der").read_bytes()
point = der[-65:]
if len(der) != 91 or point[0] != 4:
    raise SystemExit("作业公钥不是预期的 P-256 公钥")
kid = encode(hashlib.sha256(der).digest())
write("public.jwk", {
    "kty": "EC", "crv": "P-256", "x": encode(point[1:33]), "y": encode(point[33:]),
    "kid": kid, "alg": "ECDH-ES", "use": "enc", "key_ops": ["deriveKey", "deriveBits"],
})
auth_secret = token_hex(32)
session_secret = token_hex(32)
storage_secret = token_hex(32)
storage = json.loads(Path("/fixture/storage-template.json").read_text(encoding="utf-8"))
storage["database"]["url"] = f"postgres://adms_storage_app:{os.environ['STORAGE_PW']}@127.0.0.1:5432/adms_storage"
storage["storage"]["localRoot"] = "/tmp/storage"
storage["security"]["callerSecrets"] = {"adms-rdaemon": storage_secret, "adms-recordings": token_hex(32)}
write("storage.json", storage)
snmp_secret = token_hex(32)
snmp = json.loads(Path("/fixture/snmp-template.json").read_text(encoding="utf-8"))
snmp["database"]["url"] = f"postgres://adms_snmp_app:{os.environ['SNMP_PW']}@127.0.0.1:5432/adms_snmp"
snmp["security"]["callerSecrets"]["adms-rdaemon"] = snmp_secret
snmp["credentialKeyPath"] = "/tmp/config/snmp.key"
with Path("snmp.key").open("x", encoding="ascii") as credential:
    credential.write(token_hex(32))
write("snmp.json", snmp)
idcl_secret = token_hex(32)
idcl = json.loads(Path("/fixture/idcl-template.json").read_text(encoding="utf-8"))
idcl["database"]["url"] = f"postgres://adms_idcl_app:{os.environ['IDCL_PW']}@127.0.0.1:5432/adms_idcl"
idcl["security"]["callerSecrets"]["adms-rdaemon"] = idcl_secret
write("idcl.json", idcl)
with Path("notification.credential").open("x", encoding="ascii") as credential:
    credential.write(token_hex(32))
auth = json.loads(Path("/fixture/auth-template.json").read_text(encoding="utf-8"))
auth["database"]["url"] = f"postgres://adms_auth_app:{os.environ['AUTH_PW']}@127.0.0.1:5432/device_manage"
auth["security"].update(hmacSecret=auth_secret, sessionDigestSecret=session_secret, gatewayHmacSecret=token_hex(32))
auth["authentication"].update(maxConcurrentPasswordChecks=4, maxFailedAttempts=3, failureWindowSeconds=600, lockSeconds=900)
write("auth.json", auth)
write("bootstrap.json", {
    "tenantId": os.environ["E2E_SYSTEM_TENANT"], "principalId": "user-bootstrap-admin", "username": os.environ["E2E_PLATFORM_USERNAME"],
    "credentialVersion": 1, "enabled": True, "password": os.environ["E2E_PLATFORM_PASSWORD"],
})
write("rdaemon.json", {
    "app": {"env": "ci"},
    "database": {"postgres": {"host": "127.0.0.1", "port": 5432, "database": "device_manage",
                              "username": "AuroraDVM_User", "password": os.environ["CORE_PW"], "ssl": {"mode": "disabled"}}},
    "redis": {"enabled": True, "host": "127.0.0.1", "port": 6379,
              "username": "rdaemon", "password": os.environ["CACHE_SECURITY_PW"]},
    "readRedis": {"enabled": True, "host": "127.0.0.1", "port": 6380,
                  "username": "rdaemon", "password": os.environ["CACHE_READ_PW"]},
    "backend": {
        "server": {"host": "127.0.0.1", "port": 18086},
        "auth": {"captcha": {"enabled": False, "secret": token_hex(32)}},
        "security": {"credentialSecret": token_hex(32)},
        "session": {"secure": True, "httpOnly": True, "sessionSecret": session_secret,
                    "opTokenSecret": token_hex(32), "playbackTokenSecret": token_hex(32)},
        "jwe": {"enabled": True, "activeKid": kid, "privateKeyPath": "/tmp/config/private.pem",
                "publicJwkPath": "/tmp/config/public.jwk"},
    },
    "identityExecutor": {"hmacSecret": auth_secret}, "idclExecutor": {"hmacSecret": idcl_secret},
    "storageExecutor": {"hmacSecret": storage_secret},
    "plugins": {"baseConnection": {"enabled": False, "manageProcess": False},
                "snmpWatcher": {"enabled": False, "manageProcess": False, "api": {"executorHmacSecret": snmp_secret}}},
})
