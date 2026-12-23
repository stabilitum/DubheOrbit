"""受保护全量部署专用，旧服务排空后才切换。"""
import argparse
import hashlib
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time


INSTANCES = {
    'redis': ('adms-security-redis', 16379, 'noeviction'),
    'readRedis': ('adms-read-redis', 16380, 'allkeys-lru'),
}
UNIT_ROOT = Path('/etc/systemd/system')
CONFIG_ROOT = Path('/etc/adms/redis')
MARKER = '# ADMS 托管 Redis v1\n'


def instance_config(section, port, budget, password):
    """按实例生成 Redis 配置，服务端只存 ACL 摘要。"""
    digest = hashlib.sha256(password.encode()).hexdigest()
    commands = '+ping +unwatch +get +set +del +ttl +pttl +exists'
    if section == 'readRedis':
        commands += ' +expire +eval +info +zadd +zrangebyscore +zrem +zcard +zincrby'
        commands += ' +time +incr +zscore +zremrangebyrank'
    return f'''bind 127.0.0.1
protected-mode yes
port {port}
daemonize no
save ""
appendonly no
maxmemory {budget}mb
maxmemory-policy {INSTANCES[section][2]}
user default off
user rdaemon on #{digest} ~adms:v1:* -@all {commands}
'''


def budgets():
    info = Path('/proc/meminfo').read_text()
    available = int(re.search(r'^MemAvailable:\s+(\d+)', info, re.M)[1]) // 1024
    unit = min(256, available // 24)
    if unit < 64:
        raise SystemExit('可用内存不足 1536 MiB，无法分配双 Redis 预算')
    return {'redis': unit, 'readRedis': 2 * unit}


def preflight():
    version = subprocess.check_output(['/usr/bin/redis-server', '--version'], text=True)
    if int(re.search(r'v=(\d+)', version)[1]) < 6:
        raise SystemExit('专用 Redis 需要 6.0 或以上版本')
    systemd = subprocess.check_output(['systemctl', '--version'], text=True)
    if int(systemd.split()[1]) < 247:
        raise SystemExit('Redis 配置隔离需要支持 LoadCredential 的 systemd')
    for name, port, _ in INSTANCES.values():
        path = UNIT_ROOT / f'{name}.service'
        if path.is_symlink() or (path.exists() and not path.read_text().startswith(MARKER)):
            raise SystemExit(f'{name} 单元不属于 ADMS')
        if path.exists() and subprocess.run(['systemctl', 'is-active', '--quiet', name]).returncode == 0:
            continue
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', port))
    print('Redis 预算（MiB）', budgets())


def password_for(section):
    password = os.environ['ADMS_' + section.upper() + '_PASSWORD']
    if not re.fullmatch('[a-f0-9]{64}', password):
        raise SystemExit('部署生成的 Redis 凭据格式异常')
    return password


def render(source):
    """将仓库本地连接参数替换为全量部署的专用连接参数。"""
    for section, (_, port, _) in INSTANCES.items():
        start = source.index('\n' + section + ':\n')
        end = source.index('\n\n', start)
        block = source[start:end]
        for key, value in [('enabled', 'true'), ('port', port), ('username', '"rdaemon"'),
                           ('password', f'"{password_for(section)}"')]:
            block, count = re.subn(rf'^  {key}: .*$', f'  {key}: {value}', block, flags=re.M)
            if count != 1:
                raise SystemExit(f'{section}.{key} 配置缺失或重复')
        source = source[:start] + block + source[end:]
    return source


def replace_file(path, contents, mode):
    with tempfile.NamedTemporaryFile(dir=path.parent, mode='w', delete=False) as tmp:
        tmp.write(contents)
        os.fchmod(tmp.fileno(), mode)
    os.replace(tmp.name, path)


def activate():
    limits = budgets()
    CONFIG_ROOT.mkdir(mode=0o755, parents=True, exist_ok=True)
    for section, (name, port, _) in INSTANCES.items():
        config = CONFIG_ROOT / f'{name}.conf'
        replace_file(config, instance_config(section, port, limits[section], password_for(section)), 0o600)
        unit = MARKER + f'''[Unit]
Description=ADMS {name}
After=network.target
[Service]
DynamicUser=yes
LoadCredential=redis.conf:{config}
ExecStart=/usr/bin/redis-server %d/redis.conf
Restart=on-failure
RestartSec=2
PrivateTmp=yes
NoNewPrivileges=yes
ProtectHome=yes
ProtectSystem=strict
RestrictAddressFamilies=AF_INET AF_UNIX
[Install]
WantedBy=multi-user.target
'''
        replace_file(UNIT_ROOT / f'{name}.service', unit, 0o644)
    subprocess.run(['systemctl', 'daemon-reload'], check=True)
    for section, (name, port, _) in INSTANCES.items():
        subprocess.run(['systemctl', 'enable', name], check=True)
        subprocess.run(['systemctl', 'restart', name], check=True)
        env = {'REDISCLI_AUTH': password_for(section)}
        for _ in range(50):
            result = subprocess.run(['/usr/bin/redis-cli', '--user', 'rdaemon', '-p', str(port), 'PING'],
                                    env=env, capture_output=True, timeout=2)
            if result.stdout.strip() == b'PONG':
                break
            time.sleep(.1)
        else:
            raise SystemExit(f'{name} 未通过就绪检查')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('mode', choices=['preflight', 'activate'])
    args = parser.parse_args()
    preflight()
    if args.mode == 'activate':
        activate()
