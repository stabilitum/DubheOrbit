import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { homedir } from 'node:os'
import { join } from 'node:path'

const target = '192.168.40.64'

/** 只读当前工作站已登记的主机，不发起网络请求。带标记、冲突或缺失的记录需独立核实。 */
function savedRecord() {
  let output: string
  try {
    output = execFileSync('ssh-keygen', ['-F', target, '-f', join(homedir(), '.ssh', 'known_hosts')], {
      encoding: 'utf8',
      timeout: 5000,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe']
    })
  } catch {
    throw new Error('未找到测试机的 OpenSSH 信任记录，请配置已核实的 ADMS_ACCEPT_SSH_KNOWN_HOST')
  }
  const keys = new Set<string>()
  for (const line of output.trim().split(/\r?\n/)) {
    if (line.startsWith('#') || !line.trim()) continue
    const [host, algorithm, key] = line.trim().split(/\s+/)
    if (host.startsWith('@')) throw new Error('测试机存在特殊主机密钥标记，需独立核实')
    if (algorithm === 'ssh-ed25519' && (host === target || host.startsWith('|1|'))) keys.add(key)
  }
  if (keys.size !== 1) throw new Error('没有唯一的测试机 Ed25519 信任记录，请独立核实后显式配置')
  return `${target} ssh-ed25519 ${[...keys][0]}`
}

export function trustedKey() {
  // 只接受已独立核实的固定地址记录，不从网络发现或自动接受 SSH 公钥。
  const key = (process.env.ADMS_ACCEPT_SSH_KNOWN_HOST ?? savedRecord())
    .trim()
    .match(
      /^192\.168\.40\.64[ \t]+(ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa)[ \t]+([A-Za-z0-9+/]+=*)(?:[ \t]+[^\r\n]*)?$/
    )
  if (!key) throw new Error('需要 192.168.40.64 的一条可信 known_hosts 记录')
  const digest = createHash('sha256').update(Buffer.from(key[2], 'base64')).digest('base64').replace(/=+$/, '')
  return { line: `${key[1]} ${key[2]}`, deviceId: `SHA256:${digest}` }
}
