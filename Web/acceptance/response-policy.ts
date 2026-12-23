import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

const checker = fileURLToPath(new URL('../../.gitlab/scripts/check-response-policy.py', import.meta.url))
const policy =
  /^(?:content-security-policy|strict-transport-security|referrer-policy|permissions-policy|x-content-type-options|x-frame-options|cache-control)$/i

type Header = { name: string; value: string }
export const policyHeaders = (headers: Header[]) => headers.filter(h => policy.test(h.name))

/** 与部署代理使用同一策略校验器。只经 stdin 传递策略头，不传 Cookie、票据、URL 或文件内容。 */
export function checkPolicy(status: number, headers: { name: string; value: string }[], mode: 'page' | 'private') {
  const lines = policyHeaders(headers).flatMap(h => h.value.split('\n').map(v => `${h.name}: ${v.trim()}`))
  const check = spawnSync(process.platform === 'win32' ? 'python' : 'python3', ['-X', 'utf8', checker, '-', mode], {
    encoding: 'utf8',
    input: [`HTTP/1.1 ${status}`, ...lines, '', ''].join('\r\n'),
    timeout: 10_000
  })
  if (check.status !== 0) throw new Error(check.stderr?.trim() || '未能运行部署响应头校验器')
}
