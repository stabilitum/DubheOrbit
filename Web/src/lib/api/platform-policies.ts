import { OpTokenScopes } from '@/security/op-token-scopes'
import { z } from 'zod'

import { getSessionId } from '@/lib/auth-session'
import { layoutLabels, layoutSchema } from '@/lib/preferences/platform-layout'
import { http } from '@/lib/http'
import { silentOperationToken } from './silent-operation'

export const policyTabs = [
  'connection-target-policy',
  'panel-access-whitelist',
  'device-probe-policy',
  'database-connections',
  'layout',
  'session',
  'brand',
  'snmp'
] as const
export type PolicyTab = (typeof policyTabs)[number]
export const policyTitles: Record<PolicyTab, string> = {
  snmp: 'SNMP 采集设置',
  'connection-target-policy': '连接目标网段',
  'panel-access-whitelist': '面板访问白名单',
  'device-probe-policy': '设备探测',
  layout: '全局布局',
  brand: '水印配置',
  session: '会话安全',
  'database-connections': '数据库连接'
}

type Field = { key: string; label: string } & (
  | { kind: 'select'; choices: Record<string, string> }
  | { kind: 'flag' | 'text' | 'lines' | 'singleLine' }
  | { kind: 'number'; min: number; max: number }
)
export const policyFields: Record<PolicyTab, Field[]> = {
  snmp: [
    { key: 'pollingEnabled', label: '启用轮询', kind: 'flag' },
    { key: 'intervalSeconds', label: '采集间隔（秒）', kind: 'number', min: 5, max: 86400 },
    { key: 'timeoutMs', label: '超时（毫秒）', kind: 'number', min: 100, max: 60000 },
    { key: 'retries', label: '重试次数', kind: 'number', min: 0, max: 10 },
    { key: 'maxSamples', label: '最大样本数', kind: 'number', min: 1, max: 1000000 },
    { key: 'version', label: '默认版本', kind: 'select', choices: { v1: 'v1', v2c: 'v2c', v3: 'v3' } },
    { key: 'targetHost', label: '默认目标地址（可留空）', kind: 'singleLine' },
    { key: 'targetPort', label: '默认目标端口', kind: 'number', min: 1, max: 65535 },
    { key: 'trapEnabled', label: '启用 Trap 接收', kind: 'flag' },
    { key: 'trapListenHost', label: 'Trap 监听地址', kind: 'singleLine' },
    { key: 'trapListenPort', label: 'Trap 监听端口', kind: 'number', min: 1, max: 65535 },
    { key: 'oids', label: 'OID 映射（每行填写 名称=OID）', kind: 'text' }
  ],
  session: [{ key: 'sessionIdleTimeoutSeconds', label: '会话空闲超时（秒）', kind: 'number', min: 60, max: 604800 }],
  brand: [
    { key: 'watermarkEnabled', label: '管理页面水印', kind: 'flag' },
    { key: 'remoteWatermarkEnabled', label: '远程工作区水印', kind: 'flag' }
  ],
  layout: [
    { key: 'layoutMode', label: '布局模式', kind: 'select', choices: layoutLabels },
    { key: 'showTagsView', label: '显示标签栏', kind: 'flag' },
    { key: 'showLogo', label: '显示 Logo', kind: 'flag' },
    { key: 'showFooter', label: '显示页脚', kind: 'flag' },
    { key: 'showThemeSwitch', label: '显示主题切换', kind: 'flag' },
    { key: 'showScreenfull', label: '显示全屏按钮', kind: 'flag' },
    { key: 'showSearchMenu', label: '显示搜索', kind: 'flag' },
    { key: 'cacheTagsView', label: '缓存当前会话标签', kind: 'flag' },
    { key: 'showGreyMode', label: '始终启用灰色模式', kind: 'flag' },
    { key: 'greyDates', label: '定时灰色模式（北京时间，每行一个 DD、MM-DD 或 YYYY-MM-DD）', kind: 'lines' },
    { key: 'showColorWeakness', label: '色弱模式', kind: 'flag' }
  ],
  'connection-target-policy': [
    { key: 'allowCidrs', label: '允许网段', kind: 'lines' },
    { key: 'denyCidrs', label: '拒绝网段', kind: 'lines' }
  ],
  'panel-access-whitelist': [{ key: 'rawText', label: '域名及端口、来源 IP 或网段（每行一项）', kind: 'text' }],
  'device-probe-policy': ['tcp', 'http', 'arp', 'udp', 'syn'].map(key => ({
    key,
    label: key.toUpperCase(),
    kind: 'flag'
  })),
  'database-connections': [
    { key: 'enabled', label: '启用数据库工作台', kind: 'flag' },
    { key: 'disabledDrivers', label: '禁用的驱动标识', kind: 'lines' },
    { key: 'connectTimeoutSeconds', label: '连接超时（秒）', kind: 'number', min: 1, max: 10 },
    { key: 'queryTimeoutSeconds', label: '查询超时（秒）', kind: 'number', min: 1, max: 120 },
    { key: 'sessionLimit', label: '会话数量上限', kind: 'number', min: 1, max: 64 },
    { key: 'pageSize', label: '每页行数', kind: 'number', min: 1, max: 500 },
    { key: 'maxRows', label: '查询行数上限', kind: 'number', min: 1, max: 10000 }
  ]
}
const schemas = {
  snmp: z.object({
    pollingEnabled: z.boolean(),
    intervalSeconds: z.number().int().min(5).max(86400),
    timeoutMs: z.number().int().min(100).max(60000),
    retries: z.number().int().min(0).max(10),
    maxSamples: z.number().int().min(1).max(1000000),
    version: z.enum(['v1', 'v2c', 'v3']),
    targetHost: z.string().trim().max(255),
    targetPort: z.number().int().min(1).max(65535),
    trapEnabled: z.boolean(),
    trapListenHost: z.string().trim().min(1).max(255),
    trapListenPort: z.number().int().min(1).max(65535),
    oids: z.string()
  }),
  brand: z.object({
    watermarkEnabled: z.boolean(),
    remoteWatermarkEnabled: z.boolean()
  }),
  layout: layoutSchema,
  session: z.object({ sessionIdleTimeoutSeconds: z.number().int().min(60).max(604800) }),
  'connection-target-policy': z.object({
    allowCidrs: z.array(z.string()).max(128),
    denyCidrs: z.array(z.string()).max(128)
  }),
  'panel-access-whitelist': z.object({
    rawText: z.string().refine(v => new TextEncoder().encode(v).length <= 16384, '白名单超过 16 KiB')
  }),
  'device-probe-policy': z.object({
    tcp: z.boolean(),
    http: z.boolean(),
    arp: z.boolean(),
    udp: z.boolean(),
    syn: z.boolean()
  }),
  'database-connections': z
    .object({
      enabled: z.boolean(),
      disabledDrivers: z.array(z.string()),
      connectTimeoutSeconds: z.number().int().min(1).max(10),
      queryTimeoutSeconds: z.number().int().min(1).max(120),
      sessionLimit: z.number().int().min(1).max(64),
      pageSize: z.number().int().min(1).max(500),
      maxRows: z.number().int().min(1).max(10000)
    })
    .refine(v => v.maxRows >= v.pageSize, '查询行数上限不能小于每页行数')
}
export type PolicyValues = Record<string, string | string[] | number | boolean>
function oidEntries(text: string) {
  const entries = new Map<string, string>()
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue
    const match = /^([A-Za-z0-9_.-]{1,128})\s*=\s*(\.?\d+(?:\.\d+)*)$/.exec(line.trim())
    if (!match || match[2].length > 512) throw new Error('请按 名称=OID 填写每一行')
    if (entries.has(match[1])) throw new Error(`OID 名称重复：${match[1]}`)
    entries.set(match[1], match[2])
    if (entries.size > 1000) throw new Error('OID 映射最多 1000 条')
  }
  return Object.fromEntries(entries)
}
const endpoint = (tab: PolicyTab) =>
  tab === 'snmp'
    ? '/snmp/config'
    : `/system/settings/${tab === 'layout' || tab === 'brand' || tab === 'session' ? 'customization' : tab}`
const workerHealth = z.object({ running: z.boolean(), activeRevision: z.string(), desiredRevision: z.string() })
export async function testSnmpRunner() {
  return z
    .object({
      status: z.enum(['ok', 'unreachable']),
      latencyMs: z.number().int().nonnegative(),
      sampleData: workerHealth
    })
    .parse(await http.post('/snmp/runner-test', {}, { silent: true }))
}
export async function publishSnmpPolicy(session: string | null) {
  const opToken = await silentOperationToken(OpTokenScopes.snmpConfigWrite, session)
  if (getSessionId() !== session) throw new Error('登录身份已变更')
  return z
    .object({ status: z.enum(['reloaded', 'written']), desiredRevision: z.string().min(1) })
    .parse(await http.post('/snmp/push', { opToken }, { silent: true }))
}
export async function readPolicy(tab: PolicyTab, signal: AbortSignal): Promise<PolicyValues> {
  const response = await http.get(endpoint(tab), { signal })
  if (tab === 'snmp') {
    const record = schemas.snmp
      .extend({
        oids: z.unknown(),
        runtimeStatus: workerHealth
      })
      .parse(response)
    const map = record.oids
    if (!map || typeof map !== 'object' || Array.isArray(map)) throw new Error('无法读取 OID 映射')
    const lines = Object.entries(map).map(([name, oid]) => {
      if (typeof oid !== 'string') throw new Error('无法读取 OID 映射')
      return `${name}=${oid}`
    })
    const oids = lines.join('\n')
    oidEntries(oids)
    const { runtimeStatus, ...settings } = record
    return { ...settings, oids, ...runtimeStatus }
  }
  if (tab === 'brand') {
    return schemas.brand
      .extend({ logoMaxBytes: z.number().int().positive(), logoAllowedMimeTypes: z.array(z.string()).nonempty() })
      .parse(response)
  }
  return tab === 'layout' ? z.object({ layout: layoutSchema }).parse(response).layout : schemas[tab].parse(response)
}
export function policyFromForm(tab: PolicyTab, form: FormData): PolicyValues {
  const data = Object.fromEntries(
    policyFields[tab].map(field => {
      const text = String(form.get(field.key) ?? '')
      switch (field.kind) {
        case 'flag':
          return [field.key, form.has(field.key)]
        case 'number':
          return [field.key, text.trim() ? Number(text) : NaN]
        case 'lines':
          return [
            field.key,
            [
              ...new Set(
                text
                  .split(/\r?\n/)
                  .map(s => s.trim())
                  .filter(Boolean)
              )
            ]
          ]
        default:
          return [field.key, text]
      }
    })
  )
  const result = schemas[tab].safeParse(data)
  if (!result.success) throw new Error(result.error.issues[0]?.message ?? '设置值无效')
  return result.data
}
/** 按打开侧栏时的身份申请单次授权；不保存或复用票据。 */
export async function savePolicy(tab: PolicyTab, form: FormData, session: string | null) {
  const value = policyFromForm(tab, form)
  const body = tab === 'snmp' ? { ...value, oids: oidEntries(String(value.oids)) } : value
  const scope = tab === 'snmp' ? OpTokenScopes.snmpConfigWrite : OpTokenScopes.systemSettingsWrite
  const opToken = await silentOperationToken(scope, session)
  if (session !== getSessionId()) throw new Error('登录身份已变更')
  await http.post(
    endpoint(tab),
    tab === 'database-connections'
      ? { policy: value, opToken }
      : tab === 'layout'
        ? { layout: value, opToken }
        : { ...body, opToken },
    {
      silent: true
    }
  )
}
const driverSchema = z.array(
  z.object({
    id: z.string(),
    installed: z.boolean(),
    spec: z.object({ artifact: z.string(), size: z.number().int().positive(), sha256: z.string() })
  })
)
export async function getDrivers(signal: AbortSignal) {
  return driverSchema.parse(await http.get(`${endpoint('database-connections')}/drivers`, { signal }))
}
async function uploadPolicyFile(path: string, file: File, session: string | null) {
  const form = new FormData()
  form.append('op_token', await silentOperationToken(OpTokenScopes.systemSettingsWrite, session))
  if (session !== getSessionId()) throw new Error('登录身份已变更')
  form.append('file', file)
  await http.post(path, form, { silent: true })
}
export function importDriver(file: File, session: string | null) {
  return uploadPolicyFile(`${endpoint('database-connections')}/drivers`, file, session)
}
export function uploadSiteLogo(file: File, session: string | null) {
  return uploadPolicyFile(`${endpoint('brand')}/logo`, file, session)
}
