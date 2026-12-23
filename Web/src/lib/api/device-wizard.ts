import { readMonitoringDraft, monitoringPayload, type MonitoringDraft } from '@/lib/device-monitoring'
import { effectiveProbes, validProbePorts } from '@/lib/device-probes'
import catalog from '../../../../Plugins/ExtraConnection/dbx/catalog.json'
import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'
import { OpTokenScopes } from '@/security/op-token-scopes'
import type { InventoryDevice } from './inventory'
import type { Credential } from './credentials'
import { listAssetGroups } from './asset-groups'
import { listPlatforms, type PlatformPreset, type DeviceMethod, type ProbePolicy, type ProbeConfig } from './platforms'
import { silentOperationToken } from './silent-operation'

const ports: Record<string, number> = {
  ssh: 22,
  rdp: 3389,
  vnc: 5900,
  telnet: 23,
  ftp: 21,
  sftp: 22,
  smb: 445,
  nfs: 2049,
  winrm: 5986
}
export const protocols = [
  ...Object.entries(ports).map(([value, port]) => ({ value, label: value.toUpperCase(), port, available: true })),
  ...catalog.profiles.map(p => ({ value: `db:${p.id}`, label: p.label, port: p.port, available: p.networkOnly }))
]
export function databaseProfile(protocol: string) {
  return catalog.profiles.find(p => `db:${p.id}` === protocol)
}
/** 显示随包目录状态；厂商驱动是否已在本机导入、账号是否可用仍须由服务端验证。 */
export function databaseCatalogLabel(protocol: string) {
  const profile = databaseProfile(protocol)
  if (!profile) return ''
  if (!profile.networkOnly) return '未开放'
  if (profile.distribution === 'admin_import')
    return profile.verified ? '需导入厂商驱动，已有实测记录' : '需导入厂商驱动，待实测'
  if (profile.status === 'missing_driver') return '仅可登记，缺少驱动'
  return profile.verified ? '已实测' : '已适配，待实测'
}
export function parameters(protocol: string) {
  return databaseProfile(protocol)?.parameters ?? []
}
export function systemCards(presets: PlatformPreset[]) {
  const labels: Record<string, string[]> = {
    windows: ['Windows'],
    linux: ['Linux'],
    unix: ['Unix', 'BSD', 'AIX', 'macOS'],
    other: ['其他'],
    cloud: ['云服务'],
    directory: ['目录服务'],
    web: ['Web'],
    cisco: ['Cisco'],
    huawei: ['Huawei'],
    h3c: ['H3C']
  }
  return [...new Set(presets.map(p => p.defaults.systemType).filter((s): s is string => !!s))].flatMap(type =>
    (labels[type] ?? [protocols.find(p => p.value === type)?.label ?? type]).map(label => ({ type, label }))
  )
}
type DeviceCredentialOption = Pick<Credential, 'id' | 'name' | 'category' | 'protocol'>
const credentialOptions = (signal: AbortSignal) =>
  http.get<DeviceCredentialOption[]>('/my-assets/device-credential-options', { signal })
export async function wizardOptions(signal: AbortSignal) {
  const [platforms, groups, credentials, owners, departments, probePolicy] = await Promise.all([
    listPlatforms(signal),
    listAssetGroups(signal),
    credentialOptions(signal),
    http.get<{ id: string; username: string; departments: string[] }[]>('/my-assets/device-owners', { signal }),
    http.get<{ id: string; name: string; home: boolean }[]>('/my-assets/device-departments', { signal }),
    http.get<ProbePolicy>('/my-assets/device-probe-options', { signal })
  ])
  return { platforms, groups, credentials, owners, departments, probePolicy }
}
export interface Draft {
  departmentId?: string
  coOwnerIds?: string[]
  probeConfig: ProbeConfig
  name: string
  address: string
  type: string
  systemType: string
  protocol: string
  methods: DeviceMethod[]
  accounts: string[]
  credentialId: string
  groupName: string
  ownerId: string
  nodeId: string
  description: string
  rdpValidateCertificate: boolean
  sshHostKeyLine: string
  sshHostKeyFingerprint: string
}
type AccountLabel = Pick<DeviceCredentialOption, 'id' | 'protocol' | 'name'>

/** 按设备绑定顺序投影可见账户。失去权限的引用保留位置，须由用户显式移除。 */
export function boundAccounts(ids: string[], catalog: AccountLabel[]) {
  const byId = new Map(catalog.map(c => [c.id, c]))
  return ids.map(id => byId.get(id) ?? { id, name: '不可用凭据', protocol: '' })
}

/** 首选协议使用显式凭据；其他协议取绑定顺序中的第一个匹配项，与执行端一致。 */
export function methodAccount(d: Pick<Draft, 'protocol' | 'credentialId'>, protocol: string, rows: AccountLabel[]) {
  if (protocol === 'nfs') return '无需凭据'
  return (
    rows.find(c => c.protocol === protocol && (protocol !== d.protocol || c.id === d.credentialId))?.name ?? '未绑定'
  )
}
export function fromDevice(row: InventoryDevice, preset?: PlatformPreset): Draft | null {
  const layout = row.layout
  if (
    !row.editRevision ||
    !row.departmentId ||
    !preset?.defaults.systemType ||
    preset.name !== row.type ||
    !layout?.methods.length ||
    !layout.methods.some(m => m.protocol === row.protocol) ||
    (row.protocol === 'nfs'
      ? row.authType !== 'none'
      : !(row.authType === 'pending' && !row.credentialId && !layout.accounts.length) &&
        (row.authType !== 'credential' || !layout.accounts.includes(row.credentialId)))
  )
    return null
  return {
    name: row.name,
    address: row.address || row.ip,
    type: row.type,
    systemType: preset.defaults.systemType,
    protocol: row.protocol,
    ...structuredClone(layout),
    credentialId: row.credentialId,
    departmentId: row.departmentId,
    groupName: row.groupName === '默认分组' ? 'DEFAULT' : row.groupId,
    ownerId: row.ownerId ?? '',
    nodeId: row.nodeId,
    description: row.description,
    probeConfig: { ...row.probeConfig },
    rdpValidateCertificate: row.rdpValidateCertificate,
    sshHostKeyLine: row.sshHostKeyLine,
    sshHostKeyFingerprint: row.sshHostKeyFingerprint
  }
}
export function fromPreset(
  p: PlatformPreset,
  identity: { name: string; address: string },
  creds: DeviceCredentialOption[],
  policy: ProbePolicy
): Draft {
  const d = p.defaults,
    methods = structuredClone(d.layout?.methods ?? []),
    accounts = [...(d.layout?.accounts ?? [])],
    protocol = d.protocol ?? methods[0]?.protocol ?? ''
  return {
    ...identity,
    probeConfig: effectiveProbes(d.probeConfig, policy),
    type: p.name,
    systemType: d.systemType ?? '',
    protocol,
    methods,
    accounts,
    credentialId: accounts.find(id => creds.some(c => c.id === id && c.protocol === protocol)) ?? '',
    groupName: d.groupId ?? d.groupName ?? 'DEFAULT',
    ownerId: d.ownerId ?? '',
    nodeId: d.nodeId ?? '',
    description: d.description ?? '',
    rdpValidateCertificate: d.rdpValidateCertificate ?? true,
    sshHostKeyFingerprint: '',
    sshHostKeyLine: ''
  }
}
export function connection(d: Draft) {
  if (!validProbePorts(d.probeConfig)) throw new Error('探测端口必须是 1 至 65535 的整数')
  const method = d.methods.find(m => m.protocol === d.protocol)
  if (!d.name.trim() || !d.address.trim() || !d.groupName || !method)
    throw new Error('请完整填写设备名称、地址、分组及首选协议')
  if (
    !d.methods.length ||
    d.methods.length > 9 ||
    new Set(d.methods.map(m => m.protocol)).size !== d.methods.length ||
    d.methods.some(
      m =>
        !protocols.some(p => p.available && p.value === m.protocol) ||
        !Number.isInteger(m.port) ||
        m.port < 1 ||
        m.port > 65535
    )
  )
    throw new Error('连接方式重复、未开放或端口无效')
  if (d.accounts.length > 64 || (d.protocol !== 'nfs' && (!d.credentialId || !d.accounts.includes(d.credentialId))))
    throw new Error('请为首选协议添加匹配的认证凭据，最多 64 个账户')
  return {
    address: d.address.trim(),
    protocol: d.protocol,
    sshPort: method.port,
    credentialId: d.protocol !== 'nfs' ? d.credentialId : undefined,
    sshHostKeyLine: d.protocol === 'ssh' ? d.sshHostKeyLine.trim() : undefined,
    rdpValidateCertificate: d.protocol === 'rdp' ? d.rdpValidateCertificate : undefined
  }
}
const endpoint = '/my-assets/devices'
export function discover(d: Draft, signal: AbortSignal) {
  const { address } = connection(d)
  const sshPort = d.methods.find(m => m.protocol === 'ssh')?.port
  if (!sshPort) throw new Error('未配置 SSH 连接方式')
  return http.post<{ hostKeyLine: string; fingerprint: string }>(
    `${endpoint}/ssh-host-key`,
    { address, sshPort },
    { signal, silent: true }
  )
}
type TestReply = { success: boolean; level: string; deviceId?: string }
export function describeTest(r: TestReply, protocol: string) {
  if (r.success !== true || !['protocol', 'tcp'].includes(r.level)) return { status: '连接测试失败' }
  return {
    status: r.level === 'tcp' ? '端口可达（未验证账号）' : '协议握手成功',
    deviceId: r.level === 'protocol' && protocol === 'ssh' ? r.deviceId : undefined
  }
}
export async function testRegisteredDatabase(deviceId: string, protocol: string, signal: AbortSignal) {
  const reply = await http.post<TestReply>(
    `${endpoint}/test-database`,
    { deviceId, protocol },
    { signal, silent: true }
  )
  if (reply.success !== true || reply.level !== 'protocol') throw new Error('未取得数据库认证成功的结果')
}
export async function testDraft(d: Draft, signal: AbortSignal) {
  return describeTest(
    await http.post<TestReply>(`${endpoint}/test-connection`, connection(d), { signal, silent: true }),
    d.protocol
  )
}
type DeviceMonitoring = {
  updatedAt: number
  items: unknown[]
  deviceId: string
  enabled: boolean
  version: string
  port: number
  createdAt: number
  lastPolledAt: number | null
}
function confirmedMonitoring(reply: DeviceMonitoring, id: string, session: string | null, signal: AbortSignal) {
  if (!session || signal.aborted || session !== getSessionId()) throw new Error('操作已失效')
  if (
    reply?.deviceId !== id ||
    typeof reply.enabled !== 'boolean' ||
    !Number.isSafeInteger(reply.createdAt) ||
    reply.createdAt < 0
  )
    throw new Error('未取得此设备的监控状态，请重新核对')
  const { enabled, version, port, createdAt, lastPolledAt } = reply
  return { enabled, version, port, createdAt, lastPolledAt }
}
export async function readDeviceMonitoring(id: string, session: string | null, signal: AbortSignal) {
  const reply = await http.get<DeviceMonitoring>(`${endpoint}/${encodeURIComponent(id)}/monitoring`, {
    signal,
    silent: true
  })
  const summary = confirmedMonitoring(reply, id, session, signal)
  if (!Number.isSafeInteger(reply.updatedAt) || reply.updatedAt < summary.createdAt || !Array.isArray(reply.items))
    throw new Error('监控配置明细不完整，请重新读取后编辑')
  const draft = readMonitoringDraft(reply)
  if (draft.items?.some(item => !item.id)) throw new Error('缺少监控项编号，请重新读取后编辑')
  return { ...summary, revision: reply.updatedAt, draft }
}
export async function saveDeviceMonitoring(
  id: string,
  draft: MonitoringDraft,
  expectedRevision: number,
  session: string | null,
  signal: AbortSignal
) {
  const body = monitoringPayload(draft)
  const opToken = await silentOperationToken(OpTokenScopes.assetsDeviceMonitoringUpdate, session, signal)
  if (!session || signal.aborted || session !== getSessionId()) throw new Error('操作已失效')
  const reply = await http.put<DeviceMonitoring>(
    `${endpoint}/${encodeURIComponent(id)}/monitoring`,
    { ...body, expectedRevision, opToken },
    { signal, silent: true }
  )
  const confirmed = confirmedMonitoring(reply, id, session, signal)
  if (!confirmed.createdAt || !Number.isSafeInteger(reply.updatedAt) || reply.updatedAt <= expectedRevision)
    throw new Error('未确认保存，请重新读取监控配置')
}
export async function applyMonitoringPreset(
  id: string,
  p: PlatformPreset,
  session: string | null,
  signal: AbortSignal
) {
  if (!p.defaults.monitoring?.enabled) throw new Error('当前选型未启用监控预设')
  const opToken = await silentOperationToken(OpTokenScopes.assetsDeviceMonitoringUpdate, session, signal)
  if (signal.aborted || session !== getSessionId()) throw new Error('操作已失效')
  const reply = await http.put<DeviceMonitoring>(
    `${endpoint}/${encodeURIComponent(id)}/monitoring`,
    { ...p.defaults.monitoring, inheritPlatform: p.name, opToken },
    { signal, silent: true }
  )
  const result = confirmedMonitoring(reply, id, session, signal)
  if (!result.createdAt || !result.enabled) throw new Error('未确认启用监控，已有配置会保留')
  return result
}
export async function saveDraft(
  d: Draft,
  p: PlatformPreset,
  session: string | null,
  signal: AbortSignal,
  existing?: Pick<InventoryDevice, 'id' | 'editRevision'>
) {
  const hasSsh = d.methods.some(m => m.protocol === 'ssh')
  if (p.name !== d.type || p.defaults.systemType !== d.systemType || (hasSsh && !d.sshHostKeyLine.trim()))
    throw new Error('选型或 SSH 主机身份无效')
  const probeConfig = d.probeConfig
  const body = {
    ...connection(d),
    ...(!existing && { departmentId: d.departmentId, ownerId: d.ownerId || undefined, coOwnerIds: d.coOwnerIds ?? [] }),
    name: d.name.trim(),
    type: d.type,
    systemType: d.systemType,
    layout: { methods: d.methods, accounts: d.accounts },
    authType: d.protocol === 'nfs' ? 'none' : 'credential',
    groupId: d.groupName,
    nodeId: d.nodeId,
    description: d.description.trim(),
    sshHostKeyLine: hasSsh ? d.sshHostKeyLine.trim() : undefined,
    sshHostKeyFingerprint: hasSsh ? d.sshHostKeyFingerprint : undefined,
    rdpValidateCertificate: d.methods.some(m => m.protocol === 'rdp') ? d.rdpValidateCertificate : undefined,
    probeConfig
  }
  const opToken = await silentOperationToken(
    existing ? OpTokenScopes.assetsDeviceUpdate : OpTokenScopes.assetsDeviceCreate,
    session,
    signal
  )
  if (signal.aborted || session !== getSessionId()) throw new Error('操作已失效')
  if (existing) {
    const updated = await http.put<{ id: string }>(
      `${endpoint}/${encodeURIComponent(existing.id)}`,
      { ...body, expectedRevision: existing.editRevision, opToken },
      { signal, silent: true }
    )
    if (updated.id !== existing.id) throw new Error('服务端未确认设备变更，请刷新后核对')
    return '设备已更新'
  }
  const saved = await http.post<{ id: string }>(endpoint, { ...body, opToken }, { signal, silent: true })
  if (!saved.id) throw new Error('服务端未返回设备编号，请刷新设备列表核对')
  if (p.defaults.monitoring?.enabled) {
    try {
      await applyMonitoringPreset(saved.id, p, session, signal)
    } catch {
      return '设备已创建，但监控保存结果未确认。获得设备授权后，可在属性中核对，无需重新登记'
    }
  }
  return '设备已创建'
}
