import { beforeEach, expect, it, vi } from 'vitest'
import {
  applyMonitoringPreset,
  boundAccounts,
  connection,
  databaseCatalogLabel,
  describeTest,
  discover,
  fromPreset,
  methodAccount,
  saveDraft,
  systemCards,
  testRegisteredDatabase
} from '@/lib/api/device-wizard'
import { effectiveProbes, validProbePorts } from '@/lib/device-probes'
import { defaultGroup, wizardGroups } from '@/lib/device-group'
import type { PlatformPreset } from '@/lib/api/platforms'

const mock = vi.hoisted(() => ({ session: 'first', post: vi.fn(), put: vi.fn() }))
vi.mock('@/lib/auth-session', () => ({ getSessionId: () => mock.session }))
vi.mock('@/lib/http', () => ({ http: { post: mock.post, put: mock.put } }))
const platform: PlatformPreset = {
  name: '共享盘',
  defaults: {
    systemType: 'unix',
    protocol: 'nfs',
    layout: { methods: [{ protocol: 'nfs', port: 2049 }], accounts: [] },
    monitoring: { enabled: true }
  }
}
const policy = { tcp: true, http: true, udp: false, arp: false, syn: false }
const draft = () => fromPreset(platform, { name: '文件服务', address: '192.0.2.5' }, [], policy)
beforeEach(() => {
  mock.session = 'first'
  mock.post.mockReset()
  mock.put.mockReset()
})
it('系统卡从已有选型生成；BSD 只匹配 unix，文件型数据库不能作为网络协议提交', () => {
  expect(systemCards([platform])).toContainEqual({ label: 'BSD', type: 'unix' })
  const d = draft()
  d.protocol = 'db:sqlite'
  d.methods = [{ protocol: d.protocol, port: 22 }]
  expect(() => connection(d)).toThrow('未开放')
})
it('仅发布八个内置数据库预设，未发布协议没有目录条目', () => {
  for (const id of ['mysql', 'postgres', 'sqlserver', 'oracle', 'mariadb', 'mongodb', 'redis', 'snowflake']) {
    expect(databaseCatalogLabel('db:' + id)).toContain('已适配')
  }
  for (const id of ['sqlite', 'turso', 'dm', 'mongodb-legacy']) expect(databaseCatalogLabel('db:' + id)).toBe('')
  expect(databaseCatalogLabel('smb')).toBe('')
})
it('重复协议和越界端口不能进入试连；NFS 无需账户', () => {
  const d = draft()
  expect(connection(d).credentialId).toBeUndefined()
  d.methods.push({ ...d.methods[0] })
  expect(() => connection(d)).toThrow('重复')
  d.methods.pop()
  d.methods[0].port = 65536
  expect(() => connection(d)).toThrow('端口')
  expect(platform.defaults.layout?.methods[0].port).toBe(2049)
})
it('TCP、失败和非 SSH 结果均不得显示 SSH 身份或冒称已验证账户', () => {
  expect(describeTest({ success: true, level: 'tcp', deviceId: 'bad' }, 'smb')).toEqual({
    status: '端口可达（未验证账号）',
    deviceId: undefined
  })
  expect(describeTest({ success: true, level: 'unexpected', deviceId: 'bad' }, 'ssh')).toEqual({
    status: '连接测试失败'
  })
  expect(describeTest({ success: false, level: 'protocol', deviceId: 'bad' }, 'ssh')).toEqual({
    status: '连接测试失败'
  })
  expect(describeTest({ success: true, level: 'protocol', deviceId: 'trusted' }, 'ssh').deviceId).toBe('trusted')
})
it('静默授权过程中换租户后不再创建设备', async () => {
  mock.post.mockImplementationOnce(() => {
    mock.session = 'second'
    return { authorizationToken: 't' }
  })
  await expect(saveDraft(draft(), platform, 'first', new AbortController().signal)).rejects.toThrow()
  expect(mock.post).toHaveBeenCalledTimes(1)
})
it('创建和监控分别授权；监控失败不能重试创建设备', async () => {
  mock.post
    .mockResolvedValueOnce({ authorizationToken: 'a' })
    .mockResolvedValueOnce({ id: 'd' })
    .mockResolvedValueOnce({ authorizationToken: 'b' })
  mock.put.mockRejectedValueOnce(new Error())
  expect(await saveDraft(draft(), platform, 'first', new AbortController().signal)).toContain('设备已创建，但')
  expect(mock.post.mock.calls[1][1]).toMatchObject({ opToken: 'a', authType: 'none', probeConfig: { tcp: true } })
  expect(mock.put.mock.calls[0][1]).toMatchObject({ opToken: 'b', inheritPlatform: platform.name })
  expect(mock.post).toHaveBeenCalledTimes(3)
})
it('多协议设备按 SSH 自己的端口取公钥，保存全部连接的安全参数，试连只发送首选协议的参数', async () => {
  const device = draft()
  device.methods.push({ protocol: 'ssh', port: 2222 }, { protocol: 'rdp', port: 3390 })
  device.rdpValidateCertificate = true
  const signal = new AbortController().signal
  await expect(saveDraft(device, platform, 'first', signal)).rejects.toThrow('SSH')
  expect(mock.post).not.toHaveBeenCalled()
  await discover(device, signal)
  expect(mock.post.mock.calls[0][1]).toEqual({ address: device.address, sshPort: 2222 })
  device.sshHostKeyLine = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea'
  expect(connection(device)).toMatchObject({ protocol: 'nfs', sshPort: 2049, sshHostKeyLine: undefined })
  mock.post.mockResolvedValueOnce({ authorizationToken: 'edit' })
  mock.put.mockResolvedValueOnce({ id: 'device' })
  await saveDraft(device, platform, 'first', signal, { id: 'device', editRevision: 'rev' })
  expect(mock.put.mock.calls[0][1]).toMatchObject({
    protocol: 'nfs',
    sshPort: 2049,
    sshHostKeyLine: device.sshHostKeyLine,
    rdpValidateCertificate: true
  })
})
it('IPv6 自动归组取最长前缀，DNS 名称不猜网段', () => {
  const groups = [
    { name: '大网', cidrs: ['2001:db8::/32'], autoAssign: true },
    { name: '子网', cidrs: ['2001:db8:1::/48'], autoAssign: true }
  ]
  expect(defaultGroup('2001:db8:1::7', groups)).toBe('子网')
  expect(defaultGroup('storage.example', groups)).toBe('DEFAULT')
})

it('向导只列设备所在部门的自定义分组，默认分组由选择器统一提供', () => {
  const group = (name: string, departmentId: string) => ({
    name,
    groupName: name,
    groupId: crypto.randomUUID(),
    isDefault: name === '默认分组',
    parentGroupId: null,
    departmentPath: departmentId,
    departmentId,
    cidrs: [],
    autoAssign: false,
    description: ''
  })
  const groups = [group('甲组', 'a'), group('默认分组', 'a'), group('乙组', 'b'), group('默认分组', 'b')]
  expect(wizardGroups(groups, 'b').map(item => item.name)).toEqual(['乙组'])
  expect(wizardGroups(groups, undefined)).toEqual([])
})

it('关闭探测后仅重置失效的隐藏端口，启用的端口仍须校验', () => {
  const config = { ...draft().probeConfig, http: true, httpPort: 0, udpPort: 162 }
  expect(validProbePorts(effectiveProbes(config, policy))).toBe(false)
  expect(effectiveProbes({ ...config, http: false }, policy)).toMatchObject({ httpPort: 80, udpPort: 162 })
  expect(effectiveProbes({ ...config, httpPort: 8081, udp: true, udpPort: 0 }, policy)).toMatchObject({
    httpPort: 8081,
    udpPort: 33434
  })
})

it('在设备上微调探测端口，不修改选型或启用被平台禁用的方式', async () => {
  const preset = structuredClone(platform)
  preset.defaults.probeConfig = {
    tcp: false,
    http: true,
    https: true,
    httpPort: 443,
    udp: true,
    udpPort: 161,
    syn: true,
    arp: true
  }
  const device = fromPreset(preset, { name: '文件服务', address: '192.0.2.5' }, [], policy)
  expect(device.probeConfig).toMatchObject({ udp: false, syn: false, arp: false, http: true })
  device.probeConfig.httpPort = 0
  expect(() => connection(device)).toThrow('探测端口')
  device.probeConfig.httpPort = 8443
  expect(preset.defaults.probeConfig.httpPort).toBe(443)
  expect(preset.defaults.probeConfig.udp).toBe(true)
  mock.post
    .mockResolvedValueOnce({ authorizationToken: 'a' })
    .mockResolvedValueOnce({ id: 'd' })
    .mockResolvedValueOnce({ authorizationToken: 'b' })
  await saveDraft(device, preset, 'first', new AbortController().signal)
  expect(mock.post.mock.calls[1][1].probeConfig).toEqual(device.probeConfig)
})

it('编辑保留已登记的配置，只使用更新票据，不重新套用平台监控', async () => {
  const d = draft()
  d.methods = [{ protocol: 'nfs', port: 2050 }]
  mock.post.mockResolvedValueOnce({ authorizationToken: 'edit' })
  mock.put.mockResolvedValueOnce({ id: 'dev-existing' })
  await expect(
    saveDraft(d, platform, 'first', new AbortController().signal, { id: 'dev-existing', editRevision: 'rev' })
  ).resolves.toBe('设备已更新')
  expect(mock.put).toHaveBeenCalledTimes(1)
  expect(mock.put.mock.calls[0].slice(0, 2)).toEqual([
    '/my-assets/devices/dev-existing',
    expect.objectContaining({
      expectedRevision: 'rev',
      opToken: 'edit',
      sshPort: 2050,
      layout: { methods: d.methods, accounts: [] }
    })
  ])
})

it('登记后的认证不会把 TCP 可达当作数据库认证成功', async () => {
  const signal = new AbortController().signal
  mock.post
    .mockResolvedValueOnce({ success: true, level: 'tcp' })
    .mockResolvedValueOnce({ success: true, level: 'protocol' })
  await expect(testRegisteredDatabase('a', 'db:postgres', signal)).rejects.toThrow('数据库认证')
  await testRegisteredDatabase('a', 'db:postgres', signal)
  expect(mock.post).toHaveBeenCalledWith(
    '/my-assets/devices/test-database',
    { deviceId: 'a', protocol: 'db:postgres' },
    { signal, silent: true }
  )
})

it('补应用只认同一身份、同一设备已经启用的持久化配置', async () => {
  const signal = new AbortController().signal
  const confirmed = { deviceId: 'd', enabled: true, createdAt: 17, version: 'v2c', port: 161, lastPolledAt: null }
  mock.post.mockResolvedValue({ authorizationToken: 'monitoring' })
  mock.put
    .mockResolvedValueOnce({ ...confirmed, deviceId: 'other' })
    .mockResolvedValueOnce({ ...confirmed, enabled: false })
    .mockResolvedValueOnce(confirmed)
  await expect(applyMonitoringPreset('d', platform, 'first', signal)).rejects.toThrow('此设备')
  await expect(applyMonitoringPreset('d', platform, 'first', signal)).rejects.toThrow('未确认启用')
  await expect(applyMonitoringPreset('d', platform, 'first', signal)).resolves.toMatchObject({
    enabled: true,
    lastPolledAt: null
  })
  mock.put.mockImplementationOnce(() => {
    mock.session = 'changed'
    return Promise.resolve(confirmed)
  })
  await expect(applyMonitoringPreset('d', platform, 'first', signal)).rejects.toThrow('失效')
})

it('连接摘要按设备绑定顺序而非目录顺序选账号；首选协议只显示显式选择', () => {
  const catalog = [
    { id: 'b', protocol: 'ssh', name: '备用账号' },
    { id: 'a', protocol: 'ssh', name: '运维账号' }
  ]
  const rows = boundAccounts(['a', 'missing', 'b'], catalog)
  expect(rows.map(c => c.name)).toEqual(['运维账号', '不可用凭据', '备用账号'])
  expect(methodAccount({ protocol: 'rdp', credentialId: 'r' }, 'ssh', rows)).toBe('运维账号')
  expect(methodAccount({ protocol: 'ssh', credentialId: 'b' }, 'ssh', rows)).toBe('备用账号')
  expect(methodAccount({ protocol: 'ssh', credentialId: 'missing' }, 'ssh', rows)).toBe('未绑定')
  expect(methodAccount({ protocol: 'nfs', credentialId: '' }, 'nfs', rows)).toBe('无需凭据')
})
