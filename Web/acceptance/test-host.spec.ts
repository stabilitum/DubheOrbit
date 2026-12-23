import { test, expect, type WebSocket } from '@playwright/test'
import {
  returnSample,
  returnSshSample,
  uploadSample,
  verifyInterruptedUpload,
  verifyTransferAudit
} from './file-transfer'
import { logoutViaMenu, openVerifiedLogin } from './session'
import { emitTerminalOutput, verifyOutputAudit } from './terminal-output'
import { checkPolicy, policyHeaders } from './response-policy'
import { verifyRecording } from './recording'
import { configureScreenLock, readApi, responseFor, submitLoginForm } from '../e2e/helpers'

test('测试机发布版本、平台登录与租户目录刷新', async ({ page, baseURL }) => {
  await openVerifiedLogin(page, baseURL)
  const username = process.env.ADMS_ACCEPT_PLATFORM_USER
  const password = process.env.ADMS_ACCEPT_PLATFORM_PASSWORD
  if (!username || !password) throw new Error('须通过受保护渠道注入平台验收账号')
  try {
    await submitLoginForm(page, username, password)
    for (const navigate of [() => page.goto('/tenant/management'), () => page.reload()]) {
      const [directory] = await Promise.all([responseFor(page, '/platform/tenants'), navigate()])
      expect(directory.status()).toBe(200)
      checkPolicy(directory.status(), await directory.headersArray(), 'private')
      const { data } = await directory.json()
      expect(Array.isArray(data?.list) && Number.isInteger(data?.total)).toBe(true)
      await expect(page.getByRole('tab', { name: '租户目录' })).toBeVisible()
    }
  } finally {
    await logoutViaMenu(page, baseURL)
  }
})

test('已部署的 RDP 与 SSH 会话可同时连接，录像可播放超过五秒并导出', async ({ page: management, baseURL }) => {
  test.setTimeout(900_000)
  await openVerifiedLogin(management, baseURL)
  const code = process.env.ADMS_ACCEPT_TENANT_CODE
  const user = process.env.ADMS_ACCEPT_TENANT_USER
  const password = process.env.ADMS_ACCEPT_TENANT_PASSWORD ?? ''
  const windows = process.env.ADMS_ACCEPT_RDP_DEVICE
  const linux = process.env.ADMS_ACCEPT_SSH_DEVICE
  if (!code || !user || !password || !windows || !linux || windows === linux)
    throw new Error('须提供验收租户、业务账号及两个已登记且获授权的不同设备名称')
  await submitLoginForm(management, user, password, code)
  const lockPassword = await configureScreenLock(management, password)
  await management.goto('/assets/devices')
  async function launch(name: string, host: string) {
    await management.bringToFront()
    await management.getByLabel('搜索设备').fill(name)
    const row = management.getByRole('row').filter({ has: management.getByRole('cell', { name, exact: true }) })
    await expect(row).toHaveCount(1)
    await expect(row.getByRole('cell', { name: host, exact: true })).toBeVisible()
    await row.getByRole('button', { name: '远程连接', exact: true }).click()
  }
  const [page] = await Promise.all([
    management.waitForEvent('popup'),
    management.evaluate(() => {
      window.open('/terminal', 'adms-remote-workspace')
    })
  ])
  await expect(page).toHaveURL(`${baseURL}/terminal`)
  const origin = await page.evaluate(() => performance.timeOrigin)
  const sockets: WebSocket[] = []
  let remoteInputFrames = 0
  const endpoint = `wss://${new URL(baseURL!).host}/ws/connection`
  const cdp = await page.context().newCDPSession(page)
  const handshakes = new Set<string>()
  const upgradeChecks: { status: number; headers: { name: string; value: string }[] }[] = []
  cdp.on('Network.webSocketCreated', e => {
    if (e.url === endpoint) handshakes.add(e.requestId)
  })
  cdp.on('Network.webSocketHandshakeResponseReceived', ({ requestId, response }) => {
    if (!handshakes.delete(requestId)) return
    // 不保留整份握手报文；校验器不需要握手密钥或任何身份字段。
    upgradeChecks.push({
      status: response.status,
      headers: policyHeaders(Object.entries(response.headers).map(([name, value]) => ({ name, value: String(value) })))
    })
  })
  await cdp.send('Network.enable')
  page.on('websocket', socket => {
    if (socket.url() !== endpoint) return
    sockets.push(socket)
    socket.on('framesent', ({ payload }) => {
      // 只计数，不留存可能包含键值或剪贴板内容的帧。
      if (typeof payload === 'string' && /^(?:3\.key|5\.mouse|9\.clipboard),/.test(payload)) remoteInputFrames++
    })
  })
  const tabs = page.getByRole('tablist', { name: '远程会话' })
  const ready = page.getByLabel('工作区状态').getByRole('status')
  const closed = new Map<string, string>()
  async function closeDevice(name: string, remember = true) {
    const close = tabs.getByRole('button', { name: `关闭 ${name} 连接`, exact: true })
    if (await close.isVisible()) {
      const [response] = await Promise.all([
        page.waitForResponse(
          r =>
            /^\/api\/v1\/remote\/sessions\/rs-[a-f\d-]+$/.test(new URL(r.url()).pathname) &&
            r.request().method() === 'DELETE'
        ),
        close.click()
      ])
      expect(response.ok()).toBe(true)
      if (remember) closed.set(name, new URL(response.url()).pathname.split('/').pop()!)
    }
  }
  async function connect(name: string, protocol: string, expectedId: string, host: string): Promise<string> {
    const response = responseFor(page, '/remote/sessions', 'POST')
    await launch(name, host)
    const dialog = page.getByRole('dialog', { name: `连接 ${name}` })
    const choice = dialog.getByLabel('连接方式')
    const first = await Promise.race([response, choice.waitFor({ state: 'visible' }).then(() => null)])
    if (!first) {
      await expect(choice).toContainText(protocol)
      await dialog.getByRole('button', { name: '连接', exact: true }).click()
    }
    const created = await response
    expect(created.ok()).toBe(true)
    const { device, sessionId } = (await created.json()).data
    expect(device.id === expectedId && device.host === host).toBe(true)
    await expect(ready).toHaveText('已连接', { timeout: 45_000 })
    await expect(page.getByRole('tabpanel', { name, exact: true }).getByLabel('远程会话画布')).toBeVisible()
    return sessionId
  }
  let windowsId = ''
  try {
    for (const [name, protocol, host] of [
      [windows, 'RDP', '192.168.40.62'],
      [linux, 'SSH', '192.168.40.64']
    ]) {
      const inventory = await readApi(page, `/api/v1/my-assets/devices?page=1&pageSize=100&keyword=${host}`)
      expect(inventory.status).toBe(200)
      const matches = inventory.body.data.items.filter(
        (row: { name: string; ip: string; address: string }) =>
          row.name === name && (row.ip || row.address) === host && (!row.address || row.address === host)
      )
      if (matches.length !== 1) throw new Error(`未在设备名册中唯一匹配 ${protocol} 测试目标，未发起连接`)
      const expectedId = matches[0].id
      expect(await page.evaluate(() => performance.timeOrigin)).toBe(origin)
      expect(management.context().pages()).toHaveLength(2)
      if (protocol === 'RDP') windowsId = expectedId
      await connect(name, protocol, expectedId, host)
    }
    expect(upgradeChecks).toHaveLength(2)
    for (const { status, headers } of upgradeChecks) {
      expect(status).toBe(101)
      checkPolicy(status, headers, 'private')
    }
    for (const [name, protocol] of [
      [windows, 'RDP'],
      [linux, 'SSH']
    ]) {
      await tabs.getByRole('tab', { name: `${name} · ${protocol}`, exact: true }).click()
      await expect(page.getByRole('tabpanel', { name, exact: true })).toBeVisible()
      await expect(ready).toHaveText('已连接')
      expect(sockets.length === 2 && sockets.every(socket => !socket.isClosed())).toBe(true)
    }
    await launch(windows, '192.168.40.62')
    await expect(tabs.getByRole('tab', { name: `${windows} · RDP`, exact: true })).toHaveAttribute(
      'aria-selected',
      'true'
    )
    await expect(tabs.getByRole('tab')).toHaveCount(2)
    await expect(page.getByRole('dialog', { name: `连接 ${windows} · RDP` })).toHaveCount(0)
    expect(await page.evaluate(() => performance.timeOrigin)).toBe(origin)
    expect(management.context().pages()).toHaveLength(2)
    expect(sockets.length === 2 && sockets.every(socket => !socket.isClosed())).toBe(true)
    await page.getByRole('button', { name: '锁定屏幕', exact: true }).click()
    const screen = page.getByRole('dialog', { name: '屏幕已锁定' })
    await expect(screen).toBeVisible()
    await expect(tabs).toBeHidden()
    const beforeUnlock = remoteInputFrames
    await screen.getByPlaceholder('输入锁屏密码解锁').pressSequentially(lockPassword)
    await screen.getByRole('button', { name: '解锁', exact: true }).click()
    await expect(screen).toHaveCount(0)
    expect(remoteInputFrames).toBe(beforeUnlock)
    expect(sockets.length === 2 && sockets.every(socket => !socket.isClosed())).toBe(true)
    await expect(tabs.getByRole('tab', { name: `${windows} · RDP`, exact: true })).toHaveAttribute(
      'aria-selected',
      'true'
    )
    await expect(ready).toHaveText('已连接')
    const panel = page.getByRole('tabpanel', { name: windows, exact: true })
    const sample = await uploadSample(page, panel)
    const returned = await returnSample(page, panel, sample)
    await tabs.getByRole('tab', { name: `${linux} · SSH`, exact: true }).click()
    const sshPanel = page.getByRole('tabpanel', { name: linux, exact: true })
    const sshSample = await uploadSample(page, sshPanel)
    await returnSshSample(page, sshPanel, sshSample)
    // 在已核对地址的 Linux 测试会话产生有界输出；保留末段画面以便独立检查录像。
    for (const [name, protocol] of [
      [windows, 'RDP'],
      [linux, 'SSH']
    ]) {
      await tabs.getByRole('tab', { name: `${name} · ${protocol}`, exact: true }).click()
      const active = page.getByRole('tabpanel', { name, exact: true })
      if (protocol === 'SSH') await emitTerminalOutput(active)
      const canvas = active.getByLabel('远程会话画布')
      const start = Date.now()
      while (Date.now() - start < 12_000) {
        await canvas.hover({ position: { x: 15 + Math.floor((Date.now() - start) / 1000), y: 20 } })
        await new Promise(resolve => setTimeout(resolve, 500))
      }
    }
    await closeDevice(windows)
    // 中断只作用于新建的 RDP 会话，成功传输与录像仍用原会话独立核对。
    const interrupted = await connect(windows, 'RDP', windowsId, '192.168.40.62')
    await verifyInterruptedUpload(page, page.getByRole('tabpanel', { name: windows, exact: true }), interrupted)
    await closeDevice(windows, false)
    await closeDevice(linux)
    for (const name of [linux, windows]) {
      const session = closed.get(name)
      if (!session) throw new Error('缺少本次关闭会话的标识')
      const row = await verifyRecording(page, name, session, name === linux)
      if (name === linux) {
        await verifyOutputAudit(page, row)
        await verifyTransferAudit(page, row, sshSample, sshSample)
      } else await verifyTransferAudit(page, row, sample, returned)
    }
  } finally {
    try {
      try {
        await closeDevice(linux)
      } finally {
        await closeDevice(windows)
      }
      await expect.poll(() => sockets.every(socket => socket.isClosed())).toBe(true)
    } finally {
      await page.goto('/dashboard/workplace')
      await logoutViaMenu(page, baseURL)
    }
  }
})
