import { chooseOption } from './choice'
import { expect, test, type Locator, type Page } from '@playwright/test'
import { randomUUID } from 'node:crypto'
import { readApi, responseFor, submitLoginForm } from './helpers'
import { createDepartmentRole, createMemberWithRole, setSingleRoleFeature } from './organization-forms'

// 分开报告复验与业务响应；复验被拒时，页面不会再发送业务请求。
function submitReviewed(page: Page, form: Locator, title: string, path: string) {
  return test.step(title, async () => {
    const [result] = await Promise.all([
      responseFor(page, path, 'POST'),
      responseFor(page, '/auth/authorize', 'POST').then(r => expect(r.status(), `${title}操作授权`).toBe(200)),
      form.getByRole('button', { name: title, exact: true }).click()
    ])
    return result
  })
}

// 客户已登录自己的验收租户；独立诊断窗口须停在调用方验证过的登录页。
export async function verifyNodataChange({
  page,
  reader,
  device,
  deviceName,
  tenantCode,
  interruptReceipt
}: {
  page: Page
  reader: Page
  device: string
  deviceName: string
  tenantCode: string
  interruptReceipt?: (ticket: string) => void
}) {
  page.setDefaultTimeout(30_000)
  reader.setDefaultTimeout(30_000)
  const role = `diag-${randomUUID()}`,
    username = `operator-${randomUUID()}`,
    password = `Aa1!${randomUUID()}`
  await page.goto('/alerts/triggers')
  await page.getByRole('button', { name: '新增规则' }).click()
  const ruleForm = page.getByRole('dialog', { name: '新增触发规则' })
  await ruleForm.getByLabel('规则名称').fill(`无数据-${device}`)
  await ruleForm.getByLabel('搜索设备').fill(deviceName)
  await chooseOption(ruleForm.getByLabel('目标设备'), { value: device, label: deviceName })
  await chooseOption(ruleForm.getByLabel('触发条件'), 'nodata')
  await ruleForm.getByLabel('无数据时长（秒）').fill('300')
  await ruleForm.getByRole('checkbox', { name: '启用规则' }).uncheck()
  const [ruleCreated] = await Promise.all([
    responseFor(page, '/snmp/triggers', 'POST'),
    ruleForm.getByRole('button', { name: '保存规则' }).click()
  ])
  expect(ruleCreated.ok()).toBe(true)
  const ruleId = (await ruleCreated.json()).data.id
  const detail = `/api/v1/snmp/triggers/${ruleId}`
  const before = await readApi(page, detail)
  expect(before.status).toBe(200)
  expect(before.body.data).toMatchObject({ deviceId: device, operator: 'nodata', enabled: false, nodataSeconds: 300 })
  await test.step('为具名诊断员分配只读角色', async () => {
    const roleId = await createDepartmentRole(page, role)
    await setSingleRoleFeature(page, role, roleId, '读取获准设备状态')
    await createMemberWithRole(page, username, password, role)
  })
  await page.goto('/dashboard/profile')
  await page.getByRole('tab', { name: '设备诊断工单' }).click()
  await page.getByRole('button', { name: '新增设备诊断工单' }).click()
  const form = page.getByRole('dialog', { name: '新增设备诊断工单' })
  await form.getByLabel('设备编号').fill(device)
  await form.getByLabel('诊断人员租户代码').fill(tenantCode)
  await form.getByLabel('诊断人员用户名').fill(username)
  await form.getByLabel('授权原因').fill('设备观测状态核对')
  await expect(form.getByLabel('当前账号密码')).toHaveCount(0)
  const issued = await submitReviewed(page, form, '签发工单', '/user-center/device-diagnoses')
  expect(issued.status()).toBe(200)
  const {
    data: { id }
  } = await issued.json()
  const endpoint = `/user-center/device-diagnoses/${id}/status`
  expect((await readApi(page, `/api/v1${endpoint}`)).status).toBe(403)
  await submitLoginForm(reader, username, password, tenantCode)
  await reader.goto('/dashboard/profile')
  await test.step('诊断账号登录后拥有读取权限', async () => {
    const profile = await readApi(reader, '/api/v1/users/me')
    expect(profile.status).toBe(200)
    expect(profile.body.data.username).toBe(username)
    expect(profile.body.data.permissions.includes('feature.system.diagnostics.read')).toBe(true)
  })
  await test.step('诊断工单收件箱列出具名人员收到的有效工单', async () => {
    const [list] = await Promise.all([
      responseFor(reader, '/user-center/device-diagnoses'),
      reader.getByRole('tab', { name: '设备诊断工单' }).click()
    ])
    expect(list.status()).toBe(200)
    const tickets = (await list.json()).data.list
    const ticket = tickets.find((row: { id: string }) => row.id === id)
    expect(ticket).toMatchObject({
      deviceId: device,
      operator: `${tenantCode}/${username}`,
      received: true,
      state: 'open'
    })
  })
  await expect(reader.getByRole('button', { name: '新增设备诊断工单' })).toHaveCount(0)
  const ticketRow = (p: Page) => p.getByRole('row').filter({ hasText: device }).filter({ hasText: username })
  const received = ticketRow(reader)
  await expect(received, '工单行展示目标设备和诊断人员').toBeVisible()
  const readStatus = received.getByRole('button', { name: '查看设备状态' })
  await expect(readStatus, '收件人可以打开设备只读状态').toBeVisible()
  await expect(readStatus).toBeEnabled()
  // 单独报告无法点击与未收到状态响应，避免请求等待掩盖布局错误。
  const [observation] = await Promise.all([responseFor(reader, endpoint), readStatus.click({ timeout: 10_000 })])
  expect(observation.status()).toBe(200)
  expect(Object.keys((await observation.json()).data).sort()).toEqual(['checkedAt', 'expiresAt', 'name', 'status'])
  const view = reader.getByRole('dialog', { name: '只读设备诊断' })
  await expect(view).toContainText(deviceName)
  const watermark = view.locator('[data-slot="panel-watermark"]')
  await expect(watermark).toBeVisible()
  const background = await watermark.evaluate(el => decodeURIComponent(getComputedStyle(el).backgroundImage))
  expect(background).toContain(`>${tenantCode}/${username}</text>`)
  await expect(view).toContainText(username)
  await page.bringToFront()
  const inbox = page.getByRole('button', { name: /^公告收件箱，\d+ 条未读$/ })
  await expect(inbox, '客户收到诊断开始通知').toBeVisible({ timeout: 70_000 })
  await inbox.click()
  await page.getByRole('button', { name: `设备只读诊断已开始：${device}`, exact: true }).click()
  const notice = page.getByRole('dialog', { name: '阅读公告' })
  await expect(notice).toContainText(username)
  await expect(notice).toContainText(id)
  await page.goto('/dashboard/profile')
  await page.getByRole('tab', { name: '设备诊断工单' }).click()
  await reader.keyboard.press('Escape')
  const reportPath = `/user-center/device-diagnoses/${id}/report`
  const openReport = async (p: Page) => {
    await ticketRow(p).getByRole('button', { name: '无数据规则变更' }).click()
    return p.getByRole('dialog', { name: '无数据告警等待时间变更' })
  }
  const diagnosticReport = await openReport(reader)
  await chooseOption(diagnosticReport.getByLabel('目标设备的无数据规则'), ruleId)
  await diagnosticReport.getByLabel('新的等待秒数').fill('180')
  await expect(diagnosticReport.getByLabel('当前账号密码')).toHaveCount(0)
  const proposed = await submitReviewed(reader, diagnosticReport, '提交变更报告', reportPath)
  expect(proposed.status()).toBe(200)
  await expect(diagnosticReport.getByRole('button', { name: '执行此版本' })).toHaveCount(0)
  await reader.keyboard.press('Escape')
  const approval = await openReport(page)
  await expect(approval).toContainText('300 秒 → 180 秒')
  await expect(approval.getByLabel('当前账号密码')).toHaveCount(0)
  const approved = await submitReviewed(page, approval, '批准此版本', `${reportPath}/approve`)
  expect(approved.status()).toBe(200)
  await page.keyboard.press('Escape')
  const approvedReport = await openReport(reader)
  const execute = approvedReport.locator('form').filter({ has: reader.getByRole('button', { name: '执行此版本' }) })
  await expect(execute.getByLabel('当前账号密码')).toHaveCount(0)
  interruptReceipt?.(id)
  const executed = await submitReviewed(reader, execute, '执行此版本', `${reportPath}/execute`)
  expect(executed.status()).toBe(interruptReceipt ? 409 : 200)
  const applied = (await readApi(page, detail)).body.data
  expect(applied).toEqual({ ...before.body.data, nodataSeconds: 180, updatedAt: expect.any(Number) })
  expect(applied.updatedAt).toBeGreaterThan(before.body.data.updatedAt)
  await reader.bringToFront()
  await expect(approvedReport).toContainText('状态：已执行', { timeout: 35_000 })
  expect((await readApi(page, detail)).body.data.updatedAt).toBe(applied.updatedAt)
  await reader.keyboard.press('Escape')
  await received.getByRole('button', { name: '查看设备状态' }).click()
  await expect(view).toContainText(deviceName)
  await ticketRow(page).getByRole('button', { name: '关闭工单' }).click()
  const [closed] = await Promise.all([
    responseFor(page, `/user-center/device-diagnoses/${id}/close`, 'POST'),
    page.getByRole('alertdialog', { name: '关闭设备诊断工单' }).getByRole('button', { name: '关闭工单' }).click()
  ])
  expect(closed.status()).toBe(200)
  expect((await readApi(reader, `/api/v1${endpoint}`)).status).toBe(403)
  await reader.bringToFront()
  await expect(view.getByText(deviceName)).toBeHidden({ timeout: 25_000 })
}
