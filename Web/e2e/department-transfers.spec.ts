import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { expect, test } from '@playwright/test'
import { chooseOption } from './choice'
import { createTenant } from './create-tenant'
import { loginViaUi, responseFor } from './helpers'

test('租户所有者申请跨部门转移，目标主管批准后执行', async ({ page, browser, baseURL }) => {
  test.setTimeout(120_000)
  const tenant = `transfer-${randomUUID().slice(0, 12)}`
  const owner = `owner-${randomUUID().slice(0, 12)}`
  const ownerPassword = `Aa9!${randomUUID()}`
  const username = `reviewer-${randomUUID().slice(0, 12)}`
  const password = `Aa9!${randomUUID()}`
  const device = `transfer-${randomUUID()}`
  const platform = await browser.newPage({ baseURL })
  try {
    await loginViaUi(platform, 'platform')
    await createTenant(platform, { code: tenant, name: tenant, username: owner, password: ownerPassword })
    const row = platform.getByRole('row').filter({ has: platform.getByRole('cell', { name: tenant, exact: true }) })
    await row.getByRole('button', { name: '新增部门' }).click()
    const root = platform.getByRole('dialog', { name: '新增部门' })
    await root.getByLabel('部门名称').fill('独立运营部')
    await root.getByLabel('部门编码').fill('ops-independent')
    await root.getByLabel('创建原因').fill('本租户工单验收')
    const [created] = await Promise.all([
      responseFor(platform, `/platform/tenants/${tenant}/department-roots`, 'POST'),
      root.getByRole('button', { name: '保存' }).click()
    ])
    expect(created.ok()).toBe(true)
  } finally {
    await platform.close()
  }
  await loginViaUi(page, 'tenant', { username: owner, password: ownerPassword, code: tenant })
  await page.goto('/system/user')
  await page.getByRole('button', { name: '新增用户' }).click()
  const create = page.getByRole('dialog', { name: '新增用户' })
  await create.getByLabel('用户名', { exact: true }).fill(username)
  await create.getByLabel('初始密码').fill(password)
  await expect(create.getByLabel('搜索角色')).toBeDisabled()
  await create.getByText('请选择所属部门').click()
  await page.getByRole('treeitem', { name: '独立运营部', exact: true }).click()
  await expect(create.getByLabel('搜索角色')).toBeEnabled()
  const [registered] = await Promise.all([
    responseFor(page, '/usage/user-creation', 'POST'),
    create.getByRole('button', { name: '保存', exact: true }).click()
  ])
  expect(registered.ok()).toBe(true)
  execFileSync('psql', [
    '-Xq',
    '-h',
    '/tmp/db',
    '-U',
    'adms-rdaemon',
    '-d',
    'device_manage',
    '-v',
    'ON_ERROR_STOP=1',
    '-v',
    `tenant=${tenant}`,
    '-v',
    `owner=${owner}`,
    '-v',
    `reviewer_name=${username}`,
    '-v',
    `device=${device}`,
    '-f',
    '/web/e2e/department-transfer-fixture.sql'
  ])
  await page.goto('/assets/devices')
  await page.getByLabel('搜索设备').fill(device)
  await page.getByRole('button', { name: '批量操作', exact: true }).click()
  await page.getByRole('checkbox', { name: `选择 ${device}`, exact: true }).check()
  await page.getByRole('checkbox', { name: `选择 ${device}-2`, exact: true }).check()
  await page.getByRole('button', { name: '申请跨部门转移（2）' }).click()
  const batch = page.getByRole('dialog', { name: '申请跨部门转移' })
  await batch.getByText('本次转移 2 台设备').click()
  await expect(batch.getByRole('listitem')).toHaveCount(2)
  await batch.getByRole('button', { name: '取消' }).click()
  await expect(batch).toBeHidden()
  await page.getByRole('button', { name: '退出批量操作' }).click()
  await page
    .getByRole('row')
    .filter({ has: page.getByRole('cell', { name: device, exact: true }) })
    .getByRole('button', { name: '属性' })
    .click()
  const details = page.getByRole('dialog', { name: device })
  await details.getByRole('button', { name: '申请跨部门转移' }).click()
  const form = page.getByRole('dialog', { name: '申请跨部门转移' })
  await chooseOption(form.getByRole('combobox', { name: '目标部门' }), { label: '独立运营部' })
  await chooseOption(form.getByRole('combobox', { name: '新负责人' }), { label: username })
  await form.getByLabel('转移原因').fill('跨部门浏览器验收')
  const [submitted] = await Promise.all([
    responseFor(page, '/my-assets/department-transfers', 'POST'),
    form.getByRole('button', { name: '提交工单' }).click()
  ])
  expect(submitted.ok()).toBe(true)
  const { data: id } = await submitted.json()
  await expect(form).toBeHidden()
  const reviewer = await browser.newPage({ baseURL })
  try {
    await loginViaUi(reviewer, 'tenant', { username, password, code: tenant })
    await reviewer.goto('/assets/devices')
    await reviewer.getByRole('button', { name: '转移工单', exact: true }).click()
    const item = reviewer.getByRole('listitem').filter({ has: reviewer.getByText(id, { exact: true }) })
    await item.getByRole('button', { name: '目标部门主管同意' }).click()
    await item.getByLabel('目标部门主管同意意见').fill('接收部门确认')
    const [reviewed] = await Promise.all([
      responseFor(reviewer, `/my-assets/department-transfers/${id}/review`, 'POST'),
      item.getByRole('button', { name: '提交审批' }).click()
    ])
    expect(reviewed.ok()).toBe(true)
  } finally {
    await reviewer.close()
  }
  await page.getByRole('button', { name: '转移工单', exact: true }).click()
  const item = page.getByRole('listitem').filter({ has: page.getByText(id, { exact: true }) })
  await expect(item.getByRole('button', { name: '目标部门主管同意' })).toHaveCount(0)
  await item.getByRole('button', { name: '执行转移' }).click()
  const [executed] = await Promise.all([
    responseFor(page, `/my-assets/department-transfers/${id}/execute`, 'POST'),
    item.getByRole('button', { name: '确认执行' }).click()
  ])
  expect(await executed.json()).toMatchObject({ code: 0, data: 1 })
  await expect(item.getByText('1 台设备 · 已执行')).toBeVisible()
})
