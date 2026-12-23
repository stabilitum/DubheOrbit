import { chooseOption } from './choice'
import { randomBytes } from 'node:crypto'
import { expect, test } from '@playwright/test'

import { createTenant } from './create-tenant'
import { advanceTimer, loginViaUi, readApi, registerTimer, responseFor } from './helpers'

// 每个租户各自从登录页开通并复验。共享的测试数据仍由 provision 项目创建。
for (const [label, prefix] of [
  ['甲', 'E2E_TENANT_'],
  ['乙', 'E2E_TENANT_B_']
]) {
  test(`平台管理员从默认套餐开通租户${label}并核对顶级部门`, async ({ page }) => {
    const code = process.env[`${prefix}CODE`]
    const username = process.env[`${prefix}USERNAME`]
    const password = process.env[`${prefix}PASSWORD`]
    if (!code || !username || !password) throw new Error('缺少作业独占租户身份')
    expect(process.env.E2E_TENANT_CODE).not.toBe(process.env.E2E_TENANT_B_CODE)
    expect(process.env.E2E_TENANT_USERNAME).not.toBe(process.env.E2E_TENANT_B_USERNAME)
    await loginViaUi(page, 'platform')
    await createTenant(page, { code, name: `浏览器验收 ${code}`, username, password })
    const row = page.getByRole('row').filter({ has: page.getByRole('cell', { name: code, exact: true }) })
    await expect(row.getByRole('button', { name: '平台应急访问' })).toBeDisabled()
    await expect(page.getByText('平台应急访问已关闭')).toBeVisible()
    await row.getByRole('button', { name: '租户详情' }).click()
    const details = page.getByRole('dialog', { name: '租户详情' })
    for (const value of [code, `浏览器验收 ${code}`, '默认套餐', '启用']) {
      await expect(details.getByText(value, { exact: true })).toBeVisible()
    }
    await expect(details.getByRole('term')).toHaveText(['租户类型', '租户名称', '租户代码', '状态', '绑定套餐'])
    await details.getByRole('button', { name: '关闭' }).click()
    await expect(details).toBeHidden()
    await row.getByRole('button', { name: '新增部门' }).click()
    const root = page.getByRole('dialog', { name: '新增部门' })
    await root.getByLabel('部门名称').fill('独立运营部')
    await root.getByLabel('部门编码').fill('ops-independent')
    await root.getByLabel('创建原因').fill('第二个顶级部门')
    await expect(root.getByLabel('当前平台管理员密码')).toHaveCount(0)
    const [created] = await Promise.all([
      responseFor(page, `/platform/tenants/${code}/department-roots`, 'POST'),
      root.getByRole('button', { name: '保存' }).click()
    ])
    expect(created.ok()).toBe(true)
    const { data: department } = await created.json()
    await expect(root).toBeHidden()
    const [directory] = await Promise.all([
      responseFor(page, `/platform/tenants/${code}/departments`),
      row.getByRole('button', { name: '租户详情' }).click()
    ])
    expect(directory.ok(), `重读部门目录：HTTP ${directory.status()}`).toBe(true)
    expect((await directory.json()).data).toContainEqual(
      expect.objectContaining({ id: department.id, code: 'ops-independent', name: '独立运营部' })
    )
    const tree = details.getByRole('region', { name: '部门目录' })
    await tree.getByRole('treeitem', { name: '独立运营部' }).click()
    await expect(tree.getByText('ops-independent', { exact: true })).toBeVisible()
    await details.getByRole('button', { name: '关闭' }).click()
  })
}

test('平台超管在租户详情分配部门员工，重开后可见并可显式撤回', async ({ page }) => {
  const code = process.env.E2E_TENANT_CODE!
  await loginViaUi(page, 'platform')
  await page.goto('/tenant/management')
  const row = page.getByRole('row').filter({ has: page.getByRole('cell', { name: code, exact: true }) })
  const details = page.getByRole('dialog', { name: '租户详情' })
  const section = details.getByRole('region', { name: '客户运营归属' })
  await row.getByRole('button', { name: '租户详情' }).click()
  await section.getByRole('button', { name: '调整运营归属' }).click()
  await section.getByRole('button', { name: '选择运营部门' }).click()
  await page.getByRole('treeitem', { name: 'System Administrators', exact: true }).click()
  await section.getByRole('button', { name: '选为负责人' }).first().click()
  await section.getByLabel('变更原因').fill('验证分配和撤回')
  await expect(section.getByLabel('当前平台管理员密码')).toHaveCount(0)
  const [assigned] = await Promise.all([
    responseFor(page, `/platform/tenants/${code}/assignment`, 'POST'),
    section.getByRole('button', { name: '确认变更' }).click()
  ])
  expect(assigned.ok()).toBe(true)
  expect((await assigned.json()).data.revision).toBe('1')
  await expect(section.getByText('变更已保存', { exact: true })).toBeVisible()
  await details.getByRole('button', { name: '关闭' }).click()
  await expect(row.getByRole('button', { name: '租户详情' })).toBeEnabled()
  const [reopened] = await Promise.all([
    responseFor(page, `/platform/tenants/${code}/assignment`),
    row.getByRole('button', { name: '租户详情' }).click()
  ])
  expect(reopened.ok()).toBe(true)
  const { data: persisted } = await reopened.json()
  expect(persisted).toMatchObject({ revision: '1', departmentName: 'System Administrators' })
  expect(persisted.employeeName).toEqual(expect.any(String))
  await expect(section.getByText(`System Administrators · ${persisted.employeeName}`, { exact: true })).toBeVisible()
  await section.getByRole('button', { name: '调整运营归属' }).click()
  await chooseOption(section.getByLabel('操作', { exact: true }), 'withdraw')
  await section.getByLabel('变更原因').fill('取消客户跟进')
  await expect(section.getByLabel('当前平台管理员密码')).toHaveCount(0)
  const [withdrawn] = await Promise.all([
    responseFor(page, `/platform/tenants/${code}/assignment`, 'POST'),
    section.getByRole('button', { name: '确认变更' }).click()
  ])
  expect(withdrawn.ok()).toBe(true)
  expect((await withdrawn.json()).data.revision).toBe('2')
  await expect(section.getByText('尚未分配', { exact: true })).toBeVisible()
})

test('运营员工从登录页读取分给自己的客户，撤回立即对后续请求生效', async ({ page, browser }, info) => {
  test.setTimeout(240_000)
  const code = process.env.E2E_TENANT_CODE!
  const account = {
    username: process.env.E2E_EMERGENCY_REVIEWER ?? 'ops_' + randomBytes(6).toString('hex'),
    password: process.env.E2E_EMERGENCY_REVIEWER_PASSWORD ?? 'Op9' + randomBytes(24).toString('hex'),
    code: 'SysAdmin'
  }
  const manager = {
    ...account,
    username: 'lead_' + randomBytes(6).toString('hex'),
    password: 'Op9' + randomBytes(24).toString('hex')
  }
  const packageManager = { ...manager, username: 'pkg_' + randomBytes(6).toString('hex') }
  const packageCode = 'qa' + randomBytes(6).toString('hex')
  const department = '运营名册验收组'
  await loginViaUi(page, 'platform')
  await page.goto('/tenant/management')
  const company = page.getByRole('row').filter({ has: page.getByRole('cell', { name: account.code, exact: true }) })
  await company.getByRole('button', { name: '新增部门' }).click()
  const root = page.getByRole('dialog', { name: '新增部门' })
  await root.getByLabel('部门名称').fill(department)
  await root.getByLabel('部门编码').fill('qa-directory')
  await root.getByLabel('创建原因').fill('分配范围验收')
  await expect(root.getByLabel('当前平台管理员密码')).toHaveCount(0)
  const [rootCreated] = await Promise.all([
    responseFor(page, `/platform/tenants/${account.code}/department-roots`, 'POST'),
    root.getByRole('button', { name: '保存' }).click()
  ])
  expect(rootCreated.ok()).toBe(true)
  const departmentId = (await rootCreated.json()).data.id as string
  await expect(root).toBeHidden()
  await page.goto('/system/dept')
  const tree = page.getByRole('region', { name: '公司与部门' })
  await tree.getByRole('treeitem', { name: '平台运营', exact: true }).click()
  await tree.getByRole('treeitem', { name: department, exact: true }).click()
  const denied = await page.evaluate(
    async ({ departmentId, username, password, apiPath }) => {
      const { http } = await import(apiPath)
      const opts = { skipAuthRefresh: true, silent: true }
      const statuses = []
      for (const capability of ['proposal', 'package']) {
        const { authorizationToken } = await http.post(
          '/auth/authorize',
          {
            scope: `platform.operator.create:${departmentId}:2:${capability}`,
            authMode: 'silent'
          },
          opts
        )
        try {
          await http.post(
            '/platform/operators',
            {
              departmentId,
              username,
              password,
              dataScope: 2,
              followup: true,
              transfer: true,
              proposeCode: true,
              changePackage: true,
              reason: '核对组合授权用途',
              opToken: authorizationToken
            },
            opts
          )
          statuses.push(200)
        } catch (error) {
          if (!(error instanceof Error) || !('status' in error)) throw error
          statuses.push(error.status)
        }
      }
      return statuses
    },
    {
      departmentId,
      username: manager.username,
      password: manager.password,
      apiPath: '/src/lib/http.ts'
    }
  )
  expect(denied).toEqual([401, 401])
  for (const [user, access] of [
    [account, 'followup'],
    [manager, 'proposal-package'],
    [packageManager, 'package']
  ] as const) {
    await page.getByRole('button', { name: '新增运营账号' }).click()
    const create = page.getByRole('dialog', { name: '新增运营账号' })
    await create.getByLabel('用户名').fill(user.username)
    await create.getByLabel('初始密码').fill(user.password)
    await chooseOption(create.getByLabel('运营权限'), access)
    await create.getByLabel('开通原因').fill('主管转交与员工跟进验收')
    await expect(create.getByLabel('当前平台管理员密码')).toHaveCount(0)
    const [created] = await Promise.all([
      responseFor(page, '/platform/operators', 'POST'),
      create.getByRole('button', { name: '创建账号' }).click()
    ])
    expect(created.ok(), `开通运营账号：HTTP ${created.status()}`).toBe(true)
    await expect(create).toBeHidden()
  }
  await page.goto('/tenant/package')
  await page.getByRole('button', { name: '新增套餐' }).click()
  const packageDialog = page.getByRole('dialog', { name: '新增套餐' })
  await packageDialog.getByLabel('套餐名称').fill('客户套餐验收')
  await packageDialog.getByLabel('套餐代码').fill(packageCode)
  await expect(packageDialog.getByLabel('当前平台管理员密码')).toHaveCount(0)
  const [newPackage] = await Promise.all([
    responseFor(page, '/platform/packages', 'POST'),
    packageDialog.getByRole('button', { name: '新增套餐' }).click()
  ])
  expect(newPackage.ok()).toBe(true)
  await expect(packageDialog).toBeHidden()
  await page.goto('/tenant/management')
  await page
    .getByRole('row')
    .filter({ has: page.getByRole('cell', { name: code, exact: true }) })
    .getByRole('button', { name: '租户详情' })
    .click()
  const section = page.getByRole('region', { name: '客户运营归属' })
  async function update(action: 'withdraw' | 'manage' | 'assign', username?: string) {
    await section.getByRole('button', { name: '调整运营归属' }).click()
    if (action !== 'assign') await chooseOption(section.getByLabel('操作', { exact: true }), action)
    if (action !== 'withdraw') {
      await section.getByRole('button', { name: '选择运营部门' }).click()
      await page.getByRole('treeitem', { name: department, exact: true }).click()
      if (username) {
        const member = section.getByRole('row').filter({ has: page.getByRole('cell', { name: username, exact: true }) })
        await member.getByRole('button', { name: '选为负责人' }).click()
      }
    }
    await section.getByLabel('变更原因').fill(action === 'withdraw' ? '客户已转出' : '验证分配范围')
    await expect(section.getByLabel('当前平台管理员密码')).toHaveCount(0)
    const [changed] = await Promise.all([
      responseFor(page, `/platform/tenants/${code}/assignment`, 'POST'),
      section.getByRole('button', { name: '确认变更' }).click()
    ])
    expect(changed.ok()).toBe(true)
    await expect(section.getByRole('button', { name: '调整运营归属' })).toBeVisible()
  }
  await update('assign')
  for (const operator of [packageManager, manager, account]) await update('manage', operator.username)
  const billingContext = await browser.newContext({ baseURL: info.project.use.baseURL })
  try {
    const billing = await billingContext.newPage()
    await loginViaUi(billing, 'tenant', packageManager)
    await billing.goto('/tenant/management')
    const customer = billing.getByRole('row').filter({ has: billing.getByRole('cell', { name: code, exact: true }) })
    await expect(customer.getByRole('button', { name: '申请改码' })).toHaveCount(0)
    for (const [label, key] of [
      ['客户套餐验收', packageCode],
      ['默认套餐', 'default']
    ]) {
      await customer.getByRole('button', { name: '切换套餐' }).click()
      const change = billing.getByRole('dialog', { name: '切换套餐' })
      await change.getByLabel('查找套餐').fill(key)
      await chooseOption(change.getByRole('combobox', { name: '套餐', exact: true }), { label: `${label}（${key}）` })
      await change.getByLabel('切换原因').fill('验证运营授权和服务端回读')
      await expect(change.getByLabel('当前账号密码')).toHaveCount(0)
      const [updated] = await Promise.all([
        responseFor(billing, `/tenant/customers/${code}/package`, 'POST'),
        change.getByRole('button', { name: '确认切换' }).click()
      ])
      expect(updated.status()).toBe(200)
      await expect(customer.getByRole('cell', { name: label, exact: true })).toBeVisible()
    }
    expect((await readApi(billing, '/api/v1/platform/packages')).status).toBe(403)
  } finally {
    await billingContext.close()
  }
  const leadContext = await browser.newContext({ baseURL: info.project.use.baseURL })
  try {
    const lead = await leadContext.newPage()
    await loginViaUi(lead, 'tenant', manager)
    await lead.goto('/tenant/management')
    const leadCustomer = lead.getByRole('row').filter({ has: lead.getByRole('cell', { name: code, exact: true }) })
    await expect(leadCustomer.getByRole('button', { name: '切换套餐' })).toBeVisible()
    await lead
      .getByRole('row')
      .filter({ has: lead.getByRole('cell', { name: code, exact: true }) })
      .getByRole('button', { name: '申请改码' })
      .click()
    const proposal = lead.getByRole('dialog', { name: '提交改码申请' })
    await proposal.getByLabel('新代码').fill('ProposedByOperator')
    await proposal.getByLabel('原因').fill('核对原部门和归属版本')
    const [submitted] = await Promise.all([
      responseFor(lead, `/tenant/customers/${code}/code-requests`, 'POST'),
      proposal.getByRole('button', { name: '提交改码申请' }).click()
    ])
    expect(submitted.status()).toBe(200)
    await expect(proposal).toBeHidden()
    await lead
      .getByRole('row')
      .filter({ has: lead.getByRole('cell', { name: code, exact: true }) })
      .getByRole('button', { name: '转交客户' })
      .click()
    const drawer = lead.getByRole('dialog', { name: '转交客户' })
    await drawer.getByLabel('接收人用户名').fill(account.username)
    await drawer.getByLabel('转交原因').fill('指派本部门员工')
    await expect(drawer.getByLabel('当前账号密码')).toHaveCount(0)
    const [changed] = await Promise.all([
      responseFor(lead, `/tenant/customers/${code}/transfer`, 'POST'),
      drawer.getByRole('button', { name: '确认转交' }).click()
    ])
    expect(changed.status()).toBe(200)
    await expect(drawer).toBeHidden()
  } finally {
    await leadContext.close()
  }
  // 平台重新读取主管提交后的归属版本，再执行撤回。
  await page.reload()
  await page
    .getByRole('row')
    .filter({ has: page.getByRole('cell', { name: code, exact: true }) })
    .getByRole('button', { name: '租户详情' })
    .click()
  const other = await browser.newContext({ baseURL: info.project.use.baseURL })
  try {
    const employee = await other.newPage()
    await loginViaUi(employee, 'tenant', account)
    const [directory] = await Promise.all([
      responseFor(employee, '/tenant/customers'),
      employee.goto('/tenant/management')
    ])
    expect((await directory.json()).data.list).toEqual([expect.objectContaining({ code, activeAccountCount: 1 })])
    await expect(employee.getByRole('columnheader', { name: '启用账号数' })).toBeVisible()
    await expect(
      employee
        .getByRole('row')
        .filter({ has: employee.getByRole('cell', { name: code, exact: true }) })
        .getByRole('cell', { name: '1', exact: true })
    ).toBeVisible()
    const item = employee.getByRole('cell', { name: code, exact: true, includeHidden: true })
    const assignedCode = employee
      .locator('td')
      .filter({ hasText: new RegExp(`^${code.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`) })
    await expect(assignedCode).toHaveCount(1)
    await expect(item).toBeVisible()
    await expect(employee.getByRole('button', { name: '开通租户' })).toHaveCount(0)
    await expect(employee.getByRole('button', { name: '转交客户' })).toHaveCount(0)
    await expect(employee.getByRole('button', { name: '申请改码' })).toHaveCount(0)
    await expect(employee.getByRole('button', { name: '切换套餐' })).toHaveCount(0)
    expect((await readApi(employee, `/api/v1/tenant/customers/${code}/package`)).status).toBe(403)
    await employee.getByRole('button', { name: '客户跟进' }).click()
    await employee.getByRole('button', { name: '添加跟进' }).click()
    const followup = employee.getByRole('dialog', { name: '添加跟进' })
    await followup.getByLabel('跟进内容').fill('本次已确认使用情况')
    const [recorded] = await Promise.all([
      responseFor(employee, `/tenant/customers/${code}/followups`, 'POST'),
      followup.getByRole('button', { name: '保存跟进' }).click()
    ])
    expect(recorded.ok()).toBe(true)
    const note = employee.getByText('本次已确认使用情况', { exact: true })
    await expect(note).toBeVisible()
    const denied = await readApi(employee, '/api/v1/platform/tenants')
    expect(denied.status).toBe(403)
    await update('withdraw')
    expect((await readApi(employee, `/api/v1/tenant/customers/${code}/followups`)).status).toBe(403)
    // 保留原页面与侧栏，让查询自行重验；模态框会将背景行从无障碍树隐藏。
    await expect(note).toHaveCount(0, { timeout: 40_000 })
    await expect(assignedCode).toHaveCount(0, { timeout: 40_000 })
    const [empty] = await Promise.all([responseFor(employee, '/tenant/customers'), employee.reload()])
    expect((await empty.json()).data.list).toEqual([])
    await expect(item).toHaveCount(0)
  } finally {
    await other.close()
  }
})
test('平台组织目录按公司切换部门且不保留上一公司的选中详情', async ({ page }) => {
  test.setTimeout(180_000)
  const a = process.env.E2E_TENANT_CODE!
  const b = process.env.E2E_TENANT_B_CODE!
  await loginViaUi(page, 'platform')
  await page.goto('/system/dept')
  const tree = page.getByRole('region', { name: '公司与部门' })
  const details = page.getByRole('region', { name: '组织详情' })
  for (const code of [a, b]) {
    await tree
      .getByRole('treeitem')
      .filter({ has: page.getByText('浏览器验收 ' + code, { exact: true }) })
      .click()
    await expect(details.getByRole('heading', { name: '浏览器验收 ' + code, exact: true })).toBeVisible()
    if (code === a) {
      const original = `浏览器验收 ${code}`
      const management = await page.context().newPage()
      await management.goto('/tenant/management')
      const profile = await readApi(management, '/api/v1/users/me')
      expect(profile.status).toBe(200)
      expect(profile.body.data.bootstrapAdmin).toBe(true)
      const search = management.getByRole('textbox', { name: '搜索名称或代码' })
      await expect(search).toBeVisible()
      await search.fill(code)
      const company = management
        .getByRole('row')
        .filter({ has: management.getByRole('cell', { name: code, exact: true }) })
      for (const name of [`${original}（华东）`, original]) {
        await company.getByRole('button', { name: '修改公司名称' }).click()
        const sheet = management.getByRole('dialog', { name: '修改公司名称' })
        await sheet.getByLabel('新公司名称').fill(name)
        await sheet.getByLabel('变更原因').fill('核对组织目录显示名')
        await expect(sheet.getByLabel('当前平台管理员密码')).toHaveCount(0)
        const [changed] = await Promise.all([
          responseFor(management, `/platform/tenants/${code}/name`, 'POST'),
          sheet.getByRole('button', { name: '修改公司名称' }).click()
        ])
        expect(changed.status()).toBe(200)
        await expect(sheet).toBeHidden()
        await expect(company.getByRole('cell', { name, exact: true })).toBeVisible()
        await page.getByRole('button', { name: '刷新部门树' }).click()
        await tree.getByRole('treeitem', { name, exact: true }).click()
        await expect(details.getByRole('heading', { name, exact: true })).toBeVisible()
        await expect(tree.getByText(name, { exact: true })).toBeVisible()
      }
      await management.close()
    }
    await expect(details.getByRole('heading', { name: '独立运营部', exact: true })).toHaveCount(0)
    await tree.getByRole('treeitem', { name: '独立运营部', exact: true }).click()
    await expect(details.getByRole('heading', { name: '独立运营部', exact: true })).toBeVisible()
    await expect(details.getByText('部门ID', { exact: true })).toBeVisible()
    await expect(details.getByPlaceholder('搜索用户名')).toBeVisible()
    await expect(details.getByLabel('筛选用户状态')).toBeVisible()
    await details.getByRole('button', { name: '新增部门' }).click()
    const child = page.getByRole('dialog', { name: '新增部门' })
    await expect(child.getByText(/上级部门：独立运营部/)).toBeVisible()
    await child.getByLabel('部门名称').fill('客户支持组')
    await child.getByLabel('部门编码').fill('customer-help')
    await child.getByLabel('创建原因').fill('验证客户内部组织归属')
    await expect(child.getByLabel('当前平台管理员密码')).toHaveCount(0)
    const [created] = await Promise.all([
      page.waitForResponse(
        r =>
          r.request().method() === 'POST' &&
          new URL(r.url()).pathname.startsWith(`/api/v1/platform/tenants/${code}/departments/`) &&
          new URL(r.url()).pathname.endsWith('/children')
      ),
      child.getByRole('button', { name: '保存' }).click()
    ])
    expect(created.status()).toBe(200)
    await expect(child).toBeHidden()
    if (code === a) {
      await details.getByRole('button', { name: '编辑部门属性' }).click()
      const editor = page.getByRole('dialog', { name: '编辑部门属性' })
      await editor.getByLabel('备注').fill('华东运营验收')
      await editor.getByLabel('变更原因').fill('核对平台编辑归属')
      await expect(editor.getByLabel('当前平台管理员密码')).toHaveCount(0)
      const [updated] = await Promise.all([
        page.waitForResponse(
          r =>
            r.request().method() === 'POST' &&
            new URL(r.url()).pathname.startsWith(`/api/v1/platform/tenants/${code}/departments/`) &&
            new URL(r.url()).pathname.endsWith('/properties')
        ),
        editor.getByRole('button', { name: '保存属性' }).click()
      ])
      expect(updated.status()).toBe(200)
      await expect(editor).toBeHidden()
      await expect(details.getByText('华东运营验收', { exact: true })).toBeVisible()
    } else {
      await expect(details.getByText('华东运营验收', { exact: true })).toHaveCount(0)
    }
    const hierarchy = await page.request.get(`/api/v1/platform/tenants/${code}/departments`, {
      headers: { 'X-Requested-With': 'XMLHttpRequest' }
    })
    expect(hierarchy.ok()).toBe(true)
    type Root = { code: string; name: string; canCreateChild: boolean; children: { id: string; code: string }[] }
    const roots = (await hierarchy.json()).data as Root[]
    const support = roots.find(r => r.code === 'ops-independent')?.children.find(c => c.code === 'customer-help')
    expect(support).toBeDefined()
    await expect(details.getByRole('button', { name: '移动部门' })).toHaveCount(0)
    if (code === a) {
      const destination = roots.find(r => r.code !== 'ops-independent' && r.canCreateChild)
      expect(destination).toBeDefined()
      await tree.getByRole('treeitem', { name: '独立运营部', exact: true }).press('ArrowRight')
      await tree.getByRole('treeitem', { name: '客户支持组', exact: true }).click()
      await details.getByRole('button', { name: '移动部门', exact: true }).click()
      const move = page.getByRole('dialog', { name: '移动部门', exact: true })
      await move.getByRole('button', { name: '选择新上级部门' }).click()
      await page
        .locator('[data-slot=popover-content]')
        .getByPlaceholder('搜索部门', { exact: true })
        .fill(destination!.name)
      await page
        .locator('[data-slot="popover-content"]')
        .getByRole('treeitem', { name: destination!.name, exact: true })
        .click()
      await move.getByLabel('移动原因').fill('验证子树调整及会话代次')
      await expect(move.getByLabel('当前平台管理员密码')).toHaveCount(0)
      const [moved] = await Promise.all([
        responseFor(page, `/platform/tenants/${code}/departments/${support!.id}/move`, 'POST'),
        move.getByRole('button', { name: '确认移动' }).click()
      ])
      expect(moved.status()).toBe(200)
      await expect(move).toBeHidden()
      const current = await readApi(page, `/api/v1/platform/tenants/${code}/departments`)
      expect(current.status).toBe(200)
      const after = current.body.data as Root[]
      expect(after.find(r => r.code === destination!.code)?.children.map(c => c.id)).toContain(support!.id)
      expect(after.find(r => r.code === 'ops-independent')?.children.map(c => c.id)).not.toContain(support!.id)
      await tree.getByRole('button', { name: '收起浏览器验收 ' + code, exact: true }).click()
    }
  }
})

test('停用与重新启用后，旧 Cookie 不能恢复，另一租户会话不受影响', async ({ page, browser }, info) => {
  test.setTimeout(120_000)
  const contextA = await browser.newContext({ baseURL: info.project.use.baseURL })
  const contextB = await browser.newContext({ baseURL: info.project.use.baseURL })
  try {
    const a = await contextA.newPage()
    const b = await contextB.newPage()
    await loginViaUi(page, 'platform')
    await loginViaUi(a, 'tenant')
    await loginViaUi(b, 'tenant_b')
    // 保留 Cookie 并停止应用心跳，让后两次请求确实携带停用前的身份。
    for (const tab of [a, b]) await tab.goto('/robots.txt')
    const profile = (tab: typeof a) =>
      tab.evaluate(async () => {
        const response = await fetch('/api/v1/users/me', {
          headers: { 'X-Requested-With': 'XMLHttpRequest' },
          cache: 'no-store'
        })
        return { status: response.status, tenant: (await response.json()).data?.tenantCode }
      })
    const cookiesBefore = (await contextA.cookies()).filter(cookie => cookie.httpOnly)
    expect(cookiesBefore.length).toBeGreaterThan(0)
    const before = await profile(a)
    const other = await profile(b)
    expect(before.status).toBe(200)
    expect(other.status).toBe(200)
    expect(before.tenant).not.toBe(other.tenant)
    // 先等第一个心跳，确保撤权前观察的是已经获准的长连接。
    const subscribe = (tab: typeof a) =>
      tab.evaluate(async () => {
        const response = await fetch('/api/v1/alerts/stream', { cache: 'no-store' })
        if (!response.ok || !response.headers.get('content-type')?.includes('text/event-stream')) {
          throw new Error(`告警订阅失败：${response.status}`)
        }
        const reader = response.body!.getReader()
        const first = await reader.read()
        if (first.done || !first.value.length) throw new Error('未收到首次心跳')
        document.body.dataset.stream = 'open'
        void (async () => {
          while (!(await reader.read()).done) {
            // 持续消费，直到服务端主动结束响应。
          }
          document.body.dataset.stream = 'ended'
        })().catch(() => {
          document.body.dataset.stream = 'error'
        })
      })
    await Promise.all([subscribe(a), subscribe(b)])
    await page.goto('/tenant/management')
    const row = page
      .getByRole('row')
      .filter({ has: page.getByRole('cell', { name: process.env.E2E_TENANT_CODE!, exact: true }) })
    for (const action of ['停用租户', '启用租户']) {
      await row.getByRole('button', { name: action }).click()
      const sheet = page.getByRole('dialog', { name: action })
      await sheet.getByLabel('变更原因').fill('会话撤销验收')
      await expect(sheet.getByLabel('当前平台管理员密码')).toHaveCount(0)
      const result = responseFor(page, `/platform/tenants/${process.env.E2E_TENANT_CODE}/status`, 'POST')
      await sheet.getByRole('button', { name: action, exact: true }).click()
      expect((await result).ok()).toBe(true)
      await expect(sheet).toBeHidden()
      if (action === '停用租户') {
        await expect(a.locator('body')).toHaveAttribute('data-stream', 'ended', { timeout: 15_000 })
        await expect(b.locator('body')).toHaveAttribute('data-stream', 'open')
        const filter = page.getByRole('combobox', { name: /状态/ })
        await filter.click()
        await page.getByRole('option', { name: '停用', exact: true }).click()
        await expect(row).toBeVisible()
        await expect(page.getByRole('cell', { name: process.env.E2E_TENANT_B_CODE!, exact: true })).toHaveCount(0)
        await filter.click()
        await page.getByRole('option', { name: '全部', exact: true }).click()
        await expect(page.getByRole('cell', { name: process.env.E2E_TENANT_B_CODE!, exact: true })).toBeVisible()
      }
      await contextA.addCookies(cookiesBefore)
      expect((await profile(a)).status).toBe(401)
      expect(await profile(b)).toEqual(other)
    }
    await loginViaUi(a, 'tenant')
    expect(await profile(a)).toEqual(before)
  } finally {
    await Promise.all([contextA.close(), contextB.close()])
  }
})

test('套餐降级撤销旧会话，新登录只能使用新套餐，另一租户保留原权限', async ({ page, browser }, info) => {
  // 独立租户避免套餐切换中途失败时影响其他验收账号。
  test.setTimeout(360_000)
  const suffix = randomBytes(6).toString('hex')
  const customer = {
    name: '套餐隔离验收' + suffix,
    code: 'pkg' + suffix,
    username: 'owner_' + suffix,
    password: 'Op9' + randomBytes(24).toString('hex'),
    verifyProfile: true
  }
  const options = { baseURL: info.project.use.baseURL }
  const contexts = await Promise.all([
    browser.newContext(options),
    browser.newContext(options),
    browser.newContext(options)
  ])
  try {
    const [oldA, tenantB, newA] = await Promise.all(contexts.map(context => context.newPage()))
    await loginViaUi(page, 'platform')
    await createTenant(page, customer)
    await loginViaUi(oldA, 'tenant', customer)
    await loginViaUi(tenantB, 'tenant_b')
    const scriptPath = '/idcl/scripts'
    const name = `只读套餐验收-${Date.now()}`
    const scriptRow = (tab: typeof page, scriptName = name) =>
      tab.getByRole('row').filter({ has: tab.getByRole('cell', { name: scriptName, exact: true }) })
    await oldA.goto('/scripts')
    await oldA.getByRole('button', { name: '新增脚本' }).click()
    const editor = oldA.getByRole('dialog', { name: '新增脚本' })
    await editor.getByLabel('脚本名称').fill(name)
    await editor.getByRole('checkbox', { name: '启用脚本' }).uncheck()
    const createdScript = responseFor(oldA, scriptPath, 'POST')
    await editor.getByRole('button', { name: '保存', exact: true }).click()
    const reply = await createdScript
    expect(reply.ok()).toBe(true)
    const script = (await reply.json()).data
    expect(script).toMatchObject({ id: expect.stringMatching(/^idcl-/), name, enabled: false, eventBindings: [] })
    await expect(editor).toBeHidden()
    const timerName = `套餐撤权定时-${Date.now()}`
    const timerId = await registerTimer(oldA, timerName)
    const runs = `/idcl/runs?page=1&size=10&scriptId=${encodeURIComponent(timerId)}`
    const jobs = `/idcl/bindings?page=1&size=10&keyword=${encodeURIComponent(timerName)}`
    const detailPath = `${scriptPath}/${encodeURIComponent(script.id)}`
    for (const tab of [oldA, tenantB]) await tab.goto('/robots.txt')
    const read = (tab: typeof page, path: string) =>
      tab.evaluate(async path => {
        const response = await fetch(`/api/v1${path}`, {
          cache: 'no-store',
          headers: { 'X-Requested-With': 'XMLHttpRequest' }
        })
        return { status: response.status, data: (await response.json()).data }
      }, path)
    const endpoint = '/usage/users?page=1&pageSize=1'
    const { data: before } = await read(oldA, '/users/me')
    expect((await read(oldA, endpoint)).status).toBe(200)
    expect((await read(tenantB, endpoint)).status).toBe(200)
    await page.goto('/tenant/package')
    await page.getByRole('button', { name: '新增套餐' }).click()
    const dialog = page.getByRole('dialog', { name: '新增套餐' })
    const code = `empty${Date.now()}`
    await dialog.getByLabel('套餐名称').fill('无业务权限')
    await dialog.getByLabel('套餐代码').fill(code)
    await expect(dialog.getByLabel('当前平台管理员密码')).toHaveCount(0)
    const create = responseFor(page, '/platform/packages', 'POST')
    await dialog.getByRole('button', { name: '新增套餐' }).click()
    const created = await create
    expect(created.ok()).toBe(true)
    const { id: packageId } = (await created.json()).data
    await expect(dialog).toBeHidden()
    const packageRow = page.getByRole('row').filter({ has: page.getByRole('cell', { name: code, exact: true }) })
    await packageRow.getByRole('button', { name: '套餐详情' }).click()
    const details = page.getByRole('dialog', { name: '套餐详情' })
    await expect(details.getByText('该套餐没有已授权的功能')).toBeVisible()
    await details.getByRole('button', { name: '关闭' }).click()
    const defaultRow = page.getByRole('row').filter({ has: page.getByRole('cell', { name: 'default', exact: true }) })
    await defaultRow.getByRole('button', { name: '套餐详情' }).click()
    await expect(details.getByText('已授权功能', { exact: true })).toBeVisible()
    await expect(details.getByText('脚本查看', { exact: true })).toBeVisible()
    await expect(details.getByRole('button', { name: '编辑套餐' })).toHaveCount(0)
    await expect(details.getByRole('button', { name: '删除套餐' })).toHaveCount(0)
    await details.getByRole('button', { name: '关闭' }).click()
    expect((await read(tenantB, '/platform/tenants?page=1&pageSize=10')).status).toBe(403)
    expect((await read(tenantB, `/platform/tenants/${customer.code}/assignment`)).status).toBe(403)
    expect((await read(tenantB, `/tenant/customers`)).status).toBe(403)
    expect((await read(tenantB, `/platform/packages/${packageId}`)).status).toBe(403)
    const readerCode = `reader${Date.now()}`
    await page.getByRole('button', { name: '新增套餐' }).click()
    await dialog.getByLabel('套餐名称').fill('脚本只读')
    await dialog.getByLabel('套餐代码').fill(readerCode)
    await dialog.getByRole('checkbox', { name: '脚本查看', exact: true }).check()
    await dialog.getByRole('checkbox', { name: '角色管理', exact: true }).check()
    await expect(dialog.getByLabel('当前平台管理员密码')).toHaveCount(0)
    const readerCreated = responseFor(page, '/platform/packages', 'POST')
    await dialog.getByRole('button', { name: '新增套餐' }).click()
    const readerReply = await readerCreated
    expect(readerReply.ok()).toBe(true)
    const readerPackage = (await readerReply.json()).data.id
    await expect(dialog).toBeHidden()
    await page.goto('/tenant/management')
    const changePackage = async (label: string) => {
      const row = page.getByRole('row').filter({ has: page.getByRole('cell', { name: customer.code, exact: true }) })
      await row.getByRole('button', { name: '变更套餐' }).click()
      const sheet = page.getByRole('dialog', { name: '变更套餐' })
      await chooseOption(sheet.getByRole('combobox', { name: '套餐', exact: true }), { label })
      await sheet.getByLabel('变更原因').fill('验证套餐权限和会话隔离')
      await expect(sheet.getByLabel('当前平台管理员密码')).toHaveCount(0)
      const saved = responseFor(page, `/platform/tenants/${customer.code}/package`, 'POST')
      await sheet.getByRole('button', { name: '变更套餐', exact: true }).click()
      expect((await saved).ok()).toBe(true)
      await expect(sheet).toBeHidden()
    }
    await changePackage(`无业务权限（${code}）`)
    expect((await read(oldA, '/users/me')).status).toBe(401)
    await loginViaUi(newA, 'tenant', customer)
    await newA.goto('/robots.txt')
    expect((await read(newA, '/users/me')).data.tenantCode).toBe(before.tenantCode)
    expect((await read(newA, endpoint)).status).toBe(403)
    expect((await read(tenantB, endpoint)).status).toBe(200)
    await changePackage(`脚本只读（${readerCode}）`)
    const readerContext = await browser.newContext(options)
    contexts.push(readerContext)
    const reader = await readerContext.newPage()
    await loginViaUi(reader, 'tenant', customer)
    const { permissions } = (await read(reader, '/users/me')).data
    expect(permissions).toContain('feature.idcl.scripts.view')
    expect(permissions).not.toContain('feature.idcl.scripts.manage')
    expect(await read(reader, jobs)).toMatchObject({
      status: 200,
      data: { total: 1, list: [{ bindingEnabled: true }] }
    })
    expect(await read(reader, runs)).toEqual({ status: 200, data: { total: 0, list: [] } })
    advanceTimer(before.tenantCode, timerId)
    const revoked = { status: 200, data: { total: 1, list: [{ status: 'revoked' }] } }
    const disabled = { status: 200, data: { total: 1, list: [{ bindingEnabled: false, nextRunAt: null }] } }
    await expect.poll(() => read(reader, runs), { timeout: 45_000 }).toMatchObject(revoked)
    expect(await read(reader, jobs)).toMatchObject(disabled)
    expect(await read(tenantB, runs)).toEqual({ status: 200, data: { total: 0, list: [] } })
    const scripts = responseFor(reader, '/idcl/scripts')
    await reader.goto('/scripts')
    expect((await scripts).status()).toBe(200)
    await expect(reader.getByRole('button', { name: '新增脚本' })).toHaveCount(0)
    await expect(reader.getByRole('button', { name: '批量操作' })).toHaveCount(0)
    await expect(scriptRow(reader).getByRole('button', { name: '删除' })).toHaveCount(0)
    await scriptRow(reader).getByRole('button', { name: '属性' }).click()
    const attributes = reader.getByRole('dialog', { name: '脚本属性' })
    await expect(attributes.getByLabel('脚本名称')).toBeDisabled()
    await expect(attributes.getByLabel('脚本名称')).toHaveValue(name)
    await expect(attributes.getByLabel('源码', { exact: true })).toHaveValue(script.sourceText)
    for (const action of ['保存', '试运行']) {
      await expect(attributes.getByRole('button', { name: action, exact: true })).toHaveCount(0)
    }
    // 使用应用的同一套请求封装取得操作票据，分别断言业务端点的响应。
    for (const operation of ['save', 'run', 'delete'] as const) {
      const path = operation === 'save' ? scriptPath : operation === 'run' ? `${scriptPath}/test` : detailPath
      const [denied] = await Promise.all([
        responseFor(reader, path, operation === 'delete' ? 'DELETE' : 'POST'),
        reader.evaluate(
          async ({ apiPath, sessionPath, operation, script }) => {
            const api = await import(apiPath)
            const { getSessionId } = await import(sessionPath)
            const session = getSessionId()
            try {
              if (operation === 'save') await api.saveScript(session, { id: script.id, enabled: true })
              if (operation === 'delete') await api.deleteScript(session, script.id)
              if (operation === 'run') {
                await api.testScript(session, {
                  sourceText: script.sourceText,
                  capabilities: script.capabilities,
                  handlerFunction: 'main',
                  eventJson: {}
                })
              }
            } catch (error) {
              if (typeof error === 'object' && error !== null && 'status' in error && error.status === 403) return
              throw error
            }
            throw new Error('只读套餐取得了脚本操作权限')
          },
          { apiPath: '/src/lib/api/scripts.ts', sessionPath: '/src/lib/auth-session.ts', operation, script }
        )
      ])
      expect(denied.status()).toBe(403)
    }
    expect(await read(reader, detailPath)).toMatchObject({
      status: 200,
      data: { id: script.id, enabled: false, sourceText: script.sourceText }
    })
    expect(await read(reader, `${detailPath}/audits`)).toEqual({ status: 200, data: [] })
    expect((await read(reader, endpoint)).status).toBe(403)
    await reader.goto('/system/role')
    const admin = reader.getByRole('row').filter({ has: reader.getByRole('cell', { name: 'admin', exact: true }) })
    await expect(admin, '套餐降级后仍可查看自己的所有者角色').toBeVisible({ timeout: 30000 })
    await admin.getByRole('button', { name: '属性' }).click()
    const role = reader.getByRole('dialog', { name: '角色属性' })
    await expect(role.getByRole('treeitem', { name: /脚本管理.*套餐不提供/ })).toBeVisible()
    await expect(role.getByRole('treeitem', { name: /脚本查看.*角色已授予/ })).toBeVisible()
    await reader.goto('/robots.txt')
    await page.goto('/tenant/package')
    const readerRow = page.getByRole('row').filter({ has: page.getByRole('cell', { name: readerCode, exact: true }) })
    await readerRow.getByRole('button', { name: '套餐详情' }).click()
    await details.getByRole('button', { name: '编辑套餐' }).click()
    const edit = page.getByRole('dialog', { name: '编辑套餐' })
    const checkbox = edit.getByRole('checkbox', { name: '脚本查看', exact: true })
    await expect(checkbox).toBeChecked()
    await checkbox.uncheck()
    await edit.getByLabel('变更原因').fill('收缩已绑定租户的套餐功能')
    await expect(edit.getByLabel('当前平台管理员密码')).toHaveCount(0)
    const changed = responseFor(page, `/platform/packages/${readerPackage}`, 'PUT')
    await edit.getByRole('button', { name: '编辑套餐', exact: true }).click()
    expect((await changed).ok()).toBe(true)
    await expect(edit).toBeHidden()
    expect((await read(reader, '/users/me')).status).toBe(401)
    expect((await read(tenantB, endpoint)).status).toBe(200)
    await page.goto('/tenant/management')
    await changePackage('默认套餐（default）')
    expect((await read(reader, '/users/me')).status).toBe(401)
    expect((await read(newA, '/users/me')).status).toBe(401)
    expect((await read(oldA, '/users/me')).status).toBe(401)
    const restored = await browser.newContext(options)
    contexts.push(restored)
    const restoredA = await restored.newPage()
    await loginViaUi(restoredA, 'tenant', customer)
    expect(await read(restoredA, jobs)).toMatchObject(disabled)
    expect(await read(restoredA, runs)).toMatchObject(revoked)
    await restoredA.goto('/scripts')
    for (const [scriptName, path] of [
      [name, detailPath],
      [timerName, `${scriptPath}/${encodeURIComponent(timerId)}`]
    ]) {
      await scriptRow(restoredA, scriptName).getByRole('button', { name: '删除' }).click()
      const deletion = responseFor(restoredA, path, 'DELETE')
      await restoredA.getByRole('dialog', { name: '确认删除脚本' }).getByRole('button', { name: '确认删除' }).click()
      expect((await deletion).ok()).toBe(true)
      expect((await read(restoredA, path)).status).toBe(404)
    }
    expect((await read(restoredA, endpoint)).status).toBe(200)
    await page.goto('/tenant/package')
    await readerRow.getByRole('button', { name: '套餐详情' }).click()
    await details.getByRole('button', { name: '删除套餐' }).click()
    const retire = page.getByRole('alertdialog', { name: '删除套餐' })
    await retire.getByLabel('删除原因').fill('清理已撤下的测试模板')
    await expect(retire.getByLabel('当前平台管理员密码')).toHaveCount(0)
    const retired = responseFor(page, `/platform/packages/${readerPackage}`, 'DELETE')
    await retire.getByRole('button', { name: '删除', exact: true }).click()
    expect((await retired).ok()).toBe(true)
    await expect(retire).toBeHidden()
    await expect(readerRow).toHaveCount(0)
    expect((await read(page, `/platform/packages/${readerPackage}`)).status).toBe(404)
  } finally {
    await Promise.all(contexts.map(context => context.close()))
  }
})

test('平台布局保存后对租户生效，租户只能读取公开布局', async ({ page, browser }, info) => {
  test.setTimeout(120_000)
  const other = await browser.newContext({ baseURL: info.project.use.baseURL })
  let failed = false
  try {
    const tenant = await other.newPage()
    await Promise.all([loginViaUi(page, 'platform'), loginViaUi(tenant, 'tenant')])
    page.setDefaultTimeout(10_000)
    tenant.setDefaultTimeout(10_000)
    await page.goto('/system/config?tab=layout')
    const categories = page.getByRole('tablist', { name: '系统设置分类' })
    const layout = categories.getByRole('tab', { name: '全局布局' })
    await expect(layout).toHaveAttribute('aria-selected', 'true')
    // 首次点击触发加密活动上报，等服务端确认后再刷新，避免导航中断该请求。
    const activity = responseFor(page, '/auth/activity', 'POST')
    await categories.getByRole('tab', { name: '设备探测' }).click()
    await expect(page).toHaveURL(/tab=device-probe-policy/)
    await expect(page.getByRole('switch', { name: 'TCP', exact: true })).toBeVisible()
    expect((await activity).ok()).toBe(true)
    let profileReads = 0
    page.on('request', request => {
      if (new URL(request.url()).pathname === '/api/v1/users/me') profileReads++
    })
    const [restored] = await Promise.all([responseFor(page, '/users/me'), page.reload()])
    expect(restored.status()).toBe(200)
    expect((await restored.json()).data.bootstrapAdmin).toBe(true)
    await expect(page).toHaveURL(/tab=device-probe-policy/)
    await expect(page.locator('[data-screen-locked]')).toHaveAttribute('data-screen-locked', 'false')
    await expect(categories.getByRole('tab', { name: '设备探测' })).toHaveAttribute('aria-selected', 'true')
    await expect(page.getByRole('switch', { name: 'TCP', exact: true })).toBeVisible()
    expect(profileReads).toBe(1)
    await layout.click()
    await expect(page).toHaveURL(/tab=layout/)
    await expect(layout).toHaveAttribute('aria-selected', 'true')
    const layoutPanel = page.getByRole('region', { name: '全局布局', exact: true })
    await expect(layoutPanel).toBeVisible()
    const theme = tenant.getByRole('button', { name: '切换主题' })
    await expect(theme).toBeVisible()
    let needsRestore = false
    const save = (value: boolean) =>
      test.step(
        value ? '恢复平台主题切换' : '平台关闭主题切换',
        async () => {
          await layoutPanel.getByRole('button', { name: '修改', exact: true }).click()
          const sheet = page.getByRole('form', { name: '编辑全局布局', exact: true })
          await expect(sheet).toBeVisible()
          const toggle = sheet.getByRole('switch', { name: '显示主题切换', exact: true })
          await expect(toggle).toBeEnabled()
          if ((await toggle.getAttribute('aria-checked')) !== String(value)) await toggle.click()
          const post = responseFor(page, '/system/settings/customization', 'POST')
          await sheet.getByRole('button', { name: '保存' }).click()
          const response = await post
          expect(response.ok(), `布局保存返回 HTTP ${response.status()}`).toBe(true)
          needsRestore = !value
          expect((await response.json()).data.layout.showThemeSwitch).toBe(value)
          await expect(toggle).toBeDisabled()
        },
        { timeout: 25_000 }
      )
    try {
      await save(false)
      await tenant.reload()
      await expect(
        tenant.getByRole('heading', { name: `你好，${process.env.E2E_TENANT_USERNAME}`, exact: true })
      ).toBeVisible()
      const publicLayout = await tenant.evaluate(async () => {
        const reply = await fetch('/api/v1/public/runtime-ui-settings', { cache: 'no-store' })
        return { status: reply.status, layout: (await reply.json()).data.layout }
      })
      expect(publicLayout.status).toBe(200)
      expect(publicLayout.layout.showThemeSwitch).toBe(false)
      await expect(theme).toBeHidden()
      expect(
        await tenant.evaluate(
          async () =>
            (
              await fetch('/api/v1/system/settings/customization', {
                headers: { 'X-Requested-With': 'XMLHttpRequest' },
                cache: 'no-store'
              })
            ).status
        )
      ).toBe(403)
    } finally {
      if (needsRestore) await save(true)
    }
    await tenant.reload()
    await expect(theme).toBeVisible()
  } catch (error) {
    failed = true
    throw error
  } finally {
    await other.close().catch(error => {
      if (!failed) throw error
    })
  }
})

test('站点标识独立保存，管理页与远程工作区分别执行平台水印策略', async ({ page, browser }, info) => {
  test.setTimeout(120_000)
  const other = await browser.newContext({ baseURL: info.project.use.baseURL })
  try {
    const tenant = await other.newPage()
    await loginViaUi(page, 'platform')
    await loginViaUi(tenant, 'tenant')
    const read = async () => {
      const response = await page.request.get('/api/v1/public/runtime-ui-settings')
      expect(response.ok()).toBe(true)
      return (await response.json()).data as {
        siteName: string
        icpText: string
        watermarkEnabled: boolean
        remoteWatermarkEnabled: boolean
        sessionIdleTimeoutSeconds: number
        antiDebugEnabled: boolean
        layout: Record<string, unknown>
      }
    }
    const before = await read()
    const save = async (title: string, admin: boolean, remote: boolean) => {
      await page.goto('/system/config?tab=site')
      const site = page.getByRole('form', { name: '网站基础配置' })
      await site.getByRole('button', { name: '修改' }).click()
      const name = site.getByRole('textbox', { name: '系统名称' })
      await name.fill(title)
      const [saved] = await Promise.all([
        responseFor(page, '/system/settings/customization', 'POST'),
        site.getByRole('button', { name: '保存' }).click()
      ])
      expect(saved.status()).toBe(200)
      await expect(name).toBeDisabled()
      await page.getByRole('tab', { name: '安全配置' }).click()
      const sheet = page.getByRole('form', { name: '编辑水印配置' })
      await sheet.getByRole('button', { name: '修改' }).click()
      for (const [label, enabled] of [
        ['管理页面水印', admin],
        ['远程工作区水印', remote]
      ] as const) {
        const toggle = sheet.getByRole('switch', { name: label })
        if ((await toggle.getAttribute('aria-checked')) !== String(enabled)) await toggle.click()
      }
      const result = responseFor(page, '/system/settings/customization', 'POST')
      await sheet.getByRole('button', { name: '保存' }).click()
      expect((await result).ok()).toBe(true)
      await expect(sheet.getByRole('switch', { name: '管理页面水印' })).toBeDisabled()
    }
    const layer = tenant.locator('[data-slot="app-watermark"]')
    try {
      for (const remote of [false, true]) {
        await save('验收站点', !remote, remote)
        expect(await read()).toMatchObject({
          ...before,
          siteName: '验收站点',
          watermarkEnabled: !remote,
          remoteWatermarkEnabled: remote
        })
        await tenant.goto('/dashboard/workplace')
        await expect(tenant).toHaveTitle(/验收站点/)
        await expect(layer).toHaveCount(remote ? 0 : 1)
        await tenant.goto('/terminal')
        await expect(tenant.locator('footer[aria-label="工作区状态"]')).toBeVisible()
        await expect(layer).toHaveCount(remote ? 1 : 0)
        if (remote)
          expect(decodeURIComponent((await layer.getAttribute('style')) ?? '')).toContain(
            process.env.E2E_TENANT_USERNAME!
          )
      }
    } finally {
      await save(before.siteName, before.watermarkEnabled, before.remoteWatermarkEnabled)
    }
  } finally {
    await other.close()
  }
})

test('平台管理员上传站点 Logo，非法替换保留原图，租户不能修改', async ({ page, browser }, info) => {
  await loginViaUi(page, 'platform')
  await page.goto('/system/config?tab=site')
  const site = page.getByRole('form', { name: '网站基础配置' })
  const input = site.getByLabel('系统 Logo', { exact: true }).and(page.locator('input[type="file"]'))
  const png = Buffer.from(
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jRZkAAAAASUVORK5CYII=',
    'base64'
  )
  const send = async (buffer: Buffer) => {
    await site.getByRole('button', { name: '修改' }).click()
    await input.setInputFiles({ name: 'site.png', mimeType: 'image/png', buffer })
    const [result] = await Promise.all([
      responseFor(page, '/system/settings/customization/logo', 'POST'),
      site.getByRole('button', { name: '保存' }).click()
    ])
    return result
  }
  // 使用同一个有权修改 Logo 的身份，单独证明服务端拒绝缺失标记的写请求。
  const missing = await page.evaluate(async () => {
    const form = new FormData()
    form.append('file', new Blob(['invalid'], { type: 'image/png' }), 'site.png')
    return (await fetch('/api/v1/system/settings/customization/logo', { method: 'POST', body: form })).status
  })
  expect(missing).toBe(403)
  const accepted = await send(png)
  expect(accepted.status()).toBe(200)
  const { siteLogoUrl } = (await accepted.json()).data
  expect(siteLogoUrl).toMatch(/^\/api\/v1\/public\/assets\/logo\?v=\d+$/)
  await expect(input).toBeDisabled()
  const logoField = site.getByRole('group').filter({ has: page.getByText('系统 Logo', { exact: true }) })
  await expect(logoField.locator('img')).toHaveAttribute('src', siteLogoUrl)
  expect((await send(Buffer.from('invalid'))).status()).toBe(400)
  await expect(page.getByText('网站信息已保存，Logo 上传失败。请重试保存。', { exact: true })).toBeVisible()
  const other = await browser.newContext({ baseURL: info.project.use.baseURL })
  try {
    const tenant = await other.newPage()
    await loginViaUi(tenant, 'tenant')
    const denied = await tenant.evaluate(async () => {
      const csrf = /(?:^|;\s*)XSRF-TOKEN=([^;]+)/.exec(document.cookie)?.[1]
      if (!csrf) throw new Error('缺少会话 CSRF 标记')
      return (
        await fetch('/api/v1/system/settings/customization/logo', {
          method: 'POST',
          body: new FormData(),
          headers: { 'X-Requested-With': 'XMLHttpRequest', 'X-CSRF-Token': decodeURIComponent(csrf) }
        })
      ).status
    })
    expect(denied).toBe(403)
    const current = await other.request.get('/api/v1/public/runtime-ui-settings')
    expect((await current.json()).data.siteLogoUrl).toBe(siteLogoUrl)
    const image = await other.request.get(siteLogoUrl)
    expect(image.status()).toBe(200)
    expect(image.headers()['content-type']).toContain('image/png')
    expect(await image.body()).toEqual(png)
  } finally {
    await other.close()
  }
})

test('平台单独保存空闲超时，已登录租户的活动按新策略续期', async ({ page, browser }, info) => {
  test.setTimeout(120_000)
  const other = await browser.newContext({ baseURL: info.project.use.baseURL })
  try {
    const tenant = await other.newPage()
    await loginViaUi(page, 'platform')
    await loginViaUi(tenant, 'tenant')
    const read = async () => {
      const reply = await page.request.get('/api/v1/public/runtime-ui-settings')
      expect(reply.ok()).toBe(true)
      return (await reply.json()).data
    }
    const before = await read()
    const next = before.sessionIdleTimeoutSeconds === 180 ? 240 : 180
    await page.goto('/system/config?tab=session')
    const save = async (seconds: number) => {
      await page.getByRole('button', { name: '修改' }).click()
      const sheet = page.getByRole('form', { name: '编辑会话安全' })
      await sheet.getByLabel('会话空闲超时（秒）').fill(String(seconds))
      const result = responseFor(page, '/system/settings/customization', 'POST')
      await sheet.getByRole('button', { name: '保存' }).click()
      expect((await result).ok()).toBe(true)
      await expect(sheet.getByLabel('会话空闲超时（秒）')).toBeDisabled()
    }
    try {
      await save(next)
      expect(await read()).toEqual({ ...before, sessionIdleTimeoutSeconds: next })
      await page.reload()
      await expect(page.getByLabel('会话空闲超时（秒）')).toHaveValue(String(next))
      await tenant.reload()
      await expect(
        tenant.getByRole('heading', { name: `你好，${process.env.E2E_TENANT_USERNAME}`, exact: true })
      ).toBeVisible()
      const heartbeat = responseFor(tenant, '/auth/activity', 'POST')
      await tenant.getByRole('button', { name: '账户菜单' }).click()
      const acknowledged = await heartbeat
      expect(acknowledged.ok()).toBe(true)
      expect((await acknowledged.json()).data.sessionIdleTimeoutSeconds).toBe(next)
    } finally {
      await save(before.sessionIdleTimeoutSeconds)
    }
  } finally {
    await other.close()
  }
})

// 只更改作业专属的系统租户；后续开通的平台登录无需硬编码其代码。
test('系统租户改码后旧平台登录失效，新登录保留管理权', async ({ page, browser }, info) => {
  const observed = await browser.newContext({ baseURL: info.project.use.baseURL })
  try {
    const witness = await observed.newPage()
    await loginViaUi(witness, 'platform')
    await witness.goto('/robots.txt')
    const profile = () =>
      witness.evaluate(async () => {
        const response = await fetch('/api/v1/users/me', {
          headers: { 'X-Requested-With': 'XMLHttpRequest' },
          cache: 'no-store'
        })
        return { status: response.status, user: (await response.json()).data }
      })
    const before = await profile()
    expect(before.status).toBe(200)
    const oldCode: string = before.user.tenantCode
    const newCode = `Ops${Date.now()}`
    await loginViaUi(page, 'platform')
    await page.goto('/tenant/management')
    const row = page.getByRole('row').filter({ has: page.getByRole('cell', { name: oldCode, exact: true }) })
    await row.getByRole('button', { name: '变更代码' }).click()
    const sheet = page.getByRole('dialog', { name: '变更租户代码' })
    await sheet.getByLabel(/输入原代码/).fill(oldCode)
    await sheet.getByLabel('新租户代码').fill(newCode)
    await sheet.getByLabel('变更原因').fill('系统租户标识验收')
    await expect(sheet.getByLabel('当前平台管理员密码')).toHaveCount(0)
    const result = responseFor(page, `/platform/tenants/${oldCode}/code`, 'POST')
    await sheet.getByRole('button', { name: '变更租户代码', exact: true }).click()
    expect((await result).ok()).toBeTruthy()
    expect((await profile()).status).toBe(401)
    await observed.clearCookies()
    await loginViaUi(witness, 'platform')
    const after = await profile()
    expect(after.user).toMatchObject({ tenantCode: newCode, bootstrapAdmin: true, id: before.user.id })
  } finally {
    await observed.close()
  }
})

test('租户管理员申请改码，平台经复验拒绝后申请人可见原因', async ({ page, browser }, info) => {
  test.setTimeout(120_000)
  const other = await browser.newContext({ baseURL: info.project.use.baseURL })
  try {
    const customer = await other.newPage()
    const next = `Request${Date.now()}`
    await loginViaUi(customer, 'tenant')
    await customer.goto('/dashboard/profile')
    await customer.getByRole('tab', { name: '租户改码' }).click()
    await customer.getByRole('button', { name: '申请改码' }).click()
    const form = customer.getByRole('dialog', { name: '提交改码申请' })
    await form.getByLabel('新代码').fill(next)
    await form.getByLabel('原因').fill('企业更名')
    const [submitted] = await Promise.all([
      responseFor(customer, '/tenant/code-requests', 'POST'),
      form.getByRole('button', { name: '提交改码申请' }).click()
    ])
    expect(submitted.ok(), `提交改码申请：HTTP ${submitted.status()}`).toBe(true)
    await expect(customer.getByRole('row').filter({ hasText: next })).toContainText('待审批')
    await loginViaUi(page, 'platform')
    await page.goto('/tenant/management')
    await page.getByRole('tab', { name: '改码审批' }).click()
    const id = (await submitted.json()).data.id
    // 同一申请上的批准票据不能用于拒绝；两次拒绝均须保留待审批状态。
    const denied = await page.evaluate(
      async ({ api, id }) => {
        const { http } = await import(api)
        const options = { skipAuthRefresh: true, silent: true }
        const { authorizationToken } = await http.post(
          '/auth/authorize',
          { scope: `platform.tenant.review:${id}:approve`, authMode: 'silent' },
          options
        )
        const statuses = []
        for (const opToken of ['', authorizationToken]) {
          try {
            await http.post(
              `/platform/code-requests/${id}/review`,
              { approve: false, reason: '复核', opToken },
              options
            )
            statuses.push(200)
          } catch (error) {
            if (typeof error !== 'object' || error === null || !('status' in error)) throw error
            statuses.push(error.status)
          }
        }
        return statuses
      },
      { api: '/src/lib/http.ts', id }
    )
    expect(denied).toEqual([401, 401])
    await page.getByRole('row').filter({ hasText: next }).getByRole('button', { name: '拒绝' }).click()
    const review = page.getByRole('dialog', { name: '拒绝改码申请' })
    await review.getByLabel('原因', { exact: true }).fill('补齐登记资料')
    await expect(review.getByLabel('当前平台管理员密码')).toHaveCount(0)
    await review.getByRole('button', { name: '拒绝改码申请' }).click()
    await expect(page.getByRole('row').filter({ hasText: next })).toContainText('已拒绝')
    await customer.reload()
    await customer.getByRole('tab', { name: '租户改码' }).click()
    await expect(customer.getByRole('row').filter({ hasText: next })).toContainText('补齐登记资料')
  } finally {
    await other.close()
  }
})

test('普通登录验证码可开关，异常复验始终发放新挑战', async ({ page, browser }, info) => {
  await loginViaUi(page, 'platform')
  await page.goto('/system/config?tab=login')
  const toggle = page.getByRole('switch', { name: '登录图形验证码' })
  await expect(toggle).toBeDisabled()
  const original = await toggle.isChecked()
  async function setEnabled(enabled: boolean) {
    await page.getByRole('button', { name: '修改', exact: true }).click()
    if ((await toggle.isChecked()) !== enabled) await toggle.click()
    const saved = responseFor(page, '/system/settings/customization', 'POST')
    await page.getByRole('button', { name: '保存', exact: true }).click()
    expect((await saved).ok()).toBe(true)
    await expect(toggle).toBeDisabled()
  }
  try {
    await setEnabled(true)
    const active = await readApi(page, '/api/v1/auth/captcha')
    expect(active.status).toBe(200)
    expect(active.body.data.image).toMatch(/^data:image\//)
    await setEnabled(false)
    expect((await readApi(page, '/api/v1/auth/captcha')).status).toBe(501)
    const forced = await readApi(page, '/api/v1/auth/captcha?reauthenticate=true')
    expect(forced.status).toBe(200)
    expect(forced.body.data.id).not.toBe(active.body.data.id)
    const other = await browser.newContext({ baseURL: info.project.use.baseURL })
    try {
      await loginViaUi(await other.newPage(), 'tenant')
    } finally {
      await other.close()
    }
  } finally {
    await setEnabled(original)
  }
})
