import { choiceValue, chooseOption } from './choice'
import { expect, test, type Browser, type BrowserContext, type Page, type TestInfo } from '@playwright/test'

import { execFileSync } from 'node:child_process'
import { randomBytes, randomUUID } from 'node:crypto'

import { verifyNodataChange } from './device-diagnosis-flow'
import {
  createDepartmentRole,
  createMemberWithRole,
  openDepartmentRole,
  setSingleRoleFeature
} from './organization-forms'
import { createTenant } from './create-tenant'
import {
  advanceTimer,
  apiReadHeaders as headers,
  configureScreenLock,
  loginViaUi,
  readApi,
  registerTimer,
  responseFor,
  submitLoginForm
} from './helpers'

async function identity(page: Page) {
  const response = await readApi(page, '/api/v1/users/me')
  expect(response.status).toBe(200)
  const { code, data } = response.body
  expect(code).toBe(0)
  expect(data.bootstrapAdmin).toBe(false)
  expect(data.id).toEqual(expect.any(String))
  expect(data).not.toHaveProperty('tenantId')
  expect(data.tenantCode).toMatch(/^[a-z][a-z0-9_-]{0,47}$/i)
  return { id: String(data.id), tenant: String(data.tenantCode), username: String(data.username) }
}

async function publishPrivateNotice(
  page: Page,
  own: Awaited<ReturnType<typeof identity>>,
  title: string,
  body: string
): Promise<{ id: string }> {
  await page.goto('/system/notice')
  await page.getByRole('button', { name: '发布公告' }).click()
  const form = page.getByRole('dialog', { name: '发布公告' })
  await chooseOption(form.getByLabel('接收范围'), 'user')
  await form.getByLabel('搜索受众').fill(own.username)
  await chooseOption(form.getByLabel('接收对象'), own.id)
  await form.getByLabel('标题').fill(title)
  await form.getByLabel('正文').fill(body)
  const published = responseFor(page, '/notices', 'POST')
  await form.getByRole('button', { name: '发布', exact: true }).click()
  const res = await published
  expect(res.status()).toBe(200)
  const { data } = await res.json()
  expect(data.id).toMatch(/^[a-f0-9-]{36}$/i)
  await expect(form).toBeHidden()
  return data
}

test('本人可查询应用属性，另一租户的名册和详情均不显示该应用', async ({ page, browser }, info) => {
  await loginViaUi(page, 'tenant')
  const id = randomUUID()
  const name = `验收应用-${id}`
  execFileSync(
    'psql',
    [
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
      `id=${id}`,
      '-v',
      `name=${name}`,
      '-v',
      `tenant=${process.env.E2E_TENANT_CODE}`,
      '-v',
      `login=${process.env.E2E_TENANT_USERNAME}`,
      '-f',
      '-'
    ],
    {
      input: `INSERT INTO data.personal_apps (id,name,owner_id,tenant_id)
      SELECT :'id', :'name', u.id, t.id FROM data.tenants t JOIN data.iam_users u ON u.tenant_id=t.id
      WHERE t.code=:'tenant' AND u.username=:'login';`
    }
  )
  await page.goto('/open/app')
  await page.getByRole('row').filter({ hasText: name }).getByRole('button', { name: '应用详情' }).click()
  const drawer = page.getByRole('dialog', { name: '应用详情' })
  await expect(drawer.getByText(name, { exact: true })).toBeVisible()
  await expect(drawer.getByText(id, { exact: true })).toBeVisible()
  await expect(page.getByRole('button', { name: '新增应用' })).toHaveCount(0)
  const other = await browser.newContext({ baseURL: info.project.use.baseURL })
  try {
    const second = await other.newPage()
    await loginViaUi(second, 'tenant_b')
    const list = await readApi(second, `/api/v1/open/app?page=1&size=10&description=${encodeURIComponent(name)}`)
    expect(list.status).toBe(200)
    expect(list.body.data).toEqual({ list: [], total: 0 })
    expect((await readApi(second, `/api/v1/open/app/${id}`)).status).toBe(404)
  } finally {
    await other.close()
  }
})

test('个人密钥复验签发、轮换与永久停用，详情不回显密钥', async ({ page, browser }, info) => {
  test.setTimeout(120_000)
  const code = `keys-${randomUUID()}`,
    password = `Qa1${randomBytes(20).toString('hex')}`
  const account = { code, username: code, name: '密钥验收', password }
  await loginViaUi(page, 'platform')
  await createTenant(page, account, '验收个人密钥（qa-personal-keys）')
  const ctx = await browser.newContext({ baseURL: info.project.use.baseURL })
  try {
    const owner = await ctx.newPage()
    await loginViaUi(owner, 'tenant', account)
    await owner.goto('/open/app')
    await owner.getByRole('button', { name: '新增应用' }).click()
    const form = owner.getByRole('dialog', { name: '新增应用' })
    await form.getByLabel('应用名称').fill('密钥轮换验收')
    await expect(form.getByLabel('当前账号密码')).toHaveCount(0)
    const [created] = await Promise.all([
      responseFor(owner, '/open/app', 'POST'),
      form.getByRole('button', { name: '保存' }).click()
    ])
    expect(created.status()).toBe(200)
    const invoke = (key: { accessKey: string; secretKey: string }, path = '/api/v1/open/app/self') =>
      owner.evaluate(
        async ({ accessKey, secretKey, path }) => {
          const response = await fetch(path, {
            credentials: 'omit',
            cache: 'no-store',
            headers: { Authorization: 'Basic ' + btoa(accessKey + ':' + secretKey) }
          })
          const payload = await response.json()
          return { status: response.status, tenant: payload.data?.tenantCode }
        },
        { accessKey: key.accessKey, secretKey: key.secretKey, path }
      )
    const first = (await created.json()).data
    expect(await invoke(first)).toEqual({ status: 200, tenant: code })
    expect((await invoke(first, '/api/v1/open/app?page=1&size=10')).status).toBe(401)
    expect(typeof first.secretKey === 'string' && first.secretKey.length >= 32).toBe(true)
    const secret = owner.getByRole('dialog', { name: '应用密钥', exact: true })
    await expect(secret).toBeVisible()
    const manager = await ctx.newPage()
    await manager.goto('/open/app')
    const row = manager.getByRole('row').filter({ hasText: '密钥轮换验收' })
    const actions = row.locator('button[aria-haspopup="menu"]')
    await actions.click()
    await manager.getByRole('menuitem', { name: '重置密钥' }).click()
    const rotate = manager.getByRole('alertdialog', { name: '重置应用密钥' })
    await expect(rotate.getByLabel('当前账号密码')).toHaveCount(0)
    const [rotated] = await Promise.all([
      responseFor(manager, `/open/app/${first.id}/secret`, 'PATCH'),
      rotate.getByRole('button', { name: '确认重置' }).click()
    ])
    expect(rotated.status()).toBe(200)
    const next = (await rotated.json()).data
    expect((await invoke(first)).status).toBe(401)
    expect((await invoke(next)).status).toBe(200)
    expect(
      next.accessKey === first.accessKey && typeof next.secretKey === 'string' && next.secretKey !== first.secretKey
    ).toBe(true)
    const rotatedDialog = manager.getByRole('dialog', { name: '应用密钥', exact: true })
    await expect(rotatedDialog).toBeVisible()
    await owner.bringToFront()
    await expect(secret).toBeHidden({ timeout: 25_000 })
    await owner.getByRole('row').filter({ hasText: '密钥轮换验收' }).locator('button[aria-haspopup="menu"]').click()
    await owner.getByRole('menuitem', { name: '停用密钥' }).click()
    const disable = owner.getByRole('alertdialog', { name: '停用应用密钥' })
    await expect(disable.getByLabel('当前账号密码')).toHaveCount(0)
    const [disabled] = await Promise.all([
      responseFor(owner, `/open/app/${first.id}/disable`, 'POST'),
      disable.getByRole('button', { name: '确认停用' }).click()
    ])
    expect(disabled.status()).toBe(200)
    await manager.bringToFront()
    await expect(rotatedDialog).toBeHidden({ timeout: 25_000 })
    await expect(row).toBeVisible()
    expect((await invoke(next)).status).toBe(401)
    const detail = await readApi(owner, `/api/v1/open/app/${first.id}`)
    expect(detail.status).toBe(200)
    expect(detail.body.data.status === 2 && !('secretKey' in detail.body.data)).toBe(true)
    await expect(secret).toBeHidden()
  } finally {
    await ctx.close()
  }
})

test('公告代办使用授权人收件箱和双身份回执，撤销后失效', async ({ page, browser }, info) => {
  test.setTimeout(120_000)
  const recipient = await browser.newContext({ baseURL: info.project.use.baseURL })
  try {
    const other = await recipient.newPage()
    await loginViaUi(other, 'tenant_b')
    const { tenant, username } = await identity(other)
    await loginViaUi(page, 'tenant')
    const own = await identity(page)
    const noticeTitle = `代办私信-${randomUUID()}`
    const notice = await publishPrivateNotice(page, own, noticeTitle, '仅授权人的公告')
    expect((await readApi(other, `/api/v1/notices/${notice.id}`)).status).toBe(404)
    await page.goto('/dashboard/profile')
    await page.getByRole('tab', { name: '业务代办授权' }).click()
    await page.getByRole('button', { name: '新增授权' }).click()
    const form = page.getByRole('dialog', { name: '新增业务代办授权' })
    await form.getByLabel('受托租户代码').fill(tenant)
    await form.getByLabel('受托用户名').fill(username)
    await form.getByLabel('授权原因').fill('业务核对')
    await expect(form.getByLabel('当前账号密码')).toHaveCount(0)
    const issued = responseFor(page, '/user-center/business-consents', 'POST')
    await form.getByRole('button', { name: '确认授权' }).click()
    const response = await issued
    expect(response.status()).toBe(200)
    const {
      data: { id }
    } = await response.json()
    expect(typeof id).toBe('string')
    const row = page.getByRole('row').filter({ has: page.getByRole('cell', { name: username, exact: true }) })
    await expect(row).toContainText('有效')
    const elsewhere = await readApi(other, '/api/v1/user-center/business-consents?page=1&pageSize=100')
    expect(elsewhere.status).toBe(200)
    expect(elsewhere.body.data.list).not.toContainEqual(expect.objectContaining({ id }))
    await other.goto('/dashboard/profile')
    await other.getByRole('tab', { name: '收到的代办授权' }).click()
    const incoming = other
      .getByRole('row')
      .filter({ has: other.getByRole('button', { name: '接受', exact: true }) })
      .filter({ hasText: process.env.E2E_TENANT_USERNAME! })
    await incoming.getByRole('button', { name: '接受', exact: true }).click()
    const accepted = responseFor(other, `/user-center/business-consents/${id}/accept`, 'POST')
    await other
      .getByRole('alertdialog', { name: '接受代办授权' })
      .getByRole('button', { name: '接受', exact: true })
      .click()
    expect((await accepted).status()).toBe(200)
    await expect(other.getByRole('cell', { name: '本次登录已接受', exact: true })).toBeVisible()
    const ownStats = await readApi(page, '/api/v1/dashboard/overview')
    expect(ownStats.status).toBe(200)
    const delegatedPath = `/dashboard/delegations/${id}/overview`
    const statistics = responseFor(other, delegatedPath, 'GET')
    await other.getByRole('button', { name: '代办分析台' }).click()
    const measured = await statistics
    expect(measured.status()).toBe(200)
    expect((await measured.json()).data).toEqual(ownStats.body.data)
    await expect(other.getByRole('region', { name: '代办分析台' })).toBeVisible()
    const notices = responseFor(other, `/notices/delegations/${id}`, 'GET')
    await other.getByRole('button', { name: '代办收件箱' }).click()
    expect((await notices).status()).toBe(200)
    await expect(other.getByRole('region', { name: '代办身份' })).toContainText(process.env.E2E_TENANT_USERNAME!)
    await expect(other.getByRole('region', { name: '代办身份' }).getByRole('button', { name: '发布公告' })).toHaveCount(
      0
    )
    await other
      .getByRole('region', { name: '代办身份' })
      .getByRole('button', { name: noticeTitle, exact: true })
      .click()
    const drawer = other.getByRole('dialog', { name: '阅读公告' })
    await expect(drawer).toContainText('仅授权人的公告')
    const receipt = responseFor(other, `/notices/delegations/${id}/${notice.id}/read`, 'POST')
    await drawer.getByRole('button', { name: '标为已读' }).click()
    expect((await receipt).status()).toBe(200)
    const viewed = await readApi(page, `/api/v1/notices/${notice.id}`)
    expect(viewed.body.data.readAt).toEqual(expect.any(String))
    const audit = await readApi(page, '/api/v1/system/audit-logs?eventType=notice.read')
    expect(audit.status).toBe(200)
    const involved = `[${tenant}]${username}([${own.tenant}]${own.username})`
    const customerEvent = audit.body.data.list.find((entry: { username: string }) => entry.username === involved)
    expect(customerEvent).toBeDefined()
    const operatorAudit = await readApi(other, '/api/v1/system/audit-logs?eventType=notice.read')
    expect(operatorAudit.status).toBe(200)
    expect(operatorAudit.body.data.list).toContainEqual(
      expect.objectContaining({ id: customerEvent.id, username: involved, summary: 'notice.read', detail: '{}' })
    )
    await row.getByRole('button', { name: '撤销' }).click()
    await page
      .getByRole('alertdialog', { name: '撤销代办授权' })
      .getByRole('button', { name: '撤销', exact: true })
      .click()
    await expect(row).toContainText('已撤销')
    expect((await readApi(other, `/api/v1${delegatedPath}`)).status).toBe(403)
    expect((await readApi(other, `/api/v1/notices/delegations/${id}`)).status).toBe(403)
    await other.reload()
    await other.getByRole('tab', { name: '收到的代办授权' }).click()
    const remaining = await readApi(other, '/api/v1/user-center/business-consents/received?page=1&pageSize=100')
    expect(remaining.status).toBe(200)
    expect(remaining.body.data.list).not.toContainEqual(expect.objectContaining({ id }))
  } finally {
    await recipient.close()
  }
})

test('客户管理员不能经平台目录读取本租户或其他租户的部门', async ({ page }) => {
  await loginViaUi(page, 'tenant')
  for (const code of [process.env.E2E_TENANT_CODE!, process.env.E2E_TENANT_B_CODE!]) {
    expect((await readApi(page, `/api/v1/platform/tenants/${encodeURIComponent(code)}/departments`)).status).toBe(403)
    expect(
      (await readApi(page, `/api/v1/platform/tenants/${encodeURIComponent(code)}/departments/grp-root-admins/members`))
        .status
    ).toBe(403)
  }
})

test('身份域拒绝记录属于实际登录租户，日志不保存请求中的目标标识', async ({ page, browser }, info) => {
  await loginViaUi(page, 'tenant')
  const actor = await identity(page)
  const marker = randomUUID()
  const filter = new URLSearchParams({
    eventType: 'security.authz.domain_denied',
    keyword: 'GET:/api/v1/platform/tenants/{id}/departments'
  })
  const path = `/api/v1/system/audit-logs?${filter}`
  const before = await readApi(page, path)
  expect(before.status).toBe(200)
  expect((await readApi(page, `/api/v1/platform/tenants/${marker}/departments`)).status).toBe(403)
  const recorded = await readApi(page, path)
  expect(recorded.status).toBe(200)
  expect(recorded.body.data.total).toBeGreaterThan(before.body.data.total)
  const entry = recorded.body.data.list[0]
  expect(entry.username).toBe(`[${actor.tenant}]${actor.username}`)
  expect(entry.detail).not.toContain(marker)
  expect(JSON.parse(entry.detail).apiCode).toBe('GET:/api/v1/platform/tenants/{id}/departments')
  const other = await browser.newContext({ baseURL: info.project.use.baseURL })
  try {
    const client = await other.newPage()
    await loginViaUi(client, 'tenant_b')
    const crossRealm = new URLSearchParams({
      eventType: 'security.authz.domain_denied',
      keyword: `[${actor.tenant}]${actor.username}`
    })
    const elsewhere = await readApi(client, `/api/v1/system/audit-logs?${crossRealm}`)
    expect(elsewhere.status).toBe(200)
    expect(elsewhere.body.data.total).toBe(0)
  } finally {
    await other.close()
  }
})

test('平台 SNMP 设置保留自定义 OID，租户不能读取平台配置', async ({ page, browser }, info) => {
  const tenant = await browser.newContext({ baseURL: info.project.use.baseURL })
  const path = '/api/v1/snmp/config'
  try {
    const other = await tenant.newPage()
    await loginViaUi(other, 'tenant')
    expect((await readApi(other, path, { ...headers, 'X-Tenant-Id': 'platform' })).status).toBe(403)
    await loginViaUi(page, 'platform')
    await page.goto('/system/config?tab=snmp')
    const runnerResponse = responseFor(page, '/snmp/runner-test', 'POST')
    await page.getByRole('button', { name: '测试运行器连接' }).click()
    const runner = await runnerResponse
    expect(runner.ok()).toBe(true)
    const { data: result } = await runner.json()
    expect(Object.keys(result.sampleData).sort()).toEqual(['activeRevision', 'desiredRevision', 'running'])
    expect(['ok', 'unreachable']).toContain(result.status)
    await expect(page.getByRole('status').filter({ hasText: `耗时 ${result.latencyMs} 毫秒` })).toBeVisible()
    await page.getByRole('button', { name: '修改' }).click()
    const editor = page.getByRole('form', { name: '编辑SNMP 采集设置' })
    const mappings = editor.getByLabel('OID 映射', { exact: false })
    const name = `ci-${randomUUID()}`
    const entry = `${name}=1.3.6.1.2.1.1.3.0`
    const previous = await mappings.inputValue()
    await mappings.fill(previous ? `${previous}\n${entry}` : entry)
    const save = responseFor(page, '/snmp/config', 'POST')
    await editor.getByRole('button', { name: '保存' }).click()
    expect((await save).ok()).toBe(true)
    await expect(mappings).toBeDisabled()
    await page.reload()
    await expect(mappings).toBeDisabled()
    await expect.poll(async () => (await mappings.inputValue()).split('\n')).toContain(entry)
    const snapshot = await readApi(page, path)
    expect(snapshot.status).toBe(200)
    expect(snapshot.body.data.oids[name]).toBe('1.3.6.1.2.1.1.3.0')
    expect(Object.keys(snapshot.body.data.runtimeStatus).sort()).toEqual([
      'activeRevision',
      'desiredRevision',
      'running'
    ])
  } finally {
    await tenant.close()
  }
})

test('平台可解析和导入 OID 库，来源变化须重做预览，租户不能读取库', async ({ page, browser }, info) => {
  const tenant = await browser.newContext({ baseURL: info.project.use.baseURL })
  const path = '/snmp/oid-libraries'
  try {
    const other = await tenant.newPage()
    await loginViaUi(other, 'tenant')
    expect((await readApi(other, '/api/v1' + path, { ...headers, 'X-Tenant-Id': 'platform' })).status).toBe(403)
    await loginViaUi(page, 'platform')
    await page.goto('/system/config?tab=snmp')
    await page.getByRole('button', { name: '导入 OID 库' }).click()
    const editor = page.getByRole('dialog', { name: '导入 OID 库' })
    const text = editor.getByLabel('或粘贴 OID 内容')
    const parse = async () => {
      const response = responseFor(page, path + '/parse', 'POST')
      await editor.getByRole('button', { name: '解析预览' }).click()
      expect((await response).ok()).toBe(true)
    }
    await text.fill('oldEntry=1.3.6.1.2.1.1.3.0')
    await parse()
    await expect(editor.getByRole('cell', { name: 'oldEntry', exact: true })).toBeVisible()
    await text.fill('sysName=1.3.6.1.2.1.1.5.0')
    await expect(editor.getByRole('button', { name: '确认导入' })).toHaveCount(0)
    await parse()
    const name = `ci-${randomUUID()}`
    await editor.getByLabel('库名称').fill(name)
    const imported = responseFor(page, path + '/import', 'POST')
    await editor.getByRole('button', { name: '确认导入' }).click()
    expect((await imported).ok()).toBe(true)
    await expect(editor).toBeHidden()
    await page.reload()
    await page
      .getByRole('row')
      .filter({ has: page.getByRole('cell', { name, exact: true }) })
      .getByRole('button', { name: '属性' })
      .click()
    const details = page.getByRole('dialog', { name: 'OID 库属性' })
    await expect(details.getByRole('cell', { name: '1.3.6.1.2.1.1.5.0', exact: true })).toBeVisible()
    await expect(details.getByRole('cell', { name: 'oldEntry', exact: true })).toHaveCount(0)
  } finally {
    await tenant.close()
  }
})

test('存储策略仅向平台开放，必选本地副本和系统资源受保护', async ({ page, browser }, info) => {
  test.setTimeout(120_000)
  const tenant = await browser.newContext({ baseURL: info.project.use.baseURL })
  try {
    const other = await tenant.newPage()
    await loginViaUi(other, 'tenant')
    const config = '/api/v1/storage/configuration'
    expect((await readApi(other, config, { ...headers, 'X-Tenant-Id': 'platform' })).status).toBe(403)
    await loginViaUi(page, 'platform')
    await page.goto('/system/config?tab=storage')
    const row = (name: string) =>
      page.getByRole('row').filter({ has: page.getByRole('cell', { name, exact: true }).first() })
    await row('avatar-default').getByRole('button', { name: '属性' }).click()
    const props = page.getByRole('dialog', { name: '副本策略属性' })
    await expect(props.getByLabel('必选副本')).toBeChecked()
    await expect(props.getByLabel('必选副本')).toBeDisabled()
    await expect(props.getByRole('button', { name: '移除' })).toBeDisabled()
    await expect(props.getByRole('button', { name: '格式化' })).toBeDisabled()
    await props.getByRole('button', { name: '取消' }).click()
    await page.getByRole('button', { name: '新增存储' }).click()
    await page.getByRole('menuitem', { name: '副本策略' }).click()
    const editor = page.getByRole('dialog', { name: '新增副本策略' })
    const name = `policy-${randomUUID()}`
    await editor.getByLabel('标识').fill(name)
    await editor.getByLabel('最多重试次数').fill('0')
    const saved = responseFor(page, '/storage/policies', 'POST')
    await editor.getByRole('button', { name: '保存' }).click()
    expect((await saved).ok()).toBe(true)
    await expect(editor).toBeHidden()
    await page.reload()
    await row(name).getByRole('button', { name: '属性' }).click()
    await expect(props.getByLabel('最多重试次数')).toHaveValue('0')
    const snapshot = await readApi(page, config)
    expect(snapshot.status).toBe(200)
    expect(snapshot.body.data.targets.length).toBeGreaterThan(0)
    for (const target of snapshot.body.data.targets) {
      expect(Object.keys(target).sort()).toEqual([
        'basePath',
        'credentialConfigured',
        'enabled',
        'endpoint',
        'kind',
        'name'
      ])
    }
  } finally {
    await tenant.close()
  }
})

test('平台仅修改存储目标启停时可保留已配置的引用', async ({ page }) => {
  await loginViaUi(page, 'platform')
  await page.goto('/system/config?tab=storage')
  await page.getByRole('button', { name: '新增存储' }).click()
  await page.getByRole('menuitem', { name: '存储目标' }).click()
  const name = `s3-${randomUUID()}`
  const create = page.getByRole('dialog', { name: '新增存储目标' })
  await create.getByLabel('标识').fill(name)
  await create.getByLabel('端点').fill('https://example.invalid')
  await expect(create.getByLabel('执行器凭据引用')).toHaveAttribute('required', '')
  await create.getByLabel('执行器凭据引用').fill('BROWSER_TEST_REF')
  await create.getByRole('button', { name: '保存' }).click()
  await expect(create).toBeHidden()
  const row = page.getByRole('row').filter({ has: page.getByRole('cell', { name, exact: true }) })
  await row.getByRole('button', { name: '属性' }).click()
  const edit = page.getByRole('dialog', { name: '存储目标属性' })
  await expect(edit.getByLabel('执行器凭据引用')).toHaveValue('')
  await expect(edit.getByLabel('端点')).toHaveAttribute('readonly', '')
  await edit.getByLabel('启用目标').uncheck()
  await edit.getByRole('button', { name: '保存' }).click()
  await expect(edit).toBeHidden()
  await page.reload()
  await expect(row.getByRole('cell', { name: '停用', exact: true })).toBeVisible()
  await expect(row.getByRole('cell', { name: '已配置', exact: true })).toBeVisible()
})

test('平台能登记同地址虚拟节点，批量仅改位置；租户不能读取平台节点', async ({ page, browser }, info) => {
  test.setTimeout(120_000)
  const path = '/api/v1/my-assets/nodes'
  const tenant = await browser.newContext({ baseURL: info.project.use.baseURL })
  try {
    const other = await tenant.newPage()
    await loginViaUi(other, 'tenant')
    for (const suffix of ['', '/node-local']) {
      expect((await readApi(other, path + suffix, { ...headers, 'X-Tenant-Id': 'platform' })).status).toBe(403)
    }
    await loginViaUi(page, 'platform')
    await page.goto('/system/nodes')
    const row = (name: string) => page.getByRole('row').filter({ has: page.getByRole('cell', { name, exact: true }) })
    await expect(row('本地节点').getByRole('button', { name: '删除' })).toBeDisabled()
    const prefix = `验收-${randomUUID().slice(0, 8)}`
    const names = [`${prefix}-甲`, `${prefix}-乙`]
    for (const name of names) {
      await page.getByRole('button', { name: '新增节点' }).click()
      const dialog = page.getByRole('dialog', { name: '新增节点' })
      await dialog.getByLabel('节点名称').fill(name)
      await dialog.getByLabel('备注').fill(name)
      await expect(dialog.getByLabel('地址')).toHaveValue('255.255.255.255')
      await expect(dialog.getByLabel('端口')).toHaveValue('784')
      const created = responseFor(page, '/my-assets/nodes', 'POST')
      await dialog.getByRole('button', { name: '保存' }).click()
      expect((await created).ok()).toBe(true)
      await expect(dialog).toBeHidden()
    }
    await page.getByLabel('搜索节点').fill(prefix)
    await page.getByRole('button', { name: '批量操作' }).click()
    await page.getByLabel('选择本页节点').check()
    await page.getByRole('button', { name: '批量编辑' }).click()
    const edit = page.getByRole('dialog', { name: '批量编辑节点' })
    await edit.getByLabel('所在位置').fill('测试机房')
    await edit.getByRole('button', { name: '保存' }).click()
    await expect(edit).toBeHidden()
    for (const name of names) {
      await expect(row(name)).toContainText('测试机房')
      await row(name).getByRole('button', { name: '属性' }).click()
      const properties = page.getByRole('dialog', { name: '节点属性' })
      await expect(properties.getByLabel('备注')).toHaveValue(name)
      await properties.getByRole('button', { name: '取消' }).click()
    }
    await row(names[0]).getByRole('button', { name: '删除' }).click()
    await page.getByRole('button', { name: '确认删除' }).click()
    await expect(row(names[0])).toHaveCount(0)
    await expect(row(names[1])).toHaveCount(1)
  } finally {
    await tenant.close()
  }
})

test('验证码关闭时敏感操作复验当前租户账号且不会结束主登录', async ({ page }) => {
  await loginViaUi(page, 'tenant')
  const check = (authMode: string, encryptedPassword?: string) =>
    page.evaluate(
      async ({ apiPath, authMode, encryptedPassword }) => {
        const { http } = await import(apiPath)
        try {
          const result = await http.post(
            '/auth/authorize',
            { scope: 'remote.session.open:fixture', authMode, encryptedPassword, encryptedCode: '' },
            { skipAuthRefresh: true, silent: true }
          )
          return result.authorizationToken ? 200 : 0
        } catch (error) {
          if (typeof error === 'object' && error !== null && 'status' in error) return error.status
          throw error
        }
      },
      { apiPath: '/src/lib/http.ts', authMode, encryptedPassword }
    )
  expect(await check('dialog')).toBe(401)
  expect(await check('dialog', process.env.E2E_TENANT_B_PASSWORD)).toBe(401)
  expect(await check('dialog', process.env.E2E_TENANT_PASSWORD)).toBe(200)
  expect(await check('silent')).toBe(200)
  expect((await readApi(page, '/api/v1/users/me')).status).toBe(200)
})

test('平台临时授权要求目标绑定的密码复验，退出后不能复用', async ({ page, browser }, info) => {
  test.setTimeout(120_000)
  const tenant = await browser.newContext({ baseURL: info.project.use.baseURL })
  try {
    const member = await tenant.newPage()
    await loginViaUi(member, 'tenant')
    expect((await readApi(member, '/api/v1/platform/tenant-visit')).status).toBe(403)
    await loginViaUi(page, 'platform')
    const code = process.env.E2E_TENANT_CODE!
    const directory = await readApi(page, `/api/v1/platform/tenants?keyword=${encodeURIComponent(code)}`)
    expect(directory.status).toBe(200)
    const target = directory.body.data.list.find((t: { code: string }) => t.code === code)
    expect(target).toBeDefined()
    expect(target).not.toHaveProperty('id')
    const result = await page.evaluate(
      async ({ modulePath, id, epoch, password, other }) => {
        const { http } = await import(modulePath)
        const options = { skipAuthRefresh: true, silent: true }
        const token = async (targetId: string, mode: string, secret?: string) =>
          (
            await http.post(
              '/auth/authorize',
              { scope: `platform.tenant.visit:${targetId.toLowerCase()}`, authMode: mode, encryptedPassword: secret },
              options
            )
          ).authorizationToken
        const enter = (opToken: string) =>
          http.post(
            `/platform/tenants/${id}/visit`,
            { sessionEpoch: epoch, reason: '浏览器授权生命周期验收', opToken },
            options
          )
        const status = async (action: Promise<unknown>) => {
          try {
            await action
            return 200
          } catch (error) {
            if (typeof error === 'object' && error !== null && 'status' in error) return error.status
            throw error
          }
        }
        const missingPassword = await status(token(id, 'dialog'))
        const silent = await status(token(id, 'silent', password))
        const wrongTarget = await status(enter(await token(other, 'dialog', password)))
        const granted = await token(id, 'dialog', password)
        const visit = await enter(granted)
        try {
          const observed = (await http.get('/platform/tenant-visit', options)).visit
          const replay = await status(enter(granted))
          return {
            missingPassword,
            silent,
            wrongTarget,
            replay,
            matches: observed?.visitId === visit.visitId && observed?.tenantCode === id
          }
        } finally {
          await http.del(`/platform/tenant-visit/${visit.visitId}`, options)
        }
      },
      {
        modulePath: '/src/lib/http.ts',
        id: target.code,
        epoch: target.sessionEpoch,
        password: process.env.E2E_PLATFORM_PASSWORD!,
        other: process.env.E2E_TENANT_B_CODE!
      }
    )
    expect(result).toEqual({ missingPassword: 401, silent: 200, wrongTarget: 401, replay: 401, matches: true })
    expect((await readApi(page, '/api/v1/platform/tenant-visit')).body.data).toEqual({ visit: null, reviewReady: true })
  } finally {
    await tenant.close()
  }
})

test('影子登录按真实双身份记录用户管理访问，退出后两个标签页恢复平台会话', async ({ page, context }) => {
  test.setTimeout(120_000)
  const code = process.env.E2E_TENANT_CODE!
  const username = process.env.E2E_TENANT_USERNAME!
  await loginViaUi(page, 'platform')
  const parent = (await readApi(page, '/api/v1/users/me')).body.data
  const sibling = await context.newPage()
  await sibling.goto('/dashboard/workplace')
  await expect(
    sibling.getByRole('heading', { name: `你好，${parent.nickname || parent.username}`, exact: true })
  ).toBeVisible()
  await page.goto('/tenant/management')
  await page.getByRole('textbox', { name: '搜索名称或代码' }).fill(code)
  const row = page.getByRole('row').filter({ has: page.getByRole('cell', { name: code, exact: true }) })
  await row.getByRole('button', { name: '影子登录', exact: true }).click()
  const form = page.getByRole('dialog', { name: '影子登录', exact: true })
  await form.getByLabel('目标用户名').fill(username)
  await form.getByLabel('访问原因').fill('核对所选用户的部门权限')
  const [entered] = await Promise.all([
    responseFor(page, `/platform/tenants/${code}/shadow`, 'POST'),
    form.getByRole('button', { name: '影子登录', exact: true }).click()
  ])
  expect(entered.status()).toBe(200)
  await expect(page).toHaveURL(/\/dashboard\/workplace\/?$/)
  const profile = await readApi(page, '/api/v1/users/me')
  expect(profile.status, '切换后的用户档案应可读取').toBe(200)
  expect(profile.body.data.tenantCode).toBe(code)
  const sid = profile.body.data.sessionId
  expect(sid).toMatch(/^shadow-[0-9a-f-]{36}$/)
  await expect(page.getByRole('button', { name: '退出影子登录' })).toBeVisible()
  await expect(sibling.getByRole('button', { name: '退出影子登录' })).toBeVisible()
  const subject = (await readApi(sibling, '/api/v1/users/me')).body.data
  expect(subject).toMatchObject({ sessionId: sid, tenantCode: code, username, bootstrapAdmin: false })
  // 模拟服务端已经提交，但浏览器丢失回执。重试须复用原导航标识。
  const directoryRequest = page.waitForRequest(request => {
    return request.method() === 'GET' && new URL(request.url()).pathname === '/api/v1/usage/users'
  })
  await page.route(
    '**/api/v1/platform/shadow/events',
    async route => {
      const persisted = await route.fetch()
      expect(persisted.status()).toBe(200)
      await directoryRequest
      await expect(page.getByPlaceholder('搜索用户名')).toBeHidden()
      await route.abort('failed')
    },
    { times: 1 }
  )
  await page.goto('/system/user')
  await expect(page.getByText('页面访问记录未获确认。')).toBeVisible()
  await expect(page.getByPlaceholder('搜索用户名')).toBeHidden()
  const [receipt] = await Promise.all([
    responseFor(page, '/platform/shadow/events', 'POST'),
    page.getByRole('button', { name: '重试', exact: true }).click()
  ])
  expect(receipt.status()).toBe(200)
  await expect(page.getByPlaceholder('搜索用户名')).toBeVisible()
  const recorded = execFileSync(
    'psql',
    [
      '-XqAt',
      '-h',
      '/tmp/db',
      '-U',
      'adms-rdaemon',
      '-d',
      'device_manage',
      '-v',
      'ON_ERROR_STOP=1',
      '-v',
      `sid=${sid.slice('shadow-'.length)}`,
      '-v',
      `actor=${parent.id}`,
      '-v',
      `subject=${subject.id}`,
      '-f',
      '-'
    ],
    {
      input: `SELECT count(*) FROM audit.audit_event WHERE action='shadow.page' AND detail->>'shadowId'=:'sid'
        AND actor_id=:'actor' AND subject_id=:'subject' AND summary='访问了用户管理页面';`,
      encoding: 'utf8'
    }
  ).trim()
  expect(recorded).toBe('1')
  const [ended] = await Promise.all([
    responseFor(page, '/platform/shadow', 'DELETE'),
    page.getByRole('button', { name: '退出影子登录' }).click()
  ])
  expect(ended.status()).toBe(200)
  await expect(page).toHaveURL(/\/tenant\/management\/?$/)
  await expect(
    sibling.getByRole('heading', { name: `你好，${parent.nickname || parent.username}`, exact: true })
  ).toBeVisible()
  for (const tab of [page, sibling]) {
    expect((await readApi(tab, '/api/v1/users/me')).body.data).toMatchObject({
      sessionId: parent.sessionId,
      id: parent.id,
      bootstrapAdmin: true
    })
  }
})

test('平台应急访问退出后由独立账号复验结案，刷新可读历史记录', async ({ page, browser }, info) => {
  test.setTimeout(120_000)
  const reason = '协助核对租户配置 ' + randomUUID()
  await loginViaUi(page, 'platform')
  const platform = await readApi(page, '/api/v1/users/me')
  expect(platform.status).toBe(200)
  expect(platform.body.data).toMatchObject({ bootstrapAdmin: true, tenantCode: expect.any(String) })
  const code = process.env.E2E_TENANT_CODE!
  await page.goto('/tenant/management')
  const search = page.getByRole('textbox', { name: '搜索名称或代码' })
  await search.fill(code)
  const row = page.getByRole('row').filter({ has: page.getByRole('cell', { name: code, exact: true }) })
  const request = row.getByRole('button', { name: '平台应急访问' })
  await request.click()
  const sheet = page.getByRole('dialog', { name: '平台应急访问' })
  await sheet.getByLabel('授权原因').fill(reason)
  await expect(sheet.getByLabel('当前平台管理员密码')).toHaveCount(0)
  await sheet.getByRole('button', { name: '平台应急访问' }).click()
  await expect(sheet).toBeHidden()
  const exit = page.getByRole('button', { name: '退出应急访问' })
  await expect(exit).toBeVisible()
  await page.reload()
  await search.fill(code)
  await expect(request).toBeDisabled()
  const current = await readApi(page, '/api/v1/platform/tenant-visit')
  expect(current.status).toBe(200)
  const visit = current.body.data.visit
  await expect(page.getByRole('alert').filter({ hasText: '当前登录的应急访问' })).toContainText(visit.tenantCode)
  const result = responseFor(page, `/platform/tenant-visit/${visit.visitId}`, 'DELETE')
  await exit.click()
  expect((await result).ok()).toBe(true)
  await expect(exit).toBeHidden()
  await expect(request).toBeEnabled()
  const reviewUrl = '/api/v1/user-center/emergency-reviews?page=1&pageSize=10'
  expect((await readApi(page, reviewUrl)).status).toBe(403)
  const independent = await browser.newContext({ baseURL: info.project.use.baseURL })
  try {
    const reviewer = await independent.newPage()
    const password = process.env.E2E_EMERGENCY_REVIEWER_PASSWORD!
    await loginViaUi(reviewer, 'tenant', {
      code: platform.body.data.tenantCode,
      username: process.env.E2E_EMERGENCY_REVIEWER!,
      password
    })
    const openReviews = async () => {
      await reviewer.goto('/dashboard/profile')
      await reviewer.getByRole('tab', { name: '应急复核' }).click()
    }
    await openReviews()
    const review = reviewer.getByRole('row').filter({ hasText: reason })
    await expect(review).toContainText(visit.tenantCode)
    await review.getByRole('button', { name: '提交复核' }).click()
    const finding = reviewer.getByRole('dialog', { name: '提交独立复核结论' })
    await chooseOption(finding.getByRole('combobox', { name: '结论', exact: true }), 'verified')
    await finding.getByLabel('复核说明').fill('已核对访问原因和实际操作者')
    await expect(finding.getByLabel('当前账号密码')).toHaveCount(0)
    const saved = responseFor(reviewer, `/user-center/emergency-reviews/${visit.visitId}/finding`, 'POST')
    await finding.getByRole('button', { name: '确认提交' }).click()
    expect((await saved).ok()).toBe(true)
    await openReviews()
    await expect(review).toContainText('已核实')
    await expect(review.getByRole('button', { name: '提交复核' })).toBeDisabled()
  } finally {
    await independent.close()
  }
})

function registerSessionDevice(device: string) {
  const deviceName = `HTTP 会话边界验收 ${device}`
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
    `tenant=${process.env.E2E_TENANT_CODE}`,
    '-v',
    `username=${process.env.E2E_TENANT_USERNAME}`,
    '-v',
    `device=${device}`,
    '-v',
    `device_name=${deviceName}`,
    '-f',
    '/fixture/tools/session-device.sql'
  ])
  return deviceName
}

test('远程会话由签票的主登录独占，另一租户不能读取或关闭', async ({ page, browser }, info) => {
  test.setTimeout(120_000)
  await loginViaUi(page, 'tenant')
  const device = randomUUID()
  registerSessionDevice(device)
  const apiPath = '/src/lib/http.ts'
  const created = await page.evaluate(
    async ({ apiPath, device }) => {
      const { http } = await import(apiPath)
      const options = { skipAuthRefresh: true, silent: true }
      const authorize = async (id: string) =>
        (
          await http.post(
            '/auth/authorize',
            {
              scope: `remote.session.open:${id}`,
              authMode: 'silent'
            },
            options
          )
        ).authorizationToken
      const open = (authorizationToken: string) =>
        http.post('/remote/sessions', { deviceId: device, protocol: 'ssh', authorizationToken }, options)
      async function denied(token: string) {
        try {
          await open(token)
          return 200
        } catch (error) {
          if (typeof error === 'object' && error !== null && 'status' in error) return error.status
          throw error
        }
      }
      const wrongScope = await denied(await authorize(`${device}-other`))
      const token = await authorize(device)
      const session = await open(token)
      return {
        id: String(session.sessionId),
        issued: Boolean(session.connectionToken),
        wrongScope,
        replay: await denied(token)
      }
    },
    { apiPath, device }
  )
  expect(created).toMatchObject({
    id: expect.stringMatching(/^rs-[a-f0-9-]+$/),
    issued: true,
    wrongScope: 401,
    replay: 401
  })
  const endpoint = `/remote/sessions/${created.id}`
  const inspect = (client: Page, close = false) =>
    client.evaluate(
      async ({ apiPath, endpoint, close }) => {
        const { http } = await import(apiPath)
        try {
          const result = await http[close ? 'del' : 'get'](endpoint, { silent: true, skipAuthRefresh: true })
          return result.state
        } catch (error) {
          if (typeof error === 'object' && error !== null && 'status' in error) return error.status
          throw error
        }
      },
      { apiPath, endpoint, close }
    )
  const monitoring = `/api/v1/my-assets/devices/${device}/monitoring`
  expect(await readApi(page, monitoring)).toMatchObject({
    status: 200,
    body: { code: 0, data: { deviceId: device, createdAt: 0 } }
  })
  expect(await inspect(page)).toBe('CREATED')
  const other = await browser.newContext({ baseURL: info.project.use.baseURL })
  try {
    const foreign = await other.newPage()
    await loginViaUi(foreign, 'tenant_b')
    expect([403, 404]).toContain(
      (await readApi(foreign, monitoring, { ...headers, 'X-Tenant-Id': (await identity(page)).tenant })).status
    )
    expect(await inspect(foreign)).toBe(404)
    expect(await inspect(foreign, true)).toBe(404)
    expect(await inspect(page)).toBe('CREATED')
    expect(await inspect(page, true)).toBe('CLOSED')
    expect(await inspect(page)).toBe('CLOSED')
  } finally {
    await other.close()
  }
})

test('录像标签使用租户会话分页，旧客户端和错误分页保持可区分', async ({ page }) => {
  await loginViaUi(page, 'tenant')
  await page.goto('/system/audit-log')
  const response = responseFor(page, '/remote/recordings')
  await page.getByRole('tab', { name: '录像回放' }).click()
  const result = await response
  expect(result.status()).toBe(200)
  expect((await result.json()).data).toEqual({ list: [], total: 0 })
  await expect(page.getByRole('columnheader', { name: '设备名称' })).toBeVisible()
  const legacy = await readApi(page, '/api/v1/remote/recordings')
  expect(legacy.status).toBe(200)
  expect(legacy.body.data).toEqual([])
  const invalid = await readApi(page, '/api/v1/remote/recordings?page=0&pageSize=20')
  expect(invalid.status).toBe(400)
  for (const path of ['media', `media/${randomUUID()}`]) {
    const missingTicket = await readApi(page, `/api/v1/remote/recordings/rr-missing/${path}`)
    expect(missingTicket.status).toBe(401)
  }
  expect((await readApi(page, '/api/v1/users/me')).status).toBe(200)
})

test('锁屏期间退出失败仍保护当前标签页，刷新后需解锁或成功退出', async ({ page }) => {
  await loginViaUi(page, 'tenant')
  await configureScreenLock(page, process.env.E2E_TENANT_PASSWORD)
  await page.getByRole('button', { name: '锁定屏幕', exact: true }).click()
  const screen = page.getByRole('dialog', { name: '屏幕已锁定' })
  await expect(screen).toBeVisible()
  const endpoint = '**/api/v1/auth/logout'
  await page.route(endpoint, route => route.fulfill({ status: 503, contentType: 'application/json', body: '{}' }))
  const failed = responseFor(page, '/auth/logout', 'POST')
  await screen.getByRole('button', { name: '忘记密码？重新登录' }).click()
  expect((await failed).status()).toBe(503)
  await expect(screen.getByRole('alert')).toHaveText('退出失败，屏幕仍已锁定。请重试。')
  await expect(screen).toBeVisible()
  await page.reload()
  await expect(screen).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(screen).toBeVisible()
  await page.unroute(endpoint)
  await screen.getByRole('button', { name: '忘记密码？重新登录' }).click()
  await expect(page).toHaveURL(/\/auth\/login/)
  await loginViaUi(page, 'tenant_b')
  await expect(screen).toHaveCount(0)
})

test('指定用户公告可从顶栏阅读，回执从未读列表移除，同名外租户不可见', async ({ page, browser }, info) => {
  test.setTimeout(120_000)
  const title = `指定公告-${randomUUID()}`
  const context = await browser.newContext({ baseURL: info.project.use.baseURL })
  try {
    const other = await context.newPage()
    await loginViaUi(page, 'tenant')
    await loginViaUi(other, 'tenant_b')
    const own = await identity(page)
    const data = await publishPrivateNotice(page, own, title, '验收指定用户投递与独立回执')
    await page.getByRole('button', { name: /^公告收件箱，\d+ 条未读$/ }).click()
    await expect(page).toHaveURL(/\/user\/message\/?$/)
    await expect(page.getByRole('button', { name: '发布公告', exact: true })).toBeHidden()
    await page.getByRole('button', { name: '只看未读' }).click()
    await expect(page.getByRole('button', { name: '只看未读' })).toHaveAttribute('aria-pressed', 'true')
    const item = page.getByRole('button', { name: title, exact: true })
    await item.click()
    const drawer = page.getByRole('dialog', { name: '阅读公告' })
    await expect(drawer).toContainText('验收指定用户投递与独立回执')
    const receipt = responseFor(page, `/notices/${data.id}/read`, 'POST')
    await drawer.getByRole('button', { name: '标为已读' }).click()
    expect((await receipt).ok()).toBe(true)
    await expect(drawer.getByText('已读', { exact: true })).toBeVisible()
    await drawer.getByRole('button', { name: '关闭' }).click()
    await expect(item).toHaveCount(0)
    await page.reload()
    await expect(page.getByRole('row').filter({ has: item })).toContainText('已读')
    const foreign = await readApi(other, `/api/v1/notices/${data.id}`, { ...headers, 'X-Tenant-Id': own.tenant })
    expect(foreign.status).toBe(404)
    const inbox = await readApi(other, '/api/v1/notices?page=1&pageSize=100&unreadOnly=true')
    expect(inbox.status).toBe(200)
    expect(inbox.body.data.list.map((entry: { id: string }) => entry.id)).not.toContain(data.id)
  } finally {
    await context.close()
  }
})

test('不同管理员在各自浏览器会话中只能读取本租户用户', async ({ page, browser }, info) => {
  test.setTimeout(210_000)
  const other = await browser.newContext({ baseURL: info.project.use.baseURL })
  try {
    const second = await other.newPage()
    page.setDefaultTimeout(15_000)
    second.setDefaultTimeout(15_000)
    await Promise.all([loginViaUi(page, 'tenant'), loginViaUi(second, 'tenant_b')])
    const [a, b] = await Promise.all([identity(page), identity(second)])
    expect(a.username).not.toBe(b.username)
    expect(a.tenant).not.toBe(b.tenant)
    expect(a.id).not.toBe(b.id)

    // 两个独立浏览器上下文同时操作，避免乙租户在甲租户完成整组筛选前持续空闲。
    const verifyDirectory = (client: Page, own: typeof a, foreign: typeof b) =>
      test.step(client === page ? '甲租户名册与成员筛选' : '乙租户名册与成员筛选', async () => {
        const directory = '/api/v1/usage/users/'
        const visible = await readApi(client, directory + encodeURIComponent(own.id))
        expect(visible.status).toBe(200)
        const detail = visible.body
        expect(detail.code).toBe(0)
        expect(detail.data.id).toBe(own.id)
        expect(detail.data.editable).toBe(false)
        await client.goto('/system/user')
        const users = client.waitForResponse(response => {
          const url = new URL(response.url())
          return url.pathname === '/api/v1/usage/users' && url.searchParams.get('keyword') === own.username
        })
        await client.getByRole('textbox', { name: '搜索用户名' }).fill(own.username)
        expect((await users).status()).toBe(200)
        const ownRow = client
          .getByRole('row')
          .filter({ has: client.getByRole('cell', { name: own.username, exact: true }) })
        const [profile] = await Promise.all([
          responseFor(client, '/usage/users/' + encodeURIComponent(own.id)),
          ownRow.getByRole('button', { name: '属性' }).click()
        ])
        expect(profile.status()).toBe(200)
        const properties = client.getByRole('dialog', { name: '用户属性' })
        const propertyUsername = properties.getByText('用户名', { exact: true }).locator('+ dd')
        await expect(propertyUsername).toHaveText(own.username)
        await expect(properties.getByRole('button', { name: '编辑联系方式' })).toHaveCount(0)
        const [tree] = await Promise.all([responseFor(client, '/usage/user-groups/tree'), client.goto('/system/dept')])
        expect(tree.status()).toBe(200)
        expect((await tree.json()).data).toContainEqual(expect.objectContaining({ name: '管理部门' }))
        await client.getByRole('treeitem', { name: '管理部门', exact: true }).click()
        const department = client.getByRole('region', { name: '当前部门' })
        await expect(department.getByRole('heading', { name: '用户列表' })).toBeVisible()
        const member = department
          .getByRole('row')
          .filter({ has: client.getByRole('cell', { name: own.username, exact: true }) })
        const search = department.getByRole('textbox', { name: '搜索用户名' })
        const status = department.getByRole('combobox', { name: '筛选用户状态' })
        await search.fill(own.username)
        await expect(member).toBeVisible()
        const absent = `不存在-${randomUUID()}`
        const filtered = client.waitForResponse(response => {
          const url = new URL(response.url())
          return url.pathname.endsWith('/members') && url.searchParams.get('keyword') === absent
        })
        await search.fill(absent)
        expect((await filtered).ok()).toBe(true)
        await expect(member).toHaveCount(0)
        await department.getByRole('button', { name: '清空搜索' }).click()
        await expect(search).toHaveValue('')
        await search.fill(own.username)
        await expect(member).toBeVisible()
        const disabled = client.waitForResponse(response => {
          const url = new URL(response.url())
          return url.pathname.endsWith('/members') && url.searchParams.get('status') === 'false'
        })
        await chooseOption(status, 'disabled')
        expect((await disabled).ok()).toBe(true)
        await expect(member).toHaveCount(0)
        await chooseOption(status, 'enabled')
        await member.getByRole('button', { name: '属性' }).click()
        await expect(propertyUsername).toHaveText(own.username)
        await expect(properties.getByRole('button', { name: '编辑联系方式' })).toHaveCount(0)
        for (const requestHeaders of [headers, { ...headers, 'X-Tenant-Id': foreign.tenant }]) {
          const hidden = await readApi(client, directory + encodeURIComponent(foreign.id), requestHeaders)
          expect([403, 404]).toContain(hidden.status)
        }
        expect((await identity(client)).id).toBe(own.id)
      })
    await Promise.all([verifyDirectory(page, a, b), verifyDirectory(second, b, a)])
  } finally {
    await other.close()
  }
})

const credentialsPath = '/my-assets/credentials'
const tabNames = { accounts: '账户凭据', templates: '账户模板' } as const

async function createViaDialog(page: Page, scope: keyof typeof tabNames, name: string) {
  await page.getByRole('tab', { name: tabNames[scope] }).click()
  const title = scope === 'accounts' ? '新增凭据' : '新增模板'
  await page.getByRole('button', { name: title }).click()
  const dialog = page.getByRole('dialog', { name: title })
  await dialog.getByLabel('名称', { exact: true }).fill(name)
  await dialog.getByLabel('账户名称').fill('same-account')
  await dialog.getByLabel('备注').fill(`${name}-${scope}`)
  await dialog.getByLabel('密码', { exact: true }).fill(randomUUID())
  const created = responseFor(page, credentialsPath, 'POST')
  await dialog.getByRole('button', { name: '保存' }).click()
  const response = await created
  expect(response.ok()).toBe(true)
  const result = await response.json()
  expect(result.code).toBe(0)
  expect(result.data.id).toMatch(/^cred-/)
  await expect(dialog).toBeHidden()
  return String(result.data.id)
}

test('两个租户可以维护同名凭据和模板，搜索和属性仅显示本租户公开字段', async ({ page, browser }, info) => {
  test.setTimeout(120_000)
  const other = await browser.newContext({ baseURL: info.project.use.baseURL })
  const name = `凭据验收-${randomUUID()}`
  try {
    const second = await other.newPage()
    await Promise.all([loginViaUi(page, 'tenant'), loginViaUi(second, 'tenant_b')])
    await Promise.all([page.goto('/assets/credentials'), second.goto('/assets/credentials')])
    const entries = await Promise.all(
      [page, second].map(async client => ({
        client,
        tenant: (await identity(client)).tenant,
        accounts: await createViaDialog(client, 'accounts', name),
        templates: await createViaDialog(client, 'templates', name)
      }))
    )
    expect(new Set(entries.flatMap(e => [e.accounts, e.templates])).size).toBe(4)
    for (const entry of entries) {
      const foreign = entries.find(e => e !== entry)!
      const options = await readApi(entry.client, '/api/v1/my-assets/device-credential-options', {
        ...headers,
        'X-Tenant-Id': foreign.tenant
      })
      expect(options.status).toBe(200)
      const local = options.body.data.filter((item: { name: string }) => item.name === name)
      expect(local.map((item: { id: string }) => item.id).sort()).toEqual([entry.accounts, entry.templates].sort())
      for (const item of local) expect(Object.keys(item).sort()).toEqual(['category', 'id', 'name', 'protocol'])
      for (const scope of ['accounts', 'templates'] as const) {
        const client = entry.client
        await client.getByRole('tab', { name: tabNames[scope] }).click()
        await client.getByLabel('搜索凭据').fill(name)
        const row = client.getByRole('row').filter({ has: client.getByRole('cell', { name, exact: true }) })
        await expect(row).toHaveCount(1)
        await row.getByRole('button', { name: '属性' }).click()
        const drawer = client.getByRole('dialog', { name: '属性' })
        await expect(drawer.getByLabel('密码', { exact: true })).toHaveValue('')
        await drawer.getByRole('button', { name: '取消' }).click()
        const { status, body } = await readApi(
          client,
          `/api/v1${credentialsPath}?scope=${scope}&page=1&pageSize=20&keyword=${encodeURIComponent(name)}`,
          { ...headers, 'X-Tenant-Id': foreign.tenant }
        )
        expect(status).toBe(200)
        expect(body.data.total).toBe(1)
        expect(body.data.items.map((item: { id: string }) => item.id)).toEqual([entry[scope]])
        await expect(row.getByRole('cell', { name: `${name}-${scope}`, exact: true })).toBeVisible()
        const { updatedAt } = body.data.items[0]
        const updated = await client.evaluate((ms: number) => new Date(ms).toLocaleString(), updatedAt)
        await expect(row.getByRole('cell', { name: updated, exact: true })).toBeVisible()
        expect(Object.keys(body.data.items[0]).sort()).toEqual(
          [
            'id',
            'category',
            'protocol',
            'authType',
            'type',
            'name',
            'description',
            'username',
            'createdAt',
            'updatedAt'
          ].sort()
        )
      }
      const rejected = await entry.client.evaluate(
        async ({ primary, apiPath, sessionPath }) => {
          const { saveCredential } = await import(apiPath)
          const { getSessionId } = await import(sessionPath)
          try {
            await saveCredential('update', primary, { description: '原子性验收' }, getSessionId(), [
              'zz-missing-credential'
            ])
            return false
          } catch (error) {
            return typeof error === 'object' && error !== null && 'status' in error && error.status === 404
          }
        },
        { primary: entry.accounts, apiPath: '/src/lib/api/credentials.ts', sessionPath: '/src/lib/auth-session.ts' }
      )
      expect(rejected).toBe(true)
      const after = await readApi(
        entry.client,
        `/api/v1${credentialsPath}?scope=accounts&keyword=${encodeURIComponent(name)}&page=1&pageSize=20`
      )
      expect(after.body.data.items[0].description).toBe(`${name}-accounts`)
    }
  } finally {
    await other.close()
  }
})

test('批量编辑选型只改变操作者租户中的目标', async ({ page, browser }, info) => {
  const other = await browser.newContext({ baseURL: info.project.use.baseURL })
  const path = '/api/v1/my-assets/platforms'
  const note = `批量验收-${randomUUID()}`
  try {
    const second = await other.newPage()
    await loginViaUi(page, 'tenant')
    await loginViaUi(second, 'tenant_b')
    const foreign = await readApi(second, path)
    expect(foreign.status).toBe(200)
    await page.goto('/assets/platforms')
    await expect(page.getByRole('button', { name: '批量编辑' })).toHaveCount(0)
    await page.getByRole('button', { name: '批量操作', exact: true }).click()
    const boxes = page.getByRole('checkbox', { name: /^选择 / })
    const names: string[] = []
    for (const index of [0, 1]) {
      const box = boxes.nth(index)
      await box.check()
      names.push((await box.getAttribute('aria-label'))!.slice('选择 '.length))
    }
    type Preset = { name: string; defaults: { description?: string } }
    const matching = (rows: Preset[]) => rows.filter(row => names.includes(row.name))
    const original = matching(foreign.body.data)
    expect(original).toHaveLength(2)
    await page.getByRole('button', { name: '批量编辑' }).click()
    const drawer = page.getByRole('dialog', { name: '批量编辑选型' })
    await drawer.getByLabel('统一修改备注').fill(note)
    const change = responseFor(page, '/my-assets/platforms/batch', 'POST')
    await drawer.getByRole('button', { name: '保存' }).click()
    expect(await (await change).json()).toMatchObject({ code: 0, data: 2 })
    await expect(drawer).toBeHidden()
    const own = await readApi(page, path)
    expect(own.status).toBe(200)
    expect(matching(own.body.data).map(row => row.defaults.description)).toEqual([note, note])
    const unchanged = await readApi(second, path, { ...headers, 'X-Tenant-Id': (await identity(page)).tenant })
    expect(unchanged.status).toBe(200)
    expect(matching(unchanged.body.data)).toEqual(original)
  } finally {
    await other.close()
  }
})

test('两个租户可以在自己的部门下新增同编码子部门', async ({ page, browser }, info) => {
  test.setTimeout(180_000)
  const other = await browser.newContext({ baseURL: info.project.use.baseURL })
  const code = `dept-${randomUUID()}`
  try {
    const second = await other.newPage()
    await loginViaUi(page, 'tenant')
    await loginViaUi(second, 'tenant_b')
    const ids: string[] = []
    for (const client of [page, second]) {
      await client.goto('/system/dept')
      await client.getByRole('treeitem', { name: '管理部门', exact: true }).click()
      await client.getByRole('button', { name: '新增部门' }).click()
      const dialog = client.getByRole('dialog', { name: '新增部门' })
      await dialog.getByLabel('部门名称').fill(code)
      await dialog.getByLabel('部门编码').fill(code)
      const created = client.waitForResponse(
        response =>
          response.request().method() === 'POST' &&
          /^\/api\/v1\/usage\/user-groups\/[^/]+\/children$/.test(new URL(response.url()).pathname)
      )
      await dialog.getByRole('button', { name: '保存' }).click()
      const response = await created
      expect(response.ok()).toBe(true)
      const body = await response.json()
      expect(body.code).toBe(0)
      expect(body.data.id).toMatch(/^grp-/)
      ids.push(body.data.id)
      await expect(dialog).toBeHidden()
      await client.getByRole('textbox', { name: '搜索部门', exact: true }).fill(code)
      await expect(client.getByRole('treeitem', { name: code, exact: true })).toBeVisible()
    }
    expect(ids[0]).not.toBe(ids[1])
    await page.getByRole('treeitem', { name: code, exact: true }).click()
    const panel = page.getByRole('region', { name: '当前部门' })
    await expect(panel.getByRole('heading', { name: code })).toBeVisible()
    const drawer = page.getByRole('dialog', { name: '编辑部门属性' })
    await panel.getByRole('button', { name: '编辑属性' }).click()
    const remark = `甲租户-${code}`
    await drawer.getByLabel('备注').fill(remark)
    await drawer.getByLabel('启用部门').uncheck()
    const saved = responseFor(page, `/usage/user-groups/${ids[0]}/properties`, 'PATCH')
    await drawer.getByRole('button', { name: '保存属性' }).click()
    expect(await (await saved).json()).toMatchObject({ code: 0, data: true })
    await expect(panel.getByText(remark, { exact: true })).toBeVisible()
    const departmentStatus = panel.getByRole('status', { name: '部门状态' })
    await expect(departmentStatus).toHaveText('停用')
    await panel.getByRole('button', { name: '编辑属性' }).click()
    await drawer.getByLabel('启用部门').check()
    const enabled = responseFor(page, `/usage/user-groups/${ids[0]}/properties`, 'PATCH')
    await drawer.getByRole('button', { name: '保存属性' }).click()
    expect(await (await enabled).json()).toMatchObject({ code: 0, data: true })
    await expect(departmentStatus).toHaveText('启用')
    const independent = await readApi(second, `/api/v1/usage/user-groups/${ids[1]}`)
    expect(independent.status).toBe(200)
    expect(independent.body.data.remark || '').toBe('')
    for (const [client, foreignId] of [
      [page, ids[1]],
      [second, ids[0]]
    ] as const) {
      expect([403, 404]).toContain((await readApi(client, `/api/v1/usage/user-groups/${foreignId}`)).status)
    }
    await panel.getByRole('button', { name: '删除部门' }).click()
    const confirm = page.getByRole('alertdialog', { name: '删除部门' })
    const deleted = responseFor(page, `/usage/user-groups/${ids[0]}`, 'DELETE')
    await confirm.getByRole('button', { name: '删除', exact: true }).click()
    expect(await (await deleted).json()).toMatchObject({ code: 0 })
    await expect(confirm).toBeHidden()
    await expect(page.getByRole('treeitem', { name: code, exact: true })).toHaveCount(0)
    expect((await readApi(second, `/api/v1/usage/user-groups/${ids[1]}`)).status).toBe(200)
    // 两个兄弟部门都在乙管理员实际授权的树内，不依赖另一个顶级部门可见。
    await second.getByRole('treeitem', { name: '管理部门', exact: true }).click()
    await second.getByRole('button', { name: '新增部门' }).click()
    const targetName = `target-${code}`
    const targetDialog = second.getByRole('dialog', { name: '新增部门' })
    await targetDialog.getByLabel('部门名称').fill(targetName)
    await targetDialog.getByLabel('部门编码').fill(targetName)
    const [targetResponse] = await Promise.all([
      second.waitForResponse(r => r.request().method() === 'POST' && new URL(r.url()).pathname.endsWith('/children')),
      targetDialog.getByRole('button', { name: '保存' }).click()
    ])
    expect(targetResponse.ok()).toBe(true)
    const targetId = (await targetResponse.json()).data.id as string
    await expect(targetDialog).toBeHidden()
    await second.getByRole('treeitem', { name: code, exact: true }).click()
    await second.getByRole('region', { name: '当前部门' }).getByRole('button', { name: '移动部门' }).click()
    const move = second.getByRole('dialog', { name: '移动部门' })
    await move.getByRole('button', { name: '选择新上级部门' }).click()
    await second.getByPlaceholder('搜索部门', { exact: true }).fill(targetName)
    await second
      .locator('[data-slot="popover-content"]')
      .getByRole('treeitem', { name: targetName, exact: true })
      .click()
    await move.getByLabel('移动原因').fill('在授权范围内调整子部门')
    await expect(move.getByLabel('当前账号密码')).toHaveCount(0)
    const [moved] = await Promise.all([
      responseFor(second, `/usage/user-groups/${ids[1]}/move`, 'POST'),
      move.getByRole('button', { name: '确认移动' }).click()
    ])
    expect((await moved.json()).data).toBe(true)
    expect((await second.request.get('/api/v1/users/me', { headers })).status()).toBe(401)
    expect((await readApi(page, '/api/v1/users/me')).status).toBe(200)
    await loginViaUi(second, 'tenant_b')
    const reopened = await readApi(second, `/api/v1/usage/user-groups/${ids[1]}`)
    expect(reopened.status).toBe(200)
    expect(reopened.body.data.parentId).toBe(targetId)
  } finally {
    await other.close()
  }
})

async function subscribeDeviceChanges(page: Page, loginMarker = false) {
  await page.goto('/scripts')
  await page.getByRole('button', { name: '新增脚本' }).click()
  const subscription = page.getByRole('dialog', { name: '新增脚本' })
  await subscription.getByLabel('脚本名称').fill(`设备变更验收-${randomUUID()}`)
  if (!loginMarker)
    await subscription.getByLabel('源码').fill('event void main(Record change) { log.info(change.action); }')
  await subscription.getByRole('checkbox', { name: '启用脚本' }).check()
  await subscription.getByRole('button', { name: '添加绑定' }).click()
  await chooseOption(subscription.getByLabel('事件', { exact: true }), 'asset.changed')
  if (loginMarker) {
    await subscription.getByRole('button', { name: '添加绑定' }).click()
    await chooseOption(subscription.getByLabel('事件', { exact: true }).nth(1), 'user.login')
  }
  const subscribed = responseFor(page, '/idcl/scripts', 'POST')
  await subscription.getByRole('button', { name: '保存', exact: true }).click()
  const subscriptionResult = await (await subscribed).json()
  expect(subscriptionResult.code).toBe(0)
  return `/api/v1/idcl/scripts/${subscriptionResult.data.id}/audits`
}

test('设备向导锁定系统并区分试连失败与登记成功', async ({ page, browser }, info) => {
  test.setTimeout(240_000)
  page.setDefaultTimeout(30_000)
  const other = await browser.newPage({ baseURL: info.project.use.baseURL })
  let otherAudits: string
  try {
    await loginViaUi(other, 'tenant_b')
    otherAudits = await subscribeDeviceChanges(other, true)
  } finally {
    await other.close()
  }
  await loginViaUi(page, 'tenant')
  const auditPath = await subscribeDeviceChanges(page)
  const targetGroup = `qa-${randomUUID()}`
  await page.goto('/assets/groups')
  await page.getByRole('button', { name: '新建分组' }).click()
  const groupForm = page.getByRole('dialog', { name: '新建分组' })
  await groupForm.getByLabel('分组名称').fill(targetGroup)
  await groupForm.getByRole('textbox', { name: 'CIDR 网段', exact: true }).fill('192.0.2.64/32')
  const createdGroup = responseFor(page, '/my-assets/groups', 'POST')
  await groupForm.getByRole('button', { name: '保存' }).click()
  expect(await (await createdGroup).json()).toMatchObject({ code: 0, data: true })
  await expect(groupForm).toBeHidden()
  await page.emulateMedia({ reducedMotion: 'no-preference' })
  await page.getByLabel('搜索分组名称或网段').fill(targetGroup)
  const properties = page.getByRole('row').filter({ hasText: targetGroup }).getByRole('button', { name: '属性' })
  const groupDrawer = page.getByRole('dialog', { name: '分组属性' })
  const samples = await page.evaluateHandle(() => {
    const positions: number[] = []
    const deadline = performance.now() + 30_000
    const sample = () => {
      const drawer = document.querySelector('[data-slot="drawer-popup"]')
      if (drawer) positions.push(drawer.getBoundingClientRect().left)
      if (performance.now() < deadline && (drawer || !positions.length)) requestAnimationFrame(sample)
    }
    requestAnimationFrame(sample)
    return positions
  })
  await properties.click()
  await expect(groupDrawer).toBeVisible()
  const entered = () => samples.evaluate(xs => xs.some(x => xs[0] - x > 10))
  await expect.poll(entered).toBe(true)
  await groupDrawer.getByLabel('备注').fill('侧栏保存验收')
  await groupDrawer.getByRole('button', { name: '保存' }).click()
  await expect(groupDrawer).toBeHidden()
  const exited = () => samples.evaluate(xs => xs[xs.length - 1] - Math.min(...xs))
  await expect.poll(exited).toBeGreaterThan(10)
  await samples.dispose()
  await properties.click()
  await expect(groupDrawer.getByLabel('备注')).toHaveValue('侧栏保存验收')
  await page.keyboard.press('Escape')
  await expect(groupDrawer).toBeHidden()
  await page.goto('/assets/devices')
  await page.getByRole('button', { name: '添加设备', exact: true }).click()
  const wizard = page.getByRole('dialog', { name: '添加设备' })
  await wizard.getByRole('button', { name: 'Windows', exact: true }).click()
  await expect(wizard.getByLabel('设备平台')).toHaveValue('Windows')
  await expect(wizard.getByLabel('设备平台')).toHaveAttribute('readonly', '')
  await wizard.getByLabel('连接选型').click()
  await expect(page.getByRole('listbox')).toBeVisible()
  await expect(page.getByRole('listbox').getByRole('option', { name: 'Linux', exact: true })).toHaveCount(0)
  await page.keyboard.press('Escape')
  const name = `登记验收-${randomUUID()}`
  await wizard.getByLabel('设备名称').fill(name)
  await wizard.getByLabel('设备地址').fill('192.0.2.64')
  const own = await identity(page)
  const owner = wizard.getByRole('combobox', { name: '设备负责人' })
  await owner.fill(`无匹配-${randomUUID()}`)
  await expect(page.getByText('没有匹配的用户', { exact: true })).toBeVisible()
  await owner.fill(own.username)
  await page.getByRole('option', { name: own.username, exact: true }).click()
  await expect(wizard.getByRole('combobox', { name: '归属部门' })).toBeVisible()
  await wizard.getByRole('checkbox', { name: 'HTTP', exact: true }).check()
  await wizard.getByLabel('HTTP 探测端口').fill('8081')
  const preferred = choiceValue(wizard.getByLabel('首选协议'))
  await expect(preferred).toHaveText('RDP')
  const removeMethod = wizard.getByRole('button', { name: '删除协议', exact: true })
  const initialCount = await removeMethod.count()
  expect(initialCount).toBeGreaterThan(1)
  for (let count = initialCount; count > 1; count--) await removeMethod.nth(count - 1).click()
  await expect(removeMethod).toHaveCount(1)
  const protocol = wizard.getByRole('combobox', { name: '协议 1', exact: true })
  await protocol.click()
  await protocol.fill('SQLite')
  await expect(page.getByText('没有匹配的协议', { exact: true })).toBeVisible()
  await expect(page.getByRole('option', { name: /SQLite/ })).toHaveCount(0)
  await protocol.fill('PostgreSQL')
  await expect(page.getByRole('option', { name: /^PostgreSQL/ })).toBeEnabled()
  await protocol.press('ControlOrMeta+a')
  await protocol.pressSequentially('SMB')
  const options = page.getByRole('listbox').getByRole('option')
  await expect(options).toHaveText(['SMB'])
  await expect(options).toBeEnabled()
  await protocol.press('ArrowDown')
  await expect(options).toHaveAttribute('data-highlighted', '')
  await protocol.press('Enter')
  await expect(protocol).toHaveValue('SMB')
  await expect(preferred).toHaveText('SMB')
  await expect(wizard.getByLabel('端口 1', { exact: true })).toHaveValue('445')
  await wizard.getByRole('button', { name: '手动添加' }).click()
  const account = page.getByRole('dialog', { name: '新增凭据' })
  const method = account.getByLabel('接入协议')
  await expect(choiceValue(method)).toHaveText('SMB')
  await method.click()
  await expect(page.getByRole('listbox').getByRole('option')).toHaveText(['SMB'])
  await page.keyboard.press('Escape')
  const accountName = `设备账户-${randomUUID()}`
  await account.getByLabel('名称', { exact: true }).fill(accountName)
  await account.getByLabel('账户名称').fill('qa')
  await account.getByLabel('密码', { exact: true }).fill(randomUUID())
  await account.getByRole('button', { name: '保存' }).click()
  const bound = wizard.getByRole('row').filter({ has: page.getByRole('cell', { name: accountName, exact: true }) })
  await expect(bound.getByRole('radio')).toBeChecked()
  await bound.getByRole('button', { name: '移除' }).click()
  await expect(bound).toHaveCount(0)
  // 移除按钮在下方，先像实际用户一样返回并点入协议字段，再打开浮层。
  await protocol.scrollIntoViewIfNeeded()
  await protocol.click()
  await protocol.fill('NFS')
  await expect(protocol).toHaveAttribute('aria-expanded', 'true')
  await page.getByRole('option', { name: 'NFS', exact: true }).click({ timeout: 10_000 })
  await expect(wizard.getByLabel('端口 1', { exact: true })).toHaveValue('2049')
  await chooseOption(wizard.getByLabel('首选协议'), 'nfs')
  await expect(wizard.getByRole('button', { name: '手动添加' })).toBeDisabled()
  const probe = responseFor(page, '/my-assets/devices/test-connection', 'POST')
  await wizard.getByRole('button', { name: '测试并核对' }).click()
  await probe
  await expect(wizard.getByRole('cell', { name: '连接测试失败' })).toBeVisible()
  await expect(wizard.getByRole('cell', { name, exact: true })).toBeVisible()
  await expect(wizard.getByRole('row', { name: /可用探测/ })).toContainText('HTTP:8081')
  await expect(wizard.getByRole('row', { name: /负责人/ })).toContainText(own.username)
  await expect(wizard.getByRole('row', { name: /NFS 连接凭据/ })).toContainText('无需凭据')
  await expect(wizard.getByText('SSH DeviceID')).toHaveCount(0)
  const result = responseFor(page, '/my-assets/devices', 'POST')
  await wizard.getByRole('button', { name: '完成', exact: true }).click()
  const response = await result
  expect(response.status()).toBe(200)
  const { code, data } = await response.json()
  expect(code).toBe(0)
  expect(data).toMatchObject({
    id: expect.any(String),
    name,
    ownerId: own.id,
    departmentId: expect.any(String),
    protocol: 'nfs',
    groupName: '默认分组',
    groupId: expect.stringMatching(/^[0-9a-f-]{36}$/),
    probeConfig: { http: true, httpPort: 8081 }
  })
  await expect(wizard).toBeHidden()
  const registered = page.getByRole('row').filter({ has: page.getByRole('cell', { name, exact: true }) })
  await registered.getByRole('button', { name: '属性' }).click()
  const attributes = page.getByRole('dialog', { name, exact: true })
  await expect(attributes.getByText(own.id, { exact: true })).toBeVisible()
  await expect(attributes.getByText(/HTTP:8081/)).toBeVisible()
  const concurrent = await page.context().newPage()
  await concurrent.goto('/assets/devices')
  await concurrent.getByLabel('搜索设备').fill(name)
  await concurrent
    .getByRole('row')
    .filter({ has: concurrent.getByRole('cell', { name, exact: true }) })
    .getByRole('button', { name: '属性' })
    .click()
  const monitoringPath = `/my-assets/devices/${data.id}/monitoring`
  await concurrent.getByRole('button', { name: '新增监控配置' }).click()
  const staleMonitoring = concurrent.getByRole('dialog', { name: '新增监控配置' })
  await attributes.getByRole('button', { name: '新增监控配置' }).click()
  const createMonitoring = page.getByRole('dialog', { name: '新增监控配置' })
  await createMonitoring.getByLabel('重试次数').fill('0')
  await createMonitoring.getByText('监控项（0）', { exact: true }).click()
  await createMonitoring.getByRole('button', { name: '添加监控项' }).click()
  await createMonitoring.getByLabel('名称', { exact: true }).fill('设备名')
  await createMonitoring.getByLabel('键', { exact: true }).fill('sys.name')
  await createMonitoring.getByLabel('OID', { exact: true }).fill('1.3.6.1.2.1.1.5.0')
  const savedMonitoring = responseFor(page, monitoringPath, 'PUT')
  await createMonitoring.getByRole('button', { name: '保存监控配置' }).click()
  expect(await (await savedMonitoring).json()).toMatchObject({
    code: 0,
    data: { enabled: false, retryCount: 0, items: [{ id: expect.any(String), key: 'sys.name' }] }
  })
  await expect(createMonitoring).toBeHidden()
  const rejectedMonitoring = responseFor(concurrent, monitoringPath, 'PUT')
  await staleMonitoring.getByRole('button', { name: '保存监控配置' }).click()
  expect((await rejectedMonitoring).status()).toBe(409)
  await staleMonitoring.getByRole('button', { name: '取消' }).click()
  await attributes.getByRole('button', { name: '编辑监控配置' }).click()
  const readBack = page.getByRole('dialog', { name: '编辑监控配置' })
  await expect(readBack.getByLabel('重试次数')).toHaveValue('0')
  await readBack.getByText('监控项（1）', { exact: true }).click()
  await expect(readBack.getByLabel('键', { exact: true })).toHaveValue('sys.name')
  await readBack.getByRole('button', { name: '取消' }).click()
  await concurrent.getByRole('button', { name: '编辑设备', exact: true }).click()
  const oldForm = concurrent.getByRole('dialog', { name: '编辑设备', exact: true })
  await expect(oldForm.getByLabel('设备分组')).toContainText('默认分组')
  await oldForm.getByLabel('设备分组').click()
  await expect(concurrent.getByRole('option', { name: '默认分组', exact: true })).toHaveCount(1)
  await concurrent.keyboard.press('Escape')
  await attributes.getByRole('button', { name: '修改分组' }).click()
  const singleGroup = page.getByRole('dialog', { name: '修改设备分组', exact: true })
  await expect(singleGroup.getByLabel('目标分组')).toContainText('默认分组')
  await expect(singleGroup.getByRole('button', { name: '保存' })).toBeDisabled()
  await chooseOption(singleGroup.getByLabel('目标分组'), { label: targetGroup })
  const regrouped = responseFor(page, '/my-assets/devices/batch', 'POST')
  await singleGroup.getByRole('button', { name: '保存' }).click()
  expect(await (await regrouped).json()).toMatchObject({ code: 0, data: { success: 1, fail: 0 } })
  await expect(singleGroup).toBeHidden()
  await expect(registered.getByRole('cell', { name: targetGroup, exact: true })).toBeVisible()
  await registered.getByRole('button', { name: '属性' }).click()
  await expect(attributes.getByText(targetGroup, { exact: true })).toBeVisible()
  await oldForm.getByLabel('备注').fill('过时的编辑')
  await oldForm.getByRole('button', { name: '测试并核对' }).click()
  const stale = responseFor(concurrent, `/my-assets/devices/${data.id}`, 'PUT')
  await oldForm.getByRole('button', { name: '完成', exact: true }).click()
  expect((await stale).status()).toBe(409)
  await expect(oldForm.getByRole('alert')).toContainText('设备配置已变更')
  await concurrent.close()
  await page.bringToFront()
  await expect.poll(() => page.evaluate(() => document.visibilityState)).toBe('visible')
  await attributes.getByRole('button', { name: '编辑设备', exact: true }).click()
  const deviceEditor = page.getByRole('dialog', { name: '编辑设备', exact: true })
  await expect(deviceEditor.getByLabel('设备分组')).toContainText(targetGroup)
  await deviceEditor.getByLabel('备注').fill('已核对共享盘')
  const editorFooter = deviceEditor.locator('[data-slot="drawer-footer"]')
  const beforeReview = await editorFooter.boundingBox()
  await editorFooter.getByRole('button', { name: '测试并核对' }).click()
  await expect(editorFooter.getByRole('button', { name: '完成', exact: true })).toBeInViewport()
  await expect.poll(async () => (await editorFooter.boundingBox())?.y).toBe(beforeReview?.y)
  const [, updated] = await Promise.all([
    responseFor(page, '/auth/authorize', 'POST').then(response => expect(response.status()).toBe(200)),
    responseFor(page, `/my-assets/devices/${data.id}`, 'PUT'),
    editorFooter.getByRole('button', { name: '完成', exact: true }).click()
  ])
  expect(await updated.json()).toMatchObject({
    code: 0,
    data: {
      id: data.id,
      description: '已核对共享盘',
      groupName: targetGroup,
      ownerId: own.id,
      layout: data.layout,
      probeConfig: data.probeConfig
    }
  })
  await expect(deviceEditor).toBeHidden()
  await registered.getByRole('button', { name: '属性' }).click()
  await expect(attributes.getByText('已核对共享盘', { exact: true })).toBeVisible()
  await attributes.getByRole('button', { name: '关闭' }).click()
  // 已登记的 NFS 设备不是该租户可用的图形会话。目录须由服务端重新授权。
  const open = page
    .getByRole('row')
    .filter({ has: page.getByRole('cell', { name, exact: true }) })
    .getByRole('button', { name: '远程连接' })
  const startup: string[] = []
  const observe = (response: import('@playwright/test').Response) => {
    const path = new URL(response.url()).pathname
    if (
      response.request().frame().page() !== page &&
      ['/auth/login', '/api/v1/users/me', '/api/v1/remote/directory'].includes(path)
    ) {
      startup.push(`${path} ${response.status()}`)
    }
  }
  page.context().on('response', observe)
  const [workspace] = await Promise.all([page.waitForEvent('popup'), open.click()])
  await expect(workspace.getByText('设备不存在或已无权访问')).toBeVisible()
  page.context().off('response', observe)
  expect(startup[0], startup.join(', ')).toBe('/api/v1/users/me 200')
  expect(startup).toContain('/api/v1/remote/directory 200')
  await expect(workspace).toHaveURL(/\/terminal$/)
  const origin = await workspace.evaluate(() => performance.timeOrigin)
  const sidebar = workspace.getByRole('complementary', { name: '远程资产' })
  const footer = workspace.locator('footer[aria-label="工作区状态"]')
  const panel = workspace.locator('#remote-sessions')
  const size = await panel.boundingBox()
  expect((await footer.boundingBox())!.x).toBeGreaterThanOrEqual(size!.x)
  await footer.getByRole('button', { name: '资产详情' }).click()
  await expect(workspace.getByRole('dialog', { name: '资产详情' })).toBeVisible()
  expect(await panel.boundingBox()).toEqual(size)
  await workspace.keyboard.press('Escape')
  await expect(workspace.getByRole('dialog')).toHaveCount(0)
  const before = (await sidebar.boundingBox())!.width
  const handle = workspace.getByRole('separator', { name: '调整远程资产栏宽度' })
  await handle.focus()
  await handle.press('ArrowRight')
  await expect.poll(async () => (await sidebar.boundingBox())?.width ?? 0).toBeGreaterThan(before)
  await workspace.getByRole('button', { name: '收起资产' }).click()
  await expect(sidebar).toBeHidden()
  await workspace.getByRole('button', { name: '展开资产' }).click()
  await expect(sidebar).toBeVisible()
  const selectedAgain = workspace.waitForResponse(r => {
    const url = new URL(r.url())
    return url.pathname === '/api/v1/remote/directory' && url.searchParams.get('device') === data.id
  })
  await open.click()
  expect((await selectedAgain).ok()).toBe(true)
  expect(page.context().pages()).toHaveLength(2)
  expect(await workspace.evaluate(() => performance.timeOrigin)).toBe(origin)
  await expect(workspace.getByRole('dialog')).toHaveCount(0)
  await page.getByLabel('搜索设备').fill(name)
  await registered.getByRole('button', { name: '属性' }).click()
  await attributes.getByRole('button', { name: '编辑设备', exact: true }).click()
  await deviceEditor.getByRole('button', { name: '在下方添加协议' }).click()
  const secondProtocol = deviceEditor.getByRole('combobox', { name: '协议 2', exact: true })
  await secondProtocol.fill('NFS')
  await expect(page.getByRole('option', { name: 'NFS', exact: true })).toBeDisabled()
  await secondProtocol.fill('SSH')
  await page.getByRole('option', { name: 'SSH', exact: true }).click()
  await deviceEditor.getByLabel('端口 2', { exact: true }).fill('2222')
  await deviceEditor.getByText('高级连接参数', { exact: true }).click()
  const publicKey = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea'
  await deviceEditor.getByLabel('SSH 主机公钥（known_hosts）').fill(publicKey)
  await deviceEditor.getByRole('button', { name: '测试并核对' }).click()
  const multi = responseFor(page, `/my-assets/devices/${data.id}`, 'PUT')
  await deviceEditor.getByRole('button', { name: '完成', exact: true }).click()
  expect(await (await multi).json()).toMatchObject({ code: 0, data: { protocol: 'nfs', sshHostKeyLine: publicKey } })
  await expect(deviceEditor).toBeHidden()
  // 管理页的首选仍是 NFS；工作区只能选择服务端目录实际授权的 SSH。
  const createdSession = responseFor(workspace, '/remote/sessions', 'POST')
  let helloSession = ''
  await workspace.routeWebSocket('**/ws/connection', ws => {
    ws.onMessage(message => {
      if (!String(message).startsWith('{')) return
      helloSession = JSON.parse(String(message)).sessionId
      ws.send('0.,4.test;4.size,1.0,3.800,3.600;4.sync,1.1;')
    })
  })
  const released = workspace.waitForResponse(
    r => new URL(r.url()).pathname.startsWith('/api/v1/remote/sessions/') && r.request().method() === 'DELETE'
  )
  await open.click()
  const opened = await createdSession
  expect(opened.status()).toBe(200)
  const { sessionId, protocol: connectedProtocol } = (await opened.json()).data
  expect(connectedProtocol).toBe('ssh')
  await expect(footer.getByRole('status')).toHaveText('已连接')
  expect(helloSession).toBe(sessionId)
  const canvas = workspace.getByRole('tabpanel', { name }).locator('canvas:visible').first()
  await expect(canvas).toBeVisible()
  // 弹层打开后背景从无障碍树隐藏，保留原节点以检测画布被替换或缩放。
  const screenNode = await canvas.elementHandle()
  const frame = await screenNode.boundingBox()
  expect(frame).not.toBeNull()
  const actions = await footer.getByRole('button', { name: '会话操作' }).boundingBox()
  const detail = footer.getByRole('button', { name: '资产详情' })
  expect((await detail.boundingBox())!.x).toBeGreaterThanOrEqual(actions!.x + actions!.width)
  await detail.click()
  await expect(workspace.getByRole('dialog', { name: '资产详情' })).toBeVisible()
  expect(await screenNode.boundingBox()).toEqual(frame)
  await workspace.keyboard.press('Escape')
  await expect(footer.getByRole('status')).toHaveText('已连接')
  expect(await screenNode.boundingBox()).toEqual(frame)
  await screenNode.dispose()
  await expect(workspace.getByLabel('连接方式')).toHaveCount(0)
  expect(await workspace.evaluate(() => performance.timeOrigin)).toBe(origin)
  // 显示帧来自夹具。关闭标签后，等主库确认真实会话终态再归档设备。
  await workspace.getByRole('button', { name: `关闭 ${name} 连接`, exact: true }).click()
  expect(await (await released).json()).toMatchObject({ code: 0, data: { sessionId, state: 'CLOSED' } })
  await workspace.close()
  await page.reload()
  await page.getByLabel('搜索设备').fill(name)
  await registered.getByRole('button', { name: '属性' }).click()
  await attributes.getByRole('button', { name: '编辑设备', exact: true }).click()
  await expect(deviceEditor.getByLabel('端口 2', { exact: true })).toHaveValue('2222')
  await deviceEditor.getByText('高级连接参数', { exact: true }).click()
  await expect(deviceEditor.getByLabel('SSH 主机公钥（known_hosts）')).toHaveValue(publicKey)
  await deviceEditor.getByRole('button', { name: '删除协议' }).nth(1).click()
  await deviceEditor.getByRole('button', { name: '测试并核对' }).click()
  const withoutSsh = responseFor(page, `/my-assets/devices/${data.id}`, 'PUT')
  await deviceEditor.getByRole('button', { name: '完成', exact: true }).click()
  expect(await (await withoutSsh).json()).toMatchObject({ code: 0, data: { protocol: 'nfs', sshHostKeyLine: '' } })
  await expect(deviceEditor).toBeHidden()
  await expect(page.getByRole('button', { name: '批量删除' })).toHaveCount(0)
  await page.getByRole('button', { name: '批量操作', exact: true }).click()
  const selectDevice = page.getByRole('checkbox', { name: `选择 ${name}`, exact: true })
  await selectDevice.check()
  await page.getByRole('button', { name: '批量编辑' }).click()
  const editor = page.getByRole('dialog', { name: '批量修改设备分组' })
  const save = editor.getByRole('button', { name: '保存' })
  await expect(save).toBeDisabled()
  await chooseOption(editor.getByLabel('目标分组'), { label: '归属部门默认分组' })
  const grouped = responseFor(page, '/my-assets/devices/batch', 'POST')
  await save.click()
  expect(await (await grouped).json()).toMatchObject({ code: 0, data: { success: 1, fail: 0 } })
  await expect(editor).toBeHidden()
  await selectDevice.check()
  await page.getByRole('button', { name: '批量删除' }).click()
  // 第二页保留真实草稿：删除后无需手动刷新、保存或重新登录就应移除原设备内容。
  const observer = await page.context().newPage()
  await observer.goto('/assets/devices')
  await observer.getByLabel('搜索设备').fill(name)
  await observer
    .getByRole('row')
    .filter({ has: observer.getByRole('cell', { name, exact: true }) })
    .getByRole('button', { name: '属性' })
    .click()
  await observer.getByRole('button', { name: '编辑设备', exact: true }).click()
  const observedEditor = observer.getByRole('dialog', { name: '编辑设备', exact: true })
  await expect(observedEditor).toBeVisible()
  const deleted = responseFor(page, '/my-assets/devices/batch', 'POST')
  await page
    .getByRole('alertdialog', { name: '删除所选设备' })
    .getByRole('button', { name: '删除', exact: true })
    .click()
  expect(await (await deleted).json()).toMatchObject({ code: 0, data: { success: 1, fail: 0 } })
  const archivedSearch = await readApi(page, '/api/v1/my-assets/devices?keyword=' + encodeURIComponent(name))
  expect(archivedSearch.body).toMatchObject({ code: 0, data: { total: 0, items: [] } })
  await expect(page.getByRole('cell', { name, exact: true })).toHaveCount(0)
  await observer.bringToFront()
  await expect(observedEditor).toHaveCount(0, { timeout: 35_000 })
  await expect(observer.getByRole('cell', { name, exact: true })).toHaveCount(0)
  await observer.close()
  // 删除是该用例最后一个事件。收到它后再核对整批，陈旧版本被拒不能留下额外执行。
  await expect
    .poll(async () => {
      const audits = (await readApi(page, auditPath)).body.data as {
        action: string
        eventType: string
        detail: string
      }[]
      return audits
        .filter(row => row.action === 'log.info' && row.eventType === 'asset.changed')
        .map(row => row.detail)
        .sort()
    })
    .toEqual(['created', 'deleted', 'grouped', 'grouped', 'updated', 'updated', 'updated'])
  // 调度器按序消费事件。乙的后续登录触发自己的脚本后，才断言之前甲的设备事件未触发乙的脚本。
  const marker = await browser.newPage({ baseURL: info.project.use.baseURL })
  try {
    await loginViaUi(marker, 'tenant_b')
    await expect
      .poll(async () => {
        const response = await readApi(marker, otherAudits)
        expect(response.status).toBe(200)
        const rows = response.body.data as { action: string; eventType: string }[]
        return rows.filter(row => row.action === 'log.info').map(row => row.eventType)
      })
      .toEqual(['user.login'])
  } finally {
    await marker.close()
  }
})

test('同名部门角色初始无授权，编辑和删除只影响本租户', async ({ page, browser }, info) => {
  test.setTimeout(150_000)
  const other = await browser.newContext({ baseURL: info.project.use.baseURL })
  const code = `qa-${randomUUID()}`
  try {
    const second = await other.newPage()
    await loginViaUi(page, 'tenant')
    await loginViaUi(second, 'tenant_b')
    const ids: string[] = []
    for (const client of [page, second]) {
      client.setDefaultTimeout(15_000)
      ids.push(await createDepartmentRole(client, code))
    }
    expect(ids[0]).not.toBe(ids[1])
    const drawer = await openDepartmentRole(page, code, ids[0])
    await expect(drawer.locator('dt').filter({ hasText: '所属部门' }).locator('+ dd')).toHaveText('管理部门')
    await expect(drawer.getByText('自定义部门（当前可见）', { exact: true })).toHaveCount(0)
    await expect(drawer.getByRole('treeitem', { name: /脚本查看.*角色未授予/ })).toBeVisible()
    await drawer.getByRole('button', { name: '编辑角色属性' }).click()
    await drawer.getByLabel('角色名称').fill('本租户已更名')
    await drawer.getByLabel('备注').fill('属性验收')
    const saved = responseFor(page, `/usage/roles/${ids[0]}/properties`, 'PATCH')
    await drawer.getByRole('button', { name: '保存' }).click()
    expect((await saved).ok()).toBe(true)
    await expect(drawer.getByRole('heading', { name: '本租户已更名' })).toBeVisible()
    const own = await readApi(page, `/api/v1/usage/roles/${ids[0]}`)
    expect(own.body.data).toMatchObject({
      description: '属性验收',
      featureCodes: [],
      effectiveApiCodes: [],
      userCount: 0
    })
    expect((await readApi(second, `/api/v1/usage/roles/${ids[1]}`)).body.data.name).toBe(code)
    expect([403, 404]).toContain((await readApi(second, `/api/v1/usage/roles/${ids[0]}`)).status)
    await drawer.getByRole('button', { name: '分配功能权限' }).click()
    const grants = page.getByRole('dialog', { name: '分配功能权限' })
    await grants.getByRole('treeitem', { name: '脚本查看', exact: true }).click()
    const assigned = responseFor(page, `/usage/roles/${ids[0]}/features`, 'PATCH')
    await grants.getByRole('button', { name: '保存授权' }).click()
    expect(await (await assigned).json()).toMatchObject({ code: 0, data: true })
    await expect(drawer.getByRole('treeitem', { name: /脚本查看.*角色已授予/ })).toBeVisible()
    const updated = (await readApi(page, `/api/v1/usage/roles/${ids[0]}`)).body.data
    expect(updated.featureCodes).toEqual(expect.arrayContaining(['feature.idcl', 'feature.idcl.scripts.view']))
    expect(updated.effectiveApiCodes).toContain('GET:/api/v1/idcl/scripts')
    expect((await readApi(second, `/api/v1/usage/roles/${ids[1]}`)).body.data.featureCodes).toEqual([])
    await drawer.getByRole('button', { name: '删除角色' }).click()
    const deleted = responseFor(page, `/usage/roles/${ids[0]}`, 'DELETE')
    await page.getByRole('alertdialog', { name: '删除角色' }).getByRole('button', { name: '删除', exact: true }).click()
    expect(await (await deleted).json()).toMatchObject({ code: 0 })
    await expect(drawer).toBeHidden()
    expect((await readApi(page, `/api/v1/usage/roles/${ids[0]}`)).status).toBe(404)
    expect((await readApi(second, `/api/v1/usage/roles/${ids[1]}`)).body.data.name).toBe(code)
  } finally {
    await other.close()
  }
})

test('两个租户独立创建同名选型，编辑端口不能改变另一方', async ({ page, browser }, info) => {
  test.setTimeout(120_000)
  const other = await browser.newContext({ baseURL: info.project.use.baseURL })
  const name = `选型-${randomUUID()}`
  const path = '/my-assets/platforms'
  try {
    const second = await other.newPage()
    await loginViaUi(page, 'tenant')
    await loginViaUi(second, 'tenant_b')
    for (const [client, port] of [
      [page, 2201],
      [second, 2202]
    ] as const) {
      const foreignId = (await identity(second)).id
      if (client === page) {
        // 注入错误的候选项，验证真实写接口仍会独立检查负责人归属。
        await client.route('**/api/v1/my-assets/device-owners', async route => {
          const response = await route.fetch()
          const body = await response.json()
          expect(response.ok()).toBe(true)
          expect(body.data.some((u: { id: string }) => u.id === foreignId)).toBe(false)
          await route.fulfill({
            response,
            json: {
              ...body,
              data: [...body.data, { id: foreignId, username: '外部用户', departments: [] }]
            }
          })
        })
      }
      await client.goto('/assets/platforms')
      await client.getByRole('button', { name: '新增连接选型' }).click()
      const form = client.getByRole('dialog', { name: '新增连接选型' })
      await form.getByLabel('选型名称').fill(name)
      await form.getByLabel('端口 1', { exact: true }).fill(String(port))
      await form.getByLabel('预配置 SNMP').check()
      await form.getByLabel('SNMP 端口').fill(String(port + 1000))
      await form.getByLabel('Community 字符串').fill(`fixture-${port}`)
      if (client === page) {
        // 绕过下拉框选项限制，要求真实服务端拒绝另一租户的负责人。
        const owner = form.getByLabel('设备负责人')
        await expect(form.getByRole('button', { name: '保存' })).toBeEnabled()
        await chooseOption(owner, foreignId)
        const invalid = await form
          .locator('input:invalid, select:invalid')
          .evaluateAll(fields =>
            fields.map(
              field =>
                field.getAttribute('aria-label') ??
                field.closest('label')?.firstChild?.textContent?.trim() ??
                field.tagName
            )
          )
        expect(invalid, '表单校验不得拦截已填写的连接选型').toEqual([])
        const [rejected] = await Promise.all([
          responseFor(client, path, 'POST'),
          responseFor(client, '/auth/authorize', 'POST').then(r =>
            expect(r.status(), '选型保存须先取得操作票据').toBe(200)
          ),
          form.getByRole('button', { name: '保存' }).click()
        ])
        expect(rejected.status()).toBe(400)
        const unchanged = await readApi(client, `/api/v1${path}`)
        expect(unchanged.status).toBe(200)
        expect(unchanged.body.data.some((p: { name: string }) => p.name === name)).toBe(false)
        await chooseOption(owner, '')
        await expect(choiceValue(owner)).toHaveText('不指定')
      }
      const reply = responseFor(client, path, 'POST')
      await form.getByRole('button', { name: '保存' }).click()
      const result = await (await reply).json()
      expect(result, (client === page ? '甲租户' : '乙租户') + '保存选型：' + result.message).toMatchObject({
        code: 0,
        data: true
      })
      await expect(form).toBeHidden()
    }
    await page.getByLabel('搜索选型、系统或协议').fill(name)
    await page.getByRole('row').filter({ hasText: name }).getByRole('button', { name: '属性' }).click()
    await page.getByRole('button', { name: '编辑连接选型' }).click()
    const drawer = page.getByRole('dialog', { name: '编辑连接选型' })
    await drawer.getByLabel('端口 1', { exact: true }).fill('2203')
    await expect(drawer.getByLabel('Community 字符串')).toHaveValue('')
    await expect(drawer.getByLabel('SNMP 端口')).toHaveValue('3201')
    const update = responseFor(page, path, 'POST')
    await drawer.getByRole('button', { name: '保存' }).click()
    expect(await (await update).json()).toMatchObject({ code: 0, data: true })
    await expect(drawer).toBeHidden()
    for (const [client, port, foreign] of [
      [page, 2203, second],
      [second, 2202, page]
    ] as const) {
      const r = await readApi(client, `/api/v1${path}`, { ...headers, 'X-Tenant-Id': (await identity(foreign)).tenant })
      expect(r.status).toBe(200)
      expect(JSON.stringify(r.body.data)).not.toContain('fixture-22')
      expect(r.body.data.filter((p: { name: string }) => p.name === name)).toMatchObject([
        {
          defaults: {
            monitoring: { enabled: false, port: client === page ? 3201 : 3202 },
            layout: { methods: [{ protocol: 'ssh', port }] }
          }
        }
      ])
    }
    const setDefault = async (value: string) => {
      await page.goto('/system/config?tab=device-defaults')
      await page.getByRole('button', { name: '编辑 Linux 默认选型', exact: true }).click()
      const form = page.getByRole('form', { name: '编辑 Linux 默认选型' })
      const select = form.getByLabel('连接选型')
      const previous = String(
        await form.evaluate(element => new FormData(element as HTMLFormElement).get('preferred') ?? '')
      )
      await chooseOption(select, value)
      const saved = responseFor(page, `${path}/default`, 'POST')
      await form.getByRole('button', { name: '保存' }).click()
      expect(await (await saved).json()).toMatchObject({ code: 0, data: true })
      await expect(form).toBeHidden()
      return previous
    }
    const previous = await setDefault(name)
    try {
      await page.reload()
      await expect(page.getByText(name, { exact: true })).toBeVisible()
      const foreign = await readApi(second, `/api/v1${path}`, {
        ...headers,
        'X-Tenant-Id': (await identity(page)).tenant
      })
      expect(foreign.status).toBe(200)
      expect(foreign.body.data.find((p: { name: string }) => p.name === name)).toMatchObject({ preferred: false })
      await page.goto('/assets/devices')
      await page.getByRole('button', { name: '添加设备', exact: true }).click()
      const wizard = page.getByRole('dialog', { name: '添加设备' })
      await wizard.getByRole('button', { name: 'Linux', exact: true }).click()
      await expect(choiceValue(wizard.getByLabel('连接选型'))).toHaveText(name)
    } finally {
      await setDefault(previous)
    }
  } finally {
    await other.close()
  }
})

async function loginNewMember(user: Page, project: 'tenant' | 'tenant_b', username: string, password: string) {
  await user.goto('/auth/login')
  await submitLoginForm(user, username, password, process.env[`E2E_${project.toUpperCase()}_CODE`]!)
}

test('分配自定义角色后成员可读脚本，撤权使现有会话失效且重新登录不再有权', async ({ page, browser }, info) => {
  test.setTimeout(120_000)
  const context = await browser.newContext({ baseURL: info.project.use.baseURL })
  const code = `grant-${randomUUID()}`
  const username = `reader-${randomUUID()}`
  const password = `Aa1!${randomUUID()}`
  try {
    await loginViaUi(page, 'tenant')
    const id = await createDepartmentRole(page, code)
    await setSingleRoleFeature(page, code, id, '脚本查看')
    await createMemberWithRole(page, username, password, code)
    const reader = await context.newPage()
    await loginNewMember(reader, 'tenant', username, password)
    expect((await readApi(reader, '/api/v1/idcl/scripts')).status).toBe(200)
    expect((await readApi(reader, '/api/v1/usage/roles')).status).toBe(403)
    await setSingleRoleFeature(page, code, id, null)
    await expect.poll(async () => (await readApi(reader, '/api/v1/auth/session-status')).status).toBe(401)
    await loginNewMember(reader, 'tenant', username, password)
    expect((await readApi(reader, '/api/v1/idcl/scripts')).status).toBe(403)
  } finally {
    await context.close()
  }
})

async function exerciseDeviceDiagnosis(page: Page, browser: Browser, info: TestInfo, loseReceipt: boolean) {
  test.setTimeout(240_000)
  const ctx = await browser.newContext({ baseURL: info.project.use.baseURL })
  const device = randomUUID()
  const deviceName = registerSessionDevice(device)
  await loginViaUi(page, 'tenant')
  const reader = await ctx.newPage()
  await reader.goto('/auth/login')
  await verifyNodataChange({
    page,
    reader,
    device,
    deviceName,
    tenantCode: process.env.E2E_TENANT_CODE!,
    interruptReceipt: loseReceipt
      ? id => {
          execFileSync(
            'psql',
            [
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
              `ticket=${id}`,
              '-f',
              '/fixture/tools/nodata-receipt-fault.sql'
            ],
            { timeout: 10_000 }
          )
        }
      : undefined
  })
  await ctx.close()
}

test('设备诊断只向工单具名成员开放，客户关闭后旧窗口不能再读', async ({ page, browser }, info) => {
  await exerciseDeviceDiagnosis(page, browser, info, false)
})

test('执行库已写入而主库首次回执失败时，后台恢复报告且不再写规则', async ({ page, browser }, info) => {
  await exerciseDeviceDiagnosis(page, browser, info, true)
})

test('在两个租户创建独立用户，分别使用新密码登录并验证空授权', async ({ browser }, info) => {
  test.setTimeout(150_000)
  const contexts: BrowserContext[] = []
  const ids: string[] = []
  try {
    for (const project of ['tenant', 'tenant_b'] as const) {
      await test.step(project === 'tenant' ? '从用户管理创建并登录' : '从部门管理创建并登录', async () => {
        const username = `qa-${randomUUID()}`
        const adminContext = await browser.newContext({ baseURL: info.project.use.baseURL })
        contexts.push(adminContext)
        const admin = await adminContext.newPage()
        admin.setDefaultTimeout(15_000)
        await loginViaUi(admin, project)
        const owner = await identity(admin)
        if (project === 'tenant') {
          await admin.goto('/system/user')
        } else {
          await admin.goto('/system/dept')
          await admin.getByRole('treeitem', { name: '管理部门', exact: true }).click()
          await expect(admin.getByRole('heading', { name: '用户列表' })).toBeVisible()
        }
        await admin.getByRole('button', { name: '新增用户' }).click()
        const dialog = admin.getByRole('dialog', { name: '新增用户' })
        const password = `Aa1!${randomUUID()}`
        await dialog.getByLabel('用户名', { exact: true }).fill(username)
        await dialog.getByLabel('初始密码').fill(password)
        if (project === 'tenant') {
          await dialog.getByText('请选择所属部门').click()
          await admin.getByRole('treeitem', { name: '管理部门', exact: true }).last().click()
        } else await expect(dialog.getByText('所属部门：管理部门')).toBeVisible()
        const created = responseFor(admin, '/usage/user-creation', 'POST')
        await dialog.getByRole('button', { name: '保存', exact: true }).click()
        const response = await created
        expect(response.ok()).toBe(true)
        const id = (await response.json()).data.id
        ids.push(id)
        await expect(dialog).toBeHidden()
        const userContext = await browser.newContext({ baseURL: info.project.use.baseURL })
        contexts.push(userContext)
        const user = await userContext.newPage()
        user.setDefaultTimeout(15_000)
        await loginNewMember(user, project, username, password)
        await expect.poll(async () => (await readApi(user, '/api/v1/users/me')).body?.data?.id).toBe(id)
        expect((await identity(user)).tenant).toBe(owner.tenant)
        expect((await readApi(user, '/api/v1/usage/user-creation?kind=group')).status).toBe(403)
      })
    }
    expect(ids[0]).not.toBe(ids[1])
  } finally {
    await Promise.all(contexts.map(context => context.close()))
  }
})

test('租户可从菜单读取触发规则，平台身份不能读取租户规则', async ({ page, browser }, info) => {
  const platform = await browser.newContext({ baseURL: info.project.use.baseURL })
  try {
    await loginViaUi(page, 'tenant')
    await page.getByRole('navigation', { name: '顶部菜单' }).getByRole('button', { name: '告警面板' }).click()
    const listing = responseFor(page, '/snmp/triggers')
    await page.getByRole('link', { name: '触发规则', exact: true }).click()
    const response = await listing
    expect(response.status()).toBe(200)
    expect((await response.json()).data).toEqual(expect.any(Array))
    await expect(page).toHaveURL(/\/alerts\/triggers$/)
    await expect(page.getByRole('columnheader', { name: '监控范围' })).toBeVisible()
    const other = await platform.newPage()
    await loginViaUi(other, 'platform')
    for (const suffix of ['', '/missing-rule', '/options']) {
      expect((await readApi(other, `/api/v1/snmp/triggers${suffix}`)).status).toBe(403)
    }
  } finally {
    await platform.close()
  }
})

test('触发规则按当前租户创建，陈旧侧栏不能覆盖较新的修改', async ({ page, browser }, info) => {
  test.setTimeout(120_000)
  const other = await browser.newContext({ baseURL: info.project.use.baseURL })
  const second = await page.context().newPage()
  const path = '/snmp/triggers'
  const name = `触发验收-${randomUUID()}`
  try {
    const foreign = await other.newPage()
    await loginViaUi(foreign, 'tenant_b')
    await loginViaUi(page, 'tenant')
    await page.goto('/alerts/triggers')
    await page.getByRole('button', { name: '新增规则' }).click()
    const form = page.getByRole('dialog', { name: '新增触发规则' })
    await form.getByLabel('规则名称').fill(name)
    await chooseOption(form.getByLabel('监控范围'), 'all')
    await chooseOption(form.getByLabel('触发条件'), 'nodata')
    const created = responseFor(page, path, 'POST')
    await form.getByRole('button', { name: '保存规则' }).click()
    const response = await created
    expect(response.ok()).toBe(true)
    expect((await readApi(page, '/api/v1/snmp/triggers/options?deviceId=unassigned-fixture')).status).toBe(404)
    const detail = `/api/v1${path}/${(await response.json()).data.id}`
    expect((await readApi(foreign, detail)).status).toBe(404)
    await second.goto('/alerts/triggers')
    const open = async (p: Page) => {
      await p
        .getByRole('row')
        .filter({ has: p.getByRole('cell', { name, exact: true }) })
        .getByRole('button', { name: '属性' })
        .click()
      const sheet = p.getByRole('dialog', { name: '触发规则属性' })
      await sheet.getByRole('button', { name: '编辑' }).click()
      return sheet
    }
    const first = await open(page)
    const stale = await open(second)
    await first.getByLabel('无数据时长（秒）').fill('90')
    const saved = responseFor(page, path, 'POST')
    await first.getByRole('button', { name: '保存规则' }).click()
    expect((await saved).ok()).toBe(true)
    await stale.getByLabel('无数据时长（秒）').fill('120')
    const rejected = responseFor(second, path, 'POST')
    await stale.getByRole('button', { name: '保存规则' }).click()
    expect((await rejected).status()).toBe(409)
    expect((await readApi(page, detail)).body.data.nodataSeconds).toBe(90)
  } finally {
    await second.close()
    await other.close()
  }
})

test('动作规则拒绝无效语法，允许本租户编辑和删除，另一租户不能读取', async ({ page, browser }, info) => {
  test.setTimeout(120_000)
  const other = await browser.newContext({ baseURL: info.project.use.baseURL })
  const path = '/snmp/action-rules'
  const name = `动作验收-${randomUUID()}`
  try {
    const second = await other.newPage()
    await loginViaUi(second, 'tenant_b')
    await loginViaUi(page, 'tenant')
    await page.getByRole('navigation', { name: '顶部菜单' }).getByRole('button', { name: '告警面板' }).click()
    await page.getByRole('link', { name: '动作规则', exact: true }).click()
    await expect(page).toHaveURL(/\/alerts\/actions$/)
    await page.getByRole('button', { name: '新增规则' }).click()
    const editor = page.getByRole('dialog', { name: '新增动作规则' })
    await editor.getByLabel('规则名称').fill(name)
    await editor.getByLabel('规则内容').fill('无效语法')
    const invalid = responseFor(page, path, 'POST')
    await editor.getByRole('button', { name: '保存规则' }).click()
    expect((await invalid).status()).toBe(400)
    await expect(editor.getByRole('alert')).toContainText('规则语法错误')
    await editor.getByLabel('规则内容').fill('WHEN level >= ERROR\nTHEN silence(for=30m)')
    const created = responseFor(page, path, 'POST')
    await editor.getByRole('button', { name: '保存规则' }).click()
    const reply = await created
    expect(reply.ok()).toBe(true)
    const id = (await reply.json()).data.id
    expect(id).toMatch(/^actrule-/)
    const detail = `${path}/${id}`
    const foreign = await readApi(second, `/api/v1${path}`)
    expect(foreign.status).toBe(200)
    expect(foreign.body.data).not.toContainEqual(expect.objectContaining({ id }))
    expect((await readApi(second, `/api/v1${detail}`)).status).toBe(404)
    const row = page.getByRole('row').filter({ has: page.getByRole('cell', { name, exact: true }) })
    await row.getByRole('button', { name: '属性' }).click()
    const sheet = page.getByRole('dialog', { name: '动作规则属性' })
    await sheet.getByRole('button', { name: '编辑' }).click()
    await sheet.getByLabel('优先级').fill('0')
    await sheet.getByRole('checkbox', { name: '启用规则' }).uncheck()
    const updated = responseFor(page, path, 'POST')
    await sheet.getByRole('button', { name: '保存规则' }).click()
    expect((await updated).ok()).toBe(true)
    expect((await readApi(page, `/api/v1${detail}`)).body.data).toMatchObject({ name, priority: 0, enabled: false })
    await expect(row).toContainText('停用')
    await expect(page.getByRole('button', { name: '批量编辑' })).toHaveCount(0)
    await page.getByRole('button', { name: '批量操作' }).click()
    await row.getByRole('checkbox', { name: `选择 ${name}` }).check()
    await page.getByRole('button', { name: '批量编辑' }).click()
    const batch = page.getByRole('dialog', { name: '批量编辑动作规则' })
    await chooseOption(batch.getByLabel('变更状态'), 'enabled')
    const patched = responseFor(page, path, 'POST')
    await batch.getByRole('button', { name: '保存', exact: true }).click()
    expect((await patched).ok()).toBe(true)
    expect((await readApi(page, `/api/v1${detail}`)).body.data).toMatchObject({ name, priority: 0, enabled: true })
    await page.getByRole('button', { name: '退出批量操作' }).click()
    await row.getByRole('button', { name: '属性' }).click()
    await sheet.getByRole('button', { name: '删除' }).click()
    const deleted = responseFor(page, detail, 'DELETE')
    await page
      .getByRole('alertdialog', { name: '删除动作规则' })
      .getByRole('button', { name: '删除', exact: true })
      .click()
    expect((await deleted).ok()).toBe(true)
    await expect(row).toHaveCount(0)
    expect((await readApi(page, `/api/v1${detail}`)).status).toBe(404)
  } finally {
    await other.close()
  }
})

test('脚本在真实执行器试运行，保存、编辑和删除仅影响自己的租户', async ({ page, browser }, info) => {
  test.setTimeout(120_000)
  const other = await browser.newContext({ baseURL: info.project.use.baseURL })
  const path = '/idcl/scripts'
  const name = `脚本验收-${randomUUID()}`
  try {
    const second = await other.newPage()
    await loginViaUi(second, 'tenant_b')
    await loginViaUi(page, 'tenant')
    await page.goto('/scripts')
    await page.getByRole('button', { name: '新增脚本' }).click()
    const editor = page.getByRole('dialog', { name: '新增脚本' })
    await editor.getByLabel('脚本名称').fill(name)
    await editor.getByRole('button', { name: '试运行', exact: true }).click()
    await expect(editor.getByRole('status')).toContainText('试运行成功')
    await expect(editor.getByRole('status')).toContainText('收到事件')
    await editor.getByRole('checkbox', { name: '启用脚本' }).check()
    await editor.getByRole('button', { name: '添加绑定' }).click()
    await chooseOption(editor.getByLabel('事件', { exact: true }), 'user.login')
    const created = responseFor(page, path, 'POST')
    await editor.getByRole('button', { name: '保存', exact: true }).click()
    const reply = await created
    expect(reply.ok()).toBe(true)
    const id = (await reply.json()).data.id
    expect(id).toMatch(/^idcl-/)
    const detail = `${path}/${id}`
    expect((await readApi(second, `/api/v1${detail}`)).status).toBe(404)
    const history = await readApi(second, `/api/v1${detail}/audits`)
    expect(history.status).toBe(200)
    expect(history.body.data).toEqual([])
    const row = (label: string) =>
      page.getByRole('row').filter({ has: page.getByRole('cell', { name: label, exact: true }) })
    await row(name).getByRole('button', { name: '属性' }).click()
    const sheet = page.getByRole('dialog', { name: '脚本属性' })
    await expect(sheet.getByText('暂无执行记录')).toBeVisible()
    await page.keyboard.press('Escape')
    const fresh = await browser.newContext({ baseURL: info.project.use.baseURL })
    try {
      await loginViaUi(await fresh.newPage(), 'tenant')
      await expect
        .poll(async () => (await readApi(page, `/api/v1${detail}/audits`)).body.data)
        .toContainEqual(
          expect.objectContaining({
            eventType: 'user.login',
            action: 'log.info',
            status: 'success',
            detail: '收到事件'
          })
        )
      const runs = `/api/v1/idcl/runs?page=1&size=10&scriptId=${encodeURIComponent(id)}`
      const ownRuns = await readApi(page, runs)
      expect(ownRuns.status).toBe(200)
      expect(ownRuns.body.data.list).toContainEqual(
        expect.objectContaining({ scriptId: id, event: 'user.login', status: 'success' })
      )
      const otherRuns = await readApi(second, runs)
      expect(otherRuns.status).toBe(200)
      expect(otherRuns.body.data).toEqual({ list: [], total: 0 })
      const taskQuery = `/api/v1/idcl/bindings?page=1&size=10&event=user.login&enabled=true&keyword=${encodeURIComponent(name)}`
      const tasks = await readApi(page, taskQuery)
      expect(tasks.status).toBe(200)
      expect(tasks.body.data.list).toEqual([
        expect.objectContaining({ scriptId: id, handler: 'main', bindingEnabled: true, scriptEnabled: true })
      ])
      expect(tasks.body.data.list[0]).not.toHaveProperty('sourceText')
      const otherTasks = await readApi(second, taskQuery)
      expect(otherTasks.status).toBe(200)
      expect(otherTasks.body.data).toEqual({ total: 0, list: [] })
      await page.goto('/schedule/job')
      await page.getByPlaceholder('搜索任务名称').fill(name)
      await page.getByPlaceholder('搜索任务名称').press('Enter')
      await expect(row(name)).toContainText('用户登录')
      await row(name).getByRole('button', { name: '属性' }).click()
      await sheet.getByRole('checkbox', { name: '启用', exact: true }).uncheck()
      await sheet.getByRole('button', { name: '保存', exact: true }).click()
      await expect(row(name)).toContainText('绑定停用')
      expect((await readApi(page, taskQuery)).body.data.total).toBe(0)
      expect((await readApi(page, taskQuery.replace('enabled=true', 'enabled=false'))).body.data.list[0]).toMatchObject(
        { scriptEnabled: true, bindingEnabled: false }
      )
      await row(name).getByRole('link', { name: '脚本执行日志' }).click()
      await expect(
        page.getByRole('row').filter({ hasText: name }).filter({ hasText: 'user.login' }).first()
      ).toContainText('成功')
      await page.getByRole('link', { name: '查看全部日志' }).click()
      await expect(page).toHaveURL(/\/schedule\/log$/)
      await page.goto('/scripts')
      const denied = await readApi(second, `/api/v1${detail}/audits`)
      expect(denied.status).toBe(200)
      expect(denied.body.data).toEqual([])
    } finally {
      await fresh.close()
    }
    await row(name).getByRole('button', { name: '属性' }).click()
    await expect(sheet.getByRole('listitem').filter({ hasText: 'user.login' })).toContainText('收到事件')
    const renamed = `${name}-改`
    await sheet.getByLabel('脚本名称').fill(renamed)
    await sheet.getByRole('button', { name: '保存', exact: true }).click()
    await row(renamed).getByRole('button', { name: '属性' }).click()
    await expect(sheet.getByLabel('脚本名称')).toHaveValue(renamed)
    await page.keyboard.press('Escape')
    await row(renamed).getByRole('button', { name: '删除' }).click()
    const deleted = responseFor(page, detail, 'DELETE')
    await page.getByRole('dialog', { name: '确认删除脚本' }).getByRole('button', { name: '确认删除' }).click()
    expect((await deleted).ok()).toBe(true)
    await expect(row(renamed)).toHaveCount(0)
    expect((await readApi(page, `/api/v1${detail}`)).status).toBe(404)
  } finally {
    await other.close()
  }
})

test('到期任务由登记人的当前权限执行，其他租户的用户不能授权', async ({ page, browser }, info) => {
  test.setTimeout(150_000)
  const other = await browser.newContext({ baseURL: info.project.use.baseURL })
  try {
    const second = await other.newPage()
    await loginViaUi(second, 'tenant_b')
    await loginViaUi(page, 'tenant')
    const own = await identity(page)
    const foreign = await identity(second)
    const name = `定时-${randomUUID()}`
    const script = await registerTimer(page, name)
    const runs = `/api/v1/idcl/runs?page=1&size=10&scriptId=${encodeURIComponent(script)}`
    const jobs = `/api/v1/idcl/bindings?page=1&size=10&keyword=${encodeURIComponent(name)}`
    expect((await readApi(page, jobs)).body.data.list[0].nextRunAt).toBeGreaterThan(0)
    advanceTimer(own.tenant, script)
    await expect
      .poll(async () => (await readApi(page, runs)).body.data.list.map((r: { status: string }) => r.status), {
        timeout: 45_000
      })
      .toEqual(['success'])
    advanceTimer(own.tenant, script, foreign.id)
    await expect
      .poll(async () => (await readApi(page, runs)).body.data.list.map((r: { status: string }) => r.status), {
        timeout: 45_000
      })
      .toEqual(['revoked', 'success'])
    expect((await readApi(page, jobs)).body.data.list[0]).toMatchObject({ bindingEnabled: false, nextRunAt: null })
    expect((await readApi(second, runs)).body.data).toEqual({ list: [], total: 0 })
    await page.goto(`/schedule/log?jobId=${encodeURIComponent(script)}`)
    await expect(page.getByRole('row').filter({ hasText: name }).filter({ hasText: '授权已撤销' })).toBeVisible()
  } finally {
    await other.close()
  }
})

test('Ansible 模板可以保存，任务失败与成功来自真实控制器', async ({ page }) => {
  test.setTimeout(120_000)
  await loginViaUi(page, 'tenant')
  await page.goto('/scripts')
  await page.getByRole('button', { name: '新增脚本' }).click()
  const editor = page.getByRole('dialog', { name: '新增脚本' })
  const name = `Ansible-${randomUUID()}`
  await editor.getByLabel('脚本名称').fill(name)
  await chooseOption(editor.getByLabel('语言'), 'Ansible')
  const source = editor.getByLabel('源码')
  const template = await source.inputValue()
  await source.fill(template.replace('ansible.builtin.debug', 'ansible.builtin.fail'))
  await editor.getByRole('button', { name: '试运行', exact: true }).click()
  await expect(editor.getByRole('status')).toContainText('试运行失败', { timeout: 40_000 })
  await source.fill(template)
  await editor.getByRole('button', { name: '试运行', exact: true }).click()
  await expect(editor.getByRole('status')).toContainText('试运行成功', { timeout: 40_000 })
  await expect(editor.getByRole('status')).toContainText('已收到事件')
  await editor.getByRole('button', { name: '保存', exact: true }).click()
  await expect(editor).toBeHidden()
  await page
    .getByRole('row')
    .filter({ has: page.getByRole('cell', { name, exact: true }) })
    .getByRole('button', { name: '属性' })
    .click()
  const sheet = page.getByRole('dialog', { name: '脚本属性' })
  await expect(choiceValue(sheet.getByLabel('语言'))).toHaveText('Ansible')
  await expect(sheet.getByLabel('源码')).toHaveValue(template)
})

test('租户所有者从导入抽屉一次登记两台设备', async ({ page }) => {
  const name = `批量登记-${randomUUID()}`
  await loginViaUi(page, 'tenant')
  await page.goto('/assets/credentials')
  const credentialId = await createViaDialog(page, 'accounts', name)
  await page.goto('/assets/devices')
  await page.getByRole('button', { name: '批量导入设备', exact: true }).click()
  const drawer = page.getByRole('dialog', { name: '批量导入设备' })
  await drawer.getByRole('button', { name: '载入 JSON 模板' }).click()
  const input = drawer.getByRole('textbox', { name: '设备 JSON', exact: true })
  await expect(input).toHaveValue(/credentialId/)
  const rows = ['甲', '乙'].map((suffix, index) => ({
    name: name + suffix,
    address: `192.0.2.${index + 1}`,
    platform: 'Linux',
    credentialId,
    sshHostKeyLine: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea'
  }))
  await input.fill(JSON.stringify(rows))
  const imported = responseFor(page, '/my-assets/devices/import', 'POST')
  await drawer.getByRole('button', { name: '提交设备' }).click()
  expect(await (await imported).json()).toMatchObject({ code: 0, data: 2 })
  await expect(drawer).toBeHidden()
  await page.getByRole('textbox', { name: '搜索设备' }).fill(name)
  for (const row of rows) await expect(page.getByRole('cell', { name: row.name, exact: true })).toBeVisible()
})

// 受控 Guacamole 下游只发送图形指令，不依赖现场设备或登录凭据。
for (const protocol of ['ssh', 'rdp']) {
  test('画布连续重连及输入回传 ' + protocol, async ({ page }, info) => {
    const errors: string[] = []
    page.on('pageerror', error => errors.push(error.message))
    let echoes = 0
    let closed = 0
    let sizes = 0
    const ids = new Set<string>()
    await page.routeWebSocket('**/ws/connection', ws => {
      ws.onClose(() => {
        closed++
      })
      ws.onMessage(message => {
        const text = String(message)
        if (text.startsWith('{')) {
          ids.add(JSON.parse(text).sessionId)
          ws.send(
            '0.,4.test;4.size,1.0,2.64,2.64;4.rect,1.0,1.0,1.0,2.64,2.64;5.cfill,2.12,1.0,3.255,1.0,1.0,3.255;4.sync,1.1;'
          )
        } else if (text.startsWith('3.key,') && text.endsWith(',1.1;')) {
          echoes++
          ws.send('4.rect,1.0,1.0,1.0,2.64,2.64;5.cfill,2.12,1.0,1.0,3.255,1.0,3.255;4.sync,1.2;')
        } else if (text.startsWith('4.size,')) sizes++
      })
    })
    await page.goto('/auth/login')
    const timings = await page.evaluate(async protocol => {
      const path = '/src/lib/terminal-display.ts'
      const { mountTerminal } = await import(path)
      const host = document.createElement('div')
      host.style.cssText = 'position:fixed;inset:0;width:320px;height:200px;overflow:hidden;z-index:9999'
      document.body.append(host)
      const timings: number[] = []
      for (let cycle = 0; cycle < 20; cycle++) {
        const controller = new AbortController()
        const start = performance.now()
        let ready = false
        const terminal = mountTerminal(
          host,
          {
            device: { id: 'fixture', name: '验收' },
            sessionId: crypto.randomUUID(),
            protocol,
            websocketPath: '/ws/connection',
            connectionToken: 'fixture'
          },
          controller.signal,
          () => {},
          () => {},
          () => {},
          (value: boolean) => {
            ready = value
          }
        )
        const wait = async (check: () => boolean) => {
          while (!check()) {
            if (performance.now() - start > 5000) throw new Error('第 ' + cycle + ' 次画面等待超时')
            await new Promise(requestAnimationFrame)
          }
        }
        const painted = (channel: number) =>
          Array.from(host.querySelectorAll('canvas')).some(
            canvas =>
              canvas.width && canvas.height && canvas.getContext('2d')?.getImageData(1, 1, 1, 1).data[channel] === 255
          )
        try {
          await wait(() => ready && painted(0))
          timings.push(performance.now() - start)
          terminal.focus()
          const input = host.querySelector('textarea')!
          for (const type of ['keydown', 'keyup'])
            input.dispatchEvent(new KeyboardEvent(type, { key: 'a', code: 'KeyA', keyCode: 65, bubbles: true }))
          await wait(() => painted(1))
          if (cycle === 0) {
            host.style.width = '321px'
            await new Promise(requestAnimationFrame)
            host.style.width = '320px'
            await new Promise(resolve => setTimeout(resolve, 300))
          }
        } finally {
          controller.abort()
          terminal.dispose()
        }
        if (host.childElementCount) throw new Error('已关闭会话仍保留画布或输入节点')
      }
      host.remove()
      return timings
    }, protocol)
    await expect.poll(() => closed).toBe(20)
    expect(ids.size).toBe(20)
    expect(echoes).toBe(20)
    expect(sizes).toBe(0)
    expect(errors).toEqual([])
    await info.attach(protocol + '-canvas.json', {
      body: JSON.stringify({ timings, echoes, closed, sizes }),
      contentType: 'application/json'
    })
  })
}
