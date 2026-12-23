import { chooseOption } from './choice'
import { expect, type Page } from '@playwright/test'

import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'

/** 验收账号均来自作业独占环境。仅在当前浏览器上下文中保留 Cookie，不落盘。 */
export async function loginViaUi(
  page: Page,
  project: string,
  account?: { username: string; password: string; code: string; verifyProfile?: boolean }
) {
  if (!['platform', 'tenant', 'tenant_b'].includes(project)) throw new Error('未指定验收登录域')
  const prefix = `E2E_${project.toUpperCase()}_`
  const username = account?.username ?? process.env[`${prefix}USERNAME`]
  const password = account?.password ?? process.env[`${prefix}PASSWORD`]
  const tenant = project !== 'platform'
  const code = account?.code ?? process.env[`${prefix}CODE`]
  if (!process.env.ADMS_E2E_UPSTREAM || !username || !password || (tenant && !code)) {
    throw new Error(`缺少隔离的 RDaemon 或 ${project} 验收账号`)
  }
  await page.goto('/auth/login', { waitUntil: 'domcontentloaded' })
  const loginCode =
    code ??
    execFileSync(
      'psql',
      [
        '-XAtq',
        '-h',
        '/tmp/db',
        '-U',
        'adms-rdaemon',
        '-d',
        'device_manage',
        '-v',
        'ON_ERROR_STOP=1',
        '-c',
        'SELECT code FROM data.tenants WHERE is_system AND enabled'
      ],
      { encoding: 'utf8' }
    ).trim()
  if (!loginCode) throw new Error('作业私有库缺少系统租户')
  await submitLoginForm(page, username, password, loginCode)
  if (!account || account.verifyProfile) {
    // 昵称可重复且可经个人中心修改；用服务端账号核对身份，再独立验证欢迎标题。
    const profile = await readApi(page, '/api/v1/users/me')
    expect(profile.status).toBe(200)
    const me = profile.body.data
    expect(me.username).toBe(username)
    expect(me.bootstrapAdmin).toBe(!tenant)
    if (tenant) expect(me.tenantCode).toBe(code)
    await expect(page.getByRole('heading', { name: `你好，${me.nickname || username}`, exact: true })).toBeVisible()
  }
}

/** 在调用方已确认的登录页面上完成真实表单提交，不创建会话快照。 */
export async function submitLoginForm(page: Page, username: string, password: string, code?: string) {
  await page.getByLabel('租户 ID', { exact: true }).fill(code ?? process.env.E2E_PLATFORM_CODE ?? 'SYSADMIN')
  await page.locator('input[name="username"]').fill(username)
  await page.locator('input[name="password"]').fill(password)
  const [response] = await Promise.all([
    responseFor(page, '/auth/login', 'POST'),
    page.getByRole('button', { name: '登录', exact: true }).click()
  ])
  expect(response.ok(), `验收登录失败：HTTP ${response.status()}`).toBeTruthy()
  await expect(page).toHaveURL(/\/dashboard\/workplace\/?$/)
}

export function responseFor(page: Page, path: string, method = 'GET') {
  return page.waitForResponse(r => new URL(r.url()).pathname === `/api/v1${path}` && r.request().method() === method)
}

/** 经个人中心设置验收专用账号的锁屏密码，验证实际加密请求。 */
export async function configureScreenLock(page: Page, password: string | undefined) {
  if (!password) throw new Error('缺少验收账号的当前登录密码')
  const secret = 'L9' + randomUUID()
  await page.goto('/dashboard/profile')
  await page.getByRole('tab', { name: '账号安全' }).click()
  await page.getByLabel('当前登录密码', { exact: true }).fill(password)
  await page.getByLabel('新锁屏密码').fill(secret)
  await page.getByLabel('确认锁屏密码').fill(secret)
  const [saved] = await Promise.all([
    responseFor(page, '/auth/screen-lock-password', 'POST'),
    page.getByRole('button', { name: '保存锁屏密码' }).click()
  ])
  expect(saved.request().headers()['content-type']).toBe('application/jose')
  expect(saved.ok()).toBe(true)
  return secret
}

export const apiReadHeaders = { 'X-Requested-With': 'XMLHttpRequest' }

export async function readApi(page: Page, path: string, requestHeaders: Record<string, string> = apiReadHeaders) {
  return page.evaluate(
    async ({ path, requestHeaders }) => {
      const r = await fetch(path, { headers: requestHeaders, credentials: 'same-origin', cache: 'no-store' })
      return { status: r.status, body: await r.json() }
    },
    { path, requestHeaders }
  )
}

/** 只向隔离执行库推进到期时间；正常场景保留保存绑定时的真实登记人。 */
export function advanceTimer(tenant: string, script: string, actor = '') {
  const tenantUuid = execFileSync(
    'psql',
    [
      '-XAtq',
      '-h',
      '/tmp/db',
      '-U',
      'adms-rdaemon',
      '-d',
      'device_manage',
      '-v',
      'ON_ERROR_STOP=1',
      '-v',
      `code=${tenant}`,
      '-f',
      '-'
    ],
    { input: "SELECT id FROM data.tenants WHERE code=:'code';", encoding: 'utf8' }
  ).trim()
  if (!/^[0-9a-f-]{36}$/i.test(tenantUuid)) throw new Error('作业测试库未找到租户')
  execFileSync('psql', [
    '-Xq',
    '-h',
    '/tmp/db',
    '-U',
    'adms-rdaemon',
    '-d',
    'adms_idcl',
    '-v',
    'ON_ERROR_STOP=1',
    '-v',
    `tenant=${tenantUuid}`,
    '-v',
    `script=${script}`,
    '-v',
    `actor=${actor}`,
    '-f',
    '/fixture/tools/timer-due.sql'
  ])
}

export async function registerTimer(page: Page, name: string): Promise<string> {
  await page.goto('/scripts')
  await page.getByRole('button', { name: '新增脚本' }).click()
  const editor = page.getByRole('dialog', { name: '新增脚本' })
  await editor.getByLabel('脚本名称').fill(name)
  await editor.getByRole('checkbox', { name: '启用脚本' }).check()
  await editor.getByRole('button', { name: '添加绑定' }).click()
  await chooseOption(editor.getByLabel('事件', { exact: true }), 'timer.10m')
  const created = responseFor(page, '/idcl/scripts', 'POST')
  await editor.getByRole('button', { name: '保存', exact: true }).click()
  const response = await created
  expect(response.ok()).toBe(true)
  const { data } = await response.json()
  expect(data.id).toMatch(/^idcl-/)
  await expect(editor).toBeHidden()
  return data.id
}
