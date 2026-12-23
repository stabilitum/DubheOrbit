import { expect, test } from '@playwright/test'
import { createTenant } from '../e2e/create-tenant'
import { readApi, submitLoginForm } from '../e2e/helpers'
import { logoutViaMenu, openVerifiedLogin } from './session'

function account(prefix: string) {
  const code = process.env[`${prefix}_CODE`]
  const username = process.env[`${prefix}_USER`]
  const password = process.env[`${prefix}_PASSWORD`]
  if (!code || !/^Accept-[A-Za-z0-9_-]{1,40}$/i.test(code) || !username || !password)
    throw new Error('须提供以 Accept- 开头的专用租户代码和独立验收账号')
  return { code, username, password, name: `部署验收 ${process.env.ADMS_ACCEPT_MERGE_SHA} ${code}` }
}

test('从已部署版本开通两个验收租户并从登录页分别核对账号和名册', async ({ page, browser, baseURL }) => {
  test.setTimeout(240_000)
  const a = account('ADMS_ACCEPT_TENANT')
  const b = account('ADMS_ACCEPT_TENANT_B')
  const platform = process.env.ADMS_ACCEPT_PLATFORM_USER
  const password = process.env.ADMS_ACCEPT_PLATFORM_PASSWORD
  if (
    !platform ||
    !password ||
    a.code.toLowerCase() === b.code.toLowerCase() ||
    new Set([a.username, b.username, platform].map(n => n.toLowerCase())).size !== 3
  )
    throw new Error('平台和两个租户的验收身份必须已配置且互相独立')
  await openVerifiedLogin(page, baseURL)
  await submitLoginForm(page, platform, password)
  try {
    // 两个名称都检查后才写入。不得接管已有租户、重设密码或修正套餐以使验收通过。
    const missing = []
    for (const tenant of [a, b]) {
      const result = await readApi(
        page,
        `/api/v1/platform/tenants?keyword=${encodeURIComponent(tenant.code)}&page=1&pageSize=100`
      )
      expect(result.status).toBe(200)
      expect(result.body.code).toBe(0)
      const { list, total } = result.body.data
      if (!Array.isArray(list) || total !== list.length) throw new Error('租户目录搜索结果不完整，未开通账号')
      const matches = list.filter(row => row.code.toLowerCase() === tenant.code.toLowerCase())
      if (!matches.length) missing.push(tenant)
      else if (
        matches.length !== 1 ||
        matches[0].isSystem !== false ||
        !matches[0].enabled ||
        matches[0].name !== tenant.name
      )
        throw new Error('验收代码已被其他租户或版本使用，未修改该账号')
    }
    for (const tenant of missing) await createTenant(page, tenant)
  } finally {
    await logoutViaMenu(page, baseURL)
  }
  for (const [own, other] of [
    [a, b],
    [b, a]
  ]) {
    const context = await browser.newContext({ baseURL, serviceWorkers: 'block' })
    try {
      const member = await context.newPage()
      await openVerifiedLogin(member, baseURL)
      await submitLoginForm(member, own.username, own.password, own.code)
      const profile = await readApi(member, '/api/v1/users/me')
      expect(profile.status).toBe(200)
      expect(profile.body.data).toMatchObject({ username: own.username, tenantCode: own.code, bootstrapAdmin: false })
      await member.goto('/system/user')
      await expect(member.getByRole('cell', { name: own.username, exact: true })).toBeVisible()
      const search = member.getByPlaceholder('搜索用户名')
      const [filtered] = await Promise.all([
        member.waitForResponse(r => {
          const url = new URL(r.url())
          return (
            r.request().method() === 'GET' &&
            url.pathname === '/api/v1/usage/users' &&
            url.searchParams.get('keyword') === other.username
          )
        }),
        search.fill(other.username)
      ])
      expect(filtered.status()).toBe(200)
      const result = await filtered.json()
      expect(result.code).toBe(0)
      expect(result.data.list.map((row: { username: string }) => row.username)).not.toContain(other.username)
      await expect(member.getByRole('cell', { name: other.username, exact: true })).toHaveCount(0)
      await logoutViaMenu(member, baseURL)
    } finally {
      await context.close()
    }
  }
})
