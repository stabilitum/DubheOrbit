import { expect, type Page } from '@playwright/test'
import { checkPolicy } from './response-policy'
import { responseFor } from '../e2e/helpers'

export async function openVerifiedLogin(page: Page, baseURL: string | undefined) {
  const context = page.context()
  const sha = process.env.ADMS_ACCEPT_MERGE_SHA
  if (!sha || !/^[0-9a-f]{40}$/.test(sha)) throw new Error('须提供已核对的 main 合并 SHA')
  await context.route('**/*', route =>
    new URL(route.request().url()).origin === baseURL ? route.continue() : route.abort()
  )
  const response = await page.goto('/auth/login', { waitUntil: 'domcontentloaded' })
  const location = new URL(page.url())
  if (response?.status() !== 200 || location.origin !== baseURL)
    throw new Error(`测试站点未返回同源页面（HTTP ${response?.status() ?? '无响应'}），未提交凭据`)
  const commits = await page
    .locator('head meta[name="adms-release-commit"]')
    .evaluateAll(tags => tags.map(t => t.getAttribute('content')))
  if (commits.length !== 1 || commits[0] !== sha) throw new Error('登录页不是待验收版本，未提交凭据')
  checkPolicy(response.status(), await response.headersArray(), 'page')
  if (location.pathname !== '/auth/login') throw new Error('发布页面未到达预期登录路由，未提交凭据')
}

export async function logoutViaMenu(page: Page, baseURL: string | undefined) {
  if (await page.getByRole('button', { name: '账户菜单' }).isVisible()) {
    await page.getByRole('button', { name: '账户菜单' }).click()
    const [logout] = await Promise.all([
      responseFor(page, '/auth/logout', 'POST'),
      page.getByRole('menuitem', { name: '登出系统' }).click()
    ])
    expect(logout.ok()).toBe(true)
    await expect(page).toHaveURL(`${baseURL}/auth/login`)
  }
}
