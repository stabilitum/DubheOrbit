import { expect, test } from '@playwright/test'

import { loginViaUi, readApi, responseFor } from './helpers'

test('工作台按身份展示收件箱，深层刷新后分析指标与服务端一致', async ({ page }, info) => {
  const platform = info.project.name === 'platform'
  const external: string[] = []
  page.on('request', request => {
    const url = new URL(request.url())
    if (['http:', 'https:'].includes(url.protocol) && url.origin !== new URL(info.project.use.baseURL!).origin) {
      external.push(url.hostname)
    }
  })
  await loginViaUi(page, info.project.name)
  const login = page.locator('dl[aria-label="本次登录信息"] dd')
  const identity = await page.evaluate(async () => (await (await fetch('/api/v1/users/me')).json()).data)
  expect(identity.loginIp).toBeTruthy()
  expect(Number.isFinite(Date.parse(identity.loginTime))).toBe(true)
  const localTime = await page.evaluate((time: string) => new Date(time).toLocaleString('sv-SE'), identity.loginTime)
  await expect(login).toHaveText([identity.loginIp, localTime])
  const inbox = page.locator('[data-slot="card-title"]').filter({ hasText: '公告收件箱' })
  if (platform) await expect(inbox).toHaveCount(0)
  else await expect(inbox).toBeVisible()
  await expect(page.getByRole('navigation', { name: '项目链接' })).toHaveCount(0)
  const initial = responseFor(page, '/dashboard/overview')
  await page.goto('/dashboard/analysis')
  expect((await initial).ok()).toBe(true)
  const refreshed = responseFor(page, '/dashboard/overview')
  const document = await page.reload()
  if (process.env.ADMS_E2E_DIST === 'true') {
    expect(document?.headers()['content-security-policy']).toBe(process.env.ADMS_E2E_PREVIEW_CSP)
    const scripts = await page.locator('script[src]').evaluateAll(nodes => nodes.map(node => node.getAttribute('src')))
    expect(scripts.length).toBeGreaterThan(0)
    expect(scripts.every(src => src?.startsWith('/web-static/'))).toBe(true)
    expect(scripts.some(src => /theme-boot-[a-f0-9]+\.js$/.test(src ?? ''))).toBe(true)
  }
  const response = await refreshed
  expect(response.status()).toBe(200)
  const { code, data } = await response.json()
  expect(code).toBe(0)
  expect(data.scope).toBe(info.project.name)
  const section = page.getByRole('region', { name: '分析台' })
  const cacheTitle = section.getByText('Redis 读取缓存', { exact: true })
  if (platform) {
    await expect(cacheTitle).toBeVisible()
    if (process.env.ADMS_E2E_DIST === 'true') {
      expect(data.readCache.status).toBe('online')
      expect(data.readCache.budgetBytes).toBe(128 * 1024 * 1024)
      expect(data.readCache.usedBytes).toBeGreaterThan(0)
      expect(data.readCache.warmed).toBeGreaterThanOrEqual(0)
      expect(data.readCache.warmFailures).toBeGreaterThanOrEqual(0)
    }
  } else {
    expect(data).not.toHaveProperty('readCache')
    await expect(cacheTitle).toHaveCount(0)
  }
  await expect(section.getByRole('heading', { name: platform ? '平台概况' : '我的租户工作区' })).toBeVisible()
  const fields: Record<string, string> = platform
    ? { enabledTenants: '启用租户', disabledTenants: '停用租户', packages: '套餐' }
    : { roles: '授予有效功能的角色', features: '有效功能', notices: '可阅读公告' }
  const pairs = Object.entries(fields)
  const locale = await page.evaluate(() => navigator.language)
  for (const [key] of pairs) {
    expect(Number.isSafeInteger(data[key]) && data[key] >= 0).toBe(true)
  }
  if (pairs.every(([key]) => data[key] === 0)) await expect(section.getByText('暂无数据')).toBeVisible()
  else {
    for (const [key, label] of pairs) {
      const card = section.locator('[data-slot="card"]').filter({ has: page.getByText(label, { exact: true }) })
      await expect(card.locator('[data-slot="card-content"]')).toHaveText(data[key].toLocaleString(locale))
    }
  }
  expect(external).toEqual([])
  if (!platform && process.env.ADMS_E2E_DIST === 'true') {
    const durations: number[] = []
    const details: number[] = []
    let detailId: string | undefined
    let baseline: string | undefined
    for (let index = 0; index <= 20; index++) {
      const start = performance.now()
      const result = await readApi(page, '/api/v1/usage/users?page=1&pageSize=20')
      durations.push(Math.round(performance.now() - start))
      expect(result.status).toBe(200)
      expect(result.body.code).toBe(0)
      const { total, list } = result.body.data
      detailId ??= list.find((row: { canReadDetail: boolean }) => row.canReadDetail)?.id
      expect(list.length).toBe(Math.min(20, total))
      const fingerprint = JSON.stringify([total, list.map((row: { id: string }) => row.id)])
      baseline ??= fingerprint
      expect(fingerprint === baseline).toBe(true)
    }
    if (!detailId) throw new Error('验收租户缺少可读的用户属性')
    for (let index = 0; index <= 20; index++) {
      const start = performance.now()
      const result = await readApi(page, '/api/v1/usage/users/' + encodeURIComponent(detailId))
      details.push(Math.round(performance.now() - start))
      expect(result.status).toBe(200)
      expect(result.body.code).toBe(0)
      expect(result.body.data.id).toBe(detailId)
    }
    for (const [name, samples] of Object.entries({ 用户目录: durations, 用户属性: details })) {
      const sorted = samples.slice(1).sort((a, b) => a - b)
      const report = { firstMs: samples[0], p95Ms: sorted[18], samplesMs: samples.slice(1) }
      process.stdout.write(name + '端到端耗时 ' + JSON.stringify(report) + '\n')
    }
  }
})

test('窄屏可用键盘选中并看到最后一个系统设置分类', async ({ page }, info) => {
  test.skip(info.project.name !== 'platform')
  await loginViaUi(page, info.project.name)
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/system/config')
  const tabs = page.getByRole('tablist', { name: '系统设置分类' }).getByRole('tab')
  await tabs.first().focus()
  await page.keyboard.press('End')
  await expect(tabs.last()).toBeFocused()
  await page.keyboard.press('Enter')
  await expect(tabs.last()).toHaveAttribute('aria-selected', 'true')
  await expect(tabs.last()).toBeInViewport({ ratio: 0.95 })
})

test('Agent 草稿互相隔离，未接入模型时禁止发送', async ({ page }, info) => {
  await loginViaUi(page, info.project.name)
  await page.goto('/dashboard/agent')
  const workspace = page.getByRole('region', { name: 'Agent 对话' })
  const editor = workspace.getByLabel('对话内容')
  await workspace.getByRole('button', { name: '设备巡检' }).click()
  await expect(editor).toHaveValue(/巡检/)
  await expect(workspace.getByRole('button', { name: '发送消息' })).toBeDisabled()
  await workspace.getByRole('button', { name: '新对话' }).click()
  await expect(editor).toHaveValue('')
  await workspace.getByRole('button', { name: /帮我整理/ }).click()
  await expect(editor).toHaveValue(/巡检/)
  await page.reload()
  await expect(editor).toHaveValue('')
})
