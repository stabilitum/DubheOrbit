import { expect, test, type Route } from '@playwright/test'

import { configureScreenLock, loginViaUi, responseFor } from './helpers'

test('用户操作触发加密活动请求，退出后同一份旧 Cookie 无法读取概况', async ({ page, browser }, info) => {
  // 从登录前开始监听，避免错过账号档案加载后首次真实的鼠标活动。
  const activity = responseFor(page, '/auth/activity', 'POST')
  await loginViaUi(page, info.project.name)
  await page.getByRole('button', { name: '账户菜单' }).click()
  const acknowledged = await activity
  expect(acknowledged.status()).toBe(200)
  expect(acknowledged.request().headers()['content-type']).toBe('application/jose')
  const { data } = await acknowledged.json()
  expect(data.sessionIdleTimeoutSeconds).toBeGreaterThan(0)
  // 快照仍在同一个固定公钥的浏览器进程里，但不会收到应用退出时对 Cookie 的清除。
  const snapshot = await browser.newContext({
    baseURL: info.project.use.baseURL,
    storageState: { cookies: await page.context().cookies(), origins: [] }
  })
  try {
    const oldPage = await snapshot.newPage()
    await oldPage.goto('/robots.txt')
    const read = (path: string) =>
      oldPage.evaluate(async url => {
        const response = await fetch(url, { headers: { 'X-Requested-With': 'XMLHttpRequest' }, cache: 'no-store' })
        return { status: response.status, body: await response.json() }
      }, path)
    expect((await read('/api/v1/dashboard/overview')).status).toBe(200)
    const meResponse = await read('/api/v1/users/me')
    expect(meResponse.status).toBe(200)
    const { data: me } = meResponse.body
    expect(me.loginIp).toBeTruthy()
    expect(Number.isFinite(Date.parse(me.loginTime))).toBe(true)
    const statusUrl = '/api/v1/auth/session-status'
    const status = (view: string) => snapshot.request.get(statusUrl, { headers: { 'X-ADMS-Session-View': view } })
    expect((await status('obsolete-view')).status()).toBe(401)
    const current = await status(me.sessionId)
    expect(current.ok()).toBe(true)
    expect(current.headers()['set-cookie']).toBeUndefined()
    const bound = responseFor(oldPage, '/auth/session-status')
    await oldPage.goto('/dashboard/profile')
    expect((await bound).request().headers()['x-adms-session-view']).toBe(me.sessionId)
    await expect(oldPage.getByRole('textbox', { name: '用户名' })).toHaveValue(me.username)
    const profile = responseFor(page, '/user-center/info')
    await page.getByRole('menuitem', { name: '个人信息' }).click()
    await expect(page).toHaveURL(/\/dashboard\/profile\/?$/)
    const profileResponse = await profile
    expect(profileResponse.status()).toBe(200)
    const { data: account } = await profileResponse.json()
    expect(account.id).toBe(me.id)
    const plan = page.locator('dt').filter({ hasText: /^本租户当前套餐$/ })
    if (me.bootstrapAdmin) {
      expect(account.currentPackageName).toBeNull()
      await expect(plan).toHaveCount(0)
    } else {
      expect(account.currentPackageName).toEqual(expect.any(String))
      await expect(plan.locator('+ dd')).toHaveText(account.currentPackageName)
    }
    const personal = page.getByRole('form', { name: '个人资料' })
    await expect(personal.getByLabel('用户名')).toHaveValue(account.username)
    await expect(personal.getByLabel('昵称')).toHaveAttribute('readonly')
    await page.getByRole('button', { name: '编辑资料' }).click()
    await personal.getByLabel('昵称').fill('临时草稿')
    await personal.getByRole('button', { name: '取消' }).click()
    await expect(personal.getByLabel('昵称')).toHaveValue(account.nickname ?? '')
    await personal.getByRole('button', { name: '编辑资料' }).click()
    await personal.getByLabel('昵称').fill('验收同名成员')
    const saved = responseFor(page, '/user-center/info', 'POST')
    await personal.getByRole('button', { name: '保存', exact: true }).click()
    expect((await saved).status()).toBe(200)
    await expect(personal.getByLabel('昵称')).toHaveAttribute('readonly')
    await page.getByRole('button', { name: '账户菜单' }).click()
    await expect(page.getByRole('menu').getByText('验收同名成员', { exact: true })).toBeVisible()
    await page.keyboard.press('Escape')
    const afterSave = await read('/api/v1/user-center/info')
    expect(afterSave.status).toBe(200)
    expect(afterSave.body.data.defaultTenantCode).toBe(account.defaultTenantCode)
    const updated = await read('/api/v1/users/me')
    expect(updated.body.data).toMatchObject({
      id: me.id,
      username: me.username,
      sessionId: me.sessionId,
      loginIp: me.loginIp,
      loginTime: me.loginTime,
      nickname: '验收同名成员'
    })
    await page.reload()
    await expect(personal.getByLabel('昵称')).toHaveValue('验收同名成员')
    await page.getByRole('tab', { name: '账号安全' }).click()
    await expect(page.getByLabel('当前密码')).toBeVisible()
    await page.getByRole('button', { name: '账户菜单' }).click()
    const logout = responseFor(page, '/auth/logout', 'POST')
    await page.getByRole('menuitem', { name: '登出系统' }).click()
    expect((await logout).status()).toBe(200)
    expect((await page.context().cookies()).some(cookie => cookie.name === 'XSRF-TOKEN')).toBe(false)
    await expect(page).toHaveURL(/\/auth\/login/)
    expect((await read('/api/v1/dashboard/overview')).status).toBe(401)
    // 独立上下文不会收到其他标签页的 storage 事件，也无需再点击页面。
    await expect(oldPage).toHaveURL(/\/auth\/login/, { timeout: 35_000 })
    await expect(oldPage.getByRole('form', { name: '个人资料' })).toHaveCount(0)
    await page.goto('/dashboard/analysis')
    await expect(page).toHaveURL(/\/auth\/login/)
  } finally {
    await snapshot.close()
  }
})

test('内联导航保留外壳，个人偏好、锁屏、主题和刷新仍可操作', async ({ page }, info) => {
  await loginViaUi(page, info.project.name)
  const lockPassword = await configureScreenLock(page, process.env[`E2E_${info.project.name.toUpperCase()}_PASSWORD`])
  const origin = await page.evaluate(() => performance.timeOrigin)
  const theme = page.getByRole('button', { name: '切换主题' })
  const before = await page.locator('html').evaluate(el => el.classList.contains('dark'))
  await theme.click()
  await expect.poll(() => page.locator('html').evaluate(el => el.classList.contains('dark'))).toBe(!before)

  await page.getByRole('button', { name: '偏好设置', exact: true }).click()
  const sheet = page.getByRole('dialog', { name: '偏好设置' })
  await sheet.getByRole('tab', { name: '侧栏' }).click()
  const width = sheet.getByRole('spinbutton', { name: '侧栏宽度' })
  const initial = await width.inputValue()
  const changed = initial === '270' ? '280' : '270'
  await width.fill(changed)
  await width.press('Enter')
  await page.keyboard.press('Escape')
  await expect(sheet).toBeHidden()
  await page.getByRole('button', { name: '偏好设置', exact: true }).click()
  await expect(width).toHaveValue(changed)
  await sheet.getByRole('button', { name: '恢复默认' }).click()
  await expect(width).not.toHaveValue(changed)
  await page.keyboard.press('Escape')

  let acknowledgeLock!: () => void
  const registration = new Promise<void>(resolve => {
    acknowledgeLock = resolve
  })
  await page.route(
    '**/api/v1/auth/screen-lock',
    async route => {
      await registration
      await route.continue()
    },
    { times: 1 }
  )
  const lockRequested = page.waitForRequest(request => new URL(request.url()).pathname === '/api/v1/auth/screen-lock')
  await page.getByRole('button', { name: '锁定屏幕', exact: true }).click()
  await lockRequested
  await expect(page.getByRole('dialog', { name: '屏幕已锁定' })).toBeVisible()
  await expect(page.locator('[data-screen-locked="true"]')).toBeHidden()
  await expect(page.getByRole('button', { name: '偏好设置' })).toBeHidden()
  await page.getByPlaceholder('输入锁屏密码解锁').fill(lockPassword)
  await page.getByRole('button', { name: '解锁', exact: true }).click()
  acknowledgeLock()
  await expect(theme).toBeVisible()

  await page.setViewportSize({ width: 390, height: 844 })
  await page.getByRole('button', { name: 'Toggle Sidebar' }).click()
  const sidebar = page.locator('[data-mobile="true"]')
  const surface = page.locator('[data-slot="page-surface"]')
  await surface.evaluate(el => el.setAttribute('data-e2e-navigation', '开始导航'))
  await sidebar.locator('a[href="/dashboard/analysis"]').click()
  await expect(page).toHaveURL(/\/dashboard\/analysis\/?$/)
  await expect(sidebar).toBeHidden()
  await expect(surface).toHaveAttribute('data-e2e-navigation', '开始导航')
  const progress = page.locator('#nprogress')
  await expect(progress).toHaveCount(0)
  // 等待首屏完成，避免把首次取数当作手动刷新。
  await expect(page.getByRole('region', { name: '分析台' })).toBeVisible()
  await page.waitForLoadState('networkidle')
  let intercept!: (route: Route) => void
  const refresh = new Promise<Route>(resolve => {
    intercept = resolve
  })
  await page.route('**/api/v1/dashboard/overview', intercept, { times: 1 })
  await page.getByRole('button', { name: '刷新页面' }).click()
  const route = await refresh
  try {
    await new Promise(resolve => setTimeout(resolve, 160))
    expect(await progress.count()).toBe(0)
  } finally {
    await route.continue()
  }
  expect((await route.request().response())?.ok()).toBe(true)
  expect(await page.evaluate(() => performance.timeOrigin)).toBe(origin)
})

test('锁屏在刷新和另一标签页清理存储后保持，错误密码不能恢复工作区', async ({ page, context, browser }, info) => {
  test.setTimeout(100_000)
  await loginViaUi(page, info.project.name)
  const lockPassword = await configureScreenLock(page, process.env[`E2E_${info.project.name.toUpperCase()}_PASSWORD`])
  const isolated = await browser.newContext({
    baseURL: info.project.use.baseURL,
    storageState: { cookies: await context.cookies(), origins: [] }
  })
  const sibling = await context.newPage()
  try {
    const observer = await isolated.newPage()
    const initial = responseFor(observer, '/auth/session-status')
    await observer.goto('/dashboard/workplace')
    expect((await initial).ok()).toBe(true)
    const observed = observer.getByRole('dialog', { name: '屏幕已锁定' })
    const registered = responseFor(page, '/auth/screen-lock', 'POST')
    await page.getByRole('button', { name: '锁定屏幕', exact: true }).click()
    expect((await registered).ok()).toBe(true)
    const screen = page.getByRole('dialog', { name: '屏幕已锁定' })
    await expect(screen).toBeVisible()
    // 独立存储空间不会收到其他窗口的 storage 事件，只能从服务端恢复锁屏。
    await expect(observed).toBeVisible({ timeout: 35_000 })
    await page.reload()
    await expect(screen).toBeVisible()
    await sibling.goto('/dashboard/profile')
    await expect(sibling.getByRole('dialog', { name: '屏幕已锁定' })).toBeVisible()
    const refreshed = page.waitForEvent('framenavigated', frame => frame === page.mainFrame())
    await sibling.evaluate(() => localStorage.clear())
    await refreshed
    await expect(screen).toBeVisible()
    const password = screen.getByPlaceholder('输入锁屏密码解锁')
    const unlock = screen.getByRole('button', { name: '解锁', exact: true })
    await password.fill('incorrect')
    await unlock.click()
    await expect(password).toHaveAttribute('aria-invalid', 'true')
    await page.keyboard.press('Escape')
    await expect(screen).toBeVisible()
    await password.fill(lockPassword)
    await unlock.click()
    await expect(screen).toBeHidden()
    await expect(sibling.getByRole('dialog', { name: '屏幕已锁定' })).toBeHidden()
    await expect(observed).toBeHidden({ timeout: 35_000 })
    await expect(page.getByRole('button', { name: '账户菜单' })).toBeVisible()

    const relocked = context.waitForEvent(
      'response',
      response =>
        new URL(response.url()).pathname === '/api/v1/auth/screen-lock' && response.request().method() === 'POST'
    )
    await page.getByRole('button', { name: '锁定屏幕', exact: true }).click()
    expect((await relocked).ok()).toBe(true)
    await observer.reload()
    await expect(observed).toBeVisible()
    // 验证期间在独立浏览器上下文撤销会话，迟到的解锁不得恢复业务页面。
    await page.route(
      '**/api/v1/auth/screen-unlock',
      async route => {
        const revoked = responseFor(observer, '/auth/logout', 'POST')
        await observed.getByRole('button', { name: '忘记密码？重新登录' }).click()
        expect((await revoked).ok()).toBe(true)
        await route.continue()
      },
      { times: 1 }
    )
    await password.fill(lockPassword)
    await unlock.click()
    await expect(page).toHaveURL(/\/auth\/login/)
    await expect(page.getByRole('button', { name: '账户菜单' })).toHaveCount(0)
  } finally {
    await isolated.close()
    await sibling.close()
  }
})

test('本人头像经授权上传后可回读，替换后旧链接失效', async ({ page }, info) => {
  await loginViaUi(page, info.project.name)
  await page.goto('/dashboard/profile')
  const png = Buffer.from(
    await page.evaluate(() => {
      const canvas = document.createElement('canvas')
      canvas.width = 160
      canvas.height = 80
      const ctx = canvas.getContext('2d')!
      ctx.fillStyle = '#ff0000'
      ctx.fillRect(0, 0, 80, 80)
      ctx.fillStyle = '#0000ff'
      ctx.fillRect(80, 0, 80, 80)
      return canvas.toDataURL('image/png').split(',')[1]
    }),
    'base64'
  )
  const choose = () =>
    page.locator('input[type=file]').setInputFiles({ name: '头像.png', mimeType: 'image/png', buffer: png })
  await choose()
  await page.getByRole('button', { name: '取消', exact: true }).click()
  await expect(page.getByRole('dialog')).toHaveCount(0)
  async function upload(edge: 'Home' | 'End') {
    await choose()
    const dialog = page.getByRole('dialog', { name: '裁剪头像' })
    await expect(dialog.getByRole('button', { name: '确定并上传' })).toBeEnabled()
    await dialog.getByRole('slider', { name: '水平位置' }).press(edge)
    const complete = responseFor(page, '/user-center/upload-avatar', 'POST')
    await dialog.getByRole('button', { name: '确定并上传' }).click()
    const response = await complete
    expect(response.status()).toBe(200)
    const { data } = await response.json()
    expect(data.avatar).toMatch(/^\/api\/v1\/user-center\/avatar\?v=[a-f0-9-]{36}$/)
    await expect(page.locator(`img[src="${data.avatar}"]`).first()).toBeVisible()
    return String(data.avatar)
  }
  async function verifyCrop(url: string, expected: 'red' | 'blue') {
    const pixel = await page.evaluate(async url => {
      const image = new Image()
      image.src = url
      await image.decode()
      const ctx = document.createElement('canvas').getContext('2d')!
      ctx.drawImage(image, 0, 0)
      return [image.naturalWidth, image.naturalHeight, ...ctx.getImageData(40, 40, 1, 1).data]
    }, url)
    expect(pixel.slice(0, 2)).toEqual([80, 80])
    expect(pixel[expected === 'red' ? 2 : 4]).toBeGreaterThan(245)
    expect(pixel[expected === 'red' ? 4 : 2]).toBeLessThan(10)
  }
  const previous = await upload('Home')
  const read = await page.request.get(previous)
  expect(read.status()).toBe(200)
  expect(read.headers()['cache-control']).toContain('no-store')
  expect(read.headers()['content-type']).toContain('image/jpeg')
  await verifyCrop(previous, 'red')
  await expect(page.getByRole('button', { name: '修改头像' })).toBeEnabled()
  const current = await upload('End')
  expect(current).not.toBe(previous)
  expect((await page.request.get(previous)).status()).toBe(404)
  await verifyCrop(current, 'blue')
})
