import { expect, test } from '@playwright/test'
import { readApi, submitLoginForm } from '../e2e/helpers'
import { verifyNodataChange } from '../e2e/device-diagnosis-flow'
import { inventory, required } from './device-inventory'
import { logoutViaMenu, openVerifiedLogin } from './session'

test('诊断员拟定、客户批准后只改变验收设备已有无数据规则的等待秒数', async ({ page, browser, baseURL }) => {
  test.setTimeout(240_000)
  const tenantCode = required('TENANT_CODE'),
    user = required('TENANT_USER'),
    customerPassword = required('TENANT_PASSWORD')
  const deviceName = required('SSH_DEVICE')
  if (!/^Accept-[A-Za-z0-9_-]{1,40}$/i.test(tenantCode)) throw new Error('只允许在本次部署的验收租户内验证')
  const ctx = await browser.newContext({ baseURL, serviceWorkers: 'block' })
  let cleanup: PromiseSettledResult<void>[]
  try {
    const reader = await ctx.newPage()
    await openVerifiedLogin(reader, baseURL)
    await openVerifiedLogin(page, baseURL)
    await submitLoginForm(page, user, customerPassword, tenantCode)
    const profile = await readApi(page, '/api/v1/users/me')
    expect(profile.status).toBe(200)
    expect(profile.body.data).toMatchObject({ username: user, tenantCode, bootstrapAdmin: false })
    const target = await inventory(page, '192.168.40.64', deviceName)
    expect(target).toMatchObject({
      id: expect.any(String),
      ownerId: profile.body.data.id,
      protocol: 'ssh',
      description: `部署验收 ${required('MERGE_SHA')} ${tenantCode}`
    })
    await verifyNodataChange({ page, reader, device: target.id, deviceName, tenantCode })
  } finally {
    // 两个独立窗口都要清理。业务已失败时保留原错，成功路径仍须报告清理失败。
    cleanup = await Promise.allSettled([logoutViaMenu(page, baseURL), ctx.close()])
  }
  for (const result of cleanup) if (result.status === 'rejected') throw result.reason
})
