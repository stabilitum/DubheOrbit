import { chooseOption } from './choice'
import { expect, type Page } from '@playwright/test'
import { responseFor } from './helpers'

/** 通过实际管理表单开通默认套餐租户，并等待服务端确认。 */
export async function createTenant(
  page: Page,
  tenant: { code: string; name: string; username: string; password: string },
  packageLabel = '默认套餐（default）'
) {
  const { code, name, username, password } = tenant
  await page.goto('/tenant/management')
  await page.getByRole('button', { name: '开通租户' }).click()
  const dialog = page.getByRole('dialog', { name: '开通租户' })
  await dialog.getByLabel('租户名称').fill(name)
  await dialog.getByLabel('租户代码').fill(code)
  const picker = dialog.getByRole('combobox', { name: '套餐', exact: true })
  await chooseOption(picker, { label: packageLabel })
  await dialog.getByLabel('租户管理员账号').fill(username)
  await dialog.getByLabel('租户管理员初始密码').fill(password)
  await expect(dialog.getByLabel('当前平台管理员密码')).toHaveCount(0)
  const [result] = await Promise.all([
    responseFor(page, '/platform/tenants', 'POST'),
    dialog.getByRole('button', { name: '开通租户' }).click()
  ])
  expect(result.ok()).toBe(true)
  expect((await result.json()).code).toBe(0)
  await expect(dialog).toBeHidden()
}
