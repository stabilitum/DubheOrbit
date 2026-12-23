import { expect, type Page } from '@playwright/test'
import { responseFor } from './helpers'

export async function createDepartmentRole(client: Page, code: string) {
  await client.goto('/system/role')
  await client.getByRole('button', { name: '新增角色' }).click()
  const dialog = client.getByRole('dialog', { name: '新增角色' })
  await expect(dialog.getByText('权限层级')).toBeVisible()
  await dialog.getByLabel('角色名称').fill(code)
  await dialog.getByLabel('角色编码').fill(code)
  await dialog.getByText('请选择所属部门').click()
  await client.getByRole('treeitem', { name: '管理部门', exact: true }).click()
  const created = responseFor(client, '/usage/role-creation', 'POST')
  await dialog.getByRole('button', { name: '创建', exact: true }).click()
  const response = await created
  expect(response.ok()).toBe(true)
  const id = String((await response.json()).data.id)
  await expect(dialog).toBeHidden()
  return id
}

export async function openDepartmentRole(page: Page, code: string, id: string) {
  await page.getByPlaceholder('搜索角色名称、编码或部门').fill(code)
  const rows = page
    .getByRole('table')
    .getByRole('row')
    .filter({ has: page.getByRole('cell') })
  await expect(rows).toHaveCount(1)
  const row = rows.filter({ has: page.getByRole('cell', { name: code, exact: true }) })
  const [response] = await Promise.all([
    responseFor(page, `/usage/roles/${id}`),
    row.getByRole('button', { name: '属性' }).click()
  ])
  expect(response.status()).toBe(200)
  const body = await response.json()
  expect(body).toMatchObject({ code: 0, data: { id, code, name: expect.any(String) } })
  const drawer = page.getByRole('dialog', { name: '角色属性' })
  await expect(drawer.getByRole('heading', { name: body.data.name, exact: true })).toBeVisible()
  return drawer
}

export async function setSingleRoleFeature(page: Page, code: string, id: string, feature: string | null) {
  await page.goto('/system/role')
  await openDepartmentRole(page, code, id)
  await page.getByRole('button', { name: '分配功能权限' }).click()
  const sheet = page.getByRole('dialog', { name: '分配功能权限' })
  if (feature) await sheet.getByRole('treeitem', { name: feature, exact: true }).click()
  else await sheet.getByRole('button', { name: '清空', exact: true }).click()
  const changed = responseFor(page, `/usage/roles/${id}/features`, 'PATCH')
  await sheet.getByRole('button', { name: '保存授权' }).click()
  expect(await (await changed).json()).toMatchObject({ code: 0, data: true })
  await expect(sheet).toBeHidden()
}

export async function createMemberWithRole(page: Page, username: string, password: string, code: string) {
  await page.goto('/system/user')
  await page.getByRole('button', { name: '新增用户' }).click()
  const dialog = page.getByRole('dialog', { name: '新增用户' })
  await dialog.getByLabel('用户名', { exact: true }).fill(username)
  await dialog.getByLabel('初始密码').fill(password)
  await dialog.getByText('请选择所属部门').click()
  await page.getByRole('treeitem', { name: '管理部门', exact: true }).last().click()
  await dialog.getByLabel('搜索角色').fill(code)
  await page.getByRole('option').filter({ hasText: code }).click()
  await expect(dialog.locator('[data-slot="combobox-chip"]')).toContainText(code)
  await dialog.getByLabel('用户名', { exact: true }).focus()
  await expect(page.getByRole('listbox')).toBeHidden()
  const created = responseFor(page, '/usage/user-creation', 'POST')
  await dialog.getByRole('button', { name: '保存', exact: true }).click()
  expect((await created).ok()).toBe(true)
}
