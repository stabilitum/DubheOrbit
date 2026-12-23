import { expect, type Page } from '@playwright/test'
import { readApi } from '../e2e/helpers'

export function required(name: string) {
  const value = process.env[`ADMS_ACCEPT_${name}`]
  if (!value) throw new Error(`缺少验收参数 ADMS_ACCEPT_${name}`)
  return value
}

export async function inventory(page: Page, host: string, name: string) {
  const result = await readApi(
    page,
    `/api/v1/my-assets/devices?page=1&pageSize=100&keyword=${encodeURIComponent(name)}`
  )
  expect(result.status).toBe(200)
  expect(result.body.code).toBe(0)
  const { items, total } = result.body.data
  if (!Array.isArray(items) || items.length !== total) throw new Error('设备搜索结果不完整')
  const matches = items.filter(row => row.name === name)
  if (matches.length > 1 || matches.some(row => row.address !== host || (row.ip && row.ip !== host)))
    throw new Error('已有同名设备指向不同地址或设备名称不唯一')
  return matches[0]
}
