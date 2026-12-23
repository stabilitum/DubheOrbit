import { readFile } from 'node:fs/promises'
import { expect, test } from '@playwright/test'

// 使用业务组件和真实生产 CSS，不依赖测试账号；不把验收入口加入应用路由。
test('共享分页保持旧版顺序和高度，翻页与跳页可用', async ({ page }) => {
  const dist = new URL('../dist/', import.meta.url)
  const entry = await readFile(new URL('index.html', dist), 'utf8')
  const styles = [...entry.matchAll(/<link\b[^>]*\bhref="([^"]+\.css)"[^>]*>/g)]
  expect(styles.length).toBeGreaterThan(0)
  await page.goto('/e2e/fixtures/pagination.html')
  for (const [, href] of styles) {
    await page.addStyleTag({ content: await readFile(new URL(href.replace(/^\/+/, ''), dist), 'utf8') })
  }
  const footer = page.locator('.adms-table-pagination')
  const pager = page.getByRole('navigation', { name: '表格页码' })
  const jump = page.getByRole('textbox', { name: '跳转到页码' })
  await expect(footer).toContainText('共 150 条')
  const dimensions = await footer.evaluate(node => ({
    height: node.getBoundingClientRect().height,
    positions: Array.from(node.children).map(child => child.getBoundingClientRect().left),
    width: node.clientWidth
  }))
  expect(dimensions.height).toBeLessThanOrEqual(48)
  expect(dimensions.positions[0]).toBeGreaterThan(dimensions.width / 2)
  expect(dimensions.positions).toHaveLength(4)
  expect(dimensions.positions).toEqual([...dimensions.positions].sort((a, b) => a - b))
  await expect(pager.getByLabel('上一页')).toHaveAttribute('aria-disabled', 'true')
  await pager.getByLabel('下一页').click()
  await expect(pager.locator('[aria-current="page"]')).toHaveText('2')
  await jump.fill('999')
  await jump.press('Enter')
  await expect(pager.locator('[aria-current="page"]')).toHaveText('15')
  await expect(pager.getByLabel('下一页')).toHaveAttribute('aria-disabled', 'true')
  await page.setViewportSize({ width: 360, height: 680 })
  expect(
    await footer.evaluate(node => node.scrollWidth > node.clientWidth && document.documentElement.scrollWidth <= 360)
  ).toBe(true)
  await jump.scrollIntoViewIfNeeded()
  await jump.fill('1')
  await jump.press('Enter')
  await expect(pager.locator('[aria-current="page"]')).toHaveText('1')
})
