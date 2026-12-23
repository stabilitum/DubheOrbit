import { expect, type Locator, type Page } from '@playwright/test'
import { openContentAudit } from './file-transfer'

/** 在浏览器内分别采样已绘制的桌面层或解码视频，返回布尔值，不保存屏幕内容。 */
export function hasOutputBands(element: HTMLElement) {
  const sources = element instanceof HTMLVideoElement ? [element] : Array.from(element.querySelectorAll('canvas'))
  const probe = document.createElement('canvas')
  probe.width = 96
  probe.height = 64
  const ctx = probe.getContext('2d', { willReadFrequently: true })!
  return sources.some(source => {
    if (source instanceof HTMLVideoElement && (source.seeking || source.readyState < 2)) return false
    if (source instanceof HTMLCanvasElement && (source.clientWidth < 100 || source.clientHeight < 100)) return false
    ctx.clearRect(0, 0, probe.width, probe.height)
    ctx.drawImage(source, 0, 0, probe.width, probe.height)
    const { data } = ctx.getImageData(0, 0, probe.width, probe.height)
    let blueRows = 0
    for (let y = 0; y < probe.height; y++) {
      let band = 0
      for (let x = 0; x < probe.width; x++) {
        const i = 4 * (y * probe.width + x)
        if (data[i + 3] > 192 && data[i + 2] > Math.max(data[i], data[i + 1]) + 45) band++
      }
      if (band >= 5) blueRows++
    }
    return blueRows >= 15
  })
}

/** 固定输出，不读取主机数据，不写文件，也不把参数拼入终端。 */
export async function emitTerminalOutput(panel: Locator) {
  const canvas = panel.getByLabel('远程会话画布')
  const input = panel.getByLabel('远程键盘输入')
  await input.focus()
  await expect.poll(() => canvas.evaluate(hasOutputBands)).toBe(false)
  // 独立提交首条命令作为内容审计正例；颜色探针只用普通按键，避免修饰键被判为不确定编辑。
  for (const command of ['seq 1 512', 'tput setab 4', 'seq 1000000000000000 1000000000000060', 'tput sgr0']) {
    await input.pressSequentially(command, { delay: 15 })
    await input.press('Enter')
  }
  await expect.poll(() => canvas.evaluate(hasOutputBands), { timeout: 20_000 }).toBe(true)
}

/** 完整解析后遍历同一录像的每一页。未采集、部分覆盖和空的解析任务不能作为通过证据。 */
export async function verifyOutputAudit(page: Page, row: Locator) {
  const audit = await openContentAudit(page, row)
  const refresh = audit.getByRole('button', { name: '刷新', exact: true })
  await expect(async () => {
    await refresh.click()
    await expect(audit.getByText('采集状态：完整', { exact: true })).toBeVisible({ timeout: 2000 })
  }).toPass({ timeout: 90_000, intervals: [1500, 3000] })
  const next = audit.getByRole('button', { name: '下一页', exact: true })
  let foundCommand = false
  for (let index = 1; ; index++) {
    await expect(next.locator('..')).toContainText(`第 ${index} 页`)
    await expect(audit.getByRole('cell', { name: '剪贴板', exact: true })).toHaveCount(0)
    await expect(refresh).toBeEnabled()
    await expect(audit.getByRole('cell', { name: '来源缺口', exact: true })).toHaveCount(0)
    const commands = audit.getByRole('row').filter({ has: page.getByRole('cell', { name: '命令候选', exact: true }) })
    for (let i = 0; !foundCommand && i < (await commands.count()); i++) {
      await commands.nth(i).getByRole('button', { name: '属性' }).click()
      const detail = page.getByRole('dialog', { name: '事件属性' })
      await expect(detail.locator('pre')).toBeVisible()
      foundCommand = (await detail.locator('pre').textContent()) === 'seq 1 512'
      await detail.press('Escape')
      await expect(detail).toBeHidden()
    }
    if (!(await next.isEnabled())) break
    await next.click()
  }
  expect(foundCommand, '应能在本次 SSH 录像中找到输入的固定命令').toBe(true)
  await audit.press('Escape')
  await expect(audit).toBeHidden()
}
