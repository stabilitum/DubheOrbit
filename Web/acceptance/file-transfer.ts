import { createHash, randomUUID } from 'node:crypto'
import { isTerminalSessionId } from '../src/lib/terminal-protocol'
import { expect, type Download, type Locator, type Page } from '@playwright/test'

/** 将不可执行的测试字节作为 .exe 文件拖入真实共享盘；等待该文件所有块被对端确认。 */
async function dropSample(panel: Locator, size: number) {
  const name = `adms-accept-${randomUUID()}.exe`
  const hash = await panel.getByLabel('远程会话画布').evaluate(
    async (canvas, { name, size }) => {
      const bytes = new Uint8Array(size)
      for (let i = 0; i < size; i++) bytes[i] = (i ^ (i >>> 11) ^ (i >>> 20)) & 255
      const hash = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)), b =>
        b.toString(16).padStart(2, '0')
      ).join('')
      const data = new DataTransfer()
      data.items.add(new File([bytes], name, { type: 'application/octet-stream' }))
      canvas.dispatchEvent(new DragEvent('drop', { bubbles: true, cancelable: true, dataTransfer: data }))
      return hash
    },
    { name, size }
  )
  return { name, size, hash }
}

export async function uploadSample(page: Page, panel: Locator) {
  await expect(page.getByRole('button', { name: '任务中心', exact: true })).toBeVisible()
  const sample = await dropSample(panel, 8 * 1024 * 1024 + 37)
  const center = page.getByRole('button', { name: '任务中心', exact: true })
  await center.click()
  const task = page.getByRole('listitem').filter({ hasText: sample.name })
  await expect(task).toContainText('上传')
  await expect(task).toContainText('完成', { timeout: 180_000 })
  await center.press('Escape')
  return sample
}

/** 部分数据经真实共享盘确认后，从同一登录关闭本次会话，保留工作区观察任务的终态。 */
export async function verifyInterruptedUpload(page: Page, panel: Locator, session: string) {
  if (!isTerminalSessionId(session)) throw new Error('无法确认待中断的验收会话')
  const sample = await dropSample(panel, 32 * 1024 * 1024 + 37)
  const center = page.getByRole('button', { name: '任务中心', exact: true })
  await expect(center).toContainText(sample.name)
  const progress = center.locator('progress')
  await expect.poll(() => progress.evaluate((p: HTMLProgressElement) => p.value > 0 && p.value < p.max)).toBe(true)
  const status = await page.evaluate(async id => {
    const token = /(?:^|;\s*)XSRF-TOKEN=([^;]+)/.exec(document.cookie)?.[1]
    if (!token) throw new Error('当前验收会话缺少 CSRF 令牌')
    const response = await fetch(`/api/v1/remote/sessions/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      credentials: 'same-origin',
      headers: { 'X-Requested-With': 'XMLHttpRequest', 'X-CSRF-Token': decodeURIComponent(token) }
    })
    return response.status
  }, session)
  expect(status).toBe(200)
  await expect(panel.getByLabel('远程会话画布')).toHaveCount(0, { timeout: 45_000 })
  await center.click()
  const task = page.getByRole('listitem').filter({ hasText: sample.name })
  await expect(task).toContainText(/已取消|失败/)
  await expect(task).not.toContainText('完成')
  await center.press('Escape')
}

type Sample = Awaited<ReturnType<typeof uploadSample>>

async function verifyBytes(download: Download, sample: Sample) {
  try {
    expect(download.suggestedFilename()).toBe(sample.name)
    const stream = await download.createReadStream()
    const digest = createHash('sha256')
    let read = 0
    for await (const chunk of stream) {
      read += chunk.length
      digest.update(chunk)
    }
    expect(read).toBe(sample.size)
    expect(digest.digest('hex')).toBe(sample.hash)
  } finally {
    await download.delete()
  }
}

/** 在已核对目标地址的 Windows 会话中仅复制本次样本；必须从活动会话收到真实文件下载。 */
export async function returnSample(page: Page, panel: Locator, sample: Sample) {
  if (!/^adms-accept-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\.exe$/.test(sample.name))
    throw new Error('拒绝复制非本次格式的文件名')
  const returned = { ...sample, name: sample.name.replace('adms-accept-', 'adms-return-') }
  const drive = String.raw`\\tsclient\GUACFS`
  const input = panel.getByLabel('远程键盘输入')
  await input.focus()
  await input.press('Meta+r')
  // 远端运行窗口没有浏览器 DOM。只提交固定的二进制复制操作；不运行样本，也不覆盖已有文件。
  await new Promise(resolve => setTimeout(resolve, 1500))
  await input.pressSequentially(
    `cmd.exe /d /c copy /-y /b ${drive}\\${sample.name} ${drive}\\Download\\${returned.name}`,
    { delay: 15 }
  )
  const [download] = await Promise.all([page.waitForEvent('download', { timeout: 180_000 }), input.press('Enter')])
  await verifyBytes(download, returned)
  const center = page.getByRole('button', { name: '任务中心', exact: true })
  await center.click()
  const task = page.getByRole('listitem').filter({ hasText: returned.name })
  await expect(task).toContainText('下载')
  await expect(task).toContainText('已交给浏览器')
  await center.press('Escape')
  return returned
}

/** 用 SSH 终端既有的 guacget 控制码取回刚上传的样本，不依赖目标另装工具。 */
export async function returnSshSample(page: Page, panel: Locator, sample: Sample) {
  if (!/^adms-accept-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\.exe$/.test(sample.name))
    throw new Error('拒绝读取非本次格式的文件名')
  const input = panel.getByLabel('远程键盘输入')
  await input.focus()
  await input.pressSequentially(`printf '\\033]482200;%s\\007' "$HOME/${sample.name}"`, { delay: 15 })
  const [download] = await Promise.all([page.waitForEvent('download', { timeout: 180_000 }), input.press('Enter')])
  await verifyBytes(download, sample)
  const center = page.getByRole('button', { name: '任务中心', exact: true })
  await center.click()
  await expect(page.getByRole('listitem').filter({ hasText: `下载 · ${sample.name}` })).toContainText('已交给浏览器')
  await center.press('Escape')
  await input.focus()
  await input.pressSequentially(`unlink -- "$HOME/${sample.name}"`, { delay: 15 })
  await input.press('Enter')
}

/** 静默授权进入本次录像后，分别查看两个方向的事件并重新授权下载正文。 */
export async function verifyTransferAudit(page: Page, row: Locator, uploaded: Sample, returned: Sample) {
  const audit = await openContentAudit(page, row)
  for (const [direction, sample] of [
    ['本机 → 远端', uploaded],
    ['远端 → 本机', returned]
  ] as const) {
    const event = audit
      .getByRole('row')
      .filter({ has: page.getByRole('cell', { name: direction, exact: true }) })
      .filter({ has: page.getByRole('button', { name: '下载', exact: true }) })
    await expect(async () => {
      // 远端键盘输入也可能进入审计，文件事件不保证在第一页。
      const marker = audit.getByRole('button', { name: '上一页', exact: true }).locator('..')
      const move = async (name: string) => {
        const before = await marker.innerText()
        await audit.getByRole('button', { name, exact: true }).click()
        await expect.poll(() => marker.innerText()).not.toBe(before)
      }
      if (!(await event.count())) {
        while (await audit.getByRole('button', { name: '上一页' }).isEnabled()) await move('上一页')
        await audit.getByRole('button', { name: '刷新' }).click()
        await expect(audit.getByRole('button', { name: '刷新' })).toBeEnabled()
        while (!(await event.count()) && (await audit.getByRole('button', { name: '下一页' }).isEnabled()))
          await move('下一页')
      }
      await expect(event).toHaveCount(1, { timeout: 3000 })
    }).toPass({ timeout: 90_000, intervals: [1500, 3000] })
    await event.getByRole('button', { name: '属性' }).click()
    const detail = page.getByRole('dialog', { name: '事件属性' })
    await expect(detail).toContainText(sample.name)
    await expect(detail.getByText('完整', { exact: true })).toBeVisible()
    await detail.press('Escape')
    const [download] = await Promise.all([
      page.waitForEvent('download', { timeout: 120_000 }),
      event.getByRole('button', { name: '下载', exact: true }).click()
    ])
    await verifyBytes(download, sample)
  }
}

/** 使用当前会话进入选中录像的内容审计。 */
export async function openContentAudit(page: Page, row: Locator) {
  await row.getByRole('button', { name: '内容审计' }).click()
  const audit = page.getByRole('dialog', { name: '录像内容审计' })
  await expect(audit).toBeVisible()
  return audit
}
