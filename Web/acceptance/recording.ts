import { expect, type Page } from '@playwright/test'
import { checkPolicy } from './response-policy'
import { hasOutputBands } from './terminal-output'
import { readApi, responseFor } from '../e2e/helpers'

/** 只检验刚关闭的会话。导出走实际服务；原生路径选择器在验收环境中指向该浏览器私有文件。 */
export async function verifyRecording(page: Page, name: string, session: string, verifyOutput = false) {
  const endpoint = `/api/v1/remote/recordings?page=1&pageSize=100&keyword=${encodeURIComponent(name)}`
  let id = ''
  await expect
    .poll(
      async () => {
        const result = await readApi(page, endpoint)
        if (result.status !== 200) throw new Error(`录像名册响应 HTTP ${result.status}`)
        const rows = result.body.data.list.filter((r: { sessionId: string }) => r.sessionId === session)
        if (rows.length > 1) throw new Error('单次连接产生了多条录像')
        if (rows[0]?.state === 'FAILED') throw new Error('该会话录像落库为失败')
        if (!rows[0]?.playbackAvailable) return false
        id = rows[0].recordingId
        return /^rr-[\w-]+$/.test(id)
      },
      { timeout: 120_000, intervals: [1000, 2500, 5000] }
    )
    .toBe(true)

  await page.goto('/system/audit-log')
  await page.getByRole('tab', { name: '录像回放' }).click()
  await page.getByLabel('搜索录像').fill(name)
  const [response] = await Promise.all([
    page.waitForResponse(r => {
      const url = new URL(r.url())
      return (
        r.request().method() === 'GET' &&
        url.pathname === '/api/v1/remote/recordings' &&
        url.searchParams.get('keyword') === name
      )
    }),
    page.getByRole('button', { name: '查询', exact: true }).click()
  ])
  const rows = (await response.json()).data.list
  const position = rows.findIndex((r: { recordingId: string }) => r.recordingId === id)
  expect(position).toBeGreaterThanOrEqual(0)
  const row = page
    .getByRole('table')
    .filter({ has: page.getByRole('columnheader', { name: '设备名称' }) })
    .locator('tbody tr')
    .nth(position)
  const [opened, segment] = await Promise.all([
    responseFor(page, `/remote/recordings/${id}/playback`, 'POST'),
    page.waitForResponse(
      r => new URL(r.url()).pathname.startsWith(`/api/v1/remote/recordings/${id}/media/`) && r.status() === 200,
      { timeout: 90_000 }
    ),
    row.getByRole('button', { name: '查看回放' }).click()
  ])
  expect(opened.ok()).toBe(true)
  const object = new URL(segment.url())
  const token = await segment.request().headerValue('x-recording-ticket')
  if (object.origin !== new URL(page.url()).origin || !token) throw new Error('缺少同源媒体请求，未执行分段读取')
  const full = await segment.body()
  const [partial, range] = await Promise.all([
    page.waitForResponse(
      async r => r.url() === object.href && (await r.request().headerValue('range')) === 'bytes=0-3'
    ),
    page.evaluate(
      async ({ path, token }) => {
        const r = await fetch(path, {
          credentials: 'same-origin',
          cache: 'no-store',
          redirect: 'error',
          headers: { 'X-Recording-Ticket': token, 'X-Requested-With': 'XMLHttpRequest', Range: 'bytes=0-3' }
        })
        if (r.status !== 206 || r.headers.get('content-length') !== '4') {
          await r.body?.cancel()
          return null
        }
        return Array.from(new Uint8Array(await r.arrayBuffer()))
      },
      { path: object.pathname, token }
    )
  ])
  expect(partial.status()).toBe(206)
  expect(await partial.headerValue('content-range')).toBe(`bytes 0-3/${full.length}`)
  expect(range).toEqual(Array.from(full.subarray(0, 4)))
  checkPolicy(partial.status(), await partial.headersArray(), 'private')
  const denied = await page.evaluate(async path => {
    const r = await fetch(path, {
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
      headers: { 'X-Requested-With': 'XMLHttpRequest', Range: 'bytes=0-3' }
    })
    await r.body?.cancel()
    return {
      status: r.status,
      contentRange: r.headers.get('content-range'),
      media: r.headers.get('content-type')?.startsWith('video/') ?? false
    }
  }, object.pathname)
  expect(denied).toEqual({ status: 401, contentRange: null, media: false })
  const dialog = page.getByRole('dialog', { name: '录像回放' })
  const video = dialog.locator('video')
  await expect
    .poll(() => video.evaluate((v: HTMLVideoElement) => v.readyState), { timeout: 90_000 })
    .toBeGreaterThanOrEqual(2)
  await video.evaluate(async (v: HTMLVideoElement) => {
    v.muted = true
    await v.play()
  })
  await expect
    .poll(() => video.evaluate((v: HTMLVideoElement) => (v.paused || v.ended ? 0 : v.currentTime)), {
      timeout: 30_000
    })
    .toBeGreaterThan(5)
  const filename = `adms-accept-${crypto.randomUUID()}.mp4`
  try {
    await page.evaluate(name => {
      Object.defineProperty(window, 'showSaveFilePicker', {
        configurable: true,
        value: async () => {
          const player = document.querySelector<HTMLVideoElement>('video[aria-label="远程会话录像"]')
          if (!player || player.paused || player.ended || player.currentTime <= 5)
            throw new Error('导出必须在第五秒之后且录像仍在播放时开始')
          return (await navigator.storage.getDirectory()).getFileHandle(name, { create: true })
        }
      })
    }, filename)
    const [download] = await Promise.all([
      page.waitForResponse(
        r =>
          new URL(r.url()).pathname.startsWith(`/api/v1/remote/recordings/${id}/export/`) &&
          r.request().method() === 'GET',
        { timeout: 120_000 }
      ),
      dialog.getByRole('button', { name: '保存 MP4' }).click()
    ])
    expect(download.status()).toBe(200)
    checkPolicy(download.status(), await download.headersArray(), 'private')
    const size = Number(await download.headerValue('content-length'))
    expect(size).toBeGreaterThan(12)
    await expect(dialog.getByText('录像已保存', { exact: true })).toBeVisible({ timeout: 120_000 })
    const saved = await page.evaluate(async name => {
      const file = await (await (await navigator.storage.getDirectory()).getFileHandle(name)).getFile()
      return { size: file.size, signature: await file.slice(4, 8).text() }
    }, filename)
    expect(saved).toEqual({ size, signature: 'ftyp' })
    expect(await video.evaluate((v: HTMLVideoElement) => v.error?.code ?? 0)).toBe(0)
  } finally {
    await page.evaluate(async name => {
      const root = await navigator.storage.getDirectory()
      try {
        await root.removeEntry(name)
      } catch (e) {
        if (!(e instanceof DOMException && e.name === 'NotFoundError')) throw e
      }
    }, filename)
  }
  if (verifyOutput) {
    // 独立于实时画布，从已编码录像末段实际解码一帧。不能仅凭播放时钟或 MP4 头判定 SSH 有画面。
    await video.evaluate((v: HTMLVideoElement) => {
      if (!Number.isFinite(v.duration) || v.duration <= 5) throw new Error('录像时长不足')
      v.pause()
      v.currentTime = v.duration - 2
    })
    await expect.poll(() => video.evaluate(hasOutputBands), { timeout: 15_000 }).toBe(true)
  }
  await dialog.press('Escape')
  await expect(dialog).toBeHidden()
  return row
}
