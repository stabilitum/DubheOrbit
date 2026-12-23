import { afterEach, expect, it, vi } from 'vitest'
import { childPath, listDirectory, transferEntries } from '@/lib/terminal-ftp'
import { http } from '@/lib/http'
import { readTerminalGrant, DAEMON_WEBSOCKET_PATH } from '@/lib/terminal-protocol'

vi.mock('@/lib/http', () => ({ http: { upload: vi.fn(), post: vi.fn() } }))
afterEach(() => {
  vi.useRealTimers()
  vi.resetAllMocks()
})
const session = 'rs-12345678-1234-4321-a123-123456789abc'
const signal = () => new AbortController().signal

it('仅显示服务器明确允许的非 RDP 文件浏览', () => {
  const grant = {
    sessionId: session,
    device: { id: 'dev', name: '设备' },
    protocol: 'ssh',
    websocketPath: DAEMON_WEBSOCKET_PATH,
    connectionToken: 'ticket'
  }
  expect(readTerminalGrant(grant, 'dev', 'ssh').fileBrowser).toBe(false)
  expect(readTerminalGrant({ ...grant, fileBrowser: true }, 'dev', 'ssh').fileBrowser).toBe(true)
  expect(readTerminalGrant({ ...grant, fileBrowser: true, protocol: 'rdp' }, 'dev', 'rdp').fileBrowser).toBe(false)
})

it('拒绝越级、绝对路径和分隔符，保留正常的中文目录', () => {
  for (const name of ['.', '..', '../abc', 'a/b', 'a\\b', 'c:', 'a\nb']) expect(() => childPath('.', name)).toThrow()
  expect(() => childPath('.', '字'.repeat(86))).toThrow()
  expect(childPath(childPath('.', '公用'), '材料.pdf')).toBe('公用/材料.pdf')
})

it('上传只计远端确认的文件；后续大小不符时停止，不报整批成功', async () => {
  vi.mocked(http.upload).mockResolvedValueOnce({ ok: true, size: 1 }).mockResolvedValueOnce({ ok: true, size: 2 })
  const progress = vi.fn()
  await expect(
    transferEntries(
      session,
      '上传',
      ['a', 'b', 'c'].map(n => new File(['x'], n)),
      signal(),
      progress
    )
  ).rejects.toThrow('远端未确认写入')
  expect(http.upload).toHaveBeenCalledTimes(2)
  expect(progress).toHaveBeenLastCalledWith('上传/b', 1, 3)
})

it('仅在收到大小为零的回执后确认空文件', async () => {
  const file = new File([], '空文件')
  const progress = vi.fn()
  vi.mocked(http.upload).mockResolvedValueOnce({ ok: true }).mockResolvedValueOnce({ ok: true, size: 0 })
  await expect(transferEntries(session, '.', [file], signal(), progress)).rejects.toThrow('远端未确认写入')
  expect(progress).toHaveBeenLastCalledWith(file.name, 0, 1)
  await transferEntries(session, '.', [file], signal(), progress)
  expect(progress).toHaveBeenLastCalledWith(file.name, 1, 1)
})

it('区分空目录和不完整的目录回执', async () => {
  for (const entries of [undefined, null, {}, [{ name: '示例', directory: false }]]) {
    vi.mocked(http.post).mockResolvedValueOnce({ ok: true, entries })
    await expect(listDirectory(session, '.', signal())).rejects.toThrow('远端目录')
  }
  vi.mocked(http.post).mockResolvedValueOnce({ ok: true, entries: [] })
  await expect(listDirectory(session, '.', signal())).resolves.toEqual([])
})

it('上传中断后不再提交队列中的项目', async () => {
  const controller = new AbortController()
  let confirm!: (value: { ok: boolean; size: number }) => void
  vi.mocked(http.upload).mockReturnValueOnce(
    new Promise(resolve => {
      confirm = resolve
    })
  )
  const progress = vi.fn()
  const pending = transferEntries(
    session,
    '.',
    [new File(['x'], 'a'), new File(['y'], 'b')],
    controller.signal,
    progress
  )
  await vi.waitFor(() => expect(http.upload).toHaveBeenCalledOnce())
  controller.abort()
  confirm({ ok: true, size: 1 })
  await expect(pending).rejects.toThrow()
  expect(http.upload).toHaveBeenCalledTimes(1)
  expect(progress).toHaveBeenLastCalledWith('a', 0, 2)
})

it('拖入目录时读取所有批次并保留空目录', async () => {
  function directory(name: string, batches: FileSystemEntry[][]): FileSystemEntry {
    return {
      name,
      isFile: false,
      isDirectory: true,
      createReader: () => ({
        readEntries: (resolve: (entries: FileSystemEntry[]) => void) => resolve(batches.shift() ?? [])
      })
    } as FileSystemDirectoryEntry
  }
  const root = directory('资料', [[directory('第一批', [])], [directory('第二批', [])]])
  vi.mocked(http.post).mockResolvedValue({ ok: true })
  const progress = vi.fn()
  await transferEntries(session, '.', [root], signal(), progress)
  expect(
    vi.mocked(http.post).mock.calls.map(([, body]) => JSON.parse(String((body as FormData).get('operation'))).path)
  ).toEqual(['资料', '资料/第一批', '资料/第二批'])
  expect(progress).toHaveBeenLastCalledWith('资料/第二批', 3, 3)
})

it('字节转交完毕仍要等待远端回执，失败后停止查询进度', async () => {
  vi.useFakeTimers()
  let finish!: (reply: { ok: boolean; size: number }) => void
  const receipt = new Promise<{ ok: boolean; size: number }>(resolve => {
    finish = resolve
  })
  vi.mocked(http.upload).mockReturnValueOnce(receipt)
  vi.mocked(http.post).mockResolvedValueOnce({ ok: true, forwarded: 2 })
  const confirmed = vi.fn()
  const bytes = vi.fn()
  const pending = transferEntries(session, '.', [new File(['ab'], '测试')], signal(), confirmed, bytes)
  await vi.advanceTimersByTimeAsync(1600)
  expect(bytes).toHaveBeenLastCalledWith(2, 2)
  expect(confirmed).toHaveBeenLastCalledWith('测试', 0, 1)
  const operation = (form: FormData) => JSON.parse(String(form.get('operation')))
  const start = operation(vi.mocked(http.upload).mock.calls[0]![1])
  const probe = operation(vi.mocked(http.post).mock.calls[0]![1] as FormData)
  expect(start.transferId).toBeTruthy()
  expect(probe).toMatchObject({ action: 'progress', transferId: start.transferId })
  finish({ ok: false, size: 2 })
  await expect(pending).rejects.toThrow('远端未确认写入')
  await vi.advanceTimersByTimeAsync(5000)
  expect(http.post).toHaveBeenCalledTimes(1)
  expect(confirmed).toHaveBeenLastCalledWith('测试', 0, 1)
})
