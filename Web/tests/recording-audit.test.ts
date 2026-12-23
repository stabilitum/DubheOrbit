import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { auditPage, fileName, readAuditEvent } from '@/lib/api/recording-audit'

const api = vi.hoisted(() => ({ post: vi.fn(), postFileTo: vi.fn(), session: vi.fn() }))
vi.mock('@/lib/http', () => ({ http: { post: api.post, postFileTo: api.postFileTo } }))
vi.mock('@/lib/auth-session', () => ({ getSessionId: api.session }))

const session = 'tenant-a-session'
const cursor = { object: 'object-a', ordinal: 7 }
const page = { events: [], next: cursor, coverage: 'complete' }
beforeEach(() => {
  api.post.mockReset()
  api.postFileTo.mockReset()
  api.session.mockReset().mockReturnValue(session)
})

afterEach(() => vi.unstubAllGlobals())

it('进入录像、翻页和复制分别申请当前会话的一次性静默票据', async () => {
  const signal = new AbortController().signal
  api.post
    .mockResolvedValueOnce({ authorizationToken: 'one' })
    .mockResolvedValueOnce(page)
    .mockResolvedValueOnce({ authorizationToken: 'two' })
    .mockResolvedValueOnce(page)
    .mockResolvedValueOnce({ authorizationToken: 'three' })
    .mockResolvedValueOnce({ body: '审计原文' })
  await auditPage('rr-a', session, signal)
  await auditPage('rr-a', session, signal, cursor)
  await expect(readAuditEvent('rr-a', session, cursor, 'copy', signal)).resolves.toEqual({ body: '审计原文' })
  expect(api.post.mock.calls.map(([path, body]) => [path, body])).toEqual([
    ['/auth/authorize', { scope: 'remote.recording.audit.view:rr-a', authMode: 'silent' }],
    ['/remote/recordings/rr-a/audit', { authorizationToken: 'one' }],
    ['/auth/authorize', { scope: 'remote.recording.audit.view:rr-a', authMode: 'silent' }],
    ['/remote/recordings/rr-a/audit', { ...cursor, authorizationToken: 'two' }],
    ['/auth/authorize', { scope: 'remote.recording.audit.copy:rr-a:object-a:7', authMode: 'silent' }],
    ['/remote/recordings/rr-a/audit/object-a/body', { authorizationToken: 'three', ordinal: 7, purpose: 'copy' }]
  ])
})

it('签发期间切换租户会话后不再发送正文请求', async () => {
  api.post.mockImplementationOnce(async () => {
    api.session.mockReturnValue('tenant-b-session')
    return { authorizationToken: 'discard' }
  })
  await expect(readAuditEvent('rr-a', session, cursor, 'view', new AbortController().signal)).rejects.toThrow()
  expect(api.post).toHaveBeenCalledTimes(1)
})

it('详情返回前切换身份，禁止显示或复制旧会话的响应', async () => {
  api.post.mockResolvedValueOnce({ authorizationToken: 'view' }).mockImplementationOnce(async () => {
    api.session.mockReturnValue('other-session')
    return { metadataOnly: true, firstFrame: 10, endFrameExclusive: 20 }
  })
  await expect(readAuditEvent('rr-a', session, cursor, 'view', new AbortController().signal)).rejects.toThrow(
    '身份已变更'
  )
  expect(api.post).toHaveBeenCalledTimes(2)
})

it('文件名可识别中文，移除目录并拒绝控制符及方向覆盖', () => {
  const encode = (text: string) => btoa(String.fromCharCode(...new TextEncoder().encode(text)))
  expect(fileName(encode('folder\\目录/报告.pdf'))).toBe('报告.pdf')
  for (const value of ['..', 'a\u202eb.exe', 'a\u0001b', 'CON.txt', 'a:b', 'a'.repeat(241)])
    expect(fileName(encode(value))).toBe('审计文件')
  expect(fileName('%%%')).toBe('审计文件')
})

it('取消保存位置不消耗下载票据，选择期间切换身份也不开始下载', async () => {
  const picker = vi.fn().mockRejectedValueOnce(new DOMException('取消', 'AbortError'))
  vi.stubGlobal('window', { showSaveFilePicker: picker })
  const download = () => readAuditEvent('rr-a', session, cursor, 'download', new AbortController().signal, {})
  await expect(download()).rejects.toMatchObject({ name: 'AbortError' })
  picker.mockImplementationOnce(async () => {
    api.session.mockReturnValue('other')
    return { createWritable: vi.fn() }
  })
  await expect(download()).rejects.toThrow('身份已变更')
  expect(api.post).not.toHaveBeenCalled()
  expect(api.postFileTo).not.toHaveBeenCalled()
})

it('文件属性与返回长度不符时不打开目标写入', async () => {
  const createWritable = vi.fn()
  vi.stubGlobal('window', { showSaveFilePicker: async () => ({ createWritable }) })
  api.post.mockResolvedValue({ authorizationToken: 'download' })
  api.postFileTo.mockImplementation(async (_url, _request, signal, write) => {
    await write(new Response(new Uint8Array([1]), { headers: { 'Content-Length': '1' } }), signal)
  })
  await expect(
    readAuditEvent('rr-a', session, cursor, 'download', new AbortController().signal, { bytes: 2 })
  ).rejects.toThrow('大小无效')
  expect(createWritable).not.toHaveBeenCalled()
})
