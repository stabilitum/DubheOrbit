import { createHash } from 'node:crypto'
import { afterEach, expect, it, vi } from 'vitest'

import {
  allowedFilename,
  bindTransfers,
  type FileChannel,
  type IncomingFile,
  type OutgoingFile,
  type Transfer
} from '@/lib/terminal-transfers'

afterEach(() => {
  vi.useRealTimers()
})

function session(protocol: 'rdp' | 'ssh' = 'rdp') {
  vi.useFakeTimers()
  const channel: FileChannel = {}
  const save = vi.fn((_blob: Blob, _name: string) => vi.fn())
  let tasks: Transfer[] = []
  const errors = vi.fn()
  const handle = bindTransfers(
    channel,
    list => {
      tasks = list
    },
    errors,
    save,
    protocol
  )
  const input = (): IncomingFile => ({ sendAck: vi.fn() })
  return { channel, input, handle, errors, save, tasks: () => tasks }
}

it('拒绝文件名中的路径和设备名，允许普通二进制文件', () => {
  for (const name of ['../a', 'a:b', 'NUL.txt', 'COM1', 'a.', 'x\\y', '\u0000', '界'.repeat(86)])
    expect(allowedFilename(name)).toBe(false)
  expect(allowedFilename('安装程序.exe')).toBe(true)
})

it('上传从打开 ACK 开始，最后一块确认后才标为完成', async () => {
  const s = session()
  const output: OutgoingFile = { sendBlob: vi.fn(), sendEnd: vi.fn() }
  const createOutputStream = vi.fn(() => output)
  s.channel.onfilesystem?.({ createOutputStream }, 'FileExchanger')
  s.handle.upload([new File([new Uint8Array(6049)], '安装.exe')])
  expect(createOutputStream).toHaveBeenCalledWith('application/octet-stream', '/安装.exe')
  expect(output.sendBlob).not.toHaveBeenCalled()
  await output.onack?.({ code: 0 })
  expect(output.sendBlob).toHaveBeenCalledTimes(1)
  await output.onack?.({ code: 0 })
  expect(output.sendBlob).toHaveBeenCalledTimes(2)
  expect(output.sendEnd).not.toHaveBeenCalled()
  await output.onack?.({ code: 0 })
  expect(s.tasks()[0]).toMatchObject({ state: '完成', bytes: 6049 })
  s.handle.destroy()
})

it.each([0, 0x300])('SSH 上传需文件授权通告，以远端关闭结果 %i 为终态', async code => {
  const s = session('ssh')
  const out: OutgoingFile = { sendBlob: vi.fn(), sendEnd: vi.fn() }
  const drive = { createOutputStream: vi.fn(() => out) }
  const file = new File(['bytes'], '样本.exe')
  s.channel.createFileStream = vi.fn(() => out)
  s.channel.onfilesystem?.(drive, 'FileExchanger')
  s.handle.upload([file])
  expect(s.channel.createFileStream).not.toHaveBeenCalled()
  s.channel.onfilesystem?.(drive, 'SSHFileTransfer')
  s.handle.upload([file])
  expect(s.channel.createFileStream).toHaveBeenCalledWith('application/octet-stream;commit=close', file.name)
  expect(drive.createOutputStream).not.toHaveBeenCalled()
  await out.onack?.({ code: 0 })
  await out.onack?.({ code: 0 })
  expect(out.sendBlob).toHaveBeenLastCalledWith('')
  expect(s.tasks()[0].state).toBe('传输中')
  await out.onack?.({ code })
  expect(s.tasks()[0].state).toBe(code ? '失败' : '完成')
  s.handle.destroy()
})

it('断线终止当前上传和排队任务，旧流的迟到 ACK 不能继续传输', async () => {
  const s = session()
  const out: OutgoingFile = { sendBlob: vi.fn(), sendEnd: vi.fn() }
  s.channel.onfilesystem?.({ createOutputStream: () => out }, 'FileExchanger')
  s.handle.upload(['a', 'b'].map(name => new File(['test'], name)))
  const late = out.onack
  s.handle.destroy()
  await late?.({ code: 0 })
  expect(out.sendBlob).not.toHaveBeenCalled()
  expect(s.tasks().map(t => t.state)).toEqual(['已取消', '已取消'])
})

it('下载在前一个任务结束时发出下一个首次 ACK，缺损文件不交给浏览器', async () => {
  const s = session(),
    first = s.input(),
    second = s.input()
  s.channel.onfile?.(first, 'application/octet-stream;size=3', '一.bin')
  s.channel.onfile?.(second, 'application/octet-stream;size=3', '二.bin')
  expect(second.sendAck).not.toHaveBeenCalled()
  first.onblob?.('AP+A')
  first.onend?.()
  expect(s.save.mock.calls[0][1]).toBe('一.bin')
  expect(new Uint8Array(await s.save.mock.calls[0][0].arrayBuffer())).toEqual(new Uint8Array([0, 255, 128]))
  expect(second.sendAck).toHaveBeenCalledWith('OK', 0)
  second.onblob?.('AQ==')
  second.onend?.()
  expect(s.save).toHaveBeenCalledTimes(1)
  expect(s.tasks().map(t => t.state)).toEqual(['已交给浏览器', '失败'])
  s.handle.destroy()
  expect(s.save.mock.results[0].value).toHaveBeenCalledTimes(1)
})

it('下载超时和超过限制的长度均拒绝且不产生文件', () => {
  const s = session(),
    tooLarge = s.input(),
    idle = s.input()
  s.channel.onfile?.(tooLarge, 'x;size=524288001', 'huge.exe')
  expect(tooLarge.sendAck).toHaveBeenCalledWith('Transfer rejected', 0x030f)
  s.channel.onfile?.(idle, 'x;size=100', 'ok')
  vi.advanceTimersByTime(30_000)
  expect(s.tasks()[0].state).toBe('失败')
  expect(s.save).not.toHaveBeenCalled()
  s.handle.destroy()
})

it('通道已断开时仍取消活动和排队下载，迟到的数据块无效', () => {
  const s = session()
  const first = s.input()
  const next = s.input()
  s.channel.onfile?.(first, 'x;size=1', 'a.bin')
  s.channel.onfile?.(next, 'x;size=1', 'b.bin')
  const late = first.onblob
  const disconnected = vi.fn(() => {
    throw new Error('disconnected')
  })
  first.sendAck = next.sendAck = disconnected
  s.handle.destroy()
  late?.('AQ==')
  vi.runAllTimers()
  expect(disconnected).toHaveBeenCalledTimes(2)
  expect(s.tasks().map(t => t.state)).toEqual(['已取消', '已取消'])
  expect(s.save).not.toHaveBeenCalled()
  expect(s.errors).not.toHaveBeenCalled()
})

it('前序任务持续收到数据超过五分钟，排队下载仍可接续；提前关闭的队列项不接续', () => {
  const s = session(),
    first = s.input(),
    cancelled = s.input(),
    next = s.input()
  s.channel.onfile?.(first, 'x;size=16', 'slow.bin')
  s.channel.onfile?.(cancelled, 'x;size=1', 'cancel.bin')
  s.channel.onfile?.(next, 'x;size=1', 'next.bin')
  cancelled.onend?.()
  for (let i = 0; i < 16; i++) {
    vi.advanceTimersByTime(20_000)
    first.onblob?.('AQ==')
  }
  expect(next.sendAck).not.toHaveBeenCalled()
  first.onend?.()
  expect(next.sendAck).toHaveBeenCalledWith('OK', 0)
  next.onblob?.('Ag==')
  next.onend?.()
  expect(s.tasks().map(t => t.state)).toEqual(['已交给浏览器', '失败', '已交给浏览器'])
  s.handle.destroy()
})

it('二进制文件经上传分块和下载重组跨过两个 MiB 边界后 SHA-256 不变', async () => {
  const s = session()
  const source = Buffer.alloc(2 * 1024 * 1024 + 79)
  for (let i = 0; i < source.length; i++) source[i] = (i ^ (i >>> 13)) & 255
  const digest = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex')
  const chunks: string[] = []
  const out: OutgoingFile = { sendBlob: value => chunks.push(value), sendEnd: vi.fn() }
  s.channel.onfilesystem?.({ createOutputStream: () => out }, 'FileExchanger')
  s.handle.upload([new File([source], '安装.exe')])
  for (let i = 0; out.onack && i < 4096; i++) await out.onack({ code: 0 })
  expect(out.sendEnd).toHaveBeenCalledOnce()
  expect(s.tasks()[0]).toMatchObject({ bytes: source.length, state: '完成' })
  expect(digest(Buffer.concat(chunks.map(c => Buffer.from(c, 'base64'))))).toBe(digest(source))
  const stream = s.input()
  s.channel.onfile?.(stream, `application/octet-stream;size=${source.length}`, '安装.exe')
  for (const chunk of chunks) stream.onblob?.(chunk)
  stream.onend?.()
  expect(digest(new Uint8Array(await s.save.mock.calls[0][0].arrayBuffer()))).toBe(digest(source))
  s.handle.destroy()
})
