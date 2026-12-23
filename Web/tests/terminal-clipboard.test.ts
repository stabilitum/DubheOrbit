import { afterEach, expect, it, vi } from 'vitest'

import { bindClipboard } from '@/lib/terminal-clipboard'
import type { IncomingFile } from '@/lib/terminal-transfers'

afterEach(() => {
  vi.unstubAllGlobals()
})

function setup(protocol = 'ssh') {
  let visible = true,
    focused = true
  const write = vi.fn(async (_value: string) => {})
  const read = vi.fn(async () => 'date')
  vi.stubGlobal('navigator', { clipboard: { writeText: write, readText: read } })
  vi.stubGlobal('document', { hasFocus: () => focused })
  const channel: Parameters<typeof bindClipboard>[0] = {
    createClipboardStream: vi.fn(() => ({ sendBlob: vi.fn(), sendEnd: vi.fn() })),
    sendKeyEvent: vi.fn()
  }
  const target = new EventTarget(),
    confirm = vi.fn(),
    report = vi.fn()
  const binding = bindClipboard(channel, target as HTMLElement, protocol, () => visible, vi.fn(), report, confirm)
  function open() {
    const stream: IncomingFile = { sendAck: vi.fn() }
    channel.onclipboard?.(stream, 'text/plain;charset=utf-8')
    return stream
  }
  return {
    target,
    channel,
    open,
    write,
    read,
    binding,
    confirm,
    report,
    hide: () => {
      visible = false
    },
    blur: () => {
      focused = false
    }
  }
}

it('旧流的迟到分片和结束通知不影响新流；可跨分片接收中文', async () => {
  const s = setup(),
    stale = s.open(),
    lateBlob = stale.onblob!,
    lateEnd = stale.onend!
  const current = s.open(),
    bytes = new TextEncoder().encode('文')
  current.onblob?.(btoa(String.fromCharCode(bytes[0])))
  lateBlob('////')
  lateEnd()
  current.onblob?.(btoa(String.fromCharCode(...bytes.subarray(1))))
  current.onend?.()
  await Promise.resolve()
  expect(s.binding.last()).toBe('文')
  expect(s.write).toHaveBeenCalledExactlyOnceWith('文')
})

it.each(['隐藏', '窗口失焦', '关闭'] as const)('%s 后不执行已排队的系统剪贴板写入', async reason => {
  const s = setup(),
    input = s.open()
  input.onblob?.('YQ==')
  input.onend?.()
  if (reason === '关闭') s.binding.destroy()
  else if (reason === '隐藏') s.hide()
  else s.blur()
  await Promise.resolve()
  expect(s.write).not.toHaveBeenCalled()
})

it('多行粘贴必须先确认，关闭后确认不能向远端发送', () => {
  const s = setup(),
    text = '第一行\n第二行'
  const event = Object.assign(new Event('paste', { cancelable: true }), {
    clipboardData: { types: ['text/plain'], getData: () => text }
  })
  s.target.dispatchEvent(event)
  expect(event.defaultPrevented).toBe(true)
  expect(s.confirm).toHaveBeenCalledExactlyOnceWith(text)
  expect(s.channel.createClipboardStream).not.toHaveBeenCalled()
  s.binding.destroy()
  s.binding.send(text)
  expect(s.channel.sendKeyEvent).not.toHaveBeenCalled()
})

it.each(['ssh', 'telnet'])('%s 鼠标粘贴单行只读取和发送一次，多行等待确认', async protocol => {
  const s = setup(protocol)
  await Promise.all([s.binding.pasteSystem(), s.binding.pasteSystem()])
  expect(s.read).toHaveBeenCalledTimes(1)
  expect(s.channel.createClipboardStream).toHaveBeenCalledTimes(1)
  s.read.mockResolvedValue('one\ntwo')
  await s.binding.pasteSystem()
  expect(s.confirm).toHaveBeenCalledExactlyOnceWith('one\ntwo')
  expect(s.channel.createClipboardStream).toHaveBeenCalledTimes(1)
})

it.each(['rdp', 'vnc'])('%s 保留远端原生鼠标行为', async protocol => {
  const s = setup(protocol)
  await s.binding.pasteSystem()
  expect(s.read).not.toHaveBeenCalled()
})

it('读取被拒绝时打开空白手动输入；超限和通道报错时不确认成功', async () => {
  const s = setup()
  s.read.mockRejectedValue(new Error())
  await s.binding.pasteSystem()
  expect(s.confirm).toHaveBeenCalledExactlyOnceWith('')
  expect(s.binding.send('文'.repeat(90000))).toBe(false)
  expect(s.channel.createClipboardStream).not.toHaveBeenCalled()
  vi.mocked(s.channel.createClipboardStream).mockImplementationOnce(() => {
    throw new Error()
  })
  expect(s.binding.send('文')).toBe(false)
  expect(s.channel.sendKeyEvent).not.toHaveBeenCalled()
  expect(s.binding.send('文')).toBe(true)
})

it.each(['切换后返回', '后台', '锁屏', '断线'] as const)('%s 时丢弃迟到的剪贴板响应', async reason => {
  const s = setup()
  const pending = s.binding.pasteSystem()
  if (reason === '切换后返回') s.binding.cancelPendingPaste()
  else if (reason === '后台') s.blur()
  else if (reason === '锁屏') s.hide()
  else s.binding.destroy()
  await pending
  expect(s.channel.createClipboardStream).not.toHaveBeenCalled()
  expect(s.confirm).not.toHaveBeenCalled()
})
