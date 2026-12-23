import type { IncomingFile, OutgoingFile } from './terminal-transfers'

const limit = 262144
interface ClipboardChannel {
  createClipboardStream(type: string): OutgoingFile
  onclipboard?: (stream: IncomingFile, mime: string) => void
  sendKeyEvent(pressed: number, code: number): void
}
/** 每个画布独占剪贴板；失去焦点的画布不能改写系统剪贴板或向远端粘贴。 */
export function bindClipboard(
  client: ClipboardChannel,
  input: HTMLElement,
  protocol: string,
  active: () => boolean,
  release: () => void,
  report: (msg: string) => void,
  confirm: (text: string) => void
) {
  let disposed = false,
    revision = 0,
    writing = Promise.resolve(),
    received: string | undefined
  let incoming: IncomingFile | undefined
  const enabled = () => !disposed && active()
  const detach = () => {
    if (incoming) {
      incoming.onblob = undefined
      incoming.onend = undefined
      incoming = undefined
    }
  }
  client.onclipboard = (stream, mime) => {
    detach()
    const version = ++revision
    if (!enabled() || mime.split(';')[0].trim().toLowerCase() !== 'text/plain') {
      stream.sendAck('Unsupported clipboard', 0x0100)
      return
    }
    const decoder = new TextDecoder('utf-8', { fatal: true })
    let text = '',
      size = 0
    const current = () => incoming === stream && version === revision
    const reject = () => {
      if (current()) detach()
      text = ''
      stream.sendAck('Invalid clipboard', 0x030f)
    }
    incoming = stream
    stream.onblob = data => {
      if (!current()) return
      if (!enabled() || data.length > 4 * Math.ceil(limit / 3)) {
        reject()
        return
      }
      try {
        const binary = atob(data)
        size += binary.length
        if (size > limit) {
          report('剪贴板超出 256 KiB 限制')
          reject()
          return
        }
        text += decoder.decode(
          Uint8Array.from(binary, c => c.charCodeAt(0)),
          { stream: true }
        )
        stream.sendAck('OK', 0)
      } catch {
        reject()
      }
    }
    stream.onend = () => {
      if (!current()) return
      detach()
      if (!enabled()) return
      try {
        text += decoder.decode()
      } catch {
        report('无法解码远端剪贴板文本')
        return
      }
      received = text
      writing = writing.then(async () => {
        if (!enabled() || version !== revision || !document.hasFocus()) return
        try {
          await navigator.clipboard.writeText(text)
        } catch {
          if (enabled()) report('浏览器未允许自动写入，可在剪贴板中复制文本')
        }
      })
    }
  }
  let pasteRevision = 0,
    reading = false
  const shell = ['ssh', 'telnet'].includes(protocol.toLowerCase())
  const cancelPendingPaste = () => {
    ++pasteRevision
    reading = false
  }
  const encode = (text: string) => {
    const bytes = text.length <= limit ? new TextEncoder().encode(text) : undefined
    if (bytes && bytes.length <= limit) return bytes
    report('剪贴板超出 256 KiB 限制')
  }
  const sendBytes = (bytes: Uint8Array) => {
    if (!enabled() || !bytes.length) return false
    try {
      const stream = client.createClipboardStream('text/plain')
      try {
        for (let i = 0; i < bytes.length; i += 6048)
          stream.sendBlob(btoa(String.fromCharCode(...bytes.subarray(i, i + 6048))))
      } finally {
        stream.sendEnd()
      }
      release()
      const keys = shell ? [0xffe3, 0xffe1, 86] : [0xffe3, 118]
      for (const k of keys) client.sendKeyEvent(1, k)
      for (const k of keys.reverse()) client.sendKeyEvent(0, k)
      return true
    } catch {
      release()
      report('无法向远端发送剪贴板，请检查连接')
      return false
    }
  }
  const send = (text: string) => {
    if (!enabled()) return false
    const bytes = encode(text)
    return bytes ? sendBytes(bytes) : false
  }
  const requestPaste = (text: string) => {
    const bytes = encode(text)
    if (!bytes?.length) return
    if (/[\r\n\u2028\u2029]/u.test(text)) confirm(text)
    else sendBytes(bytes)
  }
  const pasteSystem = async () => {
    if (!shell || !enabled() || reading || !document.hasFocus()) return
    reading = true
    const token = ++pasteRevision
    const current = () => token === pasteRevision && enabled() && document.hasFocus()
    try {
      const text = await navigator.clipboard.readText()
      if (current()) requestPaste(text)
    } catch {
      if (current()) {
        report('无法读取系统剪贴板，请手动粘贴文本')
        confirm('')
      }
    } finally {
      if (token === pasteRevision) reading = false
    }
  }
  const key = (e: KeyboardEvent) => {
    if (
      enabled() &&
      ((e.key.toLowerCase() === 'v' && (e.ctrlKey || e.metaKey)) || (e.key === 'Insert' && e.shiftKey))
    ) {
      release()
      e.stopImmediatePropagation()
    }
  }
  const paste = (e: ClipboardEvent) => {
    if (!enabled()) return
    e.preventDefault()
    if (!e.clipboardData?.types.includes('text/plain')) return
    cancelPendingPaste()
    requestPaste(e.clipboardData.getData('text/plain'))
  }
  const copy = (e: ClipboardEvent) => {
    if (enabled() && received !== undefined && e.clipboardData) {
      e.preventDefault()
      e.clipboardData.setData('text/plain', received)
    }
  }
  input.addEventListener('keydown', key, true)
  input.addEventListener('paste', paste)
  input.addEventListener('copy', copy)
  return {
    send,
    pasteSystem,
    cancelPendingPaste,
    last: () => (enabled() ? (received ?? '') : ''),
    destroy() {
      cancelPendingPaste()
      disposed = true
      ++revision
      detach()
      received = undefined
      client.onclipboard = undefined
      input.removeEventListener('keydown', key, true)
      input.removeEventListener('paste', paste)
      input.removeEventListener('copy', copy)
    }
  }
}
