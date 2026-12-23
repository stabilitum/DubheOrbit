/** 单个会话的文件通道。每块上传收到 ACK 后才继续；下载完成长度必须与发送方声明一致。 */
export interface IncomingFile {
  sendAck(message: string, code: number): void
  onblob?: (base64: string) => void
  onend?: () => void
}
export interface OutgoingFile {
  sendBlob(base64: string): void
  sendEnd(): void
  onack?: (status: { code: number }) => void
}
export interface SharedDrive {
  createOutputStream(mime: string, path: string): OutgoingFile
  onundefine?: () => void
}
export interface FileChannel {
  createFileStream?(mime: string, name: string): OutgoingFile
  onfilesystem?: (drive: SharedDrive, name: string) => void
  onfile?: (stream: IncomingFile, mime: string, name: string) => void
}
export type Transfer = {
  id: number
  name: string
  direction: '上传' | '下载'
  bytes: number
  total: number
  state: '等待中' | '传输中' | '完成' | '已交给浏览器' | '已取消' | '失败'
}
const perFile = 500 * 1024 * 1024
const memoryLimit = 512 * 1024 * 1024
const timeout = 30_000
const block = 6048
const maxTasks = 32
// 错误应答属于尽力通知；对端已断开时仍须释放本地任务、缓存和计时器。
function rejectTransfer(stream: IncomingFile, message: string) {
  try {
    stream.sendAck(message, 0x030f)
  } catch {
    // 通道关闭后无法送达应答。
  }
}
const pending = (t: Transfer) => t.state === '等待中' || t.state === '传输中'
export function allowedFilename(name: string) {
  return (
    !!name &&
    name.trim() === name &&
    !/[. ]$/.test(name) &&
    !/[\\/:*?"<>|]/.test(name) &&
    !Array.from(name).some(c => c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127) &&
    !/^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(name) &&
    new TextEncoder().encode(name).length <= 255
  )
}

/** 浏览器取得对象 URL 后再释放缓存；销毁会话会提前撤销尚未释放的 URL。 */
function saveToBrowser(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  try {
    a.href = url
    a.download = name
    a.rel = 'noopener'
    document.body.append(a)
    a.click()
  } catch (cause) {
    URL.revokeObjectURL(url)
    throw cause
  } finally {
    a.remove()
  }
  return () => URL.revokeObjectURL(url)
}

export function bindTransfers(
  client: FileChannel,
  changed: (tasks: Transfer[]) => void,
  error: (message: string) => void,
  save = saveToBrowser,
  protocol: 'rdp' | 'ssh' = 'rdp',
  ready?: (available: boolean) => void
) {
  let closed = false,
    blocked = false,
    id = 0,
    reserved = 0
  let drive: SharedDrive | undefined
  let history: Transfer[] = []
  let update: ReturnType<typeof setTimeout> | undefined
  const cleanup = new Set<() => void>()
  const uploadQueue: { file: File; task: Transfer }[] = []
  const downloadQueue: { stream: IncomingFile; task: Transfer }[] = []
  let sending = false,
    receiving = false
  const emit = () => {
    clearTimeout(update)
    update = undefined
    const done = new Set(history.filter(t => !pending(t)).slice(-maxTasks))
    history = history.filter(t => pending(t) || done.has(t))
    changed(history.map(task => ({ ...task })))
  }
  const progress = () => {
    if (!update) update = setTimeout(emit, 100)
  }
  const create = (name: string, direction: Transfer['direction'], total: number) => {
    const task: Transfer = { id: ++id, name, direction, bytes: 0, total, state: '等待中' }
    history.push(task)
    emit()
    return task
  }
  function uploadNext() {
    const entry = uploadQueue[0]
    if (closed || blocked || sending || !drive || !entry) return
    uploadQueue.shift()
    sending = true
    const { file, task } = entry
    task.state = '传输中'
    emit()
    let stream: OutgoingFile | undefined,
      timer: ReturnType<typeof setTimeout>,
      offset = 0,
      committing = false,
      reading = false,
      ended = false
    const finish = (ok: boolean) => {
      if (ended) return
      ended = true
      clearTimeout(timer)
      cleanup.delete(cancel)
      if (stream) {
        stream.onack = undefined
        try {
          stream.sendEnd()
        } catch {
          ok = false
        }
      }
      task.state = ok ? '完成' : closed ? '已取消' : '失败'
      sending = false
      if (!ok) {
        blocked = true
        for (const next of uploadQueue.splice(0)) next.task.state = '已取消'
        if (!closed) error('上传中断，请重新连接后再试')
      }
      emit()
      uploadNext()
    }
    const cancel = () => finish(false)
    const arm = () => {
      clearTimeout(timer)
      timer = setTimeout(cancel, timeout)
    }
    try {
      if (protocol === 'ssh') {
        if (!client.createFileStream) throw new Error('连接没有 SSH 文件通道')
        stream = client.createFileStream('application/octet-stream;commit=close', file.name)
      } else stream = drive.createOutputStream('application/octet-stream', `/${file.name}`)
      cleanup.add(cancel)
      arm()
      stream.onack = async status => {
        if (ended) return
        if (status.code !== 0 || reading) {
          finish(false)
          return
        }
        task.bytes = offset
        progress()
        if (offset === file.size && protocol === 'ssh' && !committing) {
          committing = true
          arm()
          try {
            stream?.sendBlob('')
          } catch {
            finish(false)
          }
          return
        }
        if (offset === file.size) {
          finish(true)
          return
        }
        reading = true
        arm()
        try {
          const bytes = new Uint8Array(await file.slice(offset, offset + block).arrayBuffer())
          if (ended) return
          if (!bytes.length) throw new Error('文件提前结束')
          offset += bytes.length
          reading = false
          arm()
          stream?.sendBlob(btoa(String.fromCharCode(...bytes)))
        } catch {
          finish(false)
        }
      }
    } catch {
      finish(false)
    }
  }
  function downloadNext() {
    const head = downloadQueue[0]
    if (closed || receiving || !head || reserved + head.task.total > memoryLimit) return
    downloadQueue.shift()
    receiving = true
    const { stream, task } = head
    reserved += task.total
    task.state = '传输中'
    emit()
    let timer: ReturnType<typeof setTimeout>,
      parts: Blob[] = [],
      used = 0,
      chunk = new Uint8Array(0),
      ended = false
    const finish = (ok: boolean) => {
      if (ended) return
      ended = true
      clearTimeout(timer)
      cleanup.delete(cancel)
      stream.onend = undefined
      stream.onblob = undefined
      if (ok) {
        try {
          const release = save(new Blob(parts, { type: 'application/octet-stream' }), task.name)
          const free = () => {
            clearTimeout(expiry)
            cleanup.delete(free)
            release()
            reserved -= task.total
            downloadNext()
          }
          const expiry = setTimeout(free, 60_000)
          cleanup.add(free)
        } catch {
          ok = false
        }
      }
      if (!ok) {
        reserved -= task.total
        rejectTransfer(stream, 'Transfer cancelled')
        if (!closed) error('下载失败：传输中断、长度不符或无法保存')
      }
      parts = []
      chunk = new Uint8Array(0)
      receiving = false
      task.state = ok ? '已交给浏览器' : closed ? '已取消' : '失败'
      emit()
      downloadNext()
    }
    const cancel = () => finish(false)
    const arm = () => {
      clearTimeout(timer)
      timer = setTimeout(cancel, timeout)
    }
    cleanup.add(cancel)
    arm()
    stream.onblob = data => {
      if (closed || ended) return
      try {
        if (!data.length || data.length > 128 * 1024) throw new Error('无效数据块')
        const bytes = atob(data)
        if (!bytes.length || task.bytes + bytes.length > task.total) throw new Error('文件超长')
        for (let i = 0; i < bytes.length; i++) {
          if (!chunk.length) chunk = new Uint8Array(Math.min(1024 * 1024, task.total - task.bytes - i))
          chunk[used++] = bytes.charCodeAt(i)
          if (used === chunk.length) {
            parts.push(new Blob([chunk]))
            used = 0
            chunk = new Uint8Array(0)
          }
        }
        task.bytes += bytes.length
        progress()
        arm()
        stream.sendAck('OK', 0)
      } catch {
        finish(false)
      }
    }
    stream.onend = () => finish(task.bytes === task.total)
    try {
      stream.sendAck('OK', 0)
    } catch {
      finish(false)
    }
  }
  function destroy() {
    if (closed) return
    closed = true
    ready?.(false)
    client.onfile = undefined
    client.onfilesystem = undefined
    if (drive) drive.onundefine = undefined
    drive = undefined
    for (const entry of downloadQueue.splice(0)) {
      entry.stream.onend = undefined
      entry.stream.onblob = undefined
      rejectTransfer(entry.stream, 'Session closed')
      entry.task.state = '已取消'
    }
    for (const entry of uploadQueue.splice(0)) entry.task.state = '已取消'
    for (const cancel of cleanup) cancel()
    emit()
  }
  client.onfilesystem = (target, name) => {
    if (!closed && !drive && name === (protocol === 'ssh' ? 'SSHFileTransfer' : 'FileExchanger')) {
      drive = target
      ready?.(true)
      drive.onundefine = destroy
    }
  }
  client.onfile = (stream, mime, name) => {
    const size = /;\s*size=(\d+)(?:;|$)/i.exec(mime)
    const total = size ? Number(size[1]) : NaN
    if (
      closed ||
      (protocol === 'ssh' && !drive) ||
      !allowedFilename(name) ||
      !Number.isSafeInteger(total) ||
      total > perFile ||
      history.filter(pending).length >= maxTasks
    ) {
      rejectTransfer(stream, 'Transfer rejected')
      error('下载被拒绝：请检查文件名、文件大小和待传任务数')
      return
    }
    const task = create(name, '下载', total)
    // 首次 ACK 之前不会接收正文；慢速前序任务不应耗掉后续任务的传输超时。
    const entry = { stream, task }
    const premature = () => {
      const index = downloadQueue.indexOf(entry)
      if (index < 0) return
      downloadQueue.splice(index, 1)
      stream.onblob = undefined
      stream.onend = undefined
      task.state = '失败'
      rejectTransfer(stream, 'Transfer ended before acceptance')
      error('下载尚未开始，对端已结束或提前发送数据')
      emit()
      downloadNext()
    }
    stream.onend = premature
    stream.onblob = premature
    downloadQueue.push(entry)
    downloadNext()
  }
  return {
    destroy,
    upload(files: File[]) {
      if (closed || !drive || blocked) {
        error('文件通道尚不可写，请检查连接及文件权限')
        return
      }
      if (
        files.length + history.filter(pending).length > maxTasks ||
        files.some(f => !allowedFilename(f.name) || f.size > perFile)
      ) {
        error('每次最多 32 项，单文件最大 500 MiB，文件名须符合 Windows 规则')
        return
      }
      for (const file of files) uploadQueue.push({ file, task: create(file.name, '上传', file.size) })
      uploadNext()
    }
  }
}
