import { http } from '@/lib/http'
import { isTerminalSessionId } from '@/lib/terminal-protocol'

const maxFile = 500 * 1024 * 1024
const encoder = new TextEncoder()
export type FileEntry = { name: string; directory: boolean; size: number }
type TransferItem = { path: string; file?: File }
type Reply = { ok: boolean; entries?: FileEntry[]; size?: number; forwarded?: number | null }

export function childPath(base: string, name: string) {
  const path = base === '.' ? name : `${base}/${name}`
  if (
    !name ||
    name === '.' ||
    name === '..' ||
    /[/\\:]/.test(name) ||
    encoder.encode(name).length > 255 ||
    encoder.encode(path).length > 4096 ||
    Array.from(name).some(c => c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127)
  )
    throw new Error('文件名或路径无效')
  return path
}

async function call(
  session: string,
  action: string,
  path: string,
  signal: AbortSignal,
  file?: File,
  transferId?: string
) {
  if (!isTerminalSessionId(session)) throw new Error('会话标识无效')
  signal.throwIfAborted()
  const form = new FormData()
  form.append('operation', JSON.stringify({ action, path, size: file?.size ?? 0, transferId }))
  if (file) form.append('file', file)
  const url = `/remote/sessions/${encodeURIComponent(session)}/files`
  const reply = file
    ? await http.upload<Reply>(url, form, signal)
    : await http.post<Reply>(url, form, { signal, silent: true, skipAuthRefresh: true })
  signal.throwIfAborted()
  if (reply?.ok !== true || (file && reply.size !== file.size)) throw new Error('远端未确认写入')
  return reply
}

export async function listDirectory(session: string, path: string, signal: AbortSignal) {
  const { entries } = await call(session, 'list', path, signal)
  if (!Array.isArray(entries)) throw new Error('远端目录回执不完整')
  for (const entry of entries) {
    if (
      !entry ||
      typeof entry.name !== 'string' ||
      typeof entry.directory !== 'boolean' ||
      !Number.isSafeInteger(entry.size) ||
      entry.size < 0
    )
      throw new Error('远端目录条目无效')
    childPath(path, entry.name)
  }
  return entries.sort((a, b) => Number(b.directory) - Number(a.directory) || a.name.localeCompare(b.name))
}

/** 读取执行器套接字已接收的字节数；进度接口故障不改变上传本身的结果。 */
async function uploadWithProgress(
  session: string,
  path: string,
  file: File,
  signal: AbortSignal,
  report: (bytes: number) => void
) {
  const id = crypto.randomUUID()
  const polling = new AbortController()
  const lifetime = AbortSignal.any([signal, polling.signal])
  let previous = 0
  async function poll() {
    if (lifetime.aborted) return
    try {
      const { forwarded } = await call(session, 'progress', '.', lifetime, undefined, id)
      if (
        typeof forwarded === 'number' &&
        Number.isSafeInteger(forwarded) &&
        forwarded > previous &&
        forwarded <= file.size
      ) {
        previous = forwarded
        report(forwarded)
      }
    } catch {
      // 进度是旁路读数；是否成功仍取决于原上传请求的远端回执。
    }
    if (!lifetime.aborted && previous < file.size) timer = setTimeout(() => void poll(), 1500)
  }
  let timer = setTimeout(() => void poll(), 1500)
  try {
    await call(session, 'upload', path, signal, file, id)
  } finally {
    polling.abort()
    clearTimeout(timer)
  }
}

/** 先收集相对路径，包含空目录；同一批次固定目标目录，进度只计入远端已确认的项目。 */
export async function transferEntries(
  session: string,
  base: string,
  items: Array<File | FileSystemEntry>,
  signal: AbortSignal,
  progress: (name: string, confirmed: number, total: number) => void,
  bytes?: (forwarded: number, size: number) => void
) {
  const plan: TransferItem[] = []
  async function walk(item: File | FileSystemEntry, parent: string) {
    signal.throwIfAborted()
    const path = childPath(parent, item.name)
    if (plan.length >= 10000) throw new Error('每批最多支持 10000 个文件和目录')
    if (item instanceof File || item.isFile) {
      const file =
        item instanceof File
          ? item
          : await new Promise<File>((ok, fail) => (item as FileSystemFileEntry).file(ok, fail))
      if (file.size > maxFile) throw new Error(`单个文件不能超过 500 MiB：${path}`)
      plan.push({ path, file })
    } else if (item.isDirectory) {
      plan.push({ path })
      const reader = (item as FileSystemDirectoryEntry).createReader()
      for (;;) {
        signal.throwIfAborted()
        const children = await new Promise<FileSystemEntry[]>((ok, fail) => reader.readEntries(ok, fail))
        if (!children.length) break
        for (const child of children) await walk(child, path)
      }
    } else throw new Error('不支持该文件类型')
  }
  for (const item of items) await walk(item, base)
  for (const [i, item] of plan.entries()) {
    signal.throwIfAborted()
    progress(item.path, i, plan.length)
    if (bytes && item.file && item.file.size > 0) {
      const file = item.file
      bytes(0, file.size)
      await uploadWithProgress(session, item.path, file, signal, forwarded => bytes(forwarded, file.size))
    } else {
      await call(session, item.file ? 'upload' : 'mkdir', item.path, signal, item.file)
    }
    progress(item.path, i + 1, plan.length)
  }
}
