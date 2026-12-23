import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'
import { chooseRecordingFile, writeRecordingFile } from './recording-file'
import { silentOperationToken } from './silent-operation'

export type Cursor = { object: string; ordinal: number }
export type AuditRow = Cursor & {
  kind: string
  direction: string
  timestampMs: number
  completeness: string
  bodyAvailable: boolean
  detailAvailable: boolean
  body?: string
  reason?: string
  firstFrame?: number
  endFrameExclusive?: number
}
export type AuditPage = { events: AuditRow[]; coverage: string; next: Cursor | null }
export type Detail = {
  body?: string | null
  fileName?: string
  mimeType?: string
  fileBytes?: number | null
  firstFrame?: number
  endFrameExclusive?: number
  metadataOnly?: boolean
  reason?: string
}
const path = (id: string) => `/remote/recordings/${encodeURIComponent(id)}/audit`

export async function auditPage(id: string, session: string, signal: AbortSignal, cursor?: Cursor) {
  const scope = `remote.recording.audit.view:${id}` as const
  if (getSessionId() !== session) throw new Error('登录身份已变更')
  signal.throwIfAborted()
  const authorizationToken = await silentOperationToken(scope, session, signal)
  signal.throwIfAborted()
  if (!authorizationToken || getSessionId() !== session) throw new Error('审计授权已失效')
  const page = await http.post<AuditPage>(path(id), { ...cursor, authorizationToken }, { signal, silent: true })
  signal.throwIfAborted()
  if (getSessionId() !== session) throw new Error('登录身份已变更')
  return page
}

export function fileName(encoded: string | null) {
  try {
    const decoded = new TextDecoder('utf-8', { fatal: true }).decode(
      Uint8Array.from(atob(encoded ?? ''), ch => ch.charCodeAt(0))
    )
    return safeName(decoded)
  } catch {
    return '审计文件'
  }
}

function safeName(decoded: string) {
  const leaf = decoded.split(/[\\/]/).pop()?.trim()
  if (
    !leaf ||
    new TextEncoder().encode(leaf).length > 240 ||
    Array.from(leaf).some(ch => ch.charCodeAt(0) < 32 || ch.charCodeAt(0) === 127) ||
    /[<>:"|?*\u202a-\u202e\u2066-\u2069]/u.test(leaf) ||
    leaf.endsWith('.') ||
    /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(leaf)
  ) {
    return '审计文件'
  }
  return leaf
}

export type AuditFileDestination = { name?: string; bytes?: number | null }

export async function readAuditEvent(
  id: string,
  session: string,
  row: Cursor,
  purpose: 'view' | 'copy' | 'download',
  signal: AbortSignal,
  saveAs?: AuditFileDestination
) {
  signal.throwIfAborted()
  if (getSessionId() !== session) throw new Error('登录身份已变更')
  const destination =
    purpose === 'download' && saveAs ? await chooseRecordingFile(safeName(saveAs.name ?? '审计文件')) : null
  signal.throwIfAborted()
  const authorizationToken = await silentOperationToken(
    `remote.recording.audit.${purpose}:${id}:${row.object}:${row.ordinal}`,
    session,
    signal
  )
  const url = `${path(id)}/${encodeURIComponent(row.object)}/body`
  const request = { authorizationToken, ordinal: row.ordinal, purpose }
  signal.throwIfAborted()
  if (getSessionId() !== session) throw new Error('登录身份已变更')
  if (purpose !== 'download') {
    const detail = await http.post<Detail>(url, request, { signal, silent: true })
    signal.throwIfAborted()
    if (getSessionId() !== session) throw new Error('登录身份已变更')
    return detail
  }
  if (destination) {
    await http.postFileTo(url, { ...request, binary: true }, signal, async (response, lifetime) => {
      const declared = response.headers.get('Content-Length')
      const bytes = declared === null ? saveAs?.bytes : /^\d+$/.test(declared) ? Number(declared) : NaN
      if (
        !response.body ||
        bytes == null ||
        !Number.isSafeInteger(bytes) ||
        bytes < 0 ||
        bytes > 500 * 1024 * 1024 ||
        (saveAs?.bytes != null && bytes !== saveAs.bytes)
      ) {
        await response.body?.cancel()
        throw new Error('审计文件大小无效')
      }
      await writeRecordingFile(response.body, destination, lifetime, bytes)
    })
    return {} as Detail
  }
  const file = await http.postFile(url, { ...request, binary: true }, signal)
  signal.throwIfAborted()
  if (getSessionId() !== session) throw new Error('登录身份已变更')
  const href = URL.createObjectURL(file.blob)
  const link = document.createElement('a')
  try {
    link.href = href
    link.download = fileName(file.encodedName)
    document.body.append(link)
    link.click()
  } finally {
    link.remove()
    setTimeout(() => URL.revokeObjectURL(href), 0)
  }
  return {} as Detail
}
