import { toast } from '@/components/ui/toast'

import type { ApiResponse } from './api/types'
import { clearSession, getAuthGeneration, getSessionId, getSessionSignal } from './auth-session'
import { readScreenLock, writeScreenLock } from './screen-lock'
import { encryptRequestBody, fetchPublicKey } from './jwe-request'

/** Base used for the WebSocket endpoint, which does not share the `http` client. */
export const API_BASE_URL = '/api/v1'
const BASE_URL = API_BASE_URL
const REQUEST_TIMEOUT_MS = 30_000

const LOGIN_PATH = '/auth/login'
const SESSION_EXPIRED_MESSAGE = '登录状态已失效，请重新登录'
const SESSION_CHANGED_MESSAGE = '登录状态已变更，请重试'
const NETWORK_ERROR_MESSAGE = '网络连接失败，请检查您的网络'

const STATUS_MESSAGE: Partial<Record<number, string>> = {
  400: '请求错误（400）',
  401: SESSION_EXPIRED_MESSAGE,
  403: '拒绝访问（403）',
  404: '请求出错（404）',
  408: '请求超时（408）',
  500: '服务器错误（500）',
  502: '网络错误（502）',
  503: '服务不可用（503）',
  504: '网络超时（504）'
}

export type Query = Record<string, string | number | boolean | null | undefined>
type ErrorDetails = { code?: string; status?: number }
type MessagePayload = { msg?: string; message?: string }
type SessionExpiredHandler = (message: string) => void
type ForbiddenHandler = () => void

export class ApiError extends Error {
  readonly code?: string
  readonly status?: number
  notified = false

  constructor(message: string, options: ErrorDetails = {}) {
    super(message)
    this.name = 'ApiError'
    this.code = options.code
    this.status = options.status
  }
}

export interface RequestOptions extends Omit<RequestInit, 'body' | 'method'> {
  body?: unknown
  query?: Query
  skipAuthRefresh?: boolean
  silent?: boolean
}

let sessionExpiredHandler: SessionExpiredHandler | null = null
let forbiddenHandler: ForbiddenHandler | null = null
let expiredGeneration: number | undefined

const timeoutSignal = () => AbortSignal.timeout(REQUEST_TIMEOUT_MS)

export function setSessionExpiredHandler(handler: SessionExpiredHandler | null) {
  sessionExpiredHandler = handler
}

export function setForbiddenHandler(handler: ForbiddenHandler | null) {
  forbiddenHandler = handler
}

function messageOf(payload: MessagePayload | null | undefined, fallback: string) {
  return payload?.msg || payload?.message || fallback
}

function fail(message: string, options: ErrorDetails = {}, silent = false) {
  const error = new ApiError(message, options)

  if (!silent) {
    error.notified = true
    toast.add({ title: message, type: 'error' })
  }

  return error
}

export function reportError(error: unknown, fallback = '操作失败，请重试') {
  if (error instanceof ApiError && error.notified) {
    return
  }

  toast.add({ title: error instanceof Error ? error.message : fallback, type: 'error' })
}

function sessionChangedError() {
  return new ApiError(SESSION_CHANGED_MESSAGE, { code: 'SESSION_CHANGED', status: 401 })
}

function assertGeneration(generation: number) {
  if (generation !== getAuthGeneration()) {
    throw sessionChangedError()
  }
}

function buildUrl(path: string, query?: Query, base = BASE_URL) {
  const url = `${base}${path}`

  if (!query) {
    return url
  }

  const search = new URLSearchParams()

  for (const [key, value] of Object.entries(query)) {
    if (value !== null && value !== undefined) {
      search.set(key, String(value))
    }
  }

  const queryString = search.toString()
  return queryString ? `${url}?${queryString}` : url
}

function buildHeaders(extra?: HeadersInit) {
  const headers = new Headers(extra)
  headers.delete('Authorization')
  headers.delete('X-Tenant-Id')
  headers.delete('X-Tenant-Code')
  const view = getSessionId()
  if (view) headers.set('X-ADMS-Session-View', view)
  else headers.delete('X-ADMS-Session-View')
  headers.set('X-Requested-With', 'XMLHttpRequest')
  headers.set('X-Request-ID', crypto.randomUUID())
  headers.set('Accept', 'application/json')
  return headers
}

async function readPayload<T>(response: Response) {
  return (await response.json().catch(() => null)) as ApiResponse<T> | null
}

async function throwSessionExpired(response: Response, generation: number): Promise<never> {
  assertGeneration(generation)

  const payload = await readPayload<unknown>(response)
  const message = messageOf(payload, SESSION_EXPIRED_MESSAGE)

  // The session-expired handler already toasts once; the thrown error is pre-marked
  // `notified` so fail()/reportError() suppress the second toast downstream.
  assertGeneration(generation)
  if (generation !== expiredGeneration) {
    if (sessionExpiredHandler) sessionExpiredHandler(message)
    else clearSession()
    expiredGeneration = getAuthGeneration()
  }
  const error = new ApiError(message, { status: 401 })
  error.notified = true
  throw error
}

/** Options of an external GET; `baseUrl` is the service origin, the path is appended to it. */
export interface RawRequestOptions {
  readonly baseUrl: string
  readonly query?: Query
  readonly signal?: AbortSignal
  /** Exposes the X-Data-Source style hints the service sends alongside the body. */
  readonly onResponse?: (response: Response) => void
}

/**
 * Anonymous external GET: the response body is the payload itself.
 *
 * The Admin session never applies to another origin, so no Authorization / X-Tenant-Id header is
 * sent, cookies are omitted, and a 401/403 is a plain failure here — refreshing would only touch
 * a session this service does not know about. Timeout, AbortSignal merging and error reporting
 * behave like the envelope path; errors stay silent because the caller renders its own error state.
 */
export async function getRaw<T>(path: string, options: RawRequestOptions): Promise<T> {
  const { baseUrl, query, signal: callerSignal, onResponse } = options
  const timeout = timeoutSignal()
  const signal = callerSignal ? AbortSignal.any([callerSignal, timeout]) : timeout
  const base = baseUrl.replace(/\/+$/, '')

  let response: Response
  try {
    response = await fetch(buildUrl(path, query, base), { method: 'GET', credentials: 'omit', signal })
  } catch (error) {
    if (callerSignal?.aborted) {
      throw error
    }

    if (timeout.aborted) {
      throw fail(STATUS_MESSAGE[408] ?? NETWORK_ERROR_MESSAGE, { status: 408 }, true)
    }

    throw fail(NETWORK_ERROR_MESSAGE, {}, true)
  }

  onResponse?.(response)

  // A failing response is reported by status: an HTML 502 or an empty 403 has no JSON body, and
  // reading it first would turn a clear HTTP error into a parse error.
  if (!response.ok) {
    throw fail(STATUS_MESSAGE[response.status] ?? `请求失败（${response.status}）`, { status: response.status }, true)
  }

  // Reading the body is still cancellable: an abort or a timeout during the read must surface as
  // such instead of being reported as a malformed body.
  try {
    return (await response.json()) as T
  } catch (error) {
    if (callerSignal?.aborted) {
      throw error
    }

    if (timeout.aborted) {
      throw fail(STATUS_MESSAGE[408] ?? NETWORK_ERROR_MESSAGE, { status: 408 }, true)
    }

    // A truncated stream rejects with a TypeError too; only a real parse failure is a format error.
    if (error instanceof SyntaxError) {
      throw fail(`响应格式异常（${response.status}）`, { status: response.status }, true)
    }

    throw fail(NETWORK_ERROR_MESSAGE, { status: response.status }, true)
  }
}

async function send<T>(
  method: string,
  path: string,
  options: RequestOptions = {},
  decodeFile?: (response: Response, signal: AbortSignal) => Promise<T>,
  upload = false
): Promise<T> {
  const generation = getAuthGeneration()
  assertGeneration(generation)

  const { body, query, skipAuthRefresh, silent, headers, ...init } = options
  const databaseOperation = method === 'POST' && /^\/remote\/database-tabs\/[a-f0-9-]{36}$/.test(path)
  const timeout = databaseOperation
    ? AbortSignal.timeout(125_000)
    : decodeFile
      ? AbortSignal.timeout(3_600_000)
      : upload
        ? AbortSignal.timeout(900_000)
        : timeoutSignal()
  // A caller-provided signal cancels the request too, but the request timeout still applies.
  const lifetime = getSessionSignal()
  const signal = AbortSignal.any(init.signal ? [init.signal, timeout, lifetime] : [timeout, lifetime])

  const url = buildUrl(path, query)
  const target = new URL(url, window.location.origin)
  if (target.origin !== window.location.origin || !target.pathname.startsWith(`${BASE_URL}/`) || target.hash) {
    throw new ApiError('请求地址无效')
  }
  const requestHeaders = buildHeaders(headers)
  let data: BodyInit | undefined
  if (method !== 'GET' && method !== 'HEAD') {
    const csrf = /(?:^|;\s*)XSRF-TOKEN=([^;]+)/.exec(document.cookie)?.[1]
    if (csrf) requestHeaders.set('X-CSRF-Token', decodeURIComponent(csrf))
    if (body instanceof FormData) {
      data = body
      requestHeaders.delete('Content-Type')
    } else {
      data = await encryptRequestBody(
        body,
        {
          method,
          path: target.pathname.slice(BASE_URL.length) + target.search,
          requestId: requestHeaders.get('X-Request-ID')!
        },
        await fetchPublicKey()
      )
      requestHeaders.set('Content-Type', 'application/jose')
    }
  }
  assertGeneration(generation)
  let response: Response
  try {
    response = await fetch(url, {
      ...init,
      method,
      credentials: 'same-origin',
      redirect: 'error',
      cache: 'no-store',
      headers: requestHeaders,
      body: data,
      signal
    })
  } catch (error) {
    assertGeneration(generation)
    if (init.signal?.aborted) throw error
    throw fail(timeout.aborted ? '请求超时' : NETWORK_ERROR_MESSAGE, {}, silent)
  }
  assertGeneration(generation)
  if (response.status === 401 && !skipAuthRefresh && path !== LOGIN_PATH) {
    return throwSessionExpired(response, generation)
  }

  if (response.status === 423) {
    const session = getSessionId()
    if (session && !readScreenLock(session)) writeScreenLock(session)
  }
  if (response.status === 403) {
    forbiddenHandler?.()
  }

  if (decodeFile && response.ok) {
    if (response.headers.get('Content-Type')?.split(';')[0].trim() !== 'application/octet-stream') {
      throw fail('下载响应格式错误', { status: response.status }, silent)
    }
    const file = await decodeFile(response, signal)
    assertGeneration(generation)
    signal.throwIfAborted()
    return file
  }
  const payload = await readPayload<T>(response)
  assertGeneration(generation)
  const message = messageOf(payload, STATUS_MESSAGE[response.status] ?? `请求失败（${response.status}）`)

  if (!payload) {
    throw fail(message, { status: response.status }, silent)
  }

  if (!response.ok || payload.code !== 0) {
    throw fail(message, { code: String(payload.code), status: response.status }, silent)
  }

  return payload.data
}

function readDownloadFilename(header: string | null) {
  if (!header) {
    return null
  }

  const raw = /filename\*=UTF-8''([^;]+)/i.exec(header)?.[1] ?? /filename="?([^";]+)"?/i.exec(header)?.[1]

  if (!raw) {
    return null
  }

  try {
    return decodeURIComponent(raw)
  } catch {
    return raw
  }
}

export async function downloadFile(path: string, query?: Query) {
  const generation = getAuthGeneration()
  const target = new URL(buildUrl(path, query), window.location.origin)
  if (target.origin !== window.location.origin || !target.pathname.startsWith(`${BASE_URL}/`) || target.hash) {
    throw new ApiError('下载地址无效')
  }
  let response: Response
  try {
    response = await fetch(target, {
      credentials: 'same-origin',
      redirect: 'error',
      cache: 'no-store',
      headers: buildHeaders(),
      signal: AbortSignal.any([getSessionSignal(), timeoutSignal()])
    })
  } catch {
    assertGeneration(generation)
    throw fail(NETWORK_ERROR_MESSAGE)
  }
  assertGeneration(generation)
  if (response.status === 401) return throwSessionExpired(response, generation)

  if (response.status === 423) {
    const session = getSessionId()
    if (session && !readScreenLock(session)) writeScreenLock(session)
  }
  if (response.status === 403) {
    forbiddenHandler?.()
  }

  if (!response.ok) {
    throw fail(STATUS_MESSAGE[response.status] ?? `下载失败（${response.status}）`, { status: response.status })
  }

  if (response.headers.get('Content-Type')?.includes('application/json')) {
    const payload = await readPayload<unknown>(response)
    throw fail(messageOf(payload, '导出失败'), {
      code: String(payload?.code ?? response.status),
      status: response.status
    })
  }

  const blob = await response.blob()
  assertGeneration(generation)
  const url = URL.createObjectURL(blob)
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = readDownloadFilename(response.headers.get('Content-Disposition')) ?? 'download'
  document.body.append(anchor)
  anchor.click()
  anchor.remove()
  setTimeout(() => URL.revokeObjectURL(url), 0)
}

export const http = {
  upload: <T>(path: string, body: FormData, signal: AbortSignal) =>
    send<T>('POST', path, { body, signal, silent: true, skipAuthRefresh: true }, undefined, true),
  postFileTo: (
    path: string,
    body: unknown,
    signal: AbortSignal,
    write: (response: Response, signal: AbortSignal) => Promise<void>
  ) => send('POST', path, { body, signal, silent: true }, write),
  postFile: (path: string, body: unknown, signal: AbortSignal) =>
    send('POST', path, { body, signal }, async response => ({
      blob: await response.blob(),
      encodedName: response.headers.get('x-audit-filename')
    })),
  get: <T>(path: string, options?: RequestOptions) => send<T>('GET', path, options),
  post: <T>(path: string, body?: unknown, options?: RequestOptions) => send<T>('POST', path, { ...options, body }),
  put: <T>(path: string, body?: unknown, options?: RequestOptions) => send<T>('PUT', path, { ...options, body }),
  patch: <T>(path: string, body?: unknown, options?: RequestOptions) => send<T>('PATCH', path, { ...options, body }),
  del: <T>(path: string, options?: RequestOptions) => send<T>('DELETE', path, options)
}
