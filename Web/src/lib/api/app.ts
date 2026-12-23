import { http, downloadFile } from '@/lib/http'
import type { PageResp } from './types'

/** `DisEnableStatusEnum`: 1 启用, 2 禁用. */
export type AppStatus = 1 | 2

/**
 * One row of `GET /open/app`.
 */
export interface AppResp {
  id: string | number
  name: string
  accessKey: string
  expireTime: string | null
  status: AppStatus
  description: string | null
  createUserString: string | null
  createTime: string
  updateUserString: string | null
  updateTime: string | null
  disabled: boolean | null
}

export type AppPageQuery = {
  page: number
  size: number
  /** Keyword matched against name and description. */
  description?: string
  status?: AppStatus
  sort?: string
}

/** One page of apps. */
export function listApps(query: AppPageQuery, signal?: AbortSignal) {
  return http.get<PageResp<AppResp>>('/open/app', { query, signal })
}

/** Every app matching the filter, as a file download. */
export function exportApps(query: Omit<AppPageQuery, 'page' | 'size'>) {
  return downloadFile('/open/app/export', query)
}

/** One app's full record. */
export type AppDetailResp = AppResp & { issuance: string | null }

export function getApp(id: string | number, signal?: AbortSignal) {
  return http.get<AppDetailResp>(`/open/app/${id}`, { signal })
}

/**
 * The body of `POST /open/app` and `PUT /open/app/{id}`.
 */
export type AppReq = {
  name: string
  expireTime?: string | null
  status: AppStatus
  description?: string
}

export function updateApp(id: string | number, body: AppReq) {
  return http.put<void>(`/open/app/${id}`, body)
}

/** 新密钥只随创建或轮换响应返回一次。 */
export async function createApp(body: {
  name: string
  description?: string
  expiresAtMs?: number | null
  opToken: string
}) {
  return issuedSecret(await http.post<AppSecretResp>('/open/app', body, { skipAuthRefresh: true }))
}

/**
 * Deletes one app.
 */
export function deleteApp(id: string | number) {
  return http.del<void>('/open/app', { body: { ids: [id] } })
}

/**
 * Batch deletes multiple apps.
 */
export function deleteApps(ids: (string | number)[]) {
  return http.del<void>('/open/app', { body: { ids } })
}

/** 只在创建或轮换成功后交给当前会话的确认弹窗，不能进入查询缓存。 */
export interface AppSecretResp {
  id: string
  accessKey: string
  secretKey: string
  issuance: string
}

function issuedSecret(response: AppSecretResp | null | undefined): AppSecretResp {
  if (
    typeof response?.id !== 'string' ||
    !response.id ||
    typeof response.accessKey !== 'string' ||
    !response.accessKey ||
    typeof response.secretKey !== 'string' ||
    typeof response.issuance !== 'string' ||
    !/^[a-f0-9]{64}$/.test(response.issuance) ||
    !response.secretKey
  ) {
    throw new Error('没有收到新密钥，请核对应用状态后再决定是否轮换。')
  }
  return { id: response.id, accessKey: response.accessKey, secretKey: response.secretKey, issuance: response.issuance }
}

/** 轮换后仅本次响应携带新密钥。 */
export async function resetAppSecret(id: string | number, opToken: string) {
  return issuedSecret(await http.patch<AppSecretResp>(`/open/app/${id}/secret`, { opToken }, { skipAuthRefresh: true }))
}

export function disableAppKey(id: string | number, opToken: string) {
  return http.post<{ disabled: boolean }>(`/open/app/${id}/disable`, { opToken }, { skipAuthRefresh: true })
}

export { appKeys } from '@/lib/query-keys'
