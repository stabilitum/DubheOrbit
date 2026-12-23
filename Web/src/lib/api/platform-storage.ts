import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'
import { OpTokenScopes } from '@/security/op-token-scopes'
import { silentOperationToken } from './silent-operation'

export const storageKinds = ['LOCAL', 'S3', 'SFTP', 'WEBDAV', 'BACKUP_NODE'] as const
export interface StorageTarget {
  name: string
  kind: (typeof storageKinds)[number]
  endpoint: string | null
  basePath: string
  credentialConfigured: boolean
  enabled: boolean
}
export interface StoragePolicy {
  name: string
  namespace: string
  retentionDays: number | null
  maxRetries: number
  retryBaseSeconds: number
  targets: { targetName: string; required: boolean; priority: number }[]
}
export interface StorageConfiguration {
  targets: StorageTarget[]
  policies: StoragePolicy[]
}
export type TargetInput = Omit<StorageTarget, 'credentialConfigured'> & { credentialRef: string | null }
export const getStorageConfiguration = (signal: AbortSignal) =>
  http.get<StorageConfiguration>('/storage/configuration', { signal })

type Write =
  | { path: 'targets'; data: TargetInput }
  | { path: 'policies'; data: StoragePolicy }
  | { path: 'replicas/format'; data: { policy: string; target: string } }
/** 操作票据只绑定这一次写入，切换身份后不再提交。 */
export async function writeStorage(session: string | null, { path, data }: Write) {
  const opToken = await silentOperationToken(OpTokenScopes.storageConfigWrite, session)
  if (session !== getSessionId()) throw new Error('登录身份已变更')
  return http.post(`/storage/${path}`, { ...data, opToken }, { silent: true, skipAuthRefresh: true })
}
