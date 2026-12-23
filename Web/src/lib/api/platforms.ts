import { getSessionId } from '@/lib/auth-session'
import { OpTokenScopes } from '@/security/op-token-scopes'
import { silentOperationToken } from './silent-operation'
import { http } from '@/lib/http'

export type ProbePolicy = Record<'tcp' | 'http' | 'arp' | 'udp' | 'syn', boolean>
export type ProbeConfig = ProbePolicy & { httpPort: number; https: boolean; udpPort: number }
export type DeviceMethod = { protocol: string; port: number; options?: Record<string, string> }

export interface PlatformPreset {
  preferred?: boolean
  name: string
  defaults: {
    systemType?: string
    protocol?: string
    groupId?: string
    groupName?: string
    description?: string
    rdpValidateCertificate?: boolean
    ownerId?: string | null
    nodeId?: string | null
    probeConfig?: ProbeConfig | null
    monitoring?: ({ enabled: boolean } & Record<string, unknown>) | null
    layout?: { methods: DeviceMethod[]; accounts: string[] }
  }
}

export function listPlatforms(signal: AbortSignal) {
  return http.get<PlatformPreset[]>('/my-assets/platforms', { signal })
}

export type PlatformAction = 'describe' | 'delete'
export async function changePlatforms(
  names: string[],
  action: PlatformAction,
  description: string,
  session: string | null
) {
  const opToken = await silentOperationToken(OpTokenScopes.assetsPlatformWrite, session)
  if (getSessionId() !== session) throw new Error('登录身份已变更')
  const changed = await http.post<number>(
    '/my-assets/platforms/batch',
    {
      names,
      action,
      ...(action === 'describe' ? { description } : {}),
      opToken
    },
    { silent: true }
  )
  if (changed !== names.length) throw new Error('服务端未确认全部变更，请刷新后核对')
}

export async function savePlatform(preset: PlatformPreset, action: 'update' | 'create', session: string | null) {
  const opToken = await silentOperationToken(OpTokenScopes.assetsPlatformWrite, session)
  if (!session || getSessionId() !== session) throw new Error('登录身份已变更')
  const defaults = { ...preset.defaults }
  if (defaults.groupId) delete defaults.groupName
  const body = { name: preset.name, defaults, action, opToken }
  if ((await http.post<boolean>('/my-assets/platforms', body, { silent: true })) !== true)
    throw new Error('服务端未确认保存，请刷新后核对')
}

export async function setPreferredPlatform(
  systemType: string,
  previous: string | null,
  next: string | null,
  session: string | null
) {
  const opToken = await silentOperationToken(OpTokenScopes.assetsPlatformWrite, session)
  if (!session || getSessionId() !== session) throw new Error('登录身份已变更')
  const body = { systemType, previous, next, opToken }
  const saved = await http.post<boolean>('/my-assets/platforms/default', body, { silent: true })
  if (saved !== true) throw new Error('服务端未确认保存，请刷新后核对')
}
