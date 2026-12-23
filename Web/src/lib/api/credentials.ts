import catalog from '../../../../Plugins/ExtraConnection/dbx/catalog.json'
import { OpTokenScopes } from '@/security/op-token-scopes'
import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'
import { silentOperationToken } from './silent-operation'

export const credentialProtocols = [
  ...['ssh', 'rdp', 'vnc', 'telnet', 'ftp', 'sftp', 'smb', 'winrm'].map(value => ({
    value,
    label: value.toUpperCase()
  })),
  ...catalog.profiles
    .filter(profile => profile.networkOnly)
    .map(profile => ({ value: `db:${profile.id}`, label: profile.label }))
]
export const categories: Record<string, string> = {
  'device-auth': '设备连接信息',
  'ssh-key': 'SSH 凭据',
  other: '其他',
  'account-template': '账户模板'
}
export const modes: Record<string, string> = {
  password: '密码',
  private_key: 'SSH 私钥',
  telnet_password: 'Telnet 密码',
  negotiate: 'NTLM/Kerberos',
  certificate: '证书'
}
export function allowedModes(protocol: string) {
  return [
    'password',
    ...(protocol === 'rdp' ? ['negotiate', 'certificate'] : []),
    ...(['ssh', 'sftp'].includes(protocol) ? ['private_key'] : []),
    ...(protocol === 'telnet' ? ['telnet_password'] : [])
  ]
}
export type CredentialScope = 'accounts' | 'templates'
export interface Credential {
  id: string
  category: string
  protocol: string
  authType: string
  name: string
  username: string
  description: string
  readonly updatedAt?: number
}
export type CredentialPatch = Partial<Omit<Credential, 'id' | 'updatedAt'>> & { password?: string; privateKey?: string }
const endpoint = '/my-assets/credentials'
export async function listCredentials(
  query: {
    scope: CredentialScope
    page: number
    pageSize: number
    keyword: string
    protocol: string
    category: string
  },
  signal: AbortSignal
) {
  const { items: list, total } = await http.get<{ items: Credential[]; total: number }>(endpoint, { query, signal })
  return { list, total }
}
export async function saveCredential(
  action: 'create' | 'update' | 'delete',
  id: string,
  patch: CredentialPatch,
  session: string | null,
  additionalIds: string[] = []
) {
  const scope = {
    create: OpTokenScopes.assetsCredentialCreate,
    update: OpTokenScopes.assetsCredentialUpdate,
    delete: OpTokenScopes.assetsCredentialDelete
  }[action]
  const opToken = await silentOperationToken(scope, session)
  if (session !== getSessionId()) throw new Error('登录身份已变更')
  const options = { silent: true }
  if (action === 'create') return http.post<Credential>(endpoint, { ...patch, type: patch.authType, opToken }, options)
  const target = `${endpoint}/${encodeURIComponent(id)}`
  if (action === 'delete')
    return http.del<{ message: string }>(target, { ...options, body: { opToken, additionalIds } })
  return http.put<Credential>(target, { ...patch, id, opToken, additionalIds }, options)
}
