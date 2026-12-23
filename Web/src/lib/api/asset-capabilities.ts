import { getSessionSignal } from '@/lib/auth-session'
import { http } from '@/lib/http'
import { OpTokenScopes } from '@/security/op-token-scopes'
import { silentOperationToken } from './silent-operation'

const endpoint = '/my-assets/capabilities'

export type CapabilityRequest = {
  kind: 'delegation' | 'work_order'
  device: string
  partner: string
  action: 'read' | 'connect'
  protocol: string
  minutes: number
  reason: string
}

export type CapabilityTicket = Pick<CapabilityRequest, 'kind' | 'device' | 'action' | 'protocol' | 'reason'> & {
  id: string
  issuer: string
  executor: string
  canApprove: boolean
  state: 'pending' | 'approved' | 'expired' | 'closed' | 'invalid'
  expiresAt: string
}

export function listCapabilities(after: string | undefined, signal: AbortSignal) {
  return http.get<CapabilityTicket[]>(endpoint, { query: { after }, signal, silent: true })
}

export async function createCapability(session: string | null, request: CapabilityRequest) {
  const signal = getSessionSignal()
  const opToken = await silentOperationToken(OpTokenScopes.assetCapabilityIssue, session, signal)
  return http.post<string>(endpoint, { ...request, opToken }, { signal, silent: true })
}

export async function changeCapability(
  session: string | null,
  id: string,
  decision: 'approve' | 'close',
  reason: string
) {
  const signal = getSessionSignal()
  const prefix =
    decision === 'approve' ? OpTokenScopes.assetCapabilityApprovePrefix : OpTokenScopes.assetCapabilityClosePrefix
  const opToken = await silentOperationToken(`${prefix}${id}`, session, signal)
  return http.post<boolean>(
    `${endpoint}/${encodeURIComponent(id)}/${decision}`,
    { reason, opToken },
    { signal, silent: true }
  )
}
