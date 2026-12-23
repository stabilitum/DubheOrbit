import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'

/** 操作票据仅用于当前会话和指定用途，服务端执行操作时原子消费。 */
export function operationAuthorization(session: string | null) {
  async function authorize(scope: string, signal?: AbortSignal) {
    if (!session || session !== getSessionId()) throw new Error('登录身份已变更')
    const { authorizationToken } = await http.post<{ authorizationToken: string }>(
      '/auth/authorize',
      { scope, authMode: 'silent' },
      { silent: true, signal }
    )
    if (!authorizationToken || session !== getSessionId()) throw new Error('登录身份已变更')
    return authorizationToken
  }
  return { ready: Boolean(session && session === getSessionId()), authorize }
}
