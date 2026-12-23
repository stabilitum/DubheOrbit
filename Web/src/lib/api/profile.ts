import { OpTokenScopes } from '@/security/op-token-scopes'
import { http } from '@/lib/http'

import { getSessionId, getSessionSignal } from '@/lib/auth-session'
import { silentOperationToken } from './silent-operation'

export interface SelfProfile {
  id: string
  username: string
  avatar: string | null
  nickname: string | null
  defaultTenantCode: string | null
  currentPackageName: string | null
  emergencyReviewer: boolean
  email: string | null
  phone: string | null
  roles: string[]
  createTime: string
}

export function readSelfProfile(signal: AbortSignal) {
  return http.get<SelfProfile>('/user-center/info', { signal })
}

/** 旧密验证与改密由服务端执行，请求层将全部字段一起封装为 JWE。 */
export async function updatePassword(fields: { oldPassword: string; newPassword: string; confirmPassword: string }) {
  const session = getSessionId()
  const opToken = await silentOperationToken(OpTokenScopes.userCenterPasswordChange, session)
  if (!session || session !== getSessionId()) throw new Error('登录身份已变更')
  return http.post('/user-center/change-password', { ...fields, opToken }, { silent: true, skipAuthRefresh: true })
}

/** 联系字段传 null 表示清空；改名后由服务端撤销原会话。 */
export async function updateSelfProfile(
  fields: Pick<SelfProfile, 'username' | 'nickname' | 'email' | 'phone'> & { defaultTenantCode?: string },
  session: string
) {
  const opToken = await silentOperationToken(OpTokenScopes.userCenterProfileUpdate, session)
  if (session !== getSessionId()) throw new Error('登录身份已变更')
  return http.post('/user-center/info', { ...fields, opToken }, { silent: true })
}

/** 头像只从本人资料接口回读；上传仍需本次会话的一次性操作授权。 */
export async function uploadSelfAvatar(file: File, session: string) {
  const signal = getSessionSignal()
  const token = await silentOperationToken(OpTokenScopes.userCenterProfileUpdate, session, signal)
  if (getSessionId() !== session) throw new Error('登录身份已变更')
  const form = new FormData()
  form.append('op_token', token)
  form.append('file', file)
  return http.upload<{ avatar: string }>('/user-center/upload-avatar', form, signal)
}
