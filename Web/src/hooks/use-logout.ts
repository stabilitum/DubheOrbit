import { useNavigate } from '@tanstack/react-router'

import { toast } from '@/components/ui/toast'
import { getSessionId } from '@/lib/auth-session'
import { reportError } from '@/lib/http'
import { useAuthStore } from '@/stores/auth/auth-provider'

interface LogoutOptions {
  revokeOnServer?: boolean
}

export function useLogout() {
  const navigate = useNavigate()
  const logout = useAuthStore(state => state.logout)
  const clearLocalSession = useAuthStore(state => state.clearLocalSession)

  return async ({ revokeOnServer = true }: LogoutOptions = {}) => {
    if (revokeOnServer) {
      try {
        if (!(await logout()) || getSessionId() !== null) return false
      } catch (error) {
        reportError(error, '退出失败，请重试')
        return false
      }
    } else {
      clearLocalSession()
    }
    await navigate({ to: '/auth/login', replace: true })
    if (revokeOnServer) toast.add({ title: '已退出登录', type: 'success' })
    return true
  }
}
