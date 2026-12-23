import { createContext, use, useEffect, useRef, useState } from 'react'

import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useNavigate, useRouter } from '@tanstack/react-router'
import { type StoreApi, useStore } from 'zustand'

import { toast } from '@/components/ui/toast'
import { getSessionStatus } from '@/lib/api/auth'
import { getSessionId } from '@/lib/auth-session'
import { readScreenLock, writeScreenLock } from '@/lib/screen-lock'
import { endSession } from '@/lib/end-session'
import { trackSessionActivity } from '@/lib/session-activity'
import { http, setForbiddenHandler, setSessionExpiredHandler } from '@/lib/http'
import { useTabsStore } from '@/stores/tabs'

import { createAuthStore, type AuthState } from './auth-store'

const AuthStoreContext = createContext<StoreApi<AuthState> | null>(null)

export function AuthStoreProvider({ children }: { children: React.ReactNode }) {
  const [store] = useState(() => createAuthStore())
  const navigate = useNavigate()
  const router = useRouter()
  const queryClient = useQueryClient()
  const resetTabs = useTabsStore(state => state.resetTabs)
  const passwordExpiryNotified = useRef<string | null>(null)

  const session = useStore(store, state => state.user?.sessionId)
  // 空闲页面也要移除已撤销的内容。只有下面的真实用户活动才允许延长会话。
  const workspace = useRef<{ session: string; revision: string } | null>(null)
  const status = useQuery({
    queryKey: ['session-status', session],
    queryFn: ({ signal }) => getSessionStatus(session!, signal),
    enabled: Boolean(session),
    staleTime: 0,
    refetchInterval: 15_000,
    refetchIntervalInBackground: true,
    refetchOnWindowFocus: 'always',
    refetchOnReconnect: 'always',
    retry: false
  })
  useEffect(() => {
    const revision = status.data?.workspaceRevision
    if (!session || !revision || session !== getSessionId()) return
    const previous = workspace.current
    workspace.current = { session, revision }
    if (previous?.session !== session || previous.revision === revision) return
    const filters = { predicate: (query: { queryKey: readonly unknown[] }) => query.queryKey[0] !== 'session-status' }
    void queryClient.resetQueries(filters)
  }, [session, status.data?.workspaceRevision, queryClient])

  useEffect(() => {
    if (!session) return
    return trackSessionActivity(
      signal => http.post<{ sessionIdleTimeoutSeconds: number }>('/auth/activity', {}, { signal, silent: true }),
      () => session === getSessionId() && !readScreenLock(session),
      () => writeScreenLock(session)
    )
  }, [session])

  useEffect(() => {
    if (getSessionId()) {
      void store
        .getState()
        .loadUser()
        .catch(() => undefined)
    }
  }, [store])

  useEffect(() => {
    return store.subscribe(state => {
      const user = state.user
      if (!user || user.sessionId === passwordExpiryNotified.current) return
      if (!user.pwdExpired && user.pwdWarningDays == null) return
      passwordExpiryNotified.current = user.sessionId
      if (!user.pwdExpired) {
        toast.add({ title: '密码将在 ' + user.pwdWarningDays + ' 天内到期', type: 'warning' })
        return
      }
      toast.add({ title: '密码已过期，请先修改密码。', type: 'warning' })
      void navigate({ to: '/dashboard/profile', replace: true })
    })
  }, [navigate, store])

  useEffect(() => {
    setSessionExpiredHandler(message => {
      toast.add({ title: message, type: 'error' })
      void endSession({
        clearAuthSession: store.getState().clearLocalSession,
        queryClient,
        resetTabs,
        navigate,
        redirect: router.state.location.href
      }).catch(() => undefined)
    })

    setForbiddenHandler(() => {
      if (store.getState().user?.pwdExpired) {
        if (router.state.location.pathname !== '/dashboard/profile')
          void navigate({ to: '/dashboard/profile', replace: true })
        return
      }
      if (router.state.location.pathname === '/unauthorized') {
        return
      }

      void navigate({ to: '/unauthorized', replace: true })
    })

    return () => {
      setSessionExpiredHandler(null)
      setForbiddenHandler(null)
    }
  }, [navigate, queryClient, resetTabs, router, store])

  return <AuthStoreContext.Provider value={store}>{children}</AuthStoreContext.Provider>
}

export function useAuthStore<T>(selector: (state: AuthState) => T): T {
  const store = use(AuthStoreContext)
  if (!store) throw new Error('Missing AuthStoreProvider')
  return useStore(store, selector)
}
