import { useMemo } from 'react'

import { CancelledError, queryOptions, useQuery } from '@tanstack/react-query'

import { getUserRoutes } from '@/lib/api/auth'
import type { RouteResp } from '@/lib/api/types'
import { getAuthGeneration, getSessionId } from '@/lib/auth-session'
import { queryClient } from '@/lib/query-client'
import { toMenuGroups } from '@/navigation/menu'
import { useAuthStore } from '@/stores/auth/auth-provider'

function menuQueryOptions() {
  const session = getSessionId()
  const generation = getAuthGeneration()
  return queryOptions({
    queryKey: ['auth', 'menu', session, generation] as const,
    queryFn: async ({ signal }) => {
      if (!session || generation !== getAuthGeneration()) throw new CancelledError()
      const routes = await getUserRoutes(signal)
      if (generation !== getAuthGeneration()) throw new CancelledError()
      return routes
    },
    staleTime: 15_000,
    retry: false
  })
}

export function useMenuRoutes() {
  const status = useAuthStore(state => state.status)
  return useQuery({
    ...menuQueryOptions(),
    enabled: status === 'authenticated' && Boolean(getSessionId())
  })
}

/** 同一会话复用菜单，工作区版本变化时由会话状态检查主动失效。 */
export async function ensureMenuLoaded(): Promise<RouteResp[]> {
  if (!getSessionId()) return []
  return queryClient.query(menuQueryOptions())
}

/**
 * Sidebar groups: the app's own static routes first, then the menu the backend allows
 * this user to see. The static entries do not wait for the request, so `/dashboard`
 * stays reachable even when the menu call fails or the user has no roles.
 */
export function useMenuGroups() {
  const { data, isPending } = useMenuRoutes()

  return {
    groups: useMemo(() => toMenuGroups(data ?? []), [data]),
    isPending
  }
}
