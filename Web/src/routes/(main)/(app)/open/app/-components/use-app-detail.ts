import { useDetailQuery, type DetailQueryOptions } from '@/hooks/use-detail-query'
import { getSessionId } from '@/lib/auth-session'
import { appKeys, getApp } from '@/lib/api/app'

/** One app's record, shared by the detail and edit drawers; a null id skips the query. */
export function useAppDetail(appId: string | number | null, options: DetailQueryOptions = {}) {
  return useDetailQuery([...appKeys.detail(appId), getSessionId()], getApp, appId, {
    ...options,
    revalidateScope: true
  })
}
