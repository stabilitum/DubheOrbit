import { useEffect, useMemo, useState } from 'react'
import { createFileRoute } from '@tanstack/react-router'
import { useQuery } from '@tanstack/react-query'
import { useTable } from '@tanstack/react-table'
import { DataTable } from '@/components/data-table'
import { ListPageCard } from '@/components/list-page-card'
import { Button } from '@/components/ui/button'
import { useFullscreenTransition } from '@/hooks/use-fullscreen-transition'
import { usePermission } from '@/hooks/use-permission'
import { getSessionId, getSessionSignal } from '@/lib/auth-session'
import { subscribeToLiveAlerts } from '@/lib/live-alerts'
import { dataTableFeatures } from '@/lib/data-table-features'
import { API_BASE_URL, ApiError, http } from '@/lib/http'
import { IamPermissions } from '@/security/iam-permissions'
import { alertColumns, useAlertSelection, type AlertItem } from '../-common'

export const Route = createFileRoute('/(main)/(app)/alerts/live')({ component: Live })
function Live() {
  const session = getSessionId()
  return usePermission().hasPermission(IamPermissions.alertsLiveView) && session ? (
    <LiveList session={session} key={session} />
  ) : (
    <p>无权查看实时告警。</p>
  )
}
const empty: AlertItem[] = []
function LiveList({ session }: { session: string }) {
  const fullscreen = useFullscreenTransition()
  const { select, details } = useAlertSelection()
  const [connected, setConnected] = useState(false)
  const query = useQuery({
    queryKey: ['alert-live', session],
    queryFn: ({ signal }) => http.get<AlertItem[]>('/alerts/live/bootstrap', { query: { limit: 100 }, signal }),
    refetchInterval: ({ state: { error } }) =>
      error instanceof ApiError && (error.status === 401 || error.status === 403) ? false : connected ? 15_000 : 3000,
    retry: false
  })
  const denied = query.error instanceof ApiError && (query.error.status === 401 || query.error.status === 403)
  const { refetch } = query
  useEffect(() => {
    if (denied || getSessionId() !== session) return
    return subscribeToLiveAlerts(`${API_BASE_URL}/alerts/stream`, getSessionSignal(), setConnected, () => {
      void refetch({ cancelRefetch: false })
    })
  }, [denied, refetch, session])
  const data = query.isError ? empty : (query.data ?? empty)
  const columns = useMemo(() => alertColumns(select), [select])
  const table = useTable({
    features: dataTableFeatures,
    data,
    columns,
    manualPagination: true,
    getRowId: row => row.id
  })
  return (
    <ListPageCard
      title="实时告警"
      fullscreen={fullscreen}
      filters={
        <>
          <span>{connected && !denied ? '最近 100 条，实时更新' : '最近 100 条，等待实时连接'}</span>
          <Button variant="outline" onClick={() => void query.refetch()}>
            立即刷新
          </Button>
        </>
      }
    >
      <DataTable
        table={table}
        isLoading={query.isPending}
        isError={query.isError}
        isShowingPreviousRows={false}
        showPagination={false}
        onRetry={() => void query.refetch()}
      />
      {details(data)}
    </ListPageCard>
  )
}
