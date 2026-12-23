import { LoadingState } from '@/components/loading-state'
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { EntityDrawer } from '@/components/entity-drawer'
import { operationAuthorization } from '@/components/platform-verification'
import { Button } from '@/components/ui/button'
import { toast } from '@/components/ui/toast'
import { getSessionId, getSessionSignal } from '@/lib/auth-session'
import { ApiError, http } from '@/lib/http'

type ClaimableDevice = { id: string; name: string; ownershipVersion: number }
const pageSize = 10

export function DeviceClaim({ session, onChange }: { session: string | null; onChange: () => void }) {
  const [open, setOpen] = useState(false)
  const [cursors, setCursors] = useState<string[]>([])
  const after = cursors.at(-1)
  const cache = useQueryClient()
  const listKey = ['claimable-devices', session]
  const list = useQuery({
    queryKey: [...listKey, after],
    queryFn: ({ signal }) =>
      http.get<ClaimableDevice[]>('/my-assets/devices/claimable', {
        query: { after, limit: pageSize + 1 },
        signal,
        silent: true
      }),
    enabled: open && !!session,
    gcTime: 0,
    retry: false
  })
  const claim = useMutation({
    retry: false,
    mutationFn: async ({ id, ownershipVersion }: ClaimableDevice) => {
      const signal = getSessionSignal()
      const scope = `asset.ownership.claim:${id}:${ownershipVersion}`
      const opToken = await operationAuthorization(session).authorize(scope, signal)
      return http.post<number>(
        `/my-assets/devices/${encodeURIComponent(id)}/claim`,
        { ownershipVersion, opToken },
        { silent: true, signal }
      )
    },
    onSettled: async (_, error) => {
      if (session !== getSessionId()) return
      if (error && !(error instanceof ApiError && error.status === 409)) return
      if (!error) toast.add({ title: '已认领设备' })
      setCursors([])
      onChange()
      await cache.invalidateQueries({ queryKey: listKey })
    }
  })
  const devices = list.isSuccess ? list.data.slice(0, pageSize) : []
  const nextCursor = list.data && list.data.length > pageSize ? devices.at(-1)?.id : undefined
  const busy = list.isFetching || claim.isPending
  return (
    <>
      <Button
        size="sm"
        variant="outline"
        onClick={() => {
          setCursors([])
          claim.reset()
          setOpen(true)
        }}
      >
        认领设备
      </Button>
      <EntityDrawer open={open} onClose={() => setOpen(false)} closeDisabled={claim.isPending} title="认领设备">
        <div className="flex min-h-0 flex-1 flex-col gap-3 p-4">
          {list.isPending && <LoadingState label="正在读取可认领设备" />}
          {list.isError && (
            <div role="alert" className="flex items-center gap-2">
              {list.error.message}
              <Button variant="outline" size="sm" onClick={() => void list.refetch()}>
                重试
              </Button>
            </div>
          )}
          {list.isSuccess && !devices.length && <p>本页没有可认领设备</p>}
          {claim.isError && <p role="alert">{claim.error.message}</p>}
          <ul className="min-h-0 flex-1 divide-y overflow-y-auto">
            {devices.map(device => (
              <li key={device.id} className="flex items-center justify-between gap-3 py-2">
                <div className="min-w-0">
                  <p className="truncate" title={device.name}>
                    {device.name}
                  </p>
                  <p className="truncate text-xs text-muted-foreground" title={device.id}>
                    {device.id}
                  </p>
                </div>
                <Button
                  size="sm"
                  variant="outline"
                  aria-label={`认领 ${device.name}`}
                  disabled={busy}
                  onClick={() => claim.mutate(device)}
                >
                  认领
                </Button>
              </li>
            ))}
          </ul>
          <nav aria-label="可认领设备分页" className="flex items-center justify-end gap-2">
            <Button
              size="sm"
              variant="outline"
              disabled={busy || !after}
              onClick={() => setCursors(prev => prev.slice(0, -1))}
            >
              上一页
            </Button>
            <span>第 {cursors.length + 1} 页</span>
            <Button
              size="sm"
              variant="outline"
              disabled={busy || !nextCursor}
              onClick={() => nextCursor && setCursors(prev => [...prev, nextCursor])}
            >
              下一页
            </Button>
          </nav>
        </div>
      </EntityDrawer>
    </>
  )
}
