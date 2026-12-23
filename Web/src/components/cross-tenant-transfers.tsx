import { useState, type FormEvent } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { operationAuthorization } from '@/components/platform-verification'
import { EntityDrawer } from '@/components/entity-drawer'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { getSessionId, getSessionSignal } from '@/lib/auth-session'
import { http } from '@/lib/http'

type Transfer = {
  id: string
  source: string
  destination: string
  device: string
  department: string
  owner: string
  reason: string
  state: 'pending' | 'rejected' | 'executed' | 'canceled'
  sourceApproved: boolean
  destinationApproved: boolean
  canCancel: boolean
  canApprove: boolean
  canExecute: boolean
  newDeviceId: string | null
}

export function CrossTenantTransfers({ source }: { source?: string }) {
  const [open, show] = useState(false)
  const [cursors, navigate] = useState<string[]>([])
  const [selected, select] = useState<Transfer | null>(null)
  const [note, setNote] = useState('')
  const session = getSessionId()
  const api = source ? '/platform/cross-transfers' : '/my-assets/cross-transfers'
  const page = cursors.at(-1) ?? ''
  const query = useQuery({
    queryKey: ['cross-tenant-transfers', session, api, page],
    queryFn: ({ signal }) =>
      http.get<Transfer[]>(api + '?limit=20' + (page ? '&after=' + encodeURIComponent(page) : ''), {
        signal,
        silent: true
      }),
    enabled: !!session && open,
    retry: false,
    gcTime: 0
  })
  const change = useMutation({
    retry: false,
    mutationFn: async ({ scope, path, data }: { scope: string; path: string; data: Record<string, unknown> }) => {
      const signal = getSessionSignal()
      const opToken = await operationAuthorization(session).authorize(scope, signal)
      return http.post(path, { ...data, opToken }, { signal, silent: true })
    },
    onSuccess: () => {
      if (session !== getSessionId()) return
      select(null)
      setNote('')
      navigate([])
      void query.refetch()
    }
  })
  function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!source || change.isPending) return
    const values = new FormData(event.currentTarget)
    const destination = String(values.get('destination') ?? '').trim()
    change.mutate({
      scope: `asset.cross.request:${source.toLowerCase()}:${destination.toLowerCase()}`,
      path: api,
      data: { ...Object.fromEntries(values), source, destination }
    })
  }
  function review(approve: boolean) {
    if (!selected || !note.trim()) return
    change.mutate({
      scope: `asset.cross.review:${selected.id}:${approve}`,
      path: `${api}/${selected.id}/review`,
      data: { approve, reason: note.trim() }
    })
  }
  return (
    <>
      <Button
        size="sm"
        variant="outline"
        onClick={() => {
          change.reset()
          navigate([])
          select(null)
          show(true)
        }}
      >
        跨租户资产交接
      </Button>
      <EntityDrawer open={open} onClose={() => show(false)} title="跨租户资产交接">
        <div className="grid min-h-0 gap-4 overflow-auto p-4">
          {source && (
            <form className="grid gap-2" onSubmit={create}>
              <p>从 {source} 发起交接</p>
              {(
                [
                  ['deviceId', '来源设备 ID'],
                  ['destination', '目标租户 ID'],
                  ['departmentId', '目标部门 ID'],
                  ['ownerId', '目标负责人 ID'],
                  ['reason', '交接原因']
                ] as const
              ).map(([name, label]) => (
                <label key={name}>
                  {label}
                  <Input name={name} required maxLength={name === 'reason' ? 256 : 64} />
                </label>
              ))}
              <Button type="submit" disabled={change.isPending}>
                发起工单
              </Button>
            </form>
          )}
          {query.isFetching && <p role="status">加载交接单…</p>}
          {query.isError && <Button onClick={() => void query.refetch()}>重新加载工单</Button>}
          {query.isSuccess && !query.data.length && <p>没有待显示的工单</p>}
          {query.data?.map(item => (
            <section key={item.id} className="grid gap-2 rounded-md border p-3">
              <strong>
                {item.source} → {item.destination}
              </strong>
              <p>
                设备 {item.device} · {item.reason}
              </p>
              <p>
                接收部门 {item.department} · 负责人 {item.owner}
              </p>
              <p>
                {{ pending: '待交接', rejected: '已拒绝', executed: '已完成', canceled: '已撤回' }[item.state]} · 来源
                {item.sourceApproved ? '已审批' : '未审批'} · 目标{item.destinationApproved ? '已审批' : '未审批'}
              </p>
              {item.newDeviceId && <p>新设备 ID {item.newDeviceId}</p>}
              {item.canApprove && (
                <Button
                  variant="outline"
                  onClick={() => {
                    select(item)
                    setNote('')
                  }}
                >
                  审批
                </Button>
              )}
              {item.canExecute && (
                <Button
                  disabled={change.isPending}
                  onClick={() =>
                    change.mutate({
                      scope: `asset.cross.execute:${item.id}`,
                      path: `${api}/${item.id}/execute`,
                      data: {}
                    })
                  }
                >
                  执行交接
                </Button>
              )}
              {item.canCancel && (
                <Button
                  variant="outline"
                  onClick={() => {
                    select(item)
                    setNote('')
                  }}
                >
                  撤回工单
                </Button>
              )}
              {selected?.id === item.id && item.canCancel && (
                <form
                  onSubmit={e => {
                    e.preventDefault()
                    change.mutate({
                      scope: `asset.cross.cancel:${item.id}`,
                      path: `${api}/${item.id}/cancel`,
                      data: { reason: note.trim() }
                    })
                  }}
                >
                  <label>
                    撤回原因
                    <Input required maxLength={256} value={note} onChange={e => setNote(e.target.value)} />
                  </label>
                  <Button type="submit" disabled={!note.trim() || change.isPending}>
                    确认撤回
                  </Button>
                </form>
              )}
              {selected?.id === item.id && item.canApprove && (
                <div className="grid gap-2">
                  <label>
                    审批意见
                    <Input value={note} onChange={e => setNote(e.target.value)} maxLength={256} />
                  </label>
                  <div className="flex gap-2">
                    <Button disabled={change.isPending || !note.trim()} onClick={() => review(true)}>
                      同意
                    </Button>
                    <Button variant="outline" disabled={change.isPending || !note.trim()} onClick={() => review(false)}>
                      拒绝
                    </Button>
                  </div>
                </div>
              )}
            </section>
          ))}
          <div className="flex gap-2">
            <Button disabled={!cursors.length} onClick={() => navigate(cursors.slice(0, -1))}>
              上一页
            </Button>
            <Button
              disabled={query.data?.length !== 20}
              onClick={() => {
                const last = query.data?.at(-1)
                if (last) navigate([...cursors, last.id])
              }}
            >
              下一页
            </Button>
          </div>
          {change.isError && <p role="alert">{change.error.message}</p>}
          {change.isSuccess && <p role="status">工单已更新</p>}
        </div>
      </EntityDrawer>
    </>
  )
}
