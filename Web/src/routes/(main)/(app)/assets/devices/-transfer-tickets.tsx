import { LoadingState } from '@/components/loading-state'
import { useId, useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { EntityDrawer } from '@/components/entity-drawer'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { toast } from '@/components/ui/toast'
import {
  executeTransfer,
  listTransfers,
  reviewSlots,
  reviewTransfer,
  type ReviewSlot,
  type TransferTicket
} from '@/lib/api/department-transfers'
import { getSessionId } from '@/lib/auth-session'
import { ApiError } from '@/lib/http'
import { useAuthStore } from '@/stores/auth/auth-provider'

const pageSize = 10
const slotName = { manager: '目标部门主管', admin: '租户管理员' }
const statusName = { pending: '待审批', executed: '已执行', rejected: '已拒绝' }
type Action = { slot: ReviewSlot; approve: boolean } | { execute: true }

function Ticket({
  ticket,
  session,
  canReview,
  canExecute,
  changed
}: {
  ticket: TransferTicket
  session: string | null
  canReview: boolean
  canExecute: boolean
  changed: (executed: boolean) => void
}) {
  const user = useAuthStore(state => state.user)
  const roles = useAuthStore(state => state.roles)
  const slots = canReview ? reviewSlots(ticket, String(user?.id ?? ''), user?.primaryGroupId, roles) : []
  const ready =
    ticket.state === 'pending' && !!ticket.managerApproval && (!ticket.adminRequired || !!ticket.adminApproval)
  const [action, setAction] = useState<Action | null>(null)
  const [reason, setReason] = useState('')
  const reasonId = useId()
  const applicable = action && ('execute' in action ? canExecute && ready : slots.includes(action.slot))
  const write = useMutation({
    retry: false,
    mutationFn: async (selected: Action) => {
      if ('execute' in selected) await executeTransfer(session, ticket.id)
      else await reviewTransfer(session, ticket.id, selected.slot, selected.approve, reason)
    },
    onSuccess: (_, selected) => {
      if (session !== getSessionId()) return
      toast.add({
        title: 'execute' in selected ? '设备已转移' : selected.approve ? '审批已通过' : '工单已拒绝',
        type: 'success'
      })
      setAction(null)
      changed('execute' in selected)
    },
    onError: error => {
      if (session === getSessionId() && error instanceof ApiError && (error.status === 403 || error.status === 409)) {
        setAction(null)
        changed(false)
      }
    }
  })
  function choose(next: Action) {
    setAction(next)
    setReason('')
    write.reset()
  }
  return (
    <li className="grid min-w-0 gap-2 py-4 text-sm">
      <div className="flex flex-wrap justify-between gap-2">
        <span className="font-medium">
          {ticket.devices.length} 台设备 · {ready ? '待执行' : statusName[ticket.state]}
        </span>
        <time dateTime={ticket.createdAt}>{new Date(ticket.createdAt).toLocaleString()}</time>
      </div>
      <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1 break-all">
        <dt>工单 ID</dt>
        <dd>{ticket.id}</dd>
        <dt>目标部门</dt>
        <dd>{ticket.targetDepartmentId}</dd>
        <dt>新负责人</dt>
        <dd>{ticket.ownerId}</dd>
        <dt>发起人</dt>
        <dd>{ticket.requesterId}</dd>
        <dt>转移原因</dt>
        <dd>{ticket.reason}</dd>
        <dt>{slotName.manager}</dt>
        <dd>{ticket.managerApproval ?? '未批准'}</dd>
        {ticket.adminRequired && (
          <>
            <dt>{slotName.admin}</dt>
            <dd>{ticket.adminApproval ?? '未批准'}</dd>
          </>
        )}
      </dl>
      <details>
        <summary>设备明细</summary>
        <ul className="max-h-32 overflow-auto">
          {ticket.devices.map(d => (
            <li key={d.deviceId} className="break-all">
              {d.deviceId} · 来源部门 {d.sourceDepartmentId} · 版本 {d.ownershipVersion}
            </li>
          ))}
        </ul>
      </details>
      {write.isError && <p role="alert">{write.error.message}</p>}
      {action && applicable ? (
        <form
          className="grid gap-2"
          onSubmit={e => {
            e.preventDefault()
            if (!write.isPending) write.mutate(action)
          }}
        >
          {'execute' in action ? (
            <p>确认执行此单并转移全部 {ticket.devices.length} 台设备？</p>
          ) : (
            <>
              <label htmlFor={reasonId}>
                {slotName[action.slot]}
                {action.approve ? '同意' : '拒绝'}意见
              </label>
              <Input
                id={reasonId}
                maxLength={256}
                required
                value={reason}
                disabled={write.isPending}
                onChange={e => setReason(e.target.value)}
              />
            </>
          )}
          <div className="flex flex-wrap gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={write.isPending}
              onClick={() => setAction(null)}
            >
              取消
            </Button>
            <Button size="sm" type="submit" disabled={write.isPending || (!('execute' in action) && !reason.trim())}>
              {'execute' in action ? '确认执行' : '提交审批'}
            </Button>
          </div>
        </form>
      ) : (
        <div className="flex flex-wrap gap-2">
          {slots.flatMap(slot =>
            [true, false].map(approve => (
              <Button variant="outline" size="sm" key={`${slot}${approve}`} onClick={() => choose({ slot, approve })}>
                {slotName[slot]}
                {approve ? '同意' : '拒绝'}
              </Button>
            ))
          )}
          {canExecute && ready && (
            <Button size="sm" onClick={() => choose({ execute: true })}>
              执行转移
            </Button>
          )}
        </div>
      )}
    </li>
  )
}

export function TransferTickets({
  session,
  canReview,
  canExecute,
  onExecuted
}: {
  session: string | null
  canReview: boolean
  canExecute: boolean
  onExecuted: () => void
}) {
  const [open, setOpen] = useState(false)
  const [cursors, setCursors] = useState<string[]>([])
  const after = cursors.at(-1)
  const page = useQuery({
    queryKey: ['department-transfers', session, after],
    queryFn: ({ signal }) => listTransfers(after, pageSize + 1, signal),
    enabled: open && !!session,
    refetchInterval: open ? 15_000 : false,
    retry: false,
    gcTime: 0
  })
  const rows = page.isSuccess ? page.data.slice(0, pageSize) : []
  const next = page.isSuccess && page.data.length > pageSize ? rows.at(-1)?.id : undefined
  return (
    <>
      <Button
        size="sm"
        variant="outline"
        onClick={() => {
          setCursors([])
          setOpen(true)
        }}
      >
        转移工单
      </Button>
      <EntityDrawer open={open} title="跨部门转移工单" width={40} onClose={() => setOpen(false)}>
        <div className="flex min-h-0 flex-1 flex-col gap-3 p-4">
          {page.isPending && <LoadingState label="正在读取工单" />}
          {page.isError && (
            <p role="alert">
              {page.error.message}{' '}
              <Button variant="link" onClick={() => void page.refetch()}>
                重试
              </Button>
            </p>
          )}
          {page.isSuccess && !rows.length && <p>本页没有转移工单</p>}
          <ul className="min-h-0 flex-1 divide-y overflow-y-auto">
            {rows.map(ticket => (
              <Ticket
                key={ticket.id}
                ticket={ticket}
                session={session}
                canReview={canReview}
                canExecute={canExecute}
                changed={executed => {
                  if (executed) onExecuted()
                  void page.refetch()
                }}
              />
            ))}
          </ul>
          <nav aria-label="转移工单分页" className="flex justify-end gap-2">
            <Button
              size="sm"
              variant="outline"
              disabled={page.isFetching || !after}
              onClick={() => setCursors(prev => prev.slice(0, -1))}
            >
              上一页
            </Button>
            <span>第 {cursors.length + 1} 页</span>
            <Button
              size="sm"
              variant="outline"
              disabled={page.isFetching || !next}
              onClick={() => next && setCursors(prev => [...prev, next])}
            >
              下一页
            </Button>
          </nav>
        </div>
      </EntityDrawer>
    </>
  )
}
