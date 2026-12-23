import { LoadingState } from '@/components/loading-state'
import { useId, useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { ChoiceField } from '@/components/choice-field'
import { EntityDrawer } from '@/components/entity-drawer'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { toast } from '@/components/ui/toast'
import {
  changeCapability,
  createCapability,
  listCapabilities,
  type CapabilityRequest,
  type CapabilityTicket
} from '@/lib/api/asset-capabilities'
import { getSessionId } from '@/lib/auth-session'

const kinds = [
  { value: 'work_order', label: '向审批人申请工单' },
  { value: 'delegation', label: '将权限委托给成员' }
]
const actions = [
  { value: 'read', label: '查看设备' },
  { value: 'connect', label: '连接设备' }
]
const protocols = ['ssh', 'rdp', 'vnc', 'telnet'].map(value => ({ value, label: value.toUpperCase() }))
const states = { pending: '待审批', approved: '生效中', expired: '已到期', invalid: '权限已失效', closed: '已关闭' }
const defaults: CapabilityRequest = {
  kind: 'work_order',
  device: '',
  partner: '',
  action: 'read',
  protocol: '',
  minutes: 60,
  reason: ''
}

function RequestForm({ session, updated }: { session: string | null; updated: () => void }) {
  const [request, setRequest] = useState(defaults)
  const write = useMutation({
    mutationFn: () => createCapability(session, request),
    retry: false,
    onSuccess: () => {
      if (session !== getSessionId()) return
      toast.add({ title: request.kind === 'delegation' ? '已签发委托' : '已提交工单', type: 'success' })
      setRequest(defaults)
      updated()
    }
  })
  function update(changes: Partial<CapabilityRequest>) {
    setRequest(previous => ({ ...previous, ...changes }))
  }
  return (
    <form
      onSubmit={event => {
        event.preventDefault()
        if (!write.isPending) write.mutate()
      }}
    >
      <fieldset disabled={write.isPending} className="grid gap-3">
        <legend className="mb-2 font-medium">新增临时授权</legend>
        <ChoiceField
          aria-label="授权方式"
          options={kinds}
          value={request.kind}
          onValueChange={value => update({ kind: value === 'delegation' ? 'delegation' : 'work_order' })}
        />
        <label>
          设备 ID
          <Input required maxLength={64} value={request.device} onChange={e => update({ device: e.target.value })} />
        </label>
        <label>
          {request.kind === 'delegation' ? '受托成员 ID' : '审批成员 ID'}
          <Input required maxLength={64} value={request.partner} onChange={e => update({ partner: e.target.value })} />
        </label>
        <ChoiceField
          aria-label="授权动作"
          options={actions}
          value={request.action}
          onValueChange={value =>
            update(value === 'connect' ? { action: 'connect', protocol: 'ssh' } : { action: 'read', protocol: '' })
          }
        />
        {request.action === 'connect' && (
          <ChoiceField
            aria-label="连接协议"
            options={protocols}
            value={request.protocol}
            onValueChange={protocol => update({ protocol })}
          />
        )}
        <label>
          有效期（分钟）
          <Input
            required
            type="number"
            min={1}
            max={request.kind === 'delegation' ? 10080 : 1440}
            value={request.minutes || ''}
            onChange={e => update({ minutes: Number(e.target.value) })}
          />
        </label>
        <label>
          申请原因
          <Input required maxLength={256} value={request.reason} onChange={e => update({ reason: e.target.value })} />
        </label>
        {write.isError && <p role="alert">{write.error.message}</p>}
        <Button type="submit" disabled={!request.reason.trim() || !request.partner.trim() || !request.device.trim()}>
          提交
        </Button>
      </fieldset>
    </form>
  )
}

function Ticket({
  ticket,
  session,
  canApprove,
  updated
}: {
  ticket: CapabilityTicket
  session: string | null
  canApprove: boolean
  updated: () => void
}) {
  const [decision, setDecision] = useState<'approve' | 'close' | null>(null)
  const [reason, setReason] = useState('')
  const reasonId = useId()
  const write = useMutation({
    mutationFn: (action: 'approve' | 'close') => changeCapability(session, ticket.id, action, reason),
    retry: false,
    onSuccess: () => {
      if (session !== getSessionId()) return
      setDecision(null)
      setReason('')
      updated()
    },
    onError: updated
  })
  const active = ticket.state === 'pending' || ticket.state === 'approved'
  const approvable = canApprove && ticket.canApprove && ticket.state === 'pending'
  return (
    <li className="grid min-w-0 gap-1 py-3 text-sm">
      <strong>
        {ticket.kind === 'delegation' ? '用户委托' : '设备工单'} · {states[ticket.state]}
      </strong>
      <span className="break-all">
        设备 {ticket.device} · {ticket.action === 'read' ? '查看' : ticket.protocol.toUpperCase() + ' 连接'}
      </span>
      <span className="break-all">
        授权人 {ticket.issuer} · 执行人 {ticket.executor}
      </span>
      <span className="break-all">原因 {ticket.reason}</span>
      <time dateTime={ticket.expiresAt}>到期 {new Date(ticket.expiresAt).toLocaleString()}</time>
      {write.isError && <p role="alert">{write.error.message}</p>}
      {active &&
        (decision && (decision === 'close' || approvable) ? (
          <form
            className="grid gap-2"
            onSubmit={e => {
              e.preventDefault()
              if (!write.isPending) write.mutate(decision)
            }}
          >
            <label htmlFor={reasonId}>处理原因</label>
            <Input
              id={reasonId}
              maxLength={256}
              required
              disabled={write.isPending}
              value={reason}
              onChange={e => setReason(e.target.value)}
            />
            <div className="flex gap-2">
              <Button type="button" variant="outline" disabled={write.isPending} onClick={() => setDecision(null)}>
                取消
              </Button>
              <Button type="submit" disabled={write.isPending || !reason.trim()}>
                {decision === 'approve' ? '确认批准' : '确认关闭'}
              </Button>
            </div>
          </form>
        ) : (
          <div className="flex gap-2">
            {approvable && (
              <Button variant="outline" size="sm" onClick={() => setDecision('approve')}>
                批准
              </Button>
            )}
            <Button variant="outline" size="sm" onClick={() => setDecision('close')}>
              关闭授权
            </Button>
          </div>
        ))}
    </li>
  )
}

export function CapabilityDrawer({
  session,
  canRequest,
  canApprove,
  changed
}: {
  session: string | null
  canRequest: boolean
  canApprove: boolean
  changed: () => void
}) {
  const [open, setOpen] = useState(false)
  const [cursors, setCursors] = useState<string[]>([])
  const after = cursors.at(-1)
  const list = useQuery({
    queryKey: ['asset-capabilities', session, after],
    queryFn: ({ signal }) => listCapabilities(after, signal),
    enabled: open && !!session,
    refetchInterval: open ? 15000 : false,
    gcTime: 0,
    retry: false
  })
  const tickets = list.data?.slice(0, 20) ?? []
  const next = list.data && list.data.length > 20 ? tickets.at(-1)?.id : undefined
  function updated() {
    if (session !== getSessionId()) return
    void list.refetch()
    changed()
  }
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
        临时授权
      </Button>
      <EntityDrawer open={open} title="设备临时授权" width={38} onClose={() => setOpen(false)}>
        <div className="grid min-h-0 gap-5 overflow-y-auto p-4">
          {canRequest && (
            <RequestForm
              session={session}
              updated={() => {
                setCursors([])
                updated()
              }}
            />
          )}
          <section>
            <h3 className="font-medium">我的授权记录</h3>
            {list.isPending && <LoadingState label="正在读取" />}
            {list.isError && (
              <p role="alert">
                {list.error.message}{' '}
                <Button variant="link" onClick={() => void list.refetch()}>
                  重试
                </Button>
              </p>
            )}
            {list.isSuccess && !list.data.length && <p>暂无授权记录</p>}
            {list.isSuccess && (
              <ul className="divide-y">
                {tickets.map(ticket => (
                  <Ticket key={ticket.id} ticket={ticket} session={session} canApprove={canApprove} updated={updated} />
                ))}
              </ul>
            )}
            <nav aria-label="授权记录分页" className="flex justify-end gap-2">
              <Button
                variant="outline"
                size="sm"
                disabled={list.isFetching || !after}
                onClick={() => setCursors(prev => prev.slice(0, -1))}
              >
                上一页
              </Button>
              <Button
                variant="outline"
                size="sm"
                disabled={list.isFetching || !next}
                onClick={() => next && setCursors(prev => [...prev, next])}
              >
                下一页
              </Button>
            </nav>
          </section>
        </div>
      </EntityDrawer>
    </>
  )
}
