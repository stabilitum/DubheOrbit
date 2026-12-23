import { LoadingState } from '@/components/loading-state'
import { useState } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import { useQuery } from '@tanstack/react-query'
import { DeleteConfirmDialog } from '@/components/delete-confirm-dialog'
import { silentOperationToken } from '@/lib/api/silent-operation'
import { OpTokenScopes } from '@/security/op-token-scopes'
import { DetailGate } from '@/components/detail-gate'
import { QueryState } from '@/components/query-state'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { usePermission } from '@/hooks/use-permission'
import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'
import { IamPermissions } from '@/security/iam-permissions'
import { EntityDrawer } from '@/components/entity-drawer'
import { Button } from '@/components/ui/button'
import type { DataTableFeatures } from '@/lib/data-table-features'

export interface AlertItem {
  id: string
  eventTime: number
  level: string
  sourceName: string
  eventType: string
  deviceName?: string
  content: string
  profileId?: string
  oidName?: string
  oid?: string
  formattedValue?: string
  repeatCount: number
  firstSeenAt: number
  lastSeenAt: number
  status: string
  relatedResource?: string
  detailText?: string
  rawOidJson?: string
  rawPayloadJson?: string
}

const time = (ms: number) => new Date(ms).toLocaleString()

export function alertColumns(select: (id: string) => void): ColumnDef<DataTableFeatures, AlertItem>[] {
  return [
    { accessorKey: 'eventTime', header: '时间', cell: ({ row }) => time(row.original.eventTime) },
    { accessorKey: 'level', header: '级别' },
    { accessorKey: 'sourceName', header: '来源' },
    { accessorKey: 'deviceName', header: '设备' },
    { accessorKey: 'eventType', header: '事件类型' },
    { accessorKey: 'content', header: '内容' },
    {
      accessorKey: 'oid',
      header: 'OID 信息',
      cell: ({ row }) => [row.original.oidName, row.original.oid].filter(Boolean).join(' / ') || '—'
    },
    { accessorKey: 'repeatCount', header: '重复次数' },
    {
      id: 'properties',
      header: '操作',
      cell: ({ row }) => (
        <Button variant="link" onClick={() => select(row.original.id)}>
          属性
        </Button>
      )
    }
  ]
}

interface Dispatch {
  id: string
  ruleName: string
  actionKind: string
  target?: string
  status: string
  attemptCount: number
  updatedAt: number
}

const actionLabels: Record<string, string> = {
  email: '邮件',
  webhook: 'Webhook',
  sms: '短信',
  escalate: '升级',
  silence: '静默'
}

const statuses: Record<string, string> = {
  scheduled: '待升级',
  pending: '待投递',
  delivering: '投递中',
  sent: '已发送',
  dead_letter: '已停止投递',
  silenced: '已记录静默'
}

function DispatchHistory({ alertId }: { alertId: string }) {
  const session = getSessionId()
  const { hasPermission } = usePermission()
  const permitted = hasPermission(IamPermissions.alertsActionRuleView)
  const canReplay = hasPermission(IamPermissions.alertsActionRuleManage)
  const [selectedId, select] = useState<string | null>(null)
  const query = useQuery({
    queryKey: ['alert-dispatches', session, alertId],
    queryFn: ({ signal }) => http.get<Dispatch[]>('/snmp/action-rules/dispatches', { signal, query: { alertId } }),
    enabled: Boolean(session && permitted),
    refetchInterval: 15000
  })
  const selected = query.isSuccess && query.data.find(row => row.id === selectedId && row.status === 'dead_letter')
  if (!session || !permitted) return null
  return (
    <section className="space-y-2 p-4" aria-label="动作记录">
      <h3 className="font-medium">动作记录</h3>
      <DetailGate query={query} requireFresh={false} skeleton={<LoadingState label="正在读取动作记录…" />}>
        {rows =>
          rows.length ? (
            <Table>
              <TableHeader>
                <TableRow>
                  {['规则', '动作', '目标', '状态', '尝试次数', '更新时间'].map(label => (
                    <TableHead key={label}>{label}</TableHead>
                  ))}
                  {canReplay && <TableHead>操作</TableHead>}
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map(row => (
                  <TableRow key={row.id}>
                    <TableCell>{row.ruleName}</TableCell>
                    <TableCell>{actionLabels[row.actionKind] ?? row.actionKind}</TableCell>
                    <TableCell>{row.target || '—'}</TableCell>
                    <TableCell>{statuses[row.status] ?? row.status}</TableCell>
                    <TableCell>{row.attemptCount}</TableCell>
                    <TableCell>{time(row.updatedAt)}</TableCell>
                    {canReplay && (
                      <TableCell>
                        {row.status === 'dead_letter' && (
                          <Button variant="link" onClick={() => select(row.id)}>
                            重新投递
                          </Button>
                        )}
                      </TableCell>
                    )}
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          ) : (
            <QueryState state="empty" title="这条告警没有动作记录" />
          )
        }
      </DetailGate>
      {canReplay && selected && (
        <DeleteConfirmDialog
          open
          title="重新投递通知"
          description={`将「${selected.ruleName}」的失败通知重新加入队列，执行时会再次校验投递权限。`}
          confirmLabel="重新入队"
          pendingLabel="正在入队"
          successMessage="通知已重新入队"
          errorMessage="重新入队失败"
          onClose={() => select(null)}
          invalidateKeys={[['alert-dispatches', session, alertId]]}
          action={async () => {
            const opToken = await silentOperationToken(OpTokenScopes.snmpActionDispatchReplay, session)
            await http.post(`/snmp/action-rules/dispatches/${encodeURIComponent(selected.id)}/replay`, {
              alertId,
              opToken
            })
          }}
        />
      )}
    </section>
  )
}

export function AlertFields({ item }: { item: AlertItem }) {
  const fields = [
    ['告警 ID', item.id],
    ['设备', item.deviceName],
    ['来源', item.sourceName],
    ['级别', item.level],
    ['事件', item.eventType],
    ['状态', item.status],
    ['内容', item.content],
    ['首次发生', time(item.firstSeenAt)],
    ['最后发生', time(item.lastSeenAt)],
    ['重复次数', item.repeatCount],
    ['OID 库', item.profileId],
    ['OID 名称', item.oidName],
    ['OID', item.oid],
    ['观测值', item.formattedValue],
    ['关联资源', item.relatedResource],
    ['详情', item.detailText],
    ['完整 OID 信息', item.rawOidJson],
    ['原始信息', item.rawPayloadJson]
  ] as const
  return (
    <dl className="space-y-2 overflow-auto p-4">
      {fields.map(([label, value]) => (
        <div className="grid grid-cols-[6rem_1fr] gap-3" key={label}>
          <dt>{label}</dt>
          <dd className="min-w-0 break-all whitespace-pre-wrap">{value === '' || value == null ? '—' : value}</dd>
        </div>
      ))}
    </dl>
  )
}

export function useAlertSelection() {
  const [id, select] = useState<string | null>(null)
  const details = (rows: AlertItem[] | undefined) => {
    const item = rows?.find(row => row.id === id)
    if (!item) return null
    return (
      <EntityDrawer open title="告警属性" onClose={() => select(null)}>
        <AlertFields item={item} />
        <DispatchHistory key={item.id} alertId={item.id} />
      </EntityDrawer>
    )
  }
  return { select, details }
}
