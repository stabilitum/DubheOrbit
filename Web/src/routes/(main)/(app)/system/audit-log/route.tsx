import { ChoiceField } from '@/components/choice-field'
import { useCallback, useState, type FormEvent } from 'react'

import { createFileRoute } from '@tanstack/react-router'
import type { ColumnDef, PaginationState } from '@tanstack/react-table'

import { DataTable } from '@/components/data-table'
import { EntityDrawer } from '@/components/entity-drawer'
import { ListPageCard } from '@/components/list-page-card'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { usePermission } from '@/hooks/use-permission'
import { IamPermissions, recordingListPermissions } from '@/security/iam-permissions'
import { SupervisedSessions } from './-supervised-sessions'
import { Recordings } from './-recordings'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { useFullscreenTransition } from '@/hooks/use-fullscreen-transition'
import { useListTable } from '@/hooks/use-list-table'
import type { PageResp } from '@/lib/api/types'
import { getSessionId } from '@/lib/auth-session'
import type { DataTableFeatures } from '@/lib/data-table-features'
import { http } from '@/lib/http'

interface AuditEvent {
  id: string
  level: string
  sourceName: string
  eventType: string
  summary: string
  username: string
  ip: string
  detail: string
  timestamp: number
  fingerprint: string | null
  relatedResource: string | null
}

const sources = {
  frontend: '前端服务',
  backend: '后端服务',
  rdaemon: 'RDaemon',
  'storage-executor': '存储执行器',
  snmp: 'SNMP',
  system: '系统服务',
  node: '节点'
}
const eventTypes = {
  'shadow.started': '影子登录开始',
  'shadow.page': '访问页面',
  'shadow.device.open': '打开资产',
  'shadow.device.changed': '变更资产属性',
  'shadow.result': '操作结果',
  'shadow.ended': '退出影子登录',
  'iam.user.avatar_uploaded': '头像上传',
  'iam.user.avatar_updated': '头像引用更新',
  'iam.user.profile_updated': '资料更新',
  'iam.user.password_changed': '密码修改',
  'iam.user.created': '用户创建',
  'iam.role.created': '角色创建',
  'storage.object.deleted': '存储清理'
}
const initial = { keyword: '', level: '', source: '', eventType: '', start: '', end: '' }
const dateLabel = (value: number) => new Date(value).toLocaleString()

function shadowId(detail: string) {
  try {
    const value: unknown = JSON.parse(detail)
    return value && typeof value === 'object' && 'shadowId' in value && typeof value.shadowId === 'string'
      ? value.shadowId
      : null
  } catch {
    return null
  }
}

export const Route = createFileRoute('/(main)/(app)/system/audit-log')({ component: Audit })

function Audit() {
  const session = getSessionId()
  const { hasPermission, hasAnyPermission } = usePermission()
  const logs = hasPermission(IamPermissions.systemAuditLogView)
  const recordings = hasAnyPermission(recordingListPermissions)
  const supervise = hasPermission('tenant.session.supervise')
  if (!logs && !recordings && !supervise) return <p>无权查看审计日志或录像。</p>
  return (
    <Tabs
      key={`${session}:${logs}:${recordings}`}
      defaultValue={logs ? 'events' : recordings ? 'recordings' : 'sessions'}
    >
      <TabsList variant="line" aria-label="日志审计">
        {supervise && <TabsTrigger value="sessions">活动会话</TabsTrigger>}
        {logs && <TabsTrigger value="events">审计日志</TabsTrigger>}
        {recordings && <TabsTrigger value="recordings">录像回放</TabsTrigger>}
      </TabsList>
      {logs && (
        <TabsContent value="events">
          <AuditEvents session={session} />
        </TabsContent>
      )}
      {supervise && (
        <TabsContent value="sessions">
          <SupervisedSessions session={session} />
        </TabsContent>
      )}
      {recordings && (
        <TabsContent value="recordings">
          <Recordings
            session={session}
            key={`${session}:${hasPermission(IamPermissions.recordingManage)}`}
            canManage={hasPermission(IamPermissions.recordingManage)}
            canPlay={hasPermission(IamPermissions.recordingPlayback)}
            canAudit={hasPermission(IamPermissions.recordingAudit)}
          />
        </TabsContent>
      )}
    </Tabs>
  )
}

function AuditEvents({ session }: { session: string | null }) {
  const fullscreen = useFullscreenTransition()
  const [draft, setDraft] = useState(initial)
  const [filters, setFilters] = useState(initial)
  const [selected, select] = useState<AuditEvent | null>(null)
  const buildQuery = useCallback(
    ({ pageIndex, pageSize }: PaginationState) => ({
      queryKey: ['audit-events', session, filters, pageIndex, pageSize],
      queryFn: (signal: AbortSignal) =>
        http.get<PageResp<AuditEvent>>('/system/audit-logs', {
          query: {
            keyword: filters.keyword || undefined,
            level: filters.level || undefined,
            source: filters.source || undefined,
            eventType: filters.eventType || undefined,
            startTime: filters.start ? Date.parse(filters.start) : undefined,
            endTime: filters.end ? Date.parse(filters.end) + 59_999 : undefined,
            page: pageIndex + 1,
            pageSize
          },
          signal
        })
    }),
    [session, filters]
  )
  const buildColumns = useCallback(
    (): ColumnDef<DataTableFeatures, AuditEvent>[] => [
      { accessorKey: 'timestamp', header: '时间', cell: ({ row }) => dateLabel(row.original.timestamp) },
      { accessorKey: 'level', header: '级别' },
      { accessorKey: 'sourceName', header: '来源' },
      { accessorKey: 'eventType', header: '事件类型' },
      { accessorKey: 'username', header: '操作人' },
      { accessorKey: 'summary', header: '摘要' },
      {
        id: 'action',
        header: '操作',
        cell: ({ row }) => (
          <Button variant="link" onClick={() => select(row.original)}>
            属性
          </Button>
        )
      }
    ],
    []
  )
  const { table, query, resetPage } = useListTable<AuditEvent, PageResp<AuditEvent>>({
    buildQuery,
    buildColumns,
    getRowId: row => row.id,
    showPreviousRows: false
  })
  const field = (key: keyof typeof initial, value: string) => setDraft(prev => ({ ...prev, [key]: value }))
  function apply(event: FormEvent) {
    event.preventDefault()
    setFilters({ ...draft, keyword: draft.keyword.trim(), eventType: draft.eventType.trim() })
    resetPage()
  }
  return (
    <ListPageCard
      title="审计日志"
      fullscreen={fullscreen}
      filters={
        <form className="flex flex-wrap items-center gap-2" onSubmit={apply}>
          <Input
            aria-label="搜索审计日志"
            className="w-52"
            placeholder="摘要、操作人或详情"
            value={draft.keyword}
            maxLength={128}
            onChange={e => field('keyword', e.target.value)}
          />
          <ChoiceField
            className="h-9 rounded-md border px-2"
            aria-label="级别"
            value={draft.level}
            onValueChange={value => field('level', value)}
            options={[
              { value: '', label: '全部级别' },
              ...['INFO', 'WARN', 'ERROR'].map(v => ({ value: v, label: v }))
            ]}
          />
          <ChoiceField
            className="h-9 rounded-md border px-2"
            aria-label="来源"
            value={draft.source}
            onValueChange={value => field('source', value)}
            options={[
              { value: '', label: '全部来源' },
              ...Object.entries(sources).map(([value, label]) => ({ value: value, label: label }))
            ]}
          />
          <Input
            className="w-52"
            aria-label="事件类型"
            list="audit-event-types"
            placeholder="选择或输入事件类型"
            value={draft.eventType}
            maxLength={128}
            onChange={e => field('eventType', e.target.value)}
          />
          <datalist id="audit-event-types">
            {Object.entries(eventTypes).map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </datalist>
          <label className="flex items-center gap-2">
            从
            <Input
              className="w-auto"
              aria-label="开始时间"
              type="datetime-local"
              max={draft.end || undefined}
              value={draft.start}
              onChange={e => field('start', e.target.value)}
            />
          </label>
          <label className="flex items-center gap-2">
            至
            <Input
              className="w-auto"
              aria-label="结束时间"
              type="datetime-local"
              min={draft.start || undefined}
              value={draft.end}
              onChange={e => field('end', e.target.value)}
            />
          </label>
          <Button type="submit">查询</Button>
          <Button
            type="button"
            variant="outline"
            onClick={() => {
              setFilters(initial)
              setDraft(initial)
              resetPage()
            }}
          >
            重置
          </Button>
        </form>
      }
    >
      <DataTable
        table={table}
        isLoading={query.isPending}
        isError={query.isError}
        isShowingPreviousRows={false}
        onRetry={() => void query.refetch()}
      />
      {selected && (
        <EntityDrawer open title="审计属性" onClose={() => select(null)}>
          <dl className="grid grid-cols-[auto_1fr] content-start gap-3 overflow-auto p-4">
            <dt>时间</dt>
            <dd>{dateLabel(selected.timestamp)}</dd>
            <dt>级别</dt>
            <dd>{selected.level}</dd>
            <dt>摘要</dt>
            <dd>{selected.summary}</dd>
            <dt>事件</dt>
            <dd>{selected.eventType}</dd>
            <dt>操作人</dt>
            <dd>{selected.username}</dd>
            <dt>来源</dt>
            <dd>{selected.sourceName}</dd>
            <dt>来源地址</dt>
            <dd>{selected.ip || '—'}</dd>
            <dt>指纹</dt>
            <dd className="break-all">{selected.fingerprint || '—'}</dd>
            <dt>关联资源</dt>
            <dd>{selected.relatedResource || '—'}</dd>
            <dt>详情</dt>
            <dd className="break-all whitespace-pre-wrap">{selected.detail || '—'}</dd>
            {shadowId(selected.detail) && (
              <dd>
                <Button
                  variant="outline"
                  onClick={() => {
                    const next = { ...initial, keyword: shadowId(selected.detail) ?? '' }
                    setFilters(next)
                    setDraft(next)
                    resetPage()
                    select(null)
                  }}
                >
                  查看本次影子登录的全部操作
                </Button>
              </dd>
            )}
          </dl>
        </EntityDrawer>
      )}
    </ListPageCard>
  )
}
