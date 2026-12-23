import { ChoiceField } from '@/components/choice-field'
import { useCallback, useState } from 'react'
import { createFileRoute } from '@tanstack/react-router'
import type { PaginationState } from '@tanstack/react-table'
import { DataTable } from '@/components/data-table'
import { ListPageCard } from '@/components/list-page-card'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { useFullscreenTransition } from '@/hooks/use-fullscreen-transition'
import { useListTable } from '@/hooks/use-list-table'
import { usePermission } from '@/hooks/use-permission'
import type { PageResp } from '@/lib/api/types'
import { getSessionId } from '@/lib/auth-session'
import { http } from '@/lib/http'
import { IamPermissions } from '@/security/iam-permissions'
import { alertColumns, useAlertSelection, type AlertItem } from '../-common'

const initial = { level: '', keyword: '', eventType: '', start: '', end: '' }
export const Route = createFileRoute('/(main)/(app)/alerts/records')({ component: Records })
function Records() {
  const session = getSessionId()
  const allowed = usePermission().hasPermission(IamPermissions.alertsRecordsView)
  return allowed && session ? <RecordList key={session} session={session} /> : <p>无权查看告警记录。</p>
}
function RecordList({ session }: { session: string }) {
  const fullscreen = useFullscreenTransition()
  const [expanded, setExpanded] = useState(false)
  const [draft, setDraft] = useState(initial)
  const [filter, apply] = useState(initial)
  const { select, details } = useAlertSelection()
  const buildColumns = useCallback(() => alertColumns(select), [select])
  const buildQuery = useCallback(
    ({ pageIndex, pageSize }: PaginationState) => ({
      queryKey: ['alert-records', session, filter, pageIndex, pageSize],
      queryFn: (signal: AbortSignal) =>
        http.get<PageResp<AlertItem>>('/alerts/records', {
          signal,
          query: {
            page: pageIndex + 1,
            pageSize,
            level: filter.level || undefined,
            eventType: filter.eventType.trim() || undefined,
            keyword: filter.keyword.trim() || undefined,
            startTime: filter.start ? Date.parse(filter.start) : undefined,
            endTime: filter.end ? Date.parse(filter.end) + 59_999 : undefined
          }
        })
    }),
    [session, filter]
  )
  const { table, query, resetPage } = useListTable<AlertItem, PageResp<AlertItem>>({
    buildColumns,
    buildQuery,
    getRowId: row => row.id,
    showPreviousRows: false
  })
  const update = (key: keyof typeof initial, value: string) => setDraft(current => ({ ...current, [key]: value }))
  return (
    <ListPageCard
      title="告警记录"
      fullscreen={fullscreen}
      filters={
        <form
          className="flex min-w-0 flex-wrap items-center gap-2"
          onSubmit={event => {
            event.preventDefault()
            select(null)
            apply(draft)
            resetPage()
          }}
        >
          <Input
            className="min-w-32 flex-1"
            aria-label="搜索告警"
            placeholder="内容、设备或来源"
            maxLength={128}
            value={draft.keyword}
            onChange={e => update('keyword', e.target.value)}
          />
          <ChoiceField
            aria-label="级别"
            className="h-8 w-28"
            value={draft.level}
            onValueChange={value => update('level', value)}
            options={[
              { value: '', label: '全部级别' },
              { value: 'WARN', label: 'WARN' },
              { value: 'ERROR', label: 'ERROR' }
            ]}
          />
          <Button type="button" variant="outline" aria-expanded={expanded} onClick={() => setExpanded(!expanded)}>
            更多筛选{draft.start || draft.end || draft.eventType ? ' ·' : ''}
          </Button>
          <div className={expanded ? 'order-last flex w-full flex-wrap items-center gap-2' : 'hidden'}>
            <Input
              className="w-40"
              aria-label="事件类型"
              placeholder="事件类型"
              list="alert-types"
              maxLength={128}
              value={draft.eventType}
              onChange={e => update('eventType', e.target.value)}
            />
            <datalist id="alert-types">
              {!query.isError &&
                [...new Set(query.data?.list.map(a => a.eventType))].map(t => <option key={t} value={t} />)}
            </datalist>
            <label className="flex min-w-0 items-center gap-2">
              从
              <Input
                type="datetime-local"
                aria-label="开始时间"
                value={draft.start}
                max={draft.end || undefined}
                onChange={e => update('start', e.target.value)}
              />
            </label>
            <label className="flex min-w-0 items-center gap-2">
              至
              <Input
                type="datetime-local"
                aria-label="结束时间"
                value={draft.end}
                min={draft.start || undefined}
                onChange={e => update('end', e.target.value)}
              />
            </label>
          </div>
          <Button type="submit">查询</Button>
          <Button
            type="button"
            variant="outline"
            onClick={() => {
              select(null)
              setDraft(initial)
              apply(initial)
              resetPage()
            }}
          >
            重置
          </Button>
          <Button type="button" variant="outline" onClick={() => void query.refetch()}>
            刷新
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
      {!query.isError && details(query.data?.list)}
    </ListPageCard>
  )
}
