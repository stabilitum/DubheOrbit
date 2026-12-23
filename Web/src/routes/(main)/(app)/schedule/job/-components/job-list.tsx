import * as React from 'react'
import { useQueryClient } from '@tanstack/react-query'
import type { PaginationState } from '@tanstack/react-table'
import { Link } from '@tanstack/react-router'
import { DataTable } from '@/components/data-table'
import { FilterSelect } from '@/components/filter-select'
import { ListPageCard } from '@/components/list-page-card'
import { TableFillArea } from '@/components/table-fill-area'
import { TableSearch } from '@/components/table-search'
import { TableToolbar } from '@/components/table-toolbar'
import { useFullscreenTransition } from '@/hooks/use-fullscreen-transition'
import { useListTable } from '@/hooks/use-list-table'
import { listEventTasks, type EventTask } from '@/lib/api/scripts'
import type { PageResp } from '@/lib/api/types'
import { getSessionId } from '@/lib/auth-session'
import { ScriptEditor } from '../../../scripts/-editor'
import { events } from '../../../scripts/-model'
import { createJobColumns } from './job-columns'

const eventOptions = [
  { value: 'all', label: '全部事件' },
  ...Object.entries(events).map(([value, label]) => ({ value, label }))
]
const states = [
  { value: 'all', label: '全部状态' },
  { value: 'on', label: '启用' },
  { value: 'off', label: '停用' }
]

export function JobList({ session, writable }: { session: string; writable: boolean }) {
  const cache = useQueryClient()
  const fullscreen = useFullscreenTransition()
  const [keyword, setKeyword] = React.useState('')
  const [event, setEvent] = React.useState('all')
  const [status, setStatus] = React.useState('all')
  const [target, open] = React.useState<string | null>(null)
  const buildQuery = React.useCallback(
    (pagination: PaginationState) => {
      const params = {
        page: pagination.pageIndex + 1,
        size: pagination.pageSize,
        keyword: keyword.trim() || undefined,
        event: event === 'all' ? undefined : event,
        enabled: status === 'all' ? undefined : status === 'on'
      }
      return {
        queryKey: ['event-tasks', session, params],
        queryFn: (signal: AbortSignal) => listEventTasks(params, signal)
      }
    },
    [session, keyword, event, status]
  )
  const buildColumns = React.useCallback((offset: number) => createJobColumns(offset, open), [])
  const { query, table, resetPage, resetColumns } = useListTable<EventTask, PageResp<EventTask>>({
    buildQuery,
    buildColumns,
    showPreviousRows: false,
    getRowId: row => row.bindingId
  })
  const filters = (
    <>
      <TableSearch
        className="col-span-2 h-8 w-full sm:w-64"
        placeholder="搜索任务名称"
        clearable
        onSearch={value => {
          setKeyword(value)
          resetPage()
        }}
      />
      <FilterSelect
        label="触发方式"
        options={eventOptions}
        value={event}
        onValueChange={v => {
          setEvent(v ?? 'all')
          resetPage()
        }}
        className="w-full sm:w-40"
      />
      <FilterSelect
        label="状态"
        options={states}
        value={status}
        onValueChange={v => {
          setStatus(v ?? 'all')
          resetPage()
        }}
        className="w-full sm:w-32"
      />
    </>
  )
  const actions = (
    <TableToolbar
      table={table}
      isRefreshing={query.isFetching && !query.isPending}
      isFullscreen={fullscreen.isFullscreen}
      onRefresh={() => void query.refetch()}
      onToggleFullscreen={fullscreen.toggleFullscreen}
      onResetColumns={resetColumns}
      actions={
        writable && (
          <Link className="text-sm text-primary hover:underline" to="/scripts">
            管理脚本与绑定
          </Link>
        )
      }
    />
  )
  return (
    <ListPageCard
      title="任务管理"
      description="查看本租户的事件与定时任务。脚本和绑定均启用时才执行；定时任务按登记人的当前权限运行。"
      filters={filters}
      actions={actions}
      fullscreen={fullscreen}
    >
      <TableFillArea fullscreen={fullscreen}>
        <DataTable
          table={table}
          isLoading={query.isPending}
          isShowingPreviousRows={query.isPlaceholderData}
          isError={query.isError}
          onRetry={() => void query.refetch()}
          fillHeight
        />
      </TableFillArea>
      {target && (
        <ScriptEditor
          key={target}
          id={target}
          session={session}
          writable={writable}
          close={() => open(null)}
          saved={script => {
            if (session !== getSessionId()) return
            cache.setQueryData(['script-detail', session, script.id], script)
            void cache.invalidateQueries({ queryKey: ['scripts', session] })
            void cache.invalidateQueries({ queryKey: ['event-tasks', session] })
            open(null)
          }}
        />
      )}
    </ListPageCard>
  )
}
