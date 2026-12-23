import * as React from 'react'

import { Link } from '@tanstack/react-router'
import { endOfDay, startOfDay } from 'date-fns'
import { type PaginationState } from '@tanstack/react-table'

import type { DateRange } from 'react-day-picker'

import { DataTable } from '@/components/data-table'
import { DateRangeFilter } from '@/components/date-range-filter'
import { FilterSelect } from '@/components/filter-select'
import { ListPageCard } from '@/components/list-page-card'
import { TableFillArea } from '@/components/table-fill-area'
import { TableSearch } from '@/components/table-search'
import { TableToolbar } from '@/components/table-toolbar'
import { useFullscreenTransition } from '@/hooks/use-fullscreen-transition'
import { useListTable } from '@/hooks/use-list-table'
import { listRuns, runStates, type ScriptRun } from '@/lib/api/scripts'
import type { PageResp } from '@/lib/api/types'
import { createRecentDateRange } from '@/lib/date-range'
import { createJobLogColumns } from './job-log-columns'

const statusOptions = [
  { value: 'all', label: '全部' },
  ...Object.entries(runStates).map(([value, label]) => ({ value, label }))
]

export function JobLogList({
  session,
  initialJobId,
  initialJobName
}: {
  session: string
  initialJobId?: string
  initialJobName?: string
}) {
  const fullscreen = useFullscreenTransition()
  const [keyword, setKeyword] = React.useState(initialJobName ?? '')
  const [searchText, setSearchText] = React.useState(initialJobName ?? '')
  const [status, setStatus] = React.useState<string | undefined>()
  const [dateRange, setDateRange] = React.useState<DateRange | undefined>(() => createRecentDateRange())
  const buildQuery = React.useCallback(
    (pagination: PaginationState) => {
      const params = {
        page: pagination.pageIndex + 1,
        size: pagination.pageSize,
        scriptId: initialJobId,
        keyword: keyword.trim() || undefined,
        status,
        start: dateRange?.from && startOfDay(dateRange.from).getTime(),
        end: dateRange?.from && endOfDay(dateRange.to ?? dateRange.from).getTime()
      }
      return { queryKey: ['idcl-runs', session, params], queryFn: (signal: AbortSignal) => listRuns(params, signal) }
    },
    [session, keyword, status, dateRange, initialJobId]
  )
  const { query, table, resetPage, resetColumns } = useListTable<ScriptRun, PageResp<ScriptRun>>({
    buildQuery,
    buildColumns: createJobLogColumns,
    showPreviousRows: false,
    getRowId: row => row.runId
  })

  const handleKeywordSearch = (next: string) => {
    setKeyword(next)
    resetPage()
  }

  const handleStatusChange = (value: string | null) => {
    setStatus(value && value !== 'all' ? value : undefined)
    resetPage()
  }

  const handleDateRangeChange = (range: DateRange | undefined) => {
    setDateRange(range)
    resetPage()
  }

  const filters = (
    <>
      <TableSearch
        className="col-span-2 h-8 w-full sm:w-64"
        placeholder="搜索任务名称"
        clearable
        value={searchText}
        onValueChange={setSearchText}
        onSearch={handleKeywordSearch}
      />
      <FilterSelect
        label="状态"
        options={statusOptions}
        value={status ?? 'all'}
        onValueChange={handleStatusChange}
        className="w-full sm:w-32"
      />
      <DateRangeFilter value={dateRange} onChange={handleDateRangeChange} className="col-span-2" />
    </>
  )

  const actions = (
    <TableToolbar
      table={table}
      className="w-full xl:w-auto xl:justify-end"
      isRefreshing={query.isFetching && !query.isPending}
      isFullscreen={fullscreen.isFullscreen}
      onRefresh={() => void query.refetch()}
      onToggleFullscreen={fullscreen.toggleFullscreen}
      onResetColumns={resetColumns}
      actions={
        initialJobId && (
          <Link className="text-sm text-primary hover:underline" to="/schedule/log" search={{}}>
            查看全部日志
          </Link>
        )
      }
      columnLabels={{ status: '执行状态', startedAt: '开始时间', finishedAt: '结束时间' }}
    />
  )

  return (
    <ListPageCard
      title="任务日志"
      description={initialJobId ? `查看指定脚本的事件执行记录：${initialJobId}` : '查看本租户脚本的事件执行记录'}
      filters={filters}
      actions={actions}
      fullscreen={fullscreen}
    >
      <TableFillArea fullscreen={fullscreen}>
        <DataTable
          table={table}
          isLoading={query.isPending}
          isError={query.isError}
          isShowingPreviousRows={query.isPlaceholderData}
          onRetry={() => void query.refetch()}
          fillHeight
        />
      </TableFillArea>
    </ListPageCard>
  )
}
