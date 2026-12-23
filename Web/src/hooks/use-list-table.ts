import * as React from 'react'

import { keepPreviousData, useQuery } from '@tanstack/react-query'
import {
  type ColumnDef,
  type ColumnVisibilityState,
  type PaginationState,
  type RowData,
  useTable
} from '@tanstack/react-table'

import { usePageClamp } from '@/hooks/use-page-clamp'
import { dataTableFeatures, type DataTableFeatures } from '@/lib/data-table-features'

interface PageData<TRow> {
  readonly list: TRow[]
  readonly total: number
}

interface UseListTableOptions<TRow extends RowData, TData extends PageData<TRow>> {
  /** Builds the request for the current page; wrap it in `useCallback`. */
  readonly buildQuery: (pagination: PaginationState) => {
    readonly queryKey: readonly unknown[]
    readonly queryFn: (signal: AbortSignal) => Promise<TData>
  }
  /** Builds the columns for the current row offset; wrap it in `useCallback`. */
  readonly buildColumns: (rowOffset: number) => ColumnDef<DataTableFeatures, TRow>[]
  readonly getRowId: (row: TRow) => string
  readonly initialColumnVisibility?: ColumnVisibilityState
  /** 名册随运营归属变化；重新进入、聚焦和停留期间都重新获取可见范围。 */
  readonly revalidateScope?: boolean
  /** Set to false when previous rows must not appear under the new query. */
  readonly showPreviousRows?: boolean
  readonly pageSize?: number
  /** Delays the query, for a screen that must wait on a lookup before listing. */
  readonly enabled?: boolean
}

/**
 * The state wiring every paginated list screen shares: pagination, column visibility, the query
 * (with previous-page placeholders), the page clamp and the table instance. Screens keep their own columns,
 * filters and toolbars, so only the repeated plumbing lives here.
 */
export function useListTable<TRow extends RowData, TData extends PageData<TRow>>({
  buildQuery,
  buildColumns,
  getRowId,
  initialColumnVisibility = {},
  showPreviousRows = true,
  revalidateScope = false,
  pageSize = 10,
  enabled = true
}: UseListTableOptions<TRow, TData>) {
  const [pagination, setPagination] = React.useState<PaginationState>({ pageIndex: 0, pageSize })
  const [columnVisibility, setColumnVisibility] = React.useState<ColumnVisibilityState>(initialColumnVisibility)
  const emptyRows = React.useMemo<TRow[]>(() => [], [])

  const request = React.useMemo(() => buildQuery(pagination), [buildQuery, pagination])
  const query = useQuery({
    queryKey: request.queryKey,
    queryFn: ({ signal }) => request.queryFn(signal),
    ...(revalidateScope
      ? {
          gcTime: 0,
          staleTime: 0,
          refetchOnMount: 'always' as const,
          refetchOnWindowFocus: 'always' as const,
          refetchInterval: 15_000
        }
      : {}),
    placeholderData: showPreviousRows ? keepPreviousData : undefined,
    enabled
  })

  // Keep `undefined` while the total is unknown (first load / page change) so the page clamp does
  // not treat the 0 stand-in as a confirmed empty result; `rowCount` still feeds the table a number.
  const page = !showPreviousRows && query.isError ? undefined : query.data
  const total = page?.total
  const rowCount = total ?? 0
  const rowOffset = pagination.pageIndex * pagination.pageSize

  usePageClamp(total, pagination, setPagination)

  const columns = React.useMemo(() => buildColumns(rowOffset), [buildColumns, rowOffset])

  const table = useTable({
    features: dataTableFeatures,
    data: page?.list ?? emptyRows,
    columns,
    state: { columnVisibility, pagination },
    manualPagination: true,
    rowCount,
    pageCount: Math.max(Math.ceil(rowCount / pagination.pageSize), 1),
    autoResetPageIndex: false,
    onColumnVisibilityChange: setColumnVisibility,
    onPaginationChange: setPagination,
    getRowId
  })

  const resetPage = React.useCallback(() => {
    setPagination(current => (current.pageIndex === 0 ? current : { ...current, pageIndex: 0 }))
  }, [])

  const resetColumns = React.useCallback(() => setColumnVisibility(initialColumnVisibility), [initialColumnVisibility])

  return { query, table, columnVisibility, setColumnVisibility, resetPage, resetColumns }
}
