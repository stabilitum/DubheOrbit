import { useCallback, useState, type ReactNode } from 'react'
import type { ColumnDef, PaginationState } from '@tanstack/react-table'
import { Plus } from 'lucide-react'

import { CreatePlatformEntryDialog } from '@/components/create-platform-entry-dialog'
import { DataTable } from '@/components/data-table'
import { FilterSelect } from '@/components/filter-select'
import { ListPageCard } from '@/components/list-page-card'
import { TableFillArea } from '@/components/table-fill-area'
import { TableSearch } from '@/components/table-search'
import { TableToolbar } from '@/components/table-toolbar'
import { Button } from '@/components/ui/button'
import { useFullscreenTransition } from '@/hooks/use-fullscreen-transition'
import { useListTable } from '@/hooks/use-list-table'
import type { PageResp } from '@/lib/api/types'
import { getSessionId } from '@/lib/auth-session'
import type { DataTableFeatures } from '@/lib/data-table-features'
import { http } from '@/lib/http'

export type PlatformEntry = { id: string; name: string; code: string }

const statusItems = [
  { value: 'all', label: '全部' },
  { value: 'enabled', label: '启用' },
  { value: 'disabled', label: '停用' }
]

export function PlatformDirectory<T extends Pick<PlatformEntry, 'code' | 'name'>>({
  kind,
  buildColumns,
  notice,
  children
}: {
  kind: 'tenants' | 'packages' | 'customers'
  buildColumns: (rowOffset: number) => ColumnDef<DataTableFeatures, T>[]
  notice?: ReactNode
  children?: ReactNode
}) {
  const [keyword, setKeyword] = useState('')
  const [status, setStatus] = useState('all')
  const [creating, setCreating] = useState(false)
  const fullscreen = useFullscreenTransition()
  const session = getSessionId()
  const customers = kind === 'customers'
  const tenant = kind !== 'packages'
  const endpoint = customers ? '/tenant/customers' : `/platform/${kind}`
  const enabled = tenant && status !== 'all' ? status === 'enabled' : undefined
  const buildQuery = useCallback(
    ({ pageIndex, pageSize }: PaginationState) => ({
      queryKey: ['platform', session, kind, { keyword, enabled, pageIndex, pageSize }],
      queryFn: (signal: AbortSignal) =>
        http.get<PageResp<T>>(endpoint, {
          signal,
          query: { page: pageIndex + 1, pageSize, keyword, enabled }
        })
    }),
    [session, kind, keyword, enabled, endpoint]
  )
  const { query, table, resetPage, resetColumns } = useListTable<T, PageResp<T>>({
    buildQuery,
    buildColumns,
    getRowId: row => row.code,
    showPreviousRows: false,
    revalidateScope: customers,
    enabled: Boolean(session)
  })
  return (
    <>
      <ListPageCard
        title={customers ? '运营客户' : tenant ? '租户管理' : '套餐管理'}
        description={
          customers
            ? '查看当前分配范围内的客户及已购套餐'
            : tenant
              ? '管理租户状态、套餐关联与租户管理员账号'
              : '管理租户可用的套餐与功能授权'
        }
        fullscreen={fullscreen}
        filters={
          <>
            <TableSearch
              className="col-span-2 h-8 w-full sm:w-64"
              placeholder="搜索名称或代码"
              maxLength={128}
              clearable
              onSearch={value => {
                setKeyword(value)
                resetPage()
              }}
            />
            {tenant && (
              <FilterSelect
                label="状态"
                options={statusItems}
                value={status}
                onValueChange={value => {
                  setStatus(value ?? 'all')
                  resetPage()
                }}
                className="w-full sm:w-32"
              />
            )}
          </>
        }
        actions={
          <TableToolbar
            table={table}
            isRefreshing={query.isFetching && !query.isPending}
            isFullscreen={fullscreen.isFullscreen}
            onRefresh={() => void query.refetch()}
            onToggleFullscreen={fullscreen.toggleFullscreen}
            onResetColumns={resetColumns}
            actions={
              !customers && (
                <Button onClick={() => setCreating(true)}>
                  <Plus />
                  {tenant ? '开通租户' : '新增套餐'}
                </Button>
              )
            }
          />
        }
      >
        {notice}
        <TableFillArea fullscreen={fullscreen}>
          <DataTable
            table={table}
            isLoading={query.isPending}
            isError={query.isError}
            isShowingPreviousRows={false}
            onRetry={() => void query.refetch()}
            fillHeight
          />
        </TableFillArea>
      </ListPageCard>
      {creating && kind !== 'customers' && <CreatePlatformEntryDialog kind={kind} close={() => setCreating(false)} />}
      {children}
    </>
  )
}
