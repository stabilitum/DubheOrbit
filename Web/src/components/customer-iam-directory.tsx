import { useCallback, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import type { ColumnDef, PaginationState } from '@tanstack/react-table'
import { ShieldCheck } from 'lucide-react'
import { FlagBadge } from '@/components/data-badge'
import { StatusCell } from '@/components/status-cell'
import { Avatar, AvatarFallback } from '@/components/ui/avatar'
import { getInitials } from '@/lib/utils'
import { TextCell } from '@/components/text-cell'
import { DataTable } from '@/components/data-table'
import { CustomerIamEditor, type EditorState } from './customer-iam-editor'
import { RoleUserDrawer } from '@/routes/(main)/(app)/system/role/-components/role-user-drawer'
import { UserWorkbookActions } from './user-workbook-actions'
import { RowActionsMenu } from '@/components/row-actions-menu'
import { DropdownMenuGroup, DropdownMenuItem } from '@/components/ui/dropdown-menu'
import { TableFillArea } from '@/components/table-fill-area'
import { TableToolbar } from '@/components/table-toolbar'
import { FilterSelect } from '@/components/filter-select'
import { ListPageCard } from '@/components/list-page-card'
import { TableSearch } from '@/components/table-search'
import { Button } from '@/components/ui/button'
import { useFullscreenTransition } from '@/hooks/use-fullscreen-transition'
import { useListTable } from '@/hooks/use-list-table'
import { customers, entries, type Customer, type Entry, type DirectoryKind } from '@/lib/api/platform-iam'
import type { DataTableFeatures } from '@/lib/data-table-features'

export function CustomerIamDirectory({ kind, session }: { kind: DirectoryKind; session: string }) {
  const [search, setSearch] = useState('')
  const [code, select] = useState('')
  const list = useQuery({
    queryKey: ['iam-customers', session, search],
    queryFn: ({ signal }) => customers(search, signal)
  })
  const options = list.data?.list.filter(row => !row.isSystem && row.enabled) ?? []
  const current = options.find(row => row.code === code)
  return (
    <section className="grid min-w-0 gap-4">
      <div className="flex flex-wrap gap-2">
        <TableSearch
          placeholder="查找客户租户"
          onSearch={value => {
            setSearch(value)
            select('')
          }}
        />
        <FilterSelect
          label="客户租户"
          value={code}
          onValueChange={value => select(value ?? '')}
          options={options.map(row => ({ value: row.code, label: row.name + ' · ' + row.code }))}
        />
      </div>
      {list.isError ? (
        <Button variant="outline" onClick={() => void list.refetch()}>
          重试读取客户租户
        </Button>
      ) : current ? (
        <CustomerEntries
          key={kind + current.code + current.sessionEpoch}
          customer={current}
          session={session}
          kind={kind}
        />
      ) : (
        <p role="status" className="py-12 text-center text-muted-foreground">
          {list.isPending ? '正在读取客户租户…' : '请选择客户租户'}
        </p>
      )}
    </section>
  )
}

function CustomerEntries({ customer, session, kind }: { customer: Customer; session: string; kind: DirectoryKind }) {
  const fullscreen = useFullscreenTransition()
  const [keyword, search] = useState('')
  const [status, filterStatus] = useState('all')
  const enabled = status === 'all' ? undefined : status === 'enabled'
  const [memberRole, setMemberRole] = useState<Entry | null>(null)
  const [editing, edit] = useState<EditorState | null>(null)
  const buildQuery = useCallback(
    ({ pageIndex, pageSize }: PaginationState) => ({
      queryKey: ['platform-iam', session, customer.code, kind, keyword, enabled, pageIndex, pageSize],
      queryFn: (signal: AbortSignal) => entries(customer.code, kind, keyword, pageIndex + 1, pageSize, signal, enabled)
    }),
    [customer.code, kind, session, keyword, enabled]
  )
  const user = kind === 'users'
  const label = user ? '昵称' : '角色名称'
  const buildColumns = useCallback(
    (offset: number): ColumnDef<DataTableFeatures, Entry>[] => [
      {
        id: 'index',
        header: '序号',
        enableHiding: false,
        cell: ({ row }) => <span className="tabular-nums">{offset + row.index + 1}</span>
      },
      {
        accessorKey: 'name',
        header: label,
        cell: ({ row: { original: r } }) => (
          <div className="flex items-center gap-2">
            {user && (
              <Avatar>
                <AvatarFallback>{getInitials(r.name || r.code)}</AvatarFallback>
              </Avatar>
            )}
            <TextCell value={r.name || r.code} />
            {!user && <FlagBadge active={r.protected} activeLabel="内置" icon={<ShieldCheck />} />}
          </div>
        )
      },
      { accessorKey: 'code', header: user ? '用户名' : '角色编码' },
      { accessorKey: 'status', header: '状态', cell: ({ row }) => <StatusCell status={row.original.status ? 1 : 2} /> },
      ...(user
        ? [
            { accessorKey: 'phone', header: '手机号' },
            { accessorKey: 'email', header: '邮箱' }
          ]
        : [{ accessorKey: 'description', header: '描述' }]),
      {
        id: 'actions',
        header: '操作',
        cell: ({ row: { original: row } }) =>
          row.editable ? (
            <RowActionsMenu
              primary={
                <Button variant="link" onClick={() => edit({ action: 'properties', row })}>
                  修改
                </Button>
              }
            >
              <DropdownMenuGroup>
                {!user && <DropdownMenuItem onClick={() => setMemberRole(row)}>成员管理</DropdownMenuItem>}
                {user && (
                  <DropdownMenuItem onClick={() => edit({ action: 'password', row })}>重置密码</DropdownMenuItem>
                )}
                {!row.protected && (
                  <>
                    <DropdownMenuItem onClick={() => edit({ action: user ? 'roles' : 'features', row })}>
                      {user ? '分配角色' : '功能授权'}
                    </DropdownMenuItem>
                    <DropdownMenuItem onClick={() => edit({ action: 'status', row })}>
                      {row.status ? '停用' : '启用'}
                    </DropdownMenuItem>
                    <DropdownMenuItem onClick={() => edit({ action: 'delete', row })}>删除</DropdownMenuItem>
                  </>
                )}
              </DropdownMenuGroup>
            </RowActionsMenu>
          ) : !user ? (
            <Button variant="link" onClick={() => setMemberRole(row)}>
              成员管理
            </Button>
          ) : (
            '系统内置'
          )
      }
    ],
    [label, user]
  )
  const { table, query, resetPage, resetColumns } = useListTable({
    buildQuery,
    buildColumns,
    getRowId: (row: Entry) => row.id,
    showPreviousRows: false
  })
  return (
    <ListPageCard
      title={user ? '用户管理' : '角色管理'}
      description={customer.name}
      fullscreen={fullscreen}
      actions={
        <TableToolbar
          table={table}
          isRefreshing={query.isFetching}
          isFullscreen={fullscreen.isFullscreen}
          onRefresh={() => void query.refetch()}
          onToggleFullscreen={fullscreen.toggleFullscreen}
          onResetColumns={resetColumns}
          actions={
            <>
              <Button onClick={() => edit({ action: 'create', row: null })}>{user ? '新增用户' : '新增角色'}</Button>
              {user && (
                <UserWorkbookActions scope={{ session, customer }} filters={{ keyword, status: enabled }} canImport />
              )}
            </>
          }
        />
      }
      filters={
        <>
          <TableSearch
            placeholder={user ? '搜索用户名或昵称' : '搜索角色名称或编码'}
            onSearch={v => {
              search(v)
              resetPage()
            }}
          />
          <FilterSelect
            label="状态"
            value={status}
            options={[
              { value: 'all', label: '全部' },
              { value: 'enabled', label: '启用' },
              { value: 'disabled', label: '停用' }
            ]}
            onValueChange={value => {
              filterStatus(value ?? 'all')
              resetPage()
            }}
          />
        </>
      }
    >
      <TableFillArea fullscreen={fullscreen}>
        <DataTable
          fillHeight
          isShowingPreviousRows={false}
          table={table}
          isLoading={query.isPending}
          isError={query.isError}
          onRetry={() => void query.refetch()}
        />
      </TableFillArea>
      {memberRole && (
        <RoleUserDrawer scope={{ session, customer, role: memberRole }} open onClose={() => setMemberRole(null)} />
      )}
      {editing && (
        <CustomerIamEditor
          kind={kind}
          customer={customer}
          session={session}
          editor={editing}
          close={() => edit(null)}
          saved={() => {
            edit(null)
            void query.refetch()
          }}
        />
      )}
    </ListPageCard>
  )
}
