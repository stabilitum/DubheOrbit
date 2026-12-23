import { InvitationDrawer } from '@/components/invitation-drawer'
import { UserWorkbookActions } from '@/components/user-workbook-actions'
import { UserEditorFields } from '@/components/user-editor-fields'
import { useCallback, useState } from 'react'

import type { PaginationState } from '@tanstack/react-table'

import { DeptTreeSelect } from '@/components/dept-tree-select'
import { DataTable } from '@/components/data-table'
import { EntityDrawer } from '@/components/entity-drawer'
import { FilterSelect } from '@/components/filter-select'
import { ListPageCard } from '@/components/list-page-card'
import { QueryState } from '@/components/query-state'
import { TableFillArea } from '@/components/table-fill-area'
import { TableSearch } from '@/components/table-search'
import { TableToolbar } from '@/components/table-toolbar'
import { useFullscreenTransition } from '@/hooks/use-fullscreen-transition'
import { useListTable } from '@/hooks/use-list-table'
import type { PageResp } from '@/lib/api/types'
import { getSessionId } from '@/lib/auth-session'
import { createUserColumns, type UserAction } from './user-columns'
import { UserContactProperties } from '@/components/user-contact-properties'
import { listDirectoryUsers, type DirectoryUser } from '@/lib/api/user-directory'
import { IamPermissions } from '@/security/iam-permissions'
import { useAuthStore } from '@/stores/auth/auth-provider'

const states = [
  { label: '全部', value: 'all' },
  { label: '启用', value: 'enabled' },
  { label: '停用', value: 'disabled' }
]

export function UserList() {
  const allowed = useAuthStore(s =>
    Boolean(s.user?.tenantCode && !s.user.bootstrapAdmin && s.permissions.includes(IamPermissions.usageUserView))
  )
  const session = getSessionId()
  if (!allowed || !session) return <QueryState state="empty" title="当前账号无权查看用户" />
  return <Directory key={session} session={session} />
}

function Directory({ session }: { session: string }) {
  const fullscreen = useFullscreenTransition()
  const [keyword, search] = useState('')
  const [groupId, selectGroup] = useState('')
  const canImport = useAuthStore(s => s.permissions.includes(IamPermissions.usageUserCreate))
  const canReadTree = useAuthStore(s => s.permissions.includes(IamPermissions.usageUserGroupView))
  const [status, filter] = useState('all')
  const [action, choose] = useState<UserAction>('detail')
  const [selected, select] = useState<string | null>(null)
  const [detailsOpen, setDetailsOpen] = useState(false)
  const buildQuery = useCallback(
    ({ pageIndex, pageSize }: PaginationState) => ({
      queryKey: ['tenant-users', session, keyword, status, groupId, pageIndex, pageSize],
      queryFn: (signal: AbortSignal) =>
        listDirectoryUsers(
          {
            keyword,
            groupId: groupId || undefined,
            status: status === 'all' ? undefined : status === 'enabled',
            page: pageIndex + 1,
            pageSize
          },
          signal
        )
    }),
    [session, keyword, status, groupId]
  )
  const buildColumns = useCallback(
    (offset: number) =>
      createUserColumns((next, user) => {
        choose(next)
        select(user.id)
        setDetailsOpen(true)
      }, offset),
    []
  )
  const { query, table, resetPage, resetColumns } = useListTable<DirectoryUser, PageResp<DirectoryUser>>({
    buildQuery,
    buildColumns,
    getRowId: row => row.id,
    initialColumnVisibility: { updatedAt: false },
    showPreviousRows: false
  })
  const readable =
    query.isPending || (query.isSuccess && query.data.list.some(user => user.id === selected && user.canReadDetail))
  return (
    <ListPageCard
      title="用户管理"
      description="查看授权部门内的用户。"
      fullscreen={fullscreen}
      filters={
        <>
          <TableSearch
            className="col-span-2 sm:w-64"
            placeholder="搜索用户名"
            onValueChange={() => select(null)}
            onSearch={value => {
              search(value)
              resetPage()
            }}
          />
          {canReadTree && (
            <DeptTreeSelect
              className="sm:w-44"
              triggerPrefix="部门"
              placeholderColor="foreground"
              allOptionLabel="全部部门"
              value={groupId}
              onChange={id => {
                selectGroup(id)
                select(null)
                resetPage()
              }}
              showAllOption
              placeholder="全部部门"
            />
          )}
          <FilterSelect
            className="sm:w-32"
            label="状态"
            options={states}
            value={status}
            onValueChange={value => {
              filter(value ?? 'all')
              select(null)
              resetPage()
            }}
          />
        </>
      }
      actions={
        <TableToolbar
          actions={
            <>
              <UserEditorFields session={session} />
              <InvitationDrawer session={session} />
              <UserWorkbookActions
                scope={{ session }}
                filters={{
                  keyword,
                  groupId: groupId || undefined,
                  status: status === 'all' ? undefined : status === 'enabled'
                }}
                canImport={canImport}
              />
            </>
          }
          table={table}
          isRefreshing={query.isFetching}
          isFullscreen={fullscreen.isFullscreen}
          onRefresh={() => void query.refetch()}
          onToggleFullscreen={fullscreen.toggleFullscreen}
          onResetColumns={resetColumns}
        />
      }
    >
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
      <EntityDrawer title="用户属性" open={detailsOpen && !!selected && readable} onClose={() => setDetailsOpen(false)}>
        {readable && selected && (
          <UserContactProperties key={selected + action} id={selected} session={session} initialAction={action} />
        )}
      </EntityDrawer>
    </ListPageCard>
  )
}
